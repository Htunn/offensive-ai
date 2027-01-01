"""
SQLite-backed ``IntentStore`` implementation (SPEC-006 / ADR-010).

Implements ``SPEC-005``'s ``IntentStore`` protocol verbatim using atomic
``BEGIN IMMEDIATE`` SQLite transactions so concurrent workers can never
double-claim an intent or overshoot ``max_steps``.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from .dual_graph_store import DualGraphStore, _redact_text, _safe_json_dump, row_to_intent
from .engagement_models import EngagementState
from .intent_models import Intent


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SqliteIntentStore:
    """Atomic SQLite ``IntentStore`` backed by ``DualGraphStore``."""

    def __init__(
        self,
        state: EngagementState,
        graph_store: DualGraphStore,
        *,
        lock: asyncio.Lock | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        self._state = state
        self._graph_store = graph_store
        self._lock = lock or asyncio.Lock()
        self._extra_secrets = extra_secrets

    def _sync_state_intent(self, updated: Intent) -> None:
        for idx, existing in enumerate(self._state.intents):
            if existing.intent_id == updated.intent_id:
                self._state.intents[idx] = updated
                return
        self._state.intents.append(updated)

    def _list_intents_sync(self) -> list[Intent]:
        with self._graph_store._lock:
            conn = self._graph_store._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM intents WHERE engagement_id = ? ORDER BY seq ASC",
                    (self._state.engagement_id,),
                ).fetchall()
                return [row_to_intent(r) for r in rows]
            finally:
                conn.close()

    def _enqueue_sync(self, intent: Intent) -> None:
        intent.touch()
        with self._graph_store._lock:
            conn = self._graph_store._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), -1) + 1 FROM intents WHERE engagement_id = ?",
                    (self._state.engagement_id,),
                ).fetchone()
                next_seq = int(row[0]) if row else 0
                conn.execute(
                    """
                    INSERT INTO intents (
                        intent_id, engagement_id, seq, phase, tool_name, arguments_json,
                        requires_authorization, status, worker_id, rationale, result_json,
                        error, evidence_ref, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        intent.intent_id,
                        self._state.engagement_id,
                        next_seq,
                        intent.phase,
                        intent.tool_name,
                        _safe_json_dump(intent.arguments, extra_secrets=self._extra_secrets),
                        1 if intent.requires_authorization else 0,
                        intent.status,
                        intent.worker_id,
                        _redact_text(intent.rationale, extra_secrets=self._extra_secrets) or "",
                        _safe_json_dump(intent.result, extra_secrets=self._extra_secrets)
                        if intent.result is not None
                        else None,
                        _redact_text(intent.error, extra_secrets=self._extra_secrets),
                        None,
                        intent.created_at,
                        intent.updated_at,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._graph_store._enforce_file_permissions()

    def _claim_next_sync(self, worker_id: str, max_steps: int | None) -> Intent | None:
        now = _utcnow_iso()
        with self._graph_store._lock:
            conn = self._graph_store._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if max_steps is not None:
                    res_row = conn.execute(
                        "SELECT COUNT(*) FROM intents WHERE engagement_id = ? AND status != 'pending'",
                        (self._state.engagement_id,),
                    ).fetchone()
                    if res_row and int(res_row[0]) >= max_steps:
                        conn.execute("ROLLBACK")
                        return None
                next_row = conn.execute(
                    """
                    SELECT * FROM intents
                    WHERE engagement_id = ? AND status = 'pending'
                    ORDER BY seq ASC
                    LIMIT 1
                    """,
                    (self._state.engagement_id,),
                ).fetchone()
                if next_row is None:
                    conn.execute("ROLLBACK")
                    return None
                conn.execute(
                    """
                    UPDATE intents
                    SET status = 'claimed', worker_id = ?, updated_at = ?
                    WHERE intent_id = ? AND status = 'pending'
                    """,
                    (worker_id, now, next_row["intent_id"]),
                )
                updated_row = conn.execute(
                    "SELECT * FROM intents WHERE intent_id = ?",
                    (next_row["intent_id"],),
                ).fetchone()
                conn.execute("COMMIT")
                return row_to_intent(updated_row) if updated_row else None
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def _update_sync(self, intent: Intent) -> None:
        intent.touch()
        with self._graph_store._lock:
            conn = self._graph_store._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    UPDATE intents
                    SET status = ?, worker_id = ?, rationale = ?, result_json = ?,
                        error = ?, updated_at = ?
                    WHERE intent_id = ? AND engagement_id = ?
                    """,
                    (
                        intent.status,
                        intent.worker_id,
                        _redact_text(intent.rationale, extra_secrets=self._extra_secrets) or "",
                        _safe_json_dump(intent.result, extra_secrets=self._extra_secrets)
                        if intent.result is not None
                        else None,
                        _redact_text(intent.error, extra_secrets=self._extra_secrets),
                        intent.updated_at,
                        intent.intent_id,
                        self._state.engagement_id,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def _recover_orphans_sync(self) -> int:
        now = _utcnow_iso()
        with self._graph_store._lock:
            conn = self._graph_store._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                c1 = conn.execute(
                    """
                    UPDATE intents
                    SET status = 'failed',
                        error = COALESCE(error, 'Orphaned active intent marked failed on resume (never auto-retried).'),
                        updated_at = ?
                    WHERE engagement_id = ?
                      AND status IN ('claimed', 'running')
                      AND requires_authorization = 1
                    """,
                    (now, self._state.engagement_id),
                ).rowcount
                c2 = conn.execute(
                    """
                    UPDATE intents
                    SET status = 'pending', worker_id = NULL, updated_at = ?
                    WHERE engagement_id = ?
                      AND status IN ('claimed', 'running')
                      AND requires_authorization = 0
                    """,
                    (now, self._state.engagement_id),
                ).rowcount
                c3 = conn.execute(
                    """
                    UPDATE intents
                    SET status = 'pending', worker_id = NULL, updated_at = ?
                    WHERE engagement_id = ?
                      AND status = 'awaiting_approval'
                    """,
                    (now, self._state.engagement_id),
                ).rowcount
                conn.execute("COMMIT")
                changed = int(c1) + int(c2) + int(c3)
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return changed

    async def list_intents(self) -> list[Intent]:
        return await asyncio.to_thread(self._list_intents_sync)

    async def enqueue(self, intent: Intent) -> None:
        await asyncio.to_thread(self._enqueue_sync, intent)
        async with self._lock:
            self._sync_state_intent(intent)

    async def claim_next(self, worker_id: str, *, max_steps: int | None = None) -> Intent | None:
        # Commit and in-memory sync share one lock hold. Otherwise a save() run
        # under this lock in between writes the stale 'pending' status back.
        async with self._lock:
            claimed = await asyncio.to_thread(
                self._claim_next_sync, worker_id, max_steps
            )
            if claimed is not None:
                self._sync_state_intent(claimed)
        return claimed

    async def update(self, intent: Intent) -> None:
        await asyncio.to_thread(self._update_sync, intent)
        async with self._lock:
            self._sync_state_intent(intent)

    async def recover_orphans(self) -> int:
        changed = await asyncio.to_thread(self._recover_orphans_sync)
        if changed:
            fresh = await asyncio.to_thread(self._list_intents_sync)
            async with self._lock:
                self._state.intents = fresh
        return changed
