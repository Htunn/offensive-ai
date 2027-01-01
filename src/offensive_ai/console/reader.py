"""
``ReadOnlyGraphReader`` (SPEC-008 / ADR-016): strictly read-only SQLite access to a
``DualGraphStore`` (SPEC-006/SPEC-007) database for the optional local web console.

Safety properties (AC-2, AC-3, DF-5):
- Opens the database via the read-only URI ``file:<path>?mode=ro`` with
  ``PRAGMA query_only=ON`` — the OS and SQLite both refuse writes, so this class can
  never mutate the engagement audit trail even if a bug were introduced later.
- Never creates, upgrades, or touches ``-wal``/``-shm`` sidecars; a concurrent writer
  (``DualGraphStore.save()`` / ``SqliteIntentStore``) keeps working uninterrupted.
- Every query is fully parameterized (``?`` placeholders); no request-supplied value is
  ever concatenated into SQL text.
- Rejects symlinks/directories for ``db_path`` and fails closed on
  ``PRAGMA user_version`` newer than this module understands.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from ..exceptions import ConfigError

#: ``PRAGMA user_version`` values this reader understands (SPEC-006 = 1, SPEC-007 = 2).
SUPPORTED_USER_VERSIONS: tuple[int, ...] = (1, 2)

#: DF-5 (confirmed): Asset Graph & evidence pagination defaults.
DEFAULT_LIMIT = 200
MAX_LIMIT = 1000

#: DF-6 (Confirmed — see SPEC-008 Declared Defaults): maximum characters of a redacted
#: HTTP request/response body returned by ``get_http_evidence_detail``. The underlying
#: row is already capped at 64 KB by ``HttpEvidenceRecorder`` (SPEC-007 DF-3); this is
#: an additional display-only cap to keep the browser UI responsive on very large
#: captured bodies.
MAX_BODY_SNIPPET_CHARS = 8192

#: Shared ID-validation patterns (REF-001): this module is the single source of truth
#: for both the reader's own internal guards and the HTTP-layer pre-checks in
#: ``console/app.py``, which imports these two patterns rather than redefining them.
ENGAGEMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
EVIDENCE_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _clamp_limit(limit: int | str | None) -> int:
    if limit is None:
        return DEFAULT_LIMIT
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    return max(1, min(value, MAX_LIMIT))


def _normalize_host(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or raw).lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    return raw.split(":", 1)[0].lower()


def _cap_body_snippet(body: str | None) -> str | None:
    if body is None:
        return None
    if len(body) <= MAX_BODY_SNIPPET_CHARS:
        return body
    return body[:MAX_BODY_SNIPPET_CHARS]


def _snippet_was_capped(body: str | None) -> bool:
    return body is not None and len(body) > MAX_BODY_SNIPPET_CHARS


class ReadOnlyGraphReader:
    """Strictly read-only view over one ``DualGraphStore`` SQLite database file."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path).expanduser()
        self._validate_path()
        self._user_version = self._detect_user_version()

    # ------------------------------------------------------------------
    # Setup / connection
    # ------------------------------------------------------------------

    def _validate_path(self) -> None:
        """Symlink/directory/existence fail-closed check (ADR-016).

        SEC-002: called both from ``__init__`` and from every ``_connect()`` — a
        one-time startup check is not enough, since another local process with write
        access to the containing directory could swap ``db_path`` for a symlink at any
        point during the server's lifetime (TOCTOU). Re-running this on every connect
        means each query sees a freshly-verified, non-symlink, non-directory path
        immediately before it is resolved and opened.
        """
        if self.db_path.is_symlink():
            raise ConfigError(
                f"Refusing to open symlink as SQLite DB path: {self.db_path}"
            )
        if not self.db_path.exists():
            raise ConfigError(
                f"No SQLite database found at {self.db_path}. "
                "Run `offensive-ai pentest --store sqlite` first to create one."
            )
        if self.db_path.is_dir():
            raise ConfigError(f"SQLite DB path is a directory: {self.db_path}")

    def _connect(self) -> sqlite3.Connection:
        self._validate_path()
        resolved = self.db_path.resolve()
        uri = f"file:{quote(str(resolved))}?mode=ro"
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.Error as exc:
            raise ConfigError(
                f"Unable to open SQLite database read-only at {self.db_path}: {exc}"
            ) from exc
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA query_only=ON")
        return conn

    def _detect_user_version(self) -> int:
        conn = self._connect()
        try:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error as exc:
            raise ConfigError(
                f"Unable to read schema version from {self.db_path}: {exc}"
            ) from exc
        finally:
            conn.close()
        if version > max(SUPPORTED_USER_VERSIONS):
            raise ConfigError(
                f"Unsupported SQLite schema user_version={version} at {self.db_path} "
                f"(this console understands {SUPPORTED_USER_VERSIONS}). "
                "Upgrade offensive-ai to open this database."
            )
        return version

    @property
    def schema_version(self) -> int:
        return self._user_version

    @staticmethod
    def _validate_engagement_id(engagement_id: str) -> None:
        if not ENGAGEMENT_ID_RE.match(engagement_id):
            raise ConfigError(f"Invalid engagement_id: {engagement_id!r}")

    @staticmethod
    def _validate_evidence_ref(evidence_ref: str) -> None:
        if not EVIDENCE_REF_RE.match(evidence_ref):
            raise ConfigError(f"Invalid evidence_ref: {evidence_ref!r}")

    # ------------------------------------------------------------------
    # Row -> dict conversion helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_intent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "intent_id": row["intent_id"],
            "seq": int(row["seq"]),
            "phase": row["phase"],
            "tool_name": row["tool_name"],
            "arguments": json.loads(row["arguments_json"]),
            "requires_authorization": bool(row["requires_authorization"]),
            "status": row["status"],
            "worker_id": row["worker_id"],
            "rationale": row["rationale"],
            "result": (
                json.loads(row["result_json"])
                if row["result_json"] is not None
                else None
            ),
            "error": row["error"],
            "evidence_ref": row["evidence_ref"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "finding_id": row["finding_id"],
            "intent_id": row["intent_id"],
            "source_tool": row["source_tool"],
            "target": row["target"],
            "severity": row["severity"],
            "title": row["title"],
            "raw": json.loads(row["raw_json"]),
            "reusable_credential": bool(row["reusable_credential"]),
            "credential_kind": row["credential_kind"],
            "evidence_ref": row["evidence_ref"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_chain(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "chain_id": row["chain_id"],
            "finding_ids": json.loads(row["finding_ids_json"]),
            "narrative": row["narrative"],
            "combined_severity": row["combined_severity"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_egress_probe(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "probe_id": row["probe_id"],
            "pivot_target": row["pivot_target"],
            "validation_endpoint": row["validation_endpoint"],
            "port": int(row["port"]),
            "protocol": row["protocol"],
            "reachable": bool(row["reachable"]),
            "rtt_ms": row["rtt_ms"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_asset(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "asset_id": row["asset_id"],
            "kind": row["kind"],
            "canonical_key": row["canonical_key"],
            "host": row["host"],
            "label": row["label"],
            "properties": json.loads(row["properties_json"]),
            "first_seen_at": row["first_seen_at"],
            "last_seen_at": row["last_seen_at"],
        }

    @staticmethod
    def _row_to_asset_edge(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "edge_id": row["edge_id"],
            "src_asset_id": row["src_asset_id"],
            "dst_asset_id": row["dst_asset_id"],
            "relation": row["relation"],
            "properties": json.loads(row["properties_json"]),
            "first_seen_at": row["first_seen_at"],
            "last_seen_at": row["last_seen_at"],
        }

    @staticmethod
    def _row_to_http_evidence_summary(row: sqlite3.Row) -> dict[str, Any]:
        """List-view shape — omits request/response bodies (DF-5 note)."""
        return {
            "evidence_ref": row["evidence_ref"],
            "engagement_id": row["engagement_id"],
            "intent_id": row["intent_id"],
            "source_tool": row["source_tool"],
            "method": row["method"],
            "url": row["url"],
            "host": row["host"],
            "status_code": row["status_code"],
            "duration_ms": row["duration_ms"],
            "redirect_blocked": bool(row["redirect_blocked"]),
            "blocked_reason": row["blocked_reason"],
            "origin": row["origin"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _row_to_http_evidence_detail(row: sqlite3.Row) -> dict[str, Any]:
        """Detail-view shape — includes capped body snippets (DF-6)."""
        request_body = _cap_body_snippet(row["request_body"])
        response_body = _cap_body_snippet(row["response_body"])
        return {
            "evidence_ref": row["evidence_ref"],
            "engagement_id": row["engagement_id"],
            "intent_id": row["intent_id"],
            "source_tool": row["source_tool"],
            "method": row["method"],
            "url": row["url"],
            "host": row["host"],
            "request_headers": json.loads(row["request_headers_json"]),
            "request_body": request_body,
            "request_body_truncated": bool(row["request_body_truncated"])
            or _snippet_was_capped(row["request_body"]),
            "status_code": row["status_code"],
            "response_headers": json.loads(row["response_headers_json"]),
            "response_body": response_body,
            "response_body_truncated": bool(row["response_body_truncated"])
            or _snippet_was_capped(row["response_body"]),
            "duration_ms": row["duration_ms"],
            "redirect_blocked": bool(row["redirect_blocked"]),
            "blocked_reason": row["blocked_reason"],
            "origin": row["origin"],
            "created_at": row["created_at"],
        }

    # ------------------------------------------------------------------
    # Public read-only query API
    # ------------------------------------------------------------------

    def list_engagements(
        self, limit: int | None = DEFAULT_LIMIT
    ) -> list[dict[str, Any]]:
        """Summary rows with finding/intent/chain/evidence counts (AC-1)."""
        safe_limit = _clamp_limit(limit)
        conn = self._connect()
        try:
            if self._user_version >= 2:
                query = """
                    SELECT e.engagement_id, e.goal, e.scope_targets_json, e.authorized, e.status,
                           e.engine_mode, e.created_at, e.updated_at,
                           (SELECT COUNT(*) FROM intents i WHERE i.engagement_id = e.engagement_id) AS intent_count,
                           (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.engagement_id) AS finding_count,
                           (SELECT COUNT(*) FROM chains c WHERE c.engagement_id = e.engagement_id) AS chain_count,
                           (SELECT COUNT(*) FROM http_evidence h WHERE h.engagement_id = e.engagement_id)
                               AS http_evidence_count
                    FROM engagements e
                    ORDER BY e.updated_at DESC
                    LIMIT ?
                """
            else:
                query = """
                    SELECT e.engagement_id, e.goal, e.scope_targets_json, e.authorized, e.status,
                           e.engine_mode, e.created_at, e.updated_at,
                           (SELECT COUNT(*) FROM intents i WHERE i.engagement_id = e.engagement_id) AS intent_count,
                           (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.engagement_id) AS finding_count,
                           (SELECT COUNT(*) FROM chains c WHERE c.engagement_id = e.engagement_id) AS chain_count,
                           0 AS http_evidence_count
                    FROM engagements e
                    ORDER BY e.updated_at DESC
                    LIMIT ?
                """
            rows = conn.execute(query, (safe_limit,)).fetchall()
            return [
                {
                    "engagement_id": r["engagement_id"],
                    "goal": r["goal"],
                    "scope_targets": json.loads(r["scope_targets_json"]),
                    "authorized": bool(r["authorized"]),
                    "status": r["status"],
                    "engine_mode": r["engine_mode"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "intent_count": int(r["intent_count"]),
                    "finding_count": int(r["finding_count"]),
                    "chain_count": int(r["chain_count"]),
                    "http_evidence_count": int(r["http_evidence_count"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def get_engagement_detail(self, engagement_id: str) -> dict[str, Any]:
        """Full engagement metadata, budget, intents, findings, chains, probes, pivots (AC-1)."""
        self._validate_engagement_id(engagement_id)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
            ).fetchone()
            if row is None:
                raise ConfigError(f"No engagement found with ID {engagement_id!r}.")

            intents = [
                self._row_to_intent(r)
                for r in conn.execute(
                    "SELECT * FROM intents WHERE engagement_id = ? ORDER BY seq ASC",
                    (engagement_id,),
                ).fetchall()
            ]
            findings = [
                self._row_to_finding(r)
                for r in conn.execute(
                    "SELECT * FROM findings WHERE engagement_id = ?", (engagement_id,)
                ).fetchall()
            ]
            chains = [
                self._row_to_chain(r)
                for r in conn.execute(
                    "SELECT * FROM chains WHERE engagement_id = ?", (engagement_id,)
                ).fetchall()
            ]
            egress_probes = [
                self._row_to_egress_probe(r)
                for r in conn.execute(
                    "SELECT * FROM egress_probes WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchall()
            ]
            pivot_rows = conn.execute(
                """
                SELECT properties_json FROM exploration_edges
                WHERE engagement_id = ? AND relation = 'pivoted_to'
                """,
                (engagement_id,),
            ).fetchall()
            pivot_graph = [json.loads(r["properties_json"]) for r in pivot_rows]

            allowed_raw = row["allowed_tool_names_json"]
            return {
                "engagement_id": row["engagement_id"],
                "goal": row["goal"],
                "scope_targets": json.loads(row["scope_targets_json"]),
                "allowed_tool_names": (
                    json.loads(allowed_raw) if allowed_raw is not None else None
                ),
                "authorized": bool(row["authorized"]),
                "status": row["status"],
                "budget": json.loads(row["budget_json"]),
                "planner_mode": row["planner_mode"],
                "planner_fallback_count": int(row["planner_fallback_count"]),
                "engine_mode": row["engine_mode"],
                "max_workers": int(row["max_workers"]),
                "lateral_movement_enabled": bool(row["lateral_movement_enabled"]),
                "max_pivot_hops": int(row["max_pivot_hops"]),
                "hop_budget_exhausted": bool(row["hop_budget_exhausted"]),
                "egress_validation_enabled": bool(row["egress_validation_enabled"]),
                "egress_validation_endpoint": row["egress_validation_endpoint"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "intents": intents,
                "findings": findings,
                "chains": chains,
                "egress_probes": egress_probes,
                "pivot_graph": pivot_graph,
            }
        finally:
            conn.close()

    def list_assets(
        self,
        *,
        host: str | None = None,
        kind: str | None = None,
        limit: int | None = DEFAULT_LIMIT,
    ) -> dict[str, list[dict[str, Any]]]:
        """Global Asset Graph nodes + connecting edges, optionally filtered (AC-1)."""
        safe_limit = _clamp_limit(limit)
        normalized_host = _normalize_host(host) if host else None
        conn = self._connect()
        try:
            asset_rows = conn.execute(
                """
                SELECT asset_id, kind, canonical_key, host, label, properties_json,
                       first_seen_at, last_seen_at
                FROM assets
                WHERE (?1 IS NULL OR host = ?1) AND (?2 IS NULL OR kind = ?2)
                ORDER BY kind, canonical_key
                LIMIT ?3
                """,
                (normalized_host, kind, safe_limit),
            ).fetchall()
            assets = [self._row_to_asset(r) for r in asset_rows]
            asset_ids = [a["asset_id"] for a in assets]

            edges: list[dict[str, Any]] = []
            if asset_ids:
                # Only the placeholder *count* is interpolated here (a fixed "?" token
                # repeated len(asset_ids) times) — every actual value is still bound via
                # edge_params below, so this remains 100% parameterized SQL.
                placeholders = ",".join("?" for _ in asset_ids)
                edge_query = (
                    "SELECT edge_id, src_asset_id, dst_asset_id, relation, properties_json, "  # nosec B608
                    "first_seen_at, last_seen_at FROM asset_edges "
                    f"WHERE src_asset_id IN ({placeholders}) OR dst_asset_id IN ({placeholders}) "
                    "LIMIT ?"
                )
                edge_params = [*asset_ids, *asset_ids, safe_limit]
                edge_rows = conn.execute(edge_query, edge_params).fetchall()
                edges = [self._row_to_asset_edge(r) for r in edge_rows]

            return {"assets": assets, "edges": edges}
        finally:
            conn.close()

    def get_exploration_graph(
        self, engagement_id: str
    ) -> dict[str, list[dict[str, Any]]]:
        """``{"nodes": [...], "edges": [...]}`` for one engagement's Exploration Graph (AC-1)."""
        self._validate_engagement_id(engagement_id)
        conn = self._connect()
        try:
            nodes = conn.execute(
                "SELECT * FROM exploration_nodes WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
            edges = conn.execute(
                "SELECT * FROM exploration_edges WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
            return {
                "nodes": [
                    {
                        "node_id": r["node_id"],
                        "kind": r["kind"],
                        "ref_id": r["ref_id"],
                        "label": r["label"],
                        "properties": json.loads(r["properties_json"]),
                        "evidence_ref": r["evidence_ref"],
                        "created_at": r["created_at"],
                    }
                    for r in nodes
                ],
                "edges": [
                    {
                        "edge_id": r["edge_id"],
                        "src_node_id": r["src_node_id"],
                        "dst_node_id": r["dst_node_id"],
                        "relation": r["relation"],
                        "properties": json.loads(r["properties_json"]),
                        "evidence_ref": r["evidence_ref"],
                        "created_at": r["created_at"],
                    }
                    for r in edges
                ],
            }
        finally:
            conn.close()

    def get_finding_lineage(
        self, engagement_id: str, finding_id: str
    ) -> dict[str, Any]:
        """Trace a finding -> originating intent, target asset, chains, http_evidence (AC-2)."""
        self._validate_engagement_id(engagement_id)
        conn = self._connect()
        try:
            f_row = conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ? AND finding_id = ?",
                (engagement_id, finding_id),
            ).fetchone()
            if f_row is None:
                return {}

            intent_row = None
            if f_row["intent_id"]:
                intent_row = conn.execute(
                    """
                    SELECT intent_id, tool_name, phase, status, worker_id, rationale, evidence_ref
                    FROM intents WHERE intent_id = ?
                    """,
                    (f_row["intent_id"],),
                ).fetchone()

            host = _normalize_host(f_row["target"])
            asset_row = conn.execute(
                "SELECT asset_id, kind, canonical_key, host, label FROM assets WHERE canonical_key = ?",
                (f"host:{host}",),
            ).fetchone()

            chain_rows = conn.execute(
                "SELECT chain_id, combined_severity, finding_ids_json, narrative FROM chains WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
            linked_chains = [
                {
                    "chain_id": r["chain_id"],
                    "combined_severity": r["combined_severity"],
                    "narrative": r["narrative"],
                }
                for r in chain_rows
                if finding_id in json.loads(r["finding_ids_json"])
            ]

            http_evidence = None
            evidence_ref = f_row["evidence_ref"]
            if evidence_ref and self._user_version >= 2:
                ev_row = conn.execute(
                    "SELECT * FROM http_evidence WHERE evidence_ref = ?",
                    (evidence_ref,),
                ).fetchone()
                if ev_row is not None:
                    http_evidence = self._row_to_http_evidence_detail(ev_row)

            return {
                "finding": self._row_to_finding(f_row),
                "intent": dict(intent_row) if intent_row is not None else None,
                "asset": dict(asset_row) if asset_row is not None else None,
                "chains": linked_chains,
                "http_evidence": http_evidence,
            }
        finally:
            conn.close()

    def list_http_evidence(
        self,
        engagement_id: str,
        *,
        intent_id: str | None = None,
        blocked_only: bool = False,
        limit: int | None = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Redacted HTTP exchange summaries for an engagement (AC-1). Empty on v1 DBs."""
        self._validate_engagement_id(engagement_id)
        if self._user_version < 2:
            return []
        safe_limit = _clamp_limit(limit)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT evidence_ref, engagement_id, intent_id, source_tool, method, url, host,
                       status_code, duration_ms, redirect_blocked, blocked_reason, origin, created_at
                FROM http_evidence
                WHERE engagement_id = ?1
                  AND (?2 IS NULL OR intent_id = ?2)
                  AND (?3 = 0 OR redirect_blocked = 1)
                ORDER BY created_at ASC
                LIMIT ?4
                """,
                (engagement_id, intent_id, 1 if blocked_only else 0, safe_limit),
            ).fetchall()
            return [self._row_to_http_evidence_summary(r) for r in rows]
        finally:
            conn.close()

    def get_http_evidence_detail(self, evidence_ref: str) -> dict[str, Any] | None:
        """Single redacted ``http_evidence`` record with capped body snippets (AC-2, DF-6)."""
        self._validate_evidence_ref(evidence_ref)
        if self._user_version < 2:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM http_evidence WHERE evidence_ref = ?", (evidence_ref,)
            ).fetchone()
            if row is None:
                return None
            return self._row_to_http_evidence_detail(row)
        finally:
            conn.close()
