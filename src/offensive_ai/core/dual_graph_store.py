"""
Embedded SQLite Dual-Graph Store: Global Asset Graph + Exploration Graph (SPEC-006).

Uses Python stdlib ``sqlite3`` only (zero external DB server, zero new mandatory
dependencies — amended ``CONSTITUTION.md`` §4).

Key guarantees:
- **WAL mode**, ``busy_timeout = 5000``, ``foreign_keys = ON``, ``synchronous = NORMAL``.
- **Parameterized SQL exclusively** (zero dynamic SQL string interpolation).
- **Owner-only permissions** (``0700`` dir, ``0600`` DB file and ``-wal``/``-shm`` sidecars)
  plus symlink rejection on ``db_path``.
- **Secret hygiene**: runs ``redact_recursive()`` on all JSON blobs before insert
  and caps each serialized JSON payload at ``256 KB`` (``DF-6``).
- **Scope isolation**: ``query_assets_in_scope(guard)`` strictly filters global
  Asset Graph rows to hosts declared in the current ``ScopeGuard`` (``SDR-007``).
- **Future ``SPEC-007`` anchor**: reserves nullable ``evidence_ref`` columns on
  ``intents``, ``findings``, ``exploration_nodes``, and ``exploration_edges``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..exceptions import ConfigError
from ..utils.secret_redaction import redact_recursive, redact_secrets
from .engagement_models import (
    DEFAULT_EGRESS_PORTS,
    SCHEMA_VERSION,
    EgressProbeResult,
    EngagementBudget,
    EngagementScope,
    EngagementState,
    ExploitChain,
    Finding,
    PivotEdge,
    PlanStep,
)
from .intent_models import Intent
from .lateral_movement_planner import ScopeGuard

SCHEMA_USER_VERSION = 2
MAX_JSON_PAYLOAD_BYTES = 256 * 1024  # DF-6: 256 KB
_TRUNCATED_PREVIEW_CHARS = 2048
_MAX_LABEL_CHARS = 120
DEFAULT_DB_PATH = Path.home() / ".offensive_ai" / "offensive_ai.db"
_ENGAGEMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_EVIDENCE_REF_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS assets (
        asset_id        TEXT PRIMARY KEY,
        kind            TEXT NOT NULL CHECK (kind IN ('host', 'service', 'endpoint', 'protocol')),
        canonical_key   TEXT NOT NULL UNIQUE,
        host            TEXT NOT NULL,
        label           TEXT NOT NULL,
        properties_json TEXT NOT NULL DEFAULT '{}',
        first_seen_at   TEXT NOT NULL,
        last_seen_at    TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_assets_host ON assets(host)",
    "CREATE INDEX IF NOT EXISTS idx_assets_kind_host ON assets(kind, host)",
    """
    CREATE TABLE IF NOT EXISTS asset_edges (
        edge_id         TEXT PRIMARY KEY,
        src_asset_id    TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
        dst_asset_id    TEXT NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
        relation        TEXT NOT NULL CHECK (relation IN ('exposes', 'serves', 'implements')),
        properties_json TEXT NOT NULL DEFAULT '{}',
        first_seen_at   TEXT NOT NULL,
        last_seen_at    TEXT NOT NULL,
        UNIQUE (src_asset_id, dst_asset_id, relation)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_asset_edges_src ON asset_edges(src_asset_id)",
    "CREATE INDEX IF NOT EXISTS idx_asset_edges_dst ON asset_edges(dst_asset_id)",
    """
    CREATE TABLE IF NOT EXISTS engagements (
        engagement_id              TEXT PRIMARY KEY,
        goal                       TEXT NOT NULL,
        scope_targets_json         TEXT NOT NULL,
        allowed_tool_names_json    TEXT,
        authorized                 INTEGER NOT NULL CHECK (authorized IN (0, 1)),
        status                     TEXT NOT NULL,
        budget_json                TEXT NOT NULL,
        plan_json                  TEXT NOT NULL DEFAULT '[]',
        planner_mode               TEXT NOT NULL DEFAULT 'deterministic',
        planner_rejections_json    TEXT NOT NULL DEFAULT '[]',
        planner_fallback_count     INTEGER NOT NULL DEFAULT 0,
        engine_mode                TEXT NOT NULL DEFAULT 'sequential',
        max_workers                INTEGER NOT NULL DEFAULT 4,
        lateral_movement_enabled   INTEGER NOT NULL DEFAULT 0,
        max_pivot_hops             INTEGER NOT NULL DEFAULT 3,
        hop_budget_exhausted       INTEGER NOT NULL DEFAULT 0,
        egress_validation_enabled  INTEGER NOT NULL DEFAULT 0,
        egress_validation_endpoint TEXT,
        egress_ports_json          TEXT NOT NULL DEFAULT '[80,443,53,22]',
        target_auth_env            TEXT,
        openapi_source             TEXT,
        created_at                 TEXT NOT NULL,
        updated_at                 TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS intents (
        intent_id              TEXT PRIMARY KEY,
        engagement_id          TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        seq                    INTEGER NOT NULL,
        phase                  TEXT NOT NULL,
        tool_name              TEXT NOT NULL,
        arguments_json         TEXT NOT NULL DEFAULT '{}',
        requires_authorization INTEGER NOT NULL CHECK (requires_authorization IN (0, 1)),
        status                 TEXT NOT NULL CHECK (status IN (
            'pending', 'awaiting_approval', 'claimed', 'running',
            'done', 'skipped', 'failed', 'cancelled'
        )),
        worker_id              TEXT,
        rationale              TEXT NOT NULL DEFAULT '',
        result_json            TEXT,
        error                  TEXT,
        evidence_ref           TEXT,
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_intents_eng_status_seq ON intents(engagement_id, status, seq)",
    """
    CREATE TABLE IF NOT EXISTS exploration_nodes (
        node_id         TEXT PRIMARY KEY,
        engagement_id   TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        kind            TEXT NOT NULL CHECK (kind IN ('engagement', 'intent', 'finding', 'chain', 'asset_ref')),
        ref_id          TEXT NOT NULL,
        label           TEXT NOT NULL,
        properties_json TEXT NOT NULL DEFAULT '{}',
        evidence_ref    TEXT,
        created_at      TEXT NOT NULL,
        UNIQUE (engagement_id, kind, ref_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_exp_nodes_eng_kind ON exploration_nodes(engagement_id, kind)",
    """
    CREATE TABLE IF NOT EXISTS exploration_edges (
        edge_id         TEXT PRIMARY KEY,
        engagement_id   TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        src_node_id     TEXT NOT NULL REFERENCES exploration_nodes(node_id) ON DELETE CASCADE,
        dst_node_id     TEXT NOT NULL REFERENCES exploration_nodes(node_id) ON DELETE CASCADE,
        relation        TEXT NOT NULL CHECK (relation IN ('emitted', 'executed_on', 'produced', 'linked_in', 'pivoted_to')),
        properties_json TEXT NOT NULL DEFAULT '{}',
        evidence_ref    TEXT,
        created_at      TEXT NOT NULL,
        UNIQUE (engagement_id, src_node_id, dst_node_id, relation)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_exp_edges_eng_rel ON exploration_edges(engagement_id, relation)",
    """
    CREATE TABLE IF NOT EXISTS findings (
        finding_id          TEXT NOT NULL,
        engagement_id       TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        intent_id           TEXT,
        source_tool         TEXT NOT NULL,
        target              TEXT NOT NULL,
        severity            TEXT NOT NULL,
        title               TEXT NOT NULL,
        raw_json            TEXT NOT NULL DEFAULT '{}',
        reusable_credential INTEGER NOT NULL DEFAULT 0,
        credential_kind     TEXT,
        evidence_ref        TEXT,
        created_at          TEXT NOT NULL,
        PRIMARY KEY (engagement_id, finding_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_findings_eng_target ON findings(engagement_id, target)",
    "CREATE INDEX IF NOT EXISTS idx_findings_eng_sev ON findings(engagement_id, severity)",
    """
    CREATE TABLE IF NOT EXISTS chains (
        chain_id          TEXT NOT NULL,
        engagement_id     TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        finding_ids_json  TEXT NOT NULL,
        narrative         TEXT NOT NULL,
        combined_severity TEXT NOT NULL,
        created_at        TEXT NOT NULL,
        PRIMARY KEY (engagement_id, chain_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS egress_probes (
        probe_id            TEXT PRIMARY KEY,
        engagement_id       TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        pivot_target        TEXT NOT NULL,
        validation_endpoint TEXT NOT NULL,
        port                INTEGER NOT NULL,
        protocol            TEXT NOT NULL CHECK (protocol IN ('tcp', 'tls')),
        reachable           INTEGER NOT NULL CHECK (reachable IN (0, 1)),
        rtt_ms              REAL,
        created_at          TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_egress_probes_eng ON egress_probes(engagement_id)",
)

# SQLite v2 migration DDL (SPEC-007 / ADR-013 / DF-8)
_V2_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS http_evidence (
        evidence_ref            TEXT PRIMARY KEY,
        engagement_id           TEXT NOT NULL REFERENCES engagements(engagement_id) ON DELETE CASCADE,
        intent_id               TEXT,
        source_tool             TEXT NOT NULL,
        method                  TEXT NOT NULL,
        url                     TEXT NOT NULL,
        host                    TEXT NOT NULL,
        request_headers_json    TEXT NOT NULL DEFAULT '{}',
        request_body            TEXT,
        request_body_truncated  INTEGER NOT NULL DEFAULT 0 CHECK (request_body_truncated IN (0, 1)),
        status_code             INTEGER,
        response_headers_json   TEXT NOT NULL DEFAULT '{}',
        response_body           TEXT,
        response_body_truncated INTEGER NOT NULL DEFAULT 0 CHECK (response_body_truncated IN (0, 1)),
        duration_ms             REAL,
        redirect_blocked        INTEGER NOT NULL DEFAULT 0 CHECK (redirect_blocked IN (0, 1)),
        blocked_reason          TEXT,
        origin                  TEXT NOT NULL DEFAULT 'live' CHECK (origin IN ('live', 'har_import')),
        created_at              TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_http_evidence_eng_intent ON http_evidence(engagement_id, intent_id)",
    "CREATE INDEX IF NOT EXISTS idx_http_evidence_eng_host ON http_evidence(engagement_id, host)",
)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stable_id(*parts: str) -> str:
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return digest[:32]


def _normalize_host(value: str) -> str:
    raw = value.strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or raw).lower()
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    return raw.split(":", 1)[0].lower()


def _step_target(arguments: dict[str, Any]) -> str:
    for key in ("target", "endpoint", "target_override", "fqdn", "host", "collection_path"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _redact_text(text: str | None, *, extra_secrets: tuple[str, ...] = ()) -> str | None:
    """Redact secret patterns and explicit tokens from free-form text columns (SDR-006)."""
    if text is None:
        return None
    return redact_secrets(text, extra_secrets=extra_secrets)


def _truncate_summary(text: str) -> dict[str, Any]:
    return {
        "_truncated": True,
        "original_bytes": len(text.encode("utf-8")),
        "max_bytes": MAX_JSON_PAYLOAD_BYTES,
        "preview": text[:_TRUNCATED_PREVIEW_CHARS],
    }


def _cap_payload_value(obj: Any, *, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Redact secrets and replace an oversized object with a bounded summary dict (DF-6)."""
    redacted = redact_recursive(obj, extra_secrets=extra_secrets)
    text = json.dumps(redacted, sort_keys=True, default=str)
    if len(text.encode("utf-8")) <= MAX_JSON_PAYLOAD_BYTES:
        return redacted
    return _truncate_summary(text)


def _safe_json_dump(
    obj: Any,
    *,
    extra_secrets: tuple[str, ...] = (),
    allow_truncate: bool = True,
) -> str:
    """Redact secrets and optionally cap serialized JSON payload size at ``256 KB`` (DF-6 / SDR-006)."""
    redacted = redact_recursive(obj, extra_secrets=extra_secrets)
    text = json.dumps(redacted, sort_keys=True, default=str)
    if not allow_truncate or len(text.encode("utf-8")) <= MAX_JSON_PAYLOAD_BYTES:
        return text
    return json.dumps(_truncate_summary(text), sort_keys=True, default=str)


def _safe_plan_json_dump(plan: list[PlanStep], *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Serialize ``plan`` ensuring ``plan_json`` always remains a valid JSON array (MNT-001)."""
    capped_steps: list[dict[str, Any]] = []
    for step in plan:
        d = step.to_dict()
        d["rationale"] = _redact_text(d.get("rationale"), extra_secrets=extra_secrets) or ""
        if d.get("result") is not None:
            d["result"] = _cap_payload_value(d["result"], extra_secrets=extra_secrets)
        capped_steps.append(d)
    return json.dumps(capped_steps, sort_keys=True, default=str)


def row_to_intent(row: sqlite3.Row) -> Intent:
    """Convert an ``intents`` SQLite row into an ``Intent`` instance (shared with ``SqliteIntentStore``)."""
    return Intent.from_dict(
        {
            "intent_id": row["intent_id"],
            "engagement_id": row["engagement_id"],
            "phase": row["phase"],
            "tool_name": row["tool_name"],
            "arguments": json.loads(row["arguments_json"]),
            "requires_authorization": bool(row["requires_authorization"]),
            "status": row["status"],
            "worker_id": row["worker_id"],
            "rationale": row["rationale"],
            "result": json.loads(row["result_json"]) if row["result_json"] is not None else None,
            "error": row["error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
    )


def _chmod_owner_only(path: Path, is_dir: bool = False) -> None:
    try:
        mode = stat.S_IRWXU if is_dir else (stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(path, mode)
    except OSError:
        pass


class DualGraphStore:
    """Single-file SQLite Dual-Graph Store (Global Asset Graph + Exploration Graph)."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        env_path = os.getenv("OFFENSIVE_AI_DB_PATH")
        self.db_path = Path(db_path or env_path or DEFAULT_DB_PATH)
        self._lock = threading.RLock()
        self._validate_path()
        self._init_schema()

    def _validate_path(self) -> None:
        for candidate in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            if candidate.is_symlink():
                raise ConfigError(f"Refusing to open symlink as SQLite DB path: {candidate}")
        if self.db_path.exists() and self.db_path.is_dir():
            raise ConfigError(f"SQLite DB path is a directory: {self.db_path}")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_owner_only(self.db_path.parent, is_dir=True)
        # Pre-create DB file with owner-only 0600 permissions (avoid brief umask exposure, SEC-004).
        if not self.db_path.exists():
            try:
                fd = os.open(str(self.db_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
                os.close(fd)
            except FileExistsError:
                pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _enforce_file_permissions(self) -> None:
        for candidate in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            if candidate.exists() and not candidate.is_symlink():
                _chmod_owner_only(candidate, is_dir=False)

    @staticmethod
    def _enable_wal(conn: sqlite3.Connection, timeout: float = 5.0) -> None:
        """Switch to WAL mode, retrying while another connection holds the database.

        SQLite can fail this switch immediately without invoking ``busy_timeout``.
        """
        deadline = time.monotonic() + timeout
        while True:
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                # WAL mode is persisted in the DB header; set once on initialization (MNT-002).
                self._enable_wal(conn)
                version_row = conn.execute("PRAGMA user_version").fetchone()
                version = int(version_row[0]) if version_row else 0
                if version > SCHEMA_USER_VERSION:
                    raise ConfigError(
                        f"Unsupported SQLite DB schema user_version={version} "
                        f"(expected <= {SCHEMA_USER_VERSION})."
                    )
                conn.execute("BEGIN IMMEDIATE")
                for stmt in _DDL_STATEMENTS:
                    conn.execute(stmt)
                for stmt in _V2_DDL_STATEMENTS:
                    conn.execute(stmt)
                if version < SCHEMA_USER_VERSION:
                    conn.execute(f"PRAGMA user_version = {SCHEMA_USER_VERSION}")
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._enforce_file_permissions()

    def _validate_id(self, engagement_id: str) -> None:
        if not _ENGAGEMENT_ID_RE.match(engagement_id):
            raise ConfigError(
                f"Invalid engagement ID {engagement_id!r} — expected a 32-char hex string."
            )

    # ------------------------------------------------------------------
    # Internal graph upsert helpers (always called inside a transaction)
    # ------------------------------------------------------------------

    def _upsert_asset(
        self,
        conn: sqlite3.Connection,
        *,
        kind: str,
        canonical_key: str,
        host: str,
        label: str,
        properties: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> str:
        asset_id = _stable_id(kind, canonical_key)
        props_json = _safe_json_dump(properties, extra_secrets=extra_secrets)
        conn.execute(
            """
            INSERT INTO assets (asset_id, kind, canonical_key, host, label, properties_json, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(canonical_key) DO UPDATE SET
                label = excluded.label,
                properties_json = excluded.properties_json,
                last_seen_at = excluded.last_seen_at
            """,
            (asset_id, kind, canonical_key, host.lower(), label, props_json, now, now),
        )
        return asset_id

    def _upsert_asset_edge(
        self,
        conn: sqlite3.Connection,
        *,
        src_asset_id: str,
        dst_asset_id: str,
        relation: str,
        properties: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> None:
        edge_id = _stable_id(src_asset_id, dst_asset_id, relation)
        props_json = _safe_json_dump(properties, extra_secrets=extra_secrets)
        conn.execute(
            """
            INSERT INTO asset_edges (edge_id, src_asset_id, dst_asset_id, relation, properties_json, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(src_asset_id, dst_asset_id, relation) DO UPDATE SET
                properties_json = excluded.properties_json,
                last_seen_at = excluded.last_seen_at
            """,
            (edge_id, src_asset_id, dst_asset_id, relation, props_json, now, now),
        )

    def _upsert_exp_node(
        self,
        conn: sqlite3.Connection,
        *,
        engagement_id: str,
        kind: str,
        ref_id: str,
        label: str,
        properties: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
        evidence_ref: str | None = None,
    ) -> str:
        node_id = _stable_id(engagement_id, kind, ref_id)
        props_json = _safe_json_dump(properties, extra_secrets=extra_secrets)
        conn.execute(
            """
            INSERT INTO exploration_nodes (node_id, engagement_id, kind, ref_id, label, properties_json, evidence_ref, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(engagement_id, kind, ref_id) DO UPDATE SET
                label = excluded.label,
                properties_json = excluded.properties_json,
                evidence_ref = COALESCE(excluded.evidence_ref, exploration_nodes.evidence_ref)
            """,
            (node_id, engagement_id, kind, ref_id, label, props_json, evidence_ref, now),
        )
        return node_id

    def _upsert_exp_edge(
        self,
        conn: sqlite3.Connection,
        *,
        engagement_id: str,
        src_node_id: str,
        dst_node_id: str,
        relation: str,
        properties: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
        evidence_ref: str | None = None,
    ) -> None:
        edge_id = _stable_id(engagement_id, src_node_id, dst_node_id, relation)
        props_json = _safe_json_dump(properties, extra_secrets=extra_secrets)
        conn.execute(
            """
            INSERT INTO exploration_edges (edge_id, engagement_id, src_node_id, dst_node_id, relation, properties_json, evidence_ref, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(engagement_id, src_node_id, dst_node_id, relation) DO UPDATE SET
                properties_json = excluded.properties_json,
                evidence_ref = COALESCE(excluded.evidence_ref, exploration_edges.evidence_ref)
            """,
            (edge_id, engagement_id, src_node_id, dst_node_id, relation, props_json, evidence_ref, now),
        )

    def _index_recon_discoveries(
        self,
        conn: sqlite3.Connection,
        *,
        host: str,
        host_asset_ids: dict[str, str],
        allowed_hosts: set[str],
        result: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> None:
        if host not in allowed_hosts or host not in host_asset_ids:
            return
        h_aid = host_asset_ids[host]
        for port in result.get("open_ports") or []:
            if isinstance(port, int):
                s_aid = self._upsert_asset(
                    conn,
                    kind="service",
                    canonical_key=f"service:{host}:{port}",
                    host=host,
                    label=f"{host}:{port}",
                    properties={"port": port},
                    now=now,
                    extra_secrets=extra_secrets,
                )
                self._upsert_asset_edge(
                    conn,
                    src_asset_id=h_aid,
                    dst_asset_id=s_aid,
                    relation="exposes",
                    properties={"port": port},
                    now=now,
                    extra_secrets=extra_secrets,
                )
        detected = result.get("detected_endpoints") or {}
        for hint in result.get("protocol_hints") or []:
            if not isinstance(hint, str) or hint == "unknown":
                continue
            p_aid = self._upsert_asset(
                conn,
                kind="protocol",
                canonical_key=f"protocol:{host}:{hint}",
                host=host,
                label=hint,
                properties={"protocol": hint},
                now=now,
                extra_secrets=extra_secrets,
            )
            self._upsert_asset_edge(
                conn,
                src_asset_id=h_aid,
                dst_asset_id=p_aid,
                relation="implements",
                properties={"protocol": hint},
                now=now,
                extra_secrets=extra_secrets,
            )
            ep_url = detected.get(hint) if isinstance(detected, dict) else None
            if isinstance(ep_url, str) and ep_url:
                ep_host = _normalize_host(ep_url) or host
                # Never allow out-of-scope discovery URLs to pollute global Asset Graph (SEC-002).
                if ep_host not in allowed_hosts:
                    continue
                ep_aid = self._upsert_asset(
                    conn,
                    kind="endpoint",
                    canonical_key=f"endpoint:{ep_url}",
                    host=ep_host,
                    label=ep_url,
                    properties={"protocol": hint, "url": ep_url},
                    now=now,
                    extra_secrets=extra_secrets,
                )
                self._upsert_asset_edge(
                    conn,
                    src_asset_id=h_aid,
                    dst_asset_id=ep_aid,
                    relation="serves",
                    properties={"protocol": hint},
                    now=now,
                    extra_secrets=extra_secrets,
                )

    def _index_openapi_endpoints(
        self,
        conn: sqlite3.Connection,
        *,
        host_asset_ids: dict[str, str],
        allowed_hosts: set[str],
        result: dict[str, Any],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> None:
        for ep in result.get("endpoints") or []:
            if not isinstance(ep, dict):
                continue
            ep_url = ep.get("url")
            if not isinstance(ep_url, str) or not ep_url:
                continue
            ep_host = _normalize_host(ep_url)
            # Reject out-of-scope OpenAPI server URLs before writing global assets (SEC-002).
            if not ep_host or ep_host not in allowed_hosts:
                continue
            h_aid = host_asset_ids.get(ep_host) or self._upsert_asset(
                conn,
                kind="host",
                canonical_key=f"host:{ep_host}",
                host=ep_host,
                label=ep_host,
                properties={},
                now=now,
                extra_secrets=extra_secrets,
            )
            host_asset_ids[ep_host] = h_aid
            ep_aid = self._upsert_asset(
                conn,
                kind="endpoint",
                canonical_key=f"endpoint:{ep.get('method', 'GET')}:{ep_url}",
                host=ep_host,
                label=f"{ep.get('method', 'GET')} {ep_url}",
                properties={"method": ep.get("method"), "url": ep_url, "auth": ep.get("auth")},
                now=now,
                extra_secrets=extra_secrets,
            )
            self._upsert_asset_edge(
                conn,
                src_asset_id=h_aid,
                dst_asset_id=ep_aid,
                relation="serves",
                properties={"source": "openapi"},
                now=now,
                extra_secrets=extra_secrets,
            )

    def _sync_pivot_edges(
        self,
        conn: sqlite3.Connection,
        state: EngagementState,
        *,
        host_asset_ids: dict[str, str],
        host_exp_node_ids: dict[str, str],
        allowed_hosts: set[str],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> None:
        for edge in state.pivot_graph:
            src_host = _normalize_host(edge.source_target)
            dst_host = _normalize_host(edge.dest_target)
            for h_key, h_raw in ((src_host, edge.source_target), (dst_host, edge.dest_target)):
                if h_key and h_key in allowed_hosts and h_key not in host_asset_ids:
                    aid = self._upsert_asset(
                        conn,
                        kind="host",
                        canonical_key=f"host:{h_key}",
                        host=h_key,
                        label=h_key,
                        properties={"declared_target": h_raw},
                        now=now,
                        extra_secrets=extra_secrets,
                    )
                    host_asset_ids[h_key] = aid
                    host_exp_node_ids[h_key] = self._upsert_exp_node(
                        conn,
                        engagement_id=state.engagement_id,
                        kind="asset_ref",
                        ref_id=aid,
                        label=h_key,
                        properties={"asset_id": aid, "host": h_key},
                        now=now,
                        extra_secrets=extra_secrets,
                    )
            if src_host in host_exp_node_ids and dst_host in host_exp_node_ids:
                self._upsert_exp_edge(
                    conn,
                    engagement_id=state.engagement_id,
                    src_node_id=host_exp_node_ids[src_host],
                    dst_node_id=host_exp_node_ids[dst_host],
                    relation="pivoted_to",
                    properties=edge.to_dict(),
                    now=now,
                    extra_secrets=extra_secrets,
                )

    def _sync_finding_and_chain_edges(
        self,
        conn: sqlite3.Connection,
        state: EngagementState,
        *,
        target_to_intent: dict[str, str],
        intent_node_ids: dict[str, str],
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> None:
        finding_node_ids: dict[str, str] = {}
        for f in state.findings:
            f_host = _normalize_host(f.target)
            intent_id = target_to_intent.get(f.target) or target_to_intent.get(f_host)
            safe_title = _redact_text(f.title, extra_secrets=extra_secrets) or ""
            fnode_id = self._upsert_exp_node(
                conn,
                engagement_id=state.engagement_id,
                kind="finding",
                ref_id=f.finding_id,
                label=safe_title[:_MAX_LABEL_CHARS],
                properties={"severity": f.severity, "source_tool": f.source_tool, "target": f.target},
                now=now,
                extra_secrets=extra_secrets,
            )
            finding_node_ids[f.finding_id] = fnode_id
            if intent_id and intent_id in intent_node_ids:
                self._upsert_exp_edge(
                    conn,
                    engagement_id=state.engagement_id,
                    src_node_id=intent_node_ids[intent_id],
                    dst_node_id=fnode_id,
                    relation="produced",
                    properties={"severity": f.severity},
                    now=now,
                    extra_secrets=extra_secrets,
                )

        for c in state.chains:
            cnode_id = self._upsert_exp_node(
                conn,
                engagement_id=state.engagement_id,
                kind="chain",
                ref_id=c.chain_id,
                label=c.combined_severity,
                properties={"combined_severity": c.combined_severity, "finding_ids": list(c.finding_ids)},
                now=now,
                extra_secrets=extra_secrets,
            )
            for fid in c.finding_ids:
                if fid in finding_node_ids:
                    self._upsert_exp_edge(
                        conn,
                        engagement_id=state.engagement_id,
                        src_node_id=finding_node_ids[fid],
                        dst_node_id=cnode_id,
                        relation="linked_in",
                        properties={},
                        now=now,
                        extra_secrets=extra_secrets,
                    )

    def _sync_graphs_from_state(
        self,
        conn: sqlite3.Connection,
        state: EngagementState,
        *,
        now: str,
        extra_secrets: tuple[str, ...],
    ) -> dict[str, str]:
        """Populate Asset Graph & Exploration Graph from *state* and return target->intent mapping."""
        allowed_hosts = {_normalize_host(t) for t in state.scope.targets if _normalize_host(t)}
        host_asset_ids: dict[str, str] = {}
        host_exp_node_ids: dict[str, str] = {}
        safe_goal = _redact_text(state.goal, extra_secrets=extra_secrets) or ""
        eng_node_id = self._upsert_exp_node(
            conn,
            engagement_id=state.engagement_id,
            kind="engagement",
            ref_id=state.engagement_id,
            label=safe_goal[:_MAX_LABEL_CHARS],
            properties={"status": state.status, "targets": list(state.scope.targets)},
            now=now,
            extra_secrets=extra_secrets,
        )

        # Ensure declared targets exist in Asset Graph (idempotent host nodes).
        for target in state.scope.targets:
            host = _normalize_host(target)
            if not host:
                continue
            aid = self._upsert_asset(
                conn,
                kind="host",
                canonical_key=f"host:{host}",
                host=host,
                label=host,
                properties={"declared_target": target},
                now=now,
                extra_secrets=extra_secrets,
            )
            host_asset_ids[host] = aid
            host_exp_node_ids[host] = self._upsert_exp_node(
                conn,
                engagement_id=state.engagement_id,
                kind="asset_ref",
                ref_id=aid,
                label=host,
                properties={"asset_id": aid, "host": host},
                now=now,
                extra_secrets=extra_secrets,
            )

        target_to_intent: dict[str, str] = {}
        work_items: list[tuple[str, str, str, dict[str, Any], str, str, dict[str, Any] | None]] = []
        if state.intents:
            for intent in state.intents:
                work_items.append(
                    (intent.intent_id, intent.phase, intent.tool_name, intent.arguments, intent.status, intent.rationale, intent.result)
                )
        else:
            for step in state.plan:
                work_items.append(
                    (step.step_id, step.phase, step.tool_name, step.arguments, step.status, step.rationale, step.result)
                )

        intent_node_ids: dict[str, str] = {}
        for item_id, phase, tool_name, arguments, status, rationale, result in work_items:
            raw_target = _step_target(arguments)
            host = _normalize_host(raw_target)
            if raw_target and status == "done":
                target_to_intent[raw_target] = item_id
                if host:
                    target_to_intent.setdefault(host, item_id)

            inode_id = self._upsert_exp_node(
                conn,
                engagement_id=state.engagement_id,
                kind="intent",
                ref_id=item_id,
                label=f"{tool_name} ({status})",
                properties={
                    "phase": phase,
                    "tool_name": tool_name,
                    "status": status,
                    "rationale": _redact_text(rationale, extra_secrets=extra_secrets) or "",
                },
                now=now,
                extra_secrets=extra_secrets,
            )
            intent_node_ids[item_id] = inode_id
            self._upsert_exp_edge(
                conn,
                engagement_id=state.engagement_id,
                src_node_id=eng_node_id,
                dst_node_id=inode_id,
                relation="emitted",
                properties={"phase": phase},
                now=now,
                extra_secrets=extra_secrets,
            )

            if host and host in host_exp_node_ids:
                self._upsert_exp_edge(
                    conn,
                    engagement_id=state.engagement_id,
                    src_node_id=inode_id,
                    dst_node_id=host_exp_node_ids[host],
                    relation="executed_on",
                    properties={"tool_name": tool_name, "target": raw_target},
                    now=now,
                    extra_secrets=extra_secrets,
                )

            if status == "done" and isinstance(result, dict):
                if tool_name == "recon_target" and host:
                    self._index_recon_discoveries(
                        conn,
                        host=host,
                        host_asset_ids=host_asset_ids,
                        allowed_hosts=allowed_hosts,
                        result=result,
                        now=now,
                        extra_secrets=extra_secrets,
                    )
                elif tool_name == "scan_openapi":
                    self._index_openapi_endpoints(
                        conn,
                        host_asset_ids=host_asset_ids,
                        allowed_hosts=allowed_hosts,
                        result=result,
                        now=now,
                        extra_secrets=extra_secrets,
                    )

        self._sync_pivot_edges(
            conn,
            state,
            host_asset_ids=host_asset_ids,
            host_exp_node_ids=host_exp_node_ids,
            allowed_hosts=allowed_hosts,
            now=now,
            extra_secrets=extra_secrets,
        )
        self._sync_finding_and_chain_edges(
            conn,
            state,
            target_to_intent=target_to_intent,
            intent_node_ids=intent_node_ids,
            now=now,
            extra_secrets=extra_secrets,
        )
        return target_to_intent

    # ------------------------------------------------------------------
    # EngagementStore-compatible persistence API
    # ------------------------------------------------------------------

    def save(self, state: EngagementState, *, extra_secrets: tuple[str, ...] = ()) -> Path:
        self._validate_id(state.engagement_id)
        state.touch()
        now = state.updated_at

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO engagements (
                        engagement_id, goal, scope_targets_json, allowed_tool_names_json,
                        authorized, status, budget_json, plan_json, planner_mode,
                        planner_rejections_json, planner_fallback_count, engine_mode,
                        max_workers, lateral_movement_enabled, max_pivot_hops,
                        hop_budget_exhausted, egress_validation_enabled,
                        egress_validation_endpoint, egress_ports_json, target_auth_env,
                        openapi_source, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id) DO UPDATE SET
                        goal = excluded.goal,
                        scope_targets_json = excluded.scope_targets_json,
                        allowed_tool_names_json = excluded.allowed_tool_names_json,
                        authorized = excluded.authorized,
                        status = excluded.status,
                        budget_json = excluded.budget_json,
                        plan_json = excluded.plan_json,
                        planner_mode = excluded.planner_mode,
                        planner_rejections_json = excluded.planner_rejections_json,
                        planner_fallback_count = excluded.planner_fallback_count,
                        engine_mode = excluded.engine_mode,
                        max_workers = excluded.max_workers,
                        lateral_movement_enabled = excluded.lateral_movement_enabled,
                        max_pivot_hops = excluded.max_pivot_hops,
                        hop_budget_exhausted = excluded.hop_budget_exhausted,
                        egress_validation_enabled = excluded.egress_validation_enabled,
                        egress_validation_endpoint = excluded.egress_validation_endpoint,
                        egress_ports_json = excluded.egress_ports_json,
                        target_auth_env = excluded.target_auth_env,
                        openapi_source = excluded.openapi_source,
                        updated_at = excluded.updated_at
                    """,
                    (
                        state.engagement_id,
                        _redact_text(state.goal, extra_secrets=extra_secrets) or "",
                        _safe_json_dump(list(state.scope.targets), extra_secrets=extra_secrets, allow_truncate=False),
                        _safe_json_dump(
                            state.scope.allowed_tool_names,
                            extra_secrets=extra_secrets,
                            allow_truncate=False,
                        )
                        if state.scope.allowed_tool_names is not None
                        else None,
                        1 if state.authorized else 0,
                        state.status,
                        _safe_json_dump(state.budget.to_dict(), extra_secrets=extra_secrets, allow_truncate=False),
                        _safe_plan_json_dump(state.plan, extra_secrets=extra_secrets),
                        state.planner_mode,
                        _safe_json_dump(state.planner_rejections, extra_secrets=extra_secrets, allow_truncate=False),
                        state.planner_fallback_count,
                        state.engine_mode,
                        state.max_workers,
                        1 if state.lateral_movement_enabled else 0,
                        state.max_pivot_hops,
                        1 if state.hop_budget_exhausted else 0,
                        1 if state.egress_validation_enabled else 0,
                        state.egress_validation_endpoint,
                        _safe_json_dump(list(state.egress_ports), extra_secrets=extra_secrets, allow_truncate=False),
                        state.target_auth_env,
                        state.openapi_source,
                        state.created_at,
                        state.updated_at,
                    ),
                )

                # Upsert intents (preserving deterministic FIFO seq ordering and engagement ownership, SEC-003).
                for seq, intent in enumerate(state.intents):
                    existing_owner = conn.execute(
                        "SELECT engagement_id FROM intents WHERE intent_id = ?",
                        (intent.intent_id,),
                    ).fetchone()
                    if existing_owner is not None and existing_owner["engagement_id"] != state.engagement_id:
                        raise ConfigError(
                            f"Intent ID {intent.intent_id!r} already belongs to engagement "
                            f"{existing_owner['engagement_id']!r}; refusing cross-engagement overwrite."
                        )
                    conn.execute(
                        """
                        INSERT INTO intents (
                            intent_id, engagement_id, seq, phase, tool_name, arguments_json,
                            requires_authorization, status, worker_id, rationale, result_json,
                            error, evidence_ref, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(intent_id) DO UPDATE SET
                            seq = excluded.seq,
                            status = excluded.status,
                            worker_id = excluded.worker_id,
                            rationale = excluded.rationale,
                            result_json = excluded.result_json,
                            error = excluded.error,
                            updated_at = excluded.updated_at
                        WHERE intents.engagement_id = excluded.engagement_id
                        """,
                        (
                            intent.intent_id,
                            state.engagement_id,
                            seq,
                            intent.phase,
                            intent.tool_name,
                            _safe_json_dump(intent.arguments, extra_secrets=extra_secrets),
                            1 if intent.requires_authorization else 0,
                            intent.status,
                            intent.worker_id,
                            _redact_text(intent.rationale, extra_secrets=extra_secrets) or "",
                            _safe_json_dump(intent.result, extra_secrets=extra_secrets)
                            if intent.result is not None
                            else None,
                            _redact_text(intent.error, extra_secrets=extra_secrets),
                            None,
                            intent.created_at,
                            intent.updated_at,
                        ),
                    )

                target_to_intent = self._sync_graphs_from_state(
                    conn, state, now=now, extra_secrets=extra_secrets
                )

                for f in state.findings:
                    f_host = _normalize_host(f.target)
                    intent_id = target_to_intent.get(f.target) or target_to_intent.get(f_host)
                    conn.execute(
                        """
                        INSERT INTO findings (
                            finding_id, engagement_id, intent_id, source_tool, target,
                            severity, title, raw_json, reusable_credential, credential_kind,
                            evidence_ref, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                            intent_id = COALESCE(excluded.intent_id, findings.intent_id),
                            severity = excluded.severity,
                            title = excluded.title,
                            raw_json = excluded.raw_json,
                            reusable_credential = excluded.reusable_credential,
                            credential_kind = excluded.credential_kind
                        """,
                        (
                            f.finding_id,
                            state.engagement_id,
                            intent_id,
                            f.source_tool,
                            f.target,
                            f.severity,
                            _redact_text(f.title, extra_secrets=extra_secrets) or "",
                            _safe_json_dump(f.raw, extra_secrets=extra_secrets),
                            1 if f.reusable_credential else 0,
                            f.credential_kind,
                            None,
                            now,
                        ),
                    )

                for c in state.chains:
                    conn.execute(
                        """
                        INSERT INTO chains (
                            chain_id, engagement_id, finding_ids_json, narrative,
                            combined_severity, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(engagement_id, chain_id) DO UPDATE SET
                            finding_ids_json = excluded.finding_ids_json,
                            narrative = excluded.narrative,
                            combined_severity = excluded.combined_severity
                        """,
                        (
                            c.chain_id,
                            state.engagement_id,
                            _safe_json_dump(list(c.finding_ids), extra_secrets=extra_secrets, allow_truncate=False),
                            _redact_text(c.narrative, extra_secrets=extra_secrets) or "",
                            c.combined_severity,
                            now,
                        ),
                    )

                for p in state.egress_probe_results:
                    conn.execute(
                        """
                        INSERT INTO egress_probes (
                            probe_id, engagement_id, pivot_target, validation_endpoint,
                            port, protocol, reachable, rtt_ms, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(probe_id) DO NOTHING
                        """,
                        (
                            p.probe_id,
                            state.engagement_id,
                            p.pivot_target,
                            p.validation_endpoint,
                            p.port,
                            p.protocol,
                            1 if p.reachable else 0,
                            p.rtt_ms,
                            now,
                        ),
                    )

                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._enforce_file_permissions()
        return self.db_path

    def load(self, engagement_id: str) -> EngagementState:
        self._validate_id(engagement_id)
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM engagements WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchone()
                if row is None:
                    raise ConfigError(f"No saved engagement found with ID {engagement_id!r} in {self.db_path}.")

                intent_rows = conn.execute(
                    "SELECT * FROM intents WHERE engagement_id = ? ORDER BY seq ASC",
                    (engagement_id,),
                ).fetchall()
                finding_rows = conn.execute(
                    "SELECT * FROM findings WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchall()
                chain_rows = conn.execute(
                    "SELECT * FROM chains WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchall()
                probe_rows = conn.execute(
                    "SELECT * FROM egress_probes WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchall()
                pivot_rows = conn.execute(
                    """
                    SELECT properties_json FROM exploration_edges
                    WHERE engagement_id = ? AND relation = 'pivoted_to'
                    """,
                    (engagement_id,),
                ).fetchall()
            finally:
                conn.close()

        intents = [row_to_intent(r) for r in intent_rows]
        findings = [
            Finding.from_dict(
                {
                    "finding_id": r["finding_id"],
                    "source_tool": r["source_tool"],
                    "target": r["target"],
                    "severity": r["severity"],
                    "title": r["title"],
                    "raw": json.loads(r["raw_json"]),
                    "reusable_credential": bool(r["reusable_credential"]),
                    "credential_kind": r["credential_kind"],
                }
            )
            for r in finding_rows
        ]
        chains = [
            ExploitChain.from_dict(
                {
                    "chain_id": r["chain_id"],
                    "finding_ids": json.loads(r["finding_ids_json"]),
                    "narrative": r["narrative"],
                    "combined_severity": r["combined_severity"],
                }
            )
            for r in chain_rows
        ]
        egress_probes = [
            EgressProbeResult.from_dict(
                {
                    "probe_id": r["probe_id"],
                    "pivot_target": r["pivot_target"],
                    "validation_endpoint": r["validation_endpoint"],
                    "port": r["port"],
                    "protocol": r["protocol"],
                    "reachable": bool(r["reachable"]),
                    "rtt_ms": r["rtt_ms"],
                }
            )
            for r in probe_rows
        ]
        pivot_graph = [PivotEdge.from_dict(json.loads(r["properties_json"])) for r in pivot_rows]
        plan_raw = json.loads(row["plan_json"])
        plan = [PlanStep.from_dict(s) for s in plan_raw] if isinstance(plan_raw, list) else []
        allowed_raw = row["allowed_tool_names_json"]
        targets_raw = json.loads(row["scope_targets_json"])
        rejections_raw = json.loads(row["planner_rejections_json"])
        egress_raw = json.loads(row["egress_ports_json"]) if row["egress_ports_json"] else list(DEFAULT_EGRESS_PORTS)

        return EngagementState(
            engagement_id=row["engagement_id"],
            goal=row["goal"],
            scope=EngagementScope(
                targets=targets_raw if isinstance(targets_raw, list) else [],
                allowed_tool_names=json.loads(allowed_raw) if allowed_raw is not None else None,
            ),
            authorized=bool(row["authorized"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            status=row["status"],
            budget=EngagementBudget.from_dict(json.loads(row["budget_json"])),
            plan=plan,
            findings=findings,
            chains=chains,
            planner_mode=row["planner_mode"],
            planner_rejections=rejections_raw if isinstance(rejections_raw, list) else [],
            planner_fallback_count=int(row["planner_fallback_count"]),
            lateral_movement_enabled=bool(row["lateral_movement_enabled"]),
            max_pivot_hops=int(row["max_pivot_hops"]),
            pivot_graph=pivot_graph,
            hop_budget_exhausted=bool(row["hop_budget_exhausted"]),
            egress_validation_enabled=bool(row["egress_validation_enabled"]),
            egress_validation_endpoint=row["egress_validation_endpoint"],
            egress_ports=egress_raw if isinstance(egress_raw, list) else list(DEFAULT_EGRESS_PORTS),
            egress_probe_results=egress_probes,
            target_auth_env=row["target_auth_env"],
            openapi_source=row["openapi_source"],
            engine_mode=row["engine_mode"],
            max_workers=int(row["max_workers"]),
            intents=intents,
            schema_version=SCHEMA_VERSION,
        )

    def exists(self, engagement_id: str) -> bool:
        try:
            self._validate_id(engagement_id)
        except ConfigError:
            return False
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT 1 FROM engagements WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchone()
                return row is not None
            finally:
                conn.close()

    def list_ids(self) -> list[str]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT engagement_id FROM engagements ORDER BY updated_at DESC"
                ).fetchall()
                return [str(r["engagement_id"]) for r in rows]
            finally:
                conn.close()

    def delete(self, engagement_id: str) -> None:
        """Delete one engagement (cascades its rows; retains global Asset Graph rows — DF-7)."""
        self._validate_id(engagement_id)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM engagements WHERE engagement_id = ?", (engagement_id,))
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Targeted Dual-Graph Query API (strictly ScopeGuard-filtered — SDR-007)
    # ------------------------------------------------------------------

    def query_assets_in_scope(
        self,
        guard: ScopeGuard,
        *,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return Asset Graph nodes belonging strictly to hosts in *guard.declared_targets*."""
        hosts = sorted({_normalize_host(t) for t in guard.declared_targets if _normalize_host(t)})
        if not hosts:
            return []
        with self._lock:
            conn = self._connect()
            try:
                rows = []
                for host in hosts:
                    if kind is not None:
                        rows.extend(
                            conn.execute(
                                "SELECT * FROM assets WHERE host = ? AND kind = ?",
                                (host, kind),
                            ).fetchall()
                        )
                    else:
                        rows.extend(
                            conn.execute(
                                "SELECT * FROM assets WHERE host = ?",
                                (host,),
                            ).fetchall()
                        )
                rows.sort(key=lambda r: (r["kind"], r["canonical_key"]))
                return [
                    {
                        "asset_id": r["asset_id"],
                        "kind": r["kind"],
                        "canonical_key": r["canonical_key"],
                        "host": r["host"],
                        "label": r["label"],
                        "properties": json.loads(r["properties_json"]),
                        "first_seen_at": r["first_seen_at"],
                        "last_seen_at": r["last_seen_at"],
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    def get_exploration_graph(self, engagement_id: str) -> dict[str, list[dict[str, Any]]]:
        """Return ``{"nodes": [...], "edges": [...]}`` for a single engagement."""
        self._validate_id(engagement_id)
        with self._lock:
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

    def trace_finding_lineage(self, engagement_id: str, finding_id: str) -> dict[str, Any]:
        """Trace a finding back to its originating intent, target asset, and linked chains."""
        self._validate_id(engagement_id)
        with self._lock:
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
                        "SELECT intent_id, tool_name, phase, status, worker_id, rationale FROM intents WHERE intent_id = ?",
                        (f_row["intent_id"],),
                    ).fetchone()
                host = _normalize_host(f_row["target"])
                asset_row = conn.execute(
                    "SELECT asset_id, kind, canonical_key, host, label FROM assets WHERE canonical_key = ?",
                    (f"host:{host}",),
                ).fetchone()
                chain_rows = conn.execute(
                    "SELECT chain_id, combined_severity, finding_ids_json FROM chains WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchall()
                linked_chains = [
                    {"chain_id": r["chain_id"], "combined_severity": r["combined_severity"]}
                    for r in chain_rows
                    if finding_id in json.loads(r["finding_ids_json"])
                ]
                return {
                    "finding": {
                        "finding_id": f_row["finding_id"],
                        "source_tool": f_row["source_tool"],
                        "target": f_row["target"],
                        "severity": f_row["severity"],
                        "title": f_row["title"],
                        "intent_id": f_row["intent_id"],
                        "evidence_ref": f_row["evidence_ref"],
                    },
                    "intent": dict(intent_row) if intent_row is not None else None,
                    "asset": dict(asset_row) if asset_row is not None else None,
                    "chains": linked_chains,
                }
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # HTTP Evidence persistence & linkage API (SPEC-007 / ADR-013)
    # ------------------------------------------------------------------

    def record_http_evidence(self, record: dict[str, Any]) -> str:
        """Persist one redacted ``http_evidence`` row and return its ``evidence_ref``."""
        engagement_id = str(record["engagement_id"])
        self._validate_id(engagement_id)
        evidence_ref = str(record["evidence_ref"])
        if not _EVIDENCE_REF_RE.match(evidence_ref):
            raise ConfigError(f"Invalid evidence_ref format: {evidence_ref!r}")
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO http_evidence (
                        evidence_ref, engagement_id, intent_id, source_tool, method,
                        url, host, request_headers_json, request_body, request_body_truncated,
                        status_code, response_headers_json, response_body, response_body_truncated,
                        duration_ms, redirect_blocked, blocked_reason, origin, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(evidence_ref) DO NOTHING
                    """,
                    (
                        evidence_ref,
                        engagement_id,
                        record.get("intent_id"),
                        str(record.get("source_tool") or "unknown"),
                        str(record.get("method") or "GET"),
                        str(record.get("url") or ""),
                        str(record.get("host") or "").lower(),
                        json.dumps(record.get("request_headers") or {}, sort_keys=True),
                        record.get("request_body"),
                        1 if record.get("request_body_truncated") else 0,
                        record.get("status_code"),
                        json.dumps(record.get("response_headers") or {}, sort_keys=True),
                        record.get("response_body"),
                        1 if record.get("response_body_truncated") else 0,
                        record.get("duration_ms"),
                        1 if record.get("redirect_blocked") else 0,
                        record.get("blocked_reason"),
                        str(record.get("origin") or "live"),
                        str(record.get("created_at") or _utcnow_iso()),
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._enforce_file_permissions()
        return evidence_ref

    def get_http_evidence(self, evidence_ref: str) -> dict[str, Any] | None:
        """Fetch a single ``http_evidence`` row by ``evidence_ref``."""
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM http_evidence WHERE evidence_ref = ?",
                    (evidence_ref,),
                ).fetchone()
                if row is None:
                    return None
                return self._row_to_http_evidence(row)
            finally:
                conn.close()

    def list_http_evidence(
        self,
        engagement_id: str,
        *,
        intent_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """List ``http_evidence`` rows for an engagement (optionally filtered by ``intent_id``)."""
        self._validate_id(engagement_id)
        safe_limit = max(1, min(int(limit), 1000))
        with self._lock:
            conn = self._connect()
            try:
                if intent_id is not None:
                    rows = conn.execute(
                        """
                        SELECT * FROM http_evidence
                        WHERE engagement_id = ? AND intent_id = ?
                        ORDER BY created_at ASC
                        LIMIT ?
                        """,
                        (engagement_id, intent_id, safe_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM http_evidence
                        WHERE engagement_id = ?
                        ORDER BY created_at ASC
                        LIMIT ?
                        """,
                        (engagement_id, safe_limit),
                    ).fetchall()
                return [self._row_to_http_evidence(r) for r in rows]
            finally:
                conn.close()

    @staticmethod
    def _row_to_http_evidence(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "evidence_ref": row["evidence_ref"],
            "engagement_id": row["engagement_id"],
            "intent_id": row["intent_id"],
            "source_tool": row["source_tool"],
            "method": row["method"],
            "url": row["url"],
            "host": row["host"],
            "request_headers": json.loads(row["request_headers_json"]),
            "request_body": row["request_body"],
            "request_body_truncated": bool(row["request_body_truncated"]),
            "status_code": row["status_code"],
            "response_headers": json.loads(row["response_headers_json"]),
            "response_body": row["response_body"],
            "response_body_truncated": bool(row["response_body_truncated"]),
            "duration_ms": row["duration_ms"],
            "redirect_blocked": bool(row["redirect_blocked"]),
            "blocked_reason": row["blocked_reason"],
            "origin": row["origin"],
            "created_at": row["created_at"],
        }

    def attach_evidence_ref(
        self,
        engagement_id: str,
        *,
        intent_id: str,
        evidence_ref: str,
        target: str | None = None,
    ) -> None:
        """Link an ``evidence_ref`` to an intent, its findings, and its exploration nodes/edges."""
        self._validate_id(engagement_id)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    UPDATE intents SET evidence_ref = COALESCE(evidence_ref, ?)
                    WHERE engagement_id = ? AND intent_id = ?
                    """,
                    (evidence_ref, engagement_id, intent_id),
                )
                if target:
                    conn.execute(
                        """
                        UPDATE findings SET evidence_ref = COALESCE(evidence_ref, ?)
                        WHERE engagement_id = ? AND (intent_id = ? OR target = ?)
                        """,
                        (evidence_ref, engagement_id, intent_id, target),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE findings SET evidence_ref = COALESCE(evidence_ref, ?)
                        WHERE engagement_id = ? AND intent_id = ?
                        """,
                        (evidence_ref, engagement_id, intent_id),
                    )
                conn.execute(
                    """
                    UPDATE exploration_nodes SET evidence_ref = COALESCE(evidence_ref, ?)
                    WHERE engagement_id = ? AND kind = 'intent' AND ref_id = ?
                    """,
                    (evidence_ref, engagement_id, intent_id),
                )
                inode_row = conn.execute(
                    """
                    SELECT node_id FROM exploration_nodes
                    WHERE engagement_id = ? AND kind = 'intent' AND ref_id = ?
                    """,
                    (engagement_id, intent_id),
                ).fetchone()
                if inode_row is not None:
                    conn.execute(
                        """
                        UPDATE exploration_edges SET evidence_ref = COALESCE(evidence_ref, ?)
                        WHERE engagement_id = ? AND (src_node_id = ? OR dst_node_id = ?)
                        """,
                        (evidence_ref, engagement_id, inode_row["node_id"], inode_row["node_id"]),
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def upsert_har_endpoint_asset(
        self,
        *,
        method: str,
        url: str,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        """Upsert an in-scope ``host`` + ``endpoint`` pair discovered from offline HAR import."""
        host = _normalize_host(url)
        if not host:
            return
        now = _utcnow_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                h_aid = self._upsert_asset(
                    conn,
                    kind="host",
                    canonical_key=f"host:{host}",
                    host=host,
                    label=host,
                    properties={"source": "har_import"},
                    now=now,
                    extra_secrets=extra_secrets,
                )
                ep_aid = self._upsert_asset(
                    conn,
                    kind="endpoint",
                    canonical_key=f"endpoint:{method.upper()}:{url}",
                    host=host,
                    label=f"{method.upper()} {url}",
                    properties={"method": method.upper(), "url": url, "source": "har_import"},
                    now=now,
                    extra_secrets=extra_secrets,
                )
                self._upsert_asset_edge(
                    conn,
                    src_asset_id=h_aid,
                    dst_asset_id=ep_aid,
                    relation="serves",
                    properties={"source": "har_import"},
                    now=now,
                    extra_secrets=extra_secrets,
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._enforce_file_permissions()
