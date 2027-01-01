"""Tests for SPEC-006: DualGraphStore & SqliteIntentStore."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import stat
import threading
import uuid
from pathlib import Path

import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.core.agent_llm import ToolSpec
from offensive_ai.core.dual_graph_store import MAX_JSON_PAYLOAD_BYTES, DualGraphStore
from offensive_ai.core.engagement_models import (
    EgressProbeResult,
    EngagementBudget,
    EngagementScope,
    EngagementState,
    ExploitChain,
    Finding,
    PivotEdge,
    PlanStep,
)
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator
from offensive_ai.core.intent_models import Intent
from offensive_ai.core.lateral_movement_planner import ScopeGuard
from offensive_ai.core.sqlite_intent_store import SqliteIntentStore
from offensive_ai.exceptions import ConfigError


def test_sqlite_dual_graph_permissions_wal_and_symlink_rejection(tmp_path):
    """DF-3, DF-4, DF-5, SDR-006."""
    db_path = tmp_path / "secure" / "offensive_ai.db"
    store = DualGraphStore(db_path=db_path)

    assert db_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(db_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    finally:
        conn.close()

    # Symlink path must be rejected fail-closed.
    link_path = tmp_path / "evil_link.db"
    link_path.symlink_to(db_path)
    with pytest.raises(ConfigError, match="symlink"):
        DualGraphStore(db_path=link_path)

    # Unsupported future schema version must fail closed.
    future_db = tmp_path / "future.db"
    fconn = sqlite3.connect(str(future_db))
    fconn.execute("PRAGMA user_version = 99")
    fconn.commit()
    fconn.close()
    with pytest.raises(ConfigError, match="user_version=99"):
        DualGraphStore(db_path=future_db)


def test_asset_graph_upsert_idempotent_and_scope_guard_isolated(tmp_path):
    """AC-1, AC-4, SDR-007: historical assets never leak across engagements."""
    db_path = tmp_path / "dual.db"
    store = DualGraphStore(db_path=db_path)

    # Engagement A discovers old.example.com services, protocols, and endpoints.
    eng_a = EngagementState.new(goal="A", targets=["old.example.com"], authorized=True)
    eng_a.plan.append(
        PlanStep(
            step_id="s-a1",
            phase="recon",
            tool_name="recon_target",
            arguments={"target": "old.example.com"},
            status="done",
            result={
                "open_ports": [443, 6443],
                "protocol_hints": ["mcp", "a2a"],
                "detected_endpoints": {
                    "mcp": "https://old.example.com/mcp",
                    "a2a": "https://old.example.com/.well-known/agent-card.json",
                },
            },
        )
    )
    store.save(eng_a)
    # Saving twice must be idempotent (no duplicate nodes).
    store.save(eng_a)

    # Engagement B declares only new.example.com.
    eng_b = EngagementState.new(goal="B", targets=["new.example.com"], authorized=False)
    store.save(eng_b)

    guard_a = ScopeGuard.from_state(eng_a)
    assets_a = store.query_assets_in_scope(guard_a)
    kinds_a = {a["kind"] for a in assets_a}
    assert kinds_a == {"host", "service", "protocol", "endpoint"}
    assert all(a["host"] == "old.example.com" for a in assets_a)

    guard_b = ScopeGuard.from_state(eng_b)
    assets_b = store.query_assets_in_scope(guard_b)
    assert len(assets_b) == 1
    assert assets_b[0]["host"] == "new.example.com"
    assert all("old.example.com" not in a["canonical_key"] for a in assets_b)


def test_exploration_graph_lineage_pivots_probes_and_round_trip(tmp_path):
    """AC-2, OQ-3, ADR-011, DF-7."""
    db_path = tmp_path / "lineage.db"
    store = DualGraphStore(db_path=db_path)

    state = EngagementState.new(
        goal="full lineage",
        targets=["a.example.com", "b.example.com"],
        authorized=True,
        lateral_movement_enabled=True,
        egress_validation_enabled=True,
        egress_validation_endpoint="listener.example.com:443",
    )
    state.plan.append(
        PlanStep(
            step_id="step-scan-1",
            phase="scan",
            tool_name="scan_k8s",
            arguments={"target": "a.example.com"},
            status="done",
            result={"findings": []},
        )
    )
    state.findings.append(
        Finding(
            finding_id="f-1",
            source_tool="scan_k8s",
            target="a.example.com",
            severity="high",
            title="Exposed service account token",
            reusable_credential=True,
            credential_kind="k8s_service_account_token",
        )
    )
    state.chains.append(
        ExploitChain(
            chain_id="chain-1",
            finding_ids=["f-1"],
            narrative="Token exposure enables pivot",
            combined_severity="high",
        )
    )
    state.pivot_graph.append(
        PivotEdge(
            edge_id="edge-1",
            source_target="a.example.com",
            dest_target="b.example.com",
            via_finding_id="f-1",
            tool_name="attack_k8s",
            status="done",
            hop_index=1,
            credential_kind="k8s_service_account_token",
        )
    )
    state.egress_probe_results.append(
        EgressProbeResult(
            probe_id="probe-1",
            pivot_target="b.example.com",
            validation_endpoint="listener.example.com:443",
            port=443,
            protocol="tls",
            reachable=True,
            rtt_ms=11.2,
        )
    )
    store.save(state)

    loaded = store.load(state.engagement_id)
    assert loaded.engagement_id == state.engagement_id
    assert len(loaded.plan) == 1
    assert len(loaded.findings) == 1
    assert len(loaded.chains) == 1
    assert len(loaded.pivot_graph) == 1
    assert loaded.pivot_graph[0].dest_target == "b.example.com"
    assert len(loaded.egress_probe_results) == 1
    assert loaded.egress_probe_results[0].reachable is True
    assert store.exists(state.engagement_id) is True
    assert store.list_ids() == [state.engagement_id]

    graph = store.get_exploration_graph(state.engagement_id)
    rels = {e["relation"] for e in graph["edges"]}
    assert {"emitted", "executed_on", "produced", "linked_in", "pivoted_to"} <= rels
    assert all("evidence_ref" in n for n in graph["nodes"])

    lineage = store.trace_finding_lineage(state.engagement_id, "f-1")
    assert lineage["finding"]["finding_id"] == "f-1"
    assert lineage["finding"]["evidence_ref"] is None
    assert lineage["asset"]["host"] == "a.example.com"
    assert lineage["chains"][0]["chain_id"] == "chain-1"

    # delete() cascades engagement rows while retaining global Asset Graph rows (DF-7).
    store.delete(state.engagement_id)
    assert store.exists(state.engagement_id) is False
    assert store.query_assets_in_scope(ScopeGuard(frozenset({"a.example.com"})))


def test_secret_redaction_and_payload_cap_in_sqlite(tmp_path):
    """AC-5, DF-6, SDR-006."""
    db_path = tmp_path / "redacted.db"
    store = DualGraphStore(db_path=db_path)

    state = EngagementState.new(
        goal="secret check",
        targets=["llm.example.com"],
        authorized=True,
        target_auth_env="MY_LLM_KEY",
    )
    huge = "x" * (MAX_JSON_PAYLOAD_BYTES + 4096)
    state.findings.append(
        Finding(
            finding_id="f-sec",
            source_tool="scan_ai_owasp",
            target="llm.example.com",
            severity="high",
            title="Leaked key",
            raw={"msg": "Bearer supersecret-jwt-value and sk-1234567890abcdef1234", "blob": huge},
        )
    )
    store.save(state)

    conn = sqlite3.connect(str(db_path))
    try:
        raw_json = conn.execute(
            "SELECT raw_json FROM findings WHERE finding_id = ?",
            ("f-sec",),
        ).fetchone()[0]
        assert "supersecret-jwt-value" not in raw_json
        assert "sk-1234567890abcdef1234" not in raw_json
        parsed = json.loads(raw_json)
        assert parsed["_truncated"] is True
        assert parsed["max_bytes"] == MAX_JSON_PAYLOAD_BYTES
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_sqlite_intent_store_atomic_claims_and_orphan_recovery(tmp_path):
    """AC-3, ADR-010: zero double-claim and atomic max_steps reservation."""
    store = DualGraphStore(db_path=tmp_path / "intents.db")
    state = EngagementState.new(goal="g", targets=["a.com"], authorized=True, engine_mode="worker")
    store.save(state)
    intent_store = SqliteIntentStore(state, store)

    for i in range(6):
        await intent_store.enqueue(
            Intent(f"i-{i}", state.engagement_id, "recon", "recon_target", {"target": f"t{i}.com"}, False)
        )

    claimed = await asyncio.gather(
        *(intent_store.claim_next(f"w-{i}", max_steps=3) for i in range(6))
    )
    claimed_ids = [c.intent_id for c in claimed if c is not None]
    assert len(claimed_ids) == 3
    assert len(set(claimed_ids)) == 3

    # Test orphan recovery semantics (active running -> failed; readonly running & awaiting -> pending).
    active_orphan = Intent("i-act", state.engagement_id, "attack", "attack_k8s", {"target": "a.com"}, True, status="running")
    await_orphan = Intent("i-aw", state.engagement_id, "attack", "attack_k8s", {"target": "a.com"}, True, status="awaiting_approval")
    await intent_store.enqueue(active_orphan)
    await intent_store.enqueue(await_orphan)

    changed = await intent_store.recover_orphans()
    assert changed == 5
    by_id = {i.intent_id: i for i in await intent_store.list_intents()}
    assert by_id["i-act"].status == "failed"
    assert by_id["i-aw"].status == "pending"
    assert all(by_id[cid].status == "pending" for cid in claimed_ids)


@pytest.mark.asyncio
async def test_worker_engine_runs_end_to_end_on_sqlite_store(tmp_path):
    """AC-1 + AC-2 + AC-3: PlannerWorkerEngine uses SqliteIntentStore automatically."""
    async def _recon(target: str):
        return {"open_ports": [443], "protocol_hints": ["openapi"], "detected_endpoints": {}}

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
    ]
    store = DualGraphStore(db_path=tmp_path / "e2e.db")
    orch = EngagementOrchestrator(
        tools=tools,
        authorized=False,
        store=store,
        engine_mode="worker",
        max_workers=3,
    )
    state = await orch.run(
        goal="sqlite worker",
        targets=["api1.example.com", "api2.example.com"],
        budget=EngagementBudget(max_steps=10),
    )
    assert state.status == "completed"
    loaded = store.load(state.engagement_id)
    assert len(loaded.intents) >= 2
    assets = store.query_assets_in_scope(ScopeGuard(frozenset({"api1.example.com", "api2.example.com"})))
    assert any(a["kind"] == "protocol" and a["label"] == "openapi" for a in assets)


def test_cli_accepts_store_and_rejects_invalid_store():
    """AC-6, OQ-1."""
    runner = CliRunner()
    res = runner.invoke(main, ["pentest", "--goal", "g", "--target", "a.com", "--store", "postgres"])
    assert res.exit_code != 0
    assert "Invalid value for '--store'" in res.output

    help_res = runner.invoke(main, ["pentest", "--help"])
    assert "--store" in help_res.output
    assert "--db-path" in help_res.output


def test_oversized_plan_step_result_round_trips_as_list(tmp_path):
    """MNT-001: oversized step result truncates per step so plan_json remains a valid list."""
    store = DualGraphStore(db_path=tmp_path / "bigplan.db")
    state = EngagementState.new(goal="big", targets=["api.example.com"], authorized=True)
    huge = "z" * (MAX_JSON_PAYLOAD_BYTES + 4096)
    state.plan.append(
        PlanStep(
            step_id="s-big",
            phase="scan",
            tool_name="scan_owasp",
            arguments={"target": "api.example.com"},
            status="done",
            result={"blob": huge},
        )
    )
    store.save(state)
    loaded = store.load(state.engagement_id)
    assert len(loaded.plan) == 1
    assert loaded.plan[0].step_id == "s-big"
    assert loaded.plan[0].result["_truncated"] is True


@pytest.mark.asyncio
async def test_extra_secrets_redacted_across_text_columns(tmp_path):
    """SEC-001: custom non-pattern tokens are scrubbed from goal, rationale, error, title, narrative, raw."""
    opaque_secret = "custom-opaque-tok-987654321"
    store = DualGraphStore(db_path=tmp_path / "opaque.db")
    state = EngagementState.new(
        goal=f"test with {opaque_secret}",
        targets=["api.example.com"],
        authorized=True,
        target_auth_env="MY_API_TOK",
    )
    intent = Intent(
        "i-sec",
        state.engagement_id,
        "attack",
        "scan_ai_owasp",
        {"target": "api.example.com"},
        True,
        status="failed",
        rationale=f"using {opaque_secret}",
        error=f"boom {opaque_secret}",
        result={"echo": opaque_secret},
    )
    state.intents.append(intent)
    state.findings.append(
        Finding(
            finding_id="f-op",
            source_tool="scan_ai_owasp",
            target="api.example.com",
            severity="high",
            title=f"Echoed {opaque_secret}",
            raw={"detail": opaque_secret},
        )
    )
    state.chains.append(
        ExploitChain(
            chain_id="c-op",
            finding_ids=["f-op"],
            narrative=f"Chain exposing {opaque_secret}",
            combined_severity="high",
        )
    )
    store.save(state, extra_secrets=(opaque_secret,))

    intent_store = SqliteIntentStore(state, store, extra_secrets=(opaque_secret,))
    intent2 = Intent(
        "i-sec-2",
        state.engagement_id,
        "recon",
        "recon_target",
        {"target": "api.example.com"},
        False,
        rationale=f"enq {opaque_secret}",
        error=f"err {opaque_secret}",
    )
    await intent_store.enqueue(intent2)
    intent2.error = f"upd {opaque_secret}"
    await intent_store.update(intent2)

    conn = sqlite3.connect(str(tmp_path / "opaque.db"))
    try:
        for table in ("engagements", "intents", "findings", "chains", "exploration_nodes"):
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()  # nosec B608
            assert opaque_secret not in json.dumps(rows), f"secret leaked in {table}"
    finally:
        conn.close()


def test_out_of_scope_discovery_urls_do_not_pollute_asset_graph(tmp_path):
    """SEC-002: scan_openapi and recon detected_endpoints ignore out-of-scope hosts."""
    store = DualGraphStore(db_path=tmp_path / "scope_write.db")
    state = EngagementState.new(goal="scope", targets=["in-scope.example.com"], authorized=True)
    state.plan.extend(
        [
            PlanStep(
                step_id="s-recon",
                phase="recon",
                tool_name="recon_target",
                arguments={"target": "in-scope.example.com"},
                status="done",
                result={
                    "open_ports": [443],
                    "protocol_hints": ["mcp"],
                    "detected_endpoints": {"mcp": "https://evil-other.example.net/mcp"},
                },
            ),
            PlanStep(
                step_id="s-oa",
                phase="scan",
                tool_name="scan_openapi",
                arguments={"source": "in-scope.example.com"},
                status="done",
                result={
                    "endpoints": [
                        {"method": "GET", "url": "https://in-scope.example.com/v1/ok"},
                        {"method": "GET", "url": "https://evil-other.example.net/v1/poison"},
                    ]
                },
            ),
        ]
    )
    store.save(state)

    conn = sqlite3.connect(str(tmp_path / "scope_write.db"))
    try:
        hosts = {r[0] for r in conn.execute("SELECT host FROM assets").fetchall()}
        assert hosts == {"in-scope.example.com"}
    finally:
        conn.close()


def test_cross_engagement_intent_id_collision_rejected(tmp_path):
    """SEC-003: save() refuses to overwrite an intent owned by another engagement."""
    store = DualGraphStore(db_path=tmp_path / "collision.db")
    eng_a = EngagementState.new(goal="A", targets=["a.example.com"], authorized=True)
    eng_a.intents.append(
        Intent("shared-intent-id", eng_a.engagement_id, "recon", "recon_target", {"target": "a.example.com"}, False)
    )
    store.save(eng_a)

    eng_b = EngagementState.new(goal="B", targets=["b.example.com"], authorized=True)
    eng_b.intents.append(
        Intent("shared-intent-id", eng_b.engagement_id, "recon", "recon_target", {"target": "b.example.com"}, False)
    )
    with pytest.raises(ConfigError, match="already belongs to engagement"):
        store.save(eng_b)


def test_sidecar_symlink_directory_path_and_query_edge_cases(tmp_path):
    """SEC-004, MNT-003: sidecar symlinks, directory db-path, unknown/invalid IDs, empty/kind queries."""
    target_file = tmp_path / "real_target"
    target_file.write_text("x")

    wal_db = tmp_path / "wal_sym.db"
    Path(f"{wal_db}-wal").symlink_to(target_file)
    with pytest.raises(ConfigError, match="symlink"):
        DualGraphStore(db_path=wal_db)

    shm_db = tmp_path / "shm_sym.db"
    Path(f"{shm_db}-shm").symlink_to(target_file)
    with pytest.raises(ConfigError, match="symlink"):
        DualGraphStore(db_path=shm_db)

    dir_path = tmp_path / "is_a_dir"
    dir_path.mkdir()
    with pytest.raises(ConfigError, match="directory"):
        DualGraphStore(db_path=dir_path)

    store = DualGraphStore(db_path=tmp_path / "edge.db")
    with pytest.raises(ConfigError, match="Invalid engagement ID"):
        store.load("not-a-hex-id")
    with pytest.raises(ConfigError, match="No saved engagement"):
        store.load("0" * 32)
    assert store.exists("bad-id") is False
    assert store.query_assets_in_scope(ScopeGuard(frozenset())) == []

    eng = EngagementState.new(goal="k", targets=["api.example.com"], authorized=True)
    eng.plan.append(
        PlanStep(
            step_id="s-k",
            phase="recon",
            tool_name="recon_target",
            arguments={"target": "api.example.com"},
            status="done",
            result={"open_ports": [443], "protocol_hints": ["mcp"], "detected_endpoints": {}},
        )
    )
    store.save(eng)
    proto_only = store.query_assets_in_scope(ScopeGuard(frozenset({"api.example.com"})), kind="protocol")
    assert len(proto_only) == 1
    assert proto_only[0]["kind"] == "protocol"
    assert proto_only[0]["label"] == "mcp"


@pytest.mark.asyncio
async def test_claim_is_not_reverted_by_concurrent_state_save(tmp_path):
    """A save() under the shared state lock must not let an intent be claimed twice."""
    state = EngagementState(
        engagement_id=uuid.uuid4().hex,
        goal="claim race",
        scope=EngagementScope(targets=["example.com"]),
        authorized=True,
        created_at="2026-01-01T00:00:00+00:00",
        updated_at="2026-01-01T00:00:00+00:00",
    )
    store = DualGraphStore(tmp_path / "race.db")
    store.save(state)
    lock = asyncio.Lock()
    intent_store = SqliteIntentStore(state, store, lock=lock)
    await intent_store.enqueue(
        Intent(
            intent_id="race-1",
            engagement_id=state.engagement_id,
            phase="recon",
            tool_name="scan_ports",
            arguments={},
        )
    )

    # Hold the lock as a worker saving state does, while another worker claims.
    async with lock:
        first = asyncio.create_task(intent_store.claim_next("w1"))
        for _ in range(50):  # give an unprotected claim time to commit
            if (await intent_store.list_intents())[0].status == "claimed":
                break
            await asyncio.sleep(0.01)
        await asyncio.to_thread(store.save, state)

    assert (await first) is not None
    assert await intent_store.claim_next("w2") is None


def test_first_open_waits_for_another_writer_before_enabling_wal(tmp_path):
    """Switching to WAL can fail at once on a locked DB, so init must retry."""
    db_path = tmp_path / "locked.db"
    other = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, lambda: other.execute("COMMIT"))
    release.start()
    try:
        DualGraphStore(db_path)
    finally:
        release.join()
        other.close()

    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    finally:
        conn.close()
