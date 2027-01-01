"""Tests for SPEC-007: HttpEvidenceRecorder, EgressGovernor, GovernedHttpTransport, HAR importer."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.core.agent_llm import ToolSpec
from offensive_ai.core.dual_graph_store import DualGraphStore
from offensive_ai.core.egress_governor import (
    EgressGovernor,
    EgressPolicyError,
    TokenBucketRateLimiter,
    create_governed_async_client,
    egress_context,
    validate_and_resolve_host,
)
from offensive_ai.core.engagement_models import EngagementBudget, EngagementState, Finding
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator
from offensive_ai.core.http_evidence_recorder import (
    MAX_BODY_CAPTURE_BYTES,
    EvidenceContext,
    HttpEvidenceRecorder,
)
from offensive_ai.core.lateral_movement_planner import ScopeGuard
from offensive_ai.core.postman_scanner import PostmanScanner
from offensive_ai.exceptions import ConfigError
from offensive_ai.utils.har_importer import MAX_HAR_FILE_BYTES, import_har_file


def test_sqlite_v1_to_v2_migration_creates_http_evidence(tmp_path):
    """ADR-013 / DF-8: existing v1 DB upgrades cleanly to user_version=2 with http_evidence."""
    db_path = tmp_path / "v1.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    DualGraphStore(db_path=db_path)

    conn2 = sqlite3.connect(str(db_path))
    try:
        assert conn2.execute("PRAGMA user_version").fetchone()[0] == 2
        tables = {r[0] for r in conn2.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "http_evidence" in tables
    finally:
        conn2.close()


@pytest.mark.asyncio
async def test_governed_transport_records_redacted_evidence_and_caps_body(tmp_path):
    """AC-1, AC-5, DF-3, SDR-008: headers, query params, and body secrets are redacted & capped."""
    opaque_secret = "opaque-custom-token-445566"
    store = DualGraphStore(db_path=tmp_path / "ev.db")
    state = EngagementState.new(goal="g", targets=["api.example.com"], authorized=True)
    store.save(state)
    guard = ScopeGuard.from_state(state)

    async def _public_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    big_payload = f"token={opaque_secret} " + ("A" * (MAX_BODY_CAPTURE_BYTES + 2048))

    def _handler(request: httpx.Request) -> httpx.Response:
        # Verify DNS pinning preserved Host header and SNI extension.
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "api.example.com"
        assert request.extensions.get("sni_hostname") == "api.example.com"
        return httpx.Response(
            200,
            headers={
                "Set-Cookie": f"session={opaque_secret}",
                "X-Echo": f"Bearer secretjwtvalue123 {opaque_secret}",
            },
            text=big_payload,
        )

    gov = EgressGovernor(guard, resolver=_public_dns)
    rec = HttpEvidenceRecorder(store, engagement_id=state.engagement_id, extra_secrets=(opaque_secret,))
    ev_ctx = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-1", source_tool="scan_owasp")

    async with create_governed_async_client(
        transport=httpx.MockTransport(_handler),
        governor=gov,
        recorder=rec,
        evidence_ctx=ev_ctx,
    ) as client:
        resp = await client.get(
            f"https://api.example.com/v1/items?access_token={opaque_secret}&ok=1",
            headers={"Authorization": f"Bearer {opaque_secret}", "X-Custom": "safe"},
        )
        assert resp.status_code == 200

    assert len(ev_ctx.evidence_refs) == 1
    row = store.get_http_evidence(ev_ctx.evidence_refs[0])
    assert row is not None
    assert row["status_code"] == 200
    assert row["response_body_truncated"] is True
    assert row["request_headers"]["authorization"] == "[REDACTED]"
    assert row["response_headers"]["set-cookie"] == "[REDACTED]"
    assert row["request_headers"]["x-custom"] == "safe"
    assert "access_token=%5BREDACTED%5D" in row["url"] or "access_token=[REDACTED]" in row["url"]

    serialized = json.dumps(row)
    assert opaque_secret not in serialized
    assert "secretjwtvalue123" not in serialized


@pytest.mark.asyncio
async def test_cross_host_redirect_blocked_and_same_host_redirect_capped(tmp_path):
    """AC-2, DF-5, SDR-009: never auto-follows cross-host redirects; caps same-host at 3 hops."""
    store = DualGraphStore(db_path=tmp_path / "redir.db")
    state = EngagementState.new(goal="redir", targets=["api.example.com"], authorized=True)
    store.save(state)
    guard = ScopeGuard.from_state(state)
    called_urls: list[str] = []

    async def _dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _cross_handler(request: httpx.Request) -> httpx.Response:
        called_urls.append(f"{request.headers.get('host')}{request.url.path}")
        return httpx.Response(302, headers={"Location": "https://evil.example.net/steal"})

    gov = EgressGovernor(guard, resolver=_dns)
    rec = HttpEvidenceRecorder(store, engagement_id=state.engagement_id)
    ev_ctx = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-cross", source_tool="scan_postman")

    async with create_governed_async_client(
        transport=httpx.MockTransport(_cross_handler),
        governor=gov,
        recorder=rec,
        evidence_ctx=ev_ctx,
    ) as client:
        resp = await client.get("https://api.example.com/start")
        assert resp.status_code == 302

    assert called_urls == ["api.example.com/start"]
    saved = store.get_http_evidence(ev_ctx.evidence_refs[0])
    assert saved is not None
    assert saved["redirect_blocked"] is True
    assert saved["blocked_reason"] == "cross_host_redirect"

    # Same-host loop stops after max 3 hops.
    hop_count = 0

    def _loop_handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop_count
        hop_count += 1
        return httpx.Response(302, headers={"Location": f"/hop-{hop_count}"})

    ev_ctx2 = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-loop", source_tool="scan_owasp")
    async with create_governed_async_client(
        transport=httpx.MockTransport(_loop_handler),
        governor=gov,
        recorder=rec,
        evidence_ctx=ev_ctx2,
    ) as client:
        resp = await client.get("https://api.example.com/hop-0")
        assert resp.status_code == 302

    assert hop_count == 4  # initial + 3 hops
    last = store.get_http_evidence(ev_ctx2.evidence_refs[-1])
    assert last is not None
    assert last["blocked_reason"] == "max_redirects_exceeded"


@pytest.mark.asyncio
async def test_postman_scanner_uses_governed_client_and_blocks_cross_host_redirect(tmp_path):
    """AC-2, SPEC-004 SEC-003: PostmanScanner never follows cross-host redirects."""
    coll_path = tmp_path / "coll.json"
    coll_path.write_text(
        json.dumps(
            {
                "info": {"name": "Test", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [
                    {
                        "name": "Redirect",
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/redir",
                        },
                    }
                ],
            }
        )
    )
    calls: list[str] = []

    async def _dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.headers.get("host") or request.url.host)
        return httpx.Response(302, headers={"Location": "https://other.example.net/x"})

    guard = ScopeGuard(frozenset({"api.example.com"}))
    gov = EgressGovernor(guard, resolver=_dns)
    orig_create = create_governed_async_client

    import offensive_ai.core.postman_scanner as pm_mod

    orig_fn = pm_mod.create_governed_async_client
    pm_mod.create_governed_async_client = lambda **kw: orig_create(
        **kw, transport=httpx.MockTransport(_handler), governor=gov
    )
    try:
        scanner = PostmanScanner(str(coll_path))
        res = await scanner.scan()
    finally:
        pm_mod.create_governed_async_client = orig_fn

    assert calls == ["api.example.com"]
    assert res.endpoints_tested == 1
    assert res.endpoint_results[0].status_code == 302


@pytest.mark.asyncio
async def test_dns_rebinding_and_private_ip_policy():
    """AC-3, DF-4, SDR-009: private/loopback/metadata blocked unless explicitly declared."""
    guard = ScopeGuard(frozenset({"api.example.com"}))

    async def _metadata_dns(_h: str, _p: int) -> list[str]:
        return ["169.254.169.254"]

    async def _loopback_dns(_h: str, _p: int) -> list[str]:
        return ["127.0.0.1"]

    with pytest.raises(EgressPolicyError) as exc1:
        await validate_and_resolve_host("api.example.com", 443, guard, resolver=_metadata_dns)
    assert exc1.value.reason == "disallowed_ip"

    with pytest.raises(EgressPolicyError) as exc2:
        await validate_and_resolve_host("api.example.com", 443, guard, resolver=_loopback_dns)
    assert exc2.value.reason == "disallowed_ip"

    with pytest.raises(EgressPolicyError) as exc3:
        await validate_and_resolve_host("other.example.net", 443, guard, resolver=_metadata_dns)
    assert exc3.value.reason == "out_of_scope"

    # Explicitly declared localhost / private IP is allowed for lab testing.
    local_guard = ScopeGuard(frozenset({"localhost", "10.0.0.5"}))
    assert await validate_and_resolve_host("localhost", 8080, local_guard, resolver=_loopback_dns) == "127.0.0.1"
    assert await validate_and_resolve_host("10.0.0.5", 8080, local_guard) == "10.0.0.5"


@pytest.mark.asyncio
async def test_token_bucket_rate_limiter_enforces_per_host_and_global_bounds():
    """AC-4, DF-2, ADR-014: concurrent acquires pace beyond burst capacity."""
    now = 0.0
    sleeps: list[float] = []

    def _clock() -> float:
        return now

    async def _sleep(dt: float) -> None:
        sleeps.append(dt)

    limiter = TokenBucketRateLimiter(
        per_host_rps=10.0,
        global_rps=20.0,
        burst=2.0,
        clock=_clock,
        sleeper=_sleep,
    )
    await asyncio.gather(*(limiter.acquire("api.example.com") for _ in range(5)))
    # Burst of 2 fires immediately; next 3 sleep 0.1s each.
    assert len(sleeps) == 3
    assert all(pytest.approx(0.1, rel=1e-3) == s for s in sleeps)


def test_offline_har_import_scopes_redacts_and_seeds_assets(tmp_path):
    """AC-6, DF-6, DF-7: offline HAR import skips out-of-scope entries, redacts secrets, seeds Asset Graph."""
    store = DualGraphStore(db_path=tmp_path / "har.db")
    state = EngagementState.new(goal="har", targets=["api.example.com"], authorized=True)
    store.save(state)
    guard = ScopeGuard.from_state(state)

    secret = "har-super-secret-xyz999"
    har_path = tmp_path / "traffic.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "time": 42.5,
                            "request": {
                                "method": "POST",
                                "url": f"https://api.example.com/v1/chat?api_key={secret}",
                                "headers": [{"name": "Authorization", "value": f"Bearer {secret}"}],
                                "postData": {"text": f'{{"msg":"hi {secret}"}}'},
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Set-Cookie", "value": f"sid={secret}"}],
                                "content": {"text": f"reply {secret}"},
                            },
                        },
                        {
                            "time": 12.0,
                            "request": {"method": "GET", "url": "https://evil.example.net/track"},
                            "response": {"status": 200, "headers": [], "content": {"text": "x"}},
                        },
                    ]
                }
            }
        )
    )

    summary = import_har_file(
        har_path,
        engagement_id=state.engagement_id,
        guard=guard,
        store=store,
        extra_secrets=(secret,),
    )
    assert summary.imported == 1
    assert summary.skipped_out_of_scope == 1

    rows = store.list_http_evidence(state.engagement_id)
    assert len(rows) == 1
    assert rows[0]["origin"] == "har_import"
    assert secret not in json.dumps(rows[0])

    assets = store.query_assets_in_scope(guard, kind="endpoint")
    assert len(assets) == 1
    assert "api.example.com" in assets[0]["canonical_key"]

    # Symlink rejection
    sym = tmp_path / "link.har"
    sym.symlink_to(har_path)
    with pytest.raises(ConfigError, match="symlink"):
        import_har_file(sym, engagement_id=state.engagement_id, guard=guard, store=store)

    # Size ceiling check
    assert MAX_HAR_FILE_BYTES == 25 * 1024 * 1024


@pytest.mark.asyncio
async def test_orchestrator_links_evidence_ref_to_intent_and_finding(tmp_path):
    """AC-1: EngagementOrchestrator binds context and attaches evidence_ref on SQLite rows."""
    store = DualGraphStore(db_path=tmp_path / "link.db")

    async def _dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    async def _recon_tool(target: str):
        return {"open_ports": [443], "protocol_hints": ["owasp"], "detected_endpoints": {}}

    async def _scan_tool(target: str):
        async with create_governed_async_client(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text="ok")),
        ) as client:
            await client.get(f"https://{target}/health")
        return {"findings": [{"severity": "low", "title": "Test finding"}]}

    tools = [
        ToolSpec(
            "recon_target",
            "r",
            {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            _recon_tool,
        ),
        ToolSpec(
            "scan_owasp",
            "s",
            {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            _scan_tool,
        ),
    ]
    # Patch DNS resolver globally for this offline test via egress_context test double inside tool
    import offensive_ai.core.egress_governor as eg_mod

    orig_res = eg_mod._default_dns_resolver
    eg_mod._default_dns_resolver = _dns
    try:
        orch = EngagementOrchestrator(tools=tools, authorized=False, store=store, record_http=True)
        state = await orch.run(
            goal="link test",
            targets=["api.example.com"],
            budget=EngagementBudget(max_steps=4),
        )
    finally:
        eg_mod._default_dns_resolver = orig_res

    ev_rows = store.list_http_evidence(state.engagement_id)
    assert len(ev_rows) == 1
    assert ev_rows[0]["status_code"] == 200
    assert state.findings
    lineage = store.trace_finding_lineage(state.engagement_id, state.findings[0].finding_id)
    assert lineage["finding"]["evidence_ref"] == ev_rows[0]["evidence_ref"]


def test_cli_spec007_flags_and_import_har_requires_sqlite():
    """OQ-1, AC-6, AC-7: CLI exposes --no-record-http, --rate-limit-rps, --import-har."""
    runner = CliRunner()
    help_res = runner.invoke(main, ["pentest", "--help"])
    assert "--no-record-http" in help_res.output
    assert "--rate-limit-rps" in help_res.output
    assert "--import-har" in help_res.output

    fail_res = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "api.example.com", "--import-har", "x.har"],
    )
    assert fail_res.exit_code != 0
    assert "--import-har requires --store sqlite" in fail_res.output

    bad_rps = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "api.example.com", "--rate-limit-rps", "0"],
    )
    assert bad_rps.exit_code != 0
    assert "--rate-limit-rps must be greater than 0" in bad_rps.output


@pytest.mark.asyncio
async def test_scheme_downgrade_non_http_redirect_and_blocked_policy_recorded(tmp_path):
    """SEC-001, SEC-003, SEC-004, MNT-002."""
    store = DualGraphStore(db_path=tmp_path / "sec007.db")
    state = EngagementState.new(goal="sec", targets=["api.example.com"], authorized=True)
    store.save(state)
    guard = ScopeGuard.from_state(state)

    async def _dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    async def _bad_dns(_h: str, _p: int) -> list[str]:
        return ["169.254.169.254"]

    rec = HttpEvidenceRecorder(store, engagement_id=state.engagement_id)

    # 1. Scheme downgrade https -> http blocked.
    gov = EgressGovernor(guard, resolver=_dns)
    ctx_down = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-down", source_tool="scan_owasp")
    async with create_governed_async_client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"Location": "http://api.example.com/insecure"})
        ),
        governor=gov,
        recorder=rec,
        evidence_ctx=ctx_down,
    ) as client:
        resp = await client.get("https://api.example.com/secure", headers={"Authorization": "Bearer tok123"})
        assert resp.status_code == 302
    row_down = store.get_http_evidence(ctx_down.evidence_refs[0])
    assert row_down is not None and row_down["blocked_reason"] == "scheme_downgrade_redirect"

    # 2. Disallowed redirect scheme (file://) blocked.
    ctx_scheme = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-sch", source_tool="scan_owasp")
    async with create_governed_async_client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(302, headers={"Location": "file:///etc/passwd"})
        ),
        governor=gov,
        recorder=rec,
        evidence_ctx=ctx_scheme,
    ) as client:
        resp = await client.get("https://api.example.com/redir")
        assert resp.status_code == 302
    row_sch = store.get_http_evidence(ctx_scheme.evidence_refs[0])
    assert row_sch is not None and row_sch["blocked_reason"] == "disallowed_redirect_scheme"

    # 3. EgressPolicyError writes blocked_reason row with status_code=None.
    gov_bad = EgressGovernor(guard, resolver=_bad_dns)
    ctx_blk = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-blk", source_tool="scan_owasp")
    async with create_governed_async_client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200)),
        governor=gov_bad,
        recorder=rec,
        evidence_ctx=ctx_blk,
    ) as client:
        with pytest.raises(EgressPolicyError):
            await client.get("https://api.example.com/meta")
    row_blk = store.get_http_evidence(ctx_blk.evidence_refs[0])
    assert row_blk is not None
    assert row_blk["status_code"] is None
    assert row_blk["blocked_reason"] == "disallowed_ip"

    # 4. Large Content-Length skipped from in-memory buffering (SEC-003).
    ctx_big = EvidenceContext(engagement_id=state.engagement_id, intent_id="i-big", source_tool="scan_owasp")
    async with create_governed_async_client(
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(200, headers={"Content-Length": "5000000"}, text="small")
        ),
        governor=gov,
        recorder=rec,
        evidence_ctx=ctx_big,
    ) as client:
        await client.get("https://api.example.com/huge")
    row_big = store.get_http_evidence(ctx_big.evidence_refs[0])
    assert row_big is not None and "[SKIPPED:" in (row_big["response_body"] or "")

    # 5. Invalid evidence_ref format rejected (SEC-004).
    with pytest.raises(ConfigError, match="Invalid evidence_ref"):
        store.record_http_evidence({"engagement_id": state.engagement_id, "evidence_ref": "bad ref/../../x"})


@pytest.mark.asyncio
async def test_worker_engine_links_evidence_ref_in_sqlite(tmp_path):
    """MNT-002 / AC-1: PlannerWorkerEngine attaches evidence_ref on intents/findings."""
    store = DualGraphStore(db_path=tmp_path / "worker_ev.db")

    async def _dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    async def _recon(target: str):
        return {"open_ports": [443], "protocol_hints": ["owasp"], "detected_endpoints": {}}

    async def _scan(target: str):
        async with create_governed_async_client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="ok")),
        ) as client:
            await client.get(f"https://{target}/")
        return {"findings": [{"severity": "medium", "title": "Worker finding"}]}

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
        ToolSpec("scan_owasp", "s", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _scan),
    ]
    import offensive_ai.core.egress_governor as eg_mod

    orig_res = eg_mod._default_dns_resolver
    eg_mod._default_dns_resolver = _dns
    try:
        orch = EngagementOrchestrator(
            tools=tools,
            authorized=False,
            store=store,
            engine_mode="worker",
            max_workers=2,
            record_http=True,
        )
        state = await orch.run(goal="worker ev", targets=["api.example.com"], budget=EngagementBudget(max_steps=6))
    finally:
        eg_mod._default_dns_resolver = orig_res

    ev_rows = store.list_http_evidence(state.engagement_id)
    assert len(ev_rows) == 1
    assert state.findings
    lineage = store.trace_finding_lineage(state.engagement_id, state.findings[0].finding_id)
    assert lineage["finding"]["evidence_ref"] == ev_rows[0]["evidence_ref"]


def test_har_importer_rejects_invalid_json_and_missing_entries(tmp_path):
    """MNT-002: HAR error paths fail closed with ConfigError."""
    store = DualGraphStore(db_path=tmp_path / "har_err.db")
    state = EngagementState.new(goal="h", targets=["api.example.com"], authorized=True)
    store.save(state)
    guard = ScopeGuard.from_state(state)

    bad_json = tmp_path / "bad.har"
    bad_json.write_text("{not-json")
    with pytest.raises(ConfigError, match="Failed to parse HAR JSON"):
        import_har_file(bad_json, engagement_id=state.engagement_id, guard=guard, store=store)

    missing_entries = tmp_path / "no_entries.har"
    missing_entries.write_text(json.dumps({"log": {}}))
    with pytest.raises(ConfigError, match="expected log.entries list"):
        import_har_file(missing_entries, engagement_id=state.engagement_id, guard=guard, store=store)
