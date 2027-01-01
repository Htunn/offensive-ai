"""Tests for SPEC-008: Optional Local Web Console (ReadOnlyGraphReader + aiohttp app)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.console.app import create_console_app, format_host_for_url
from offensive_ai.console.reader import MAX_LIMIT, ReadOnlyGraphReader
from offensive_ai.console.static_ui import render_console_html
from offensive_ai.core.dual_graph_store import _DDL_STATEMENTS, DualGraphStore
from offensive_ai.core.engagement_models import (
    EgressProbeResult,
    EngagementState,
    ExploitChain,
    Finding,
    PivotEdge,
    PlanStep,
)
from offensive_ai.exceptions import ConfigError


def _build_fixture_db(tmp_path: Path) -> tuple[DualGraphStore, EngagementState, str]:
    """Build a realistic SPEC-006/007 engagement with findings, chains, probes,
    pivots, and one finding linked to a redacted http_evidence row."""
    db_path = tmp_path / "fixture.db"
    store = DualGraphStore(db_path=db_path)

    state = EngagementState.new(
        goal="assess a.example.com",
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

    evidence_ref = store.record_http_evidence(
        {
            "engagement_id": state.engagement_id,
            "evidence_ref": "ev-0123456789abcdef",
            "source_tool": "scan_k8s",
            "method": "GET",
            "url": "https://a.example.com/api/secret",
            "host": "a.example.com",
            "request_headers": {"Accept": "application/json"},
            "response_headers": {"Content-Type": "application/json"},
            "response_body": '{"token": "redacted-already"}',
            "status_code": 200,
            "redirect_blocked": False,
        }
    )
    store.attach_evidence_ref(
        state.engagement_id,
        intent_id="no-such-intent",
        evidence_ref=evidence_ref,
        target="a.example.com",
    )
    # A second, blocked-redirect evidence row for the blocked_only filter test.
    store.record_http_evidence(
        {
            "engagement_id": state.engagement_id,
            "evidence_ref": "ev-blocked000000001",
            "source_tool": "scan_k8s",
            "method": "GET",
            "url": "https://a.example.com/redirect",
            "host": "a.example.com",
            "status_code": 302,
            "redirect_blocked": True,
            "blocked_reason": "cross-host redirect",
        }
    )

    return store, state, evidence_ref


# ----------------------------------------------------------------------
# ReadOnlyGraphReader
# ----------------------------------------------------------------------


def test_reader_rejects_symlink_directory_and_missing_db(tmp_path):
    """AC-3, ADR-016: fail closed on symlink/directory/missing db_path."""
    real_db = tmp_path / "real.db"
    DualGraphStore(db_path=real_db)

    link = tmp_path / "link.db"
    link.symlink_to(real_db)
    with pytest.raises(ConfigError, match="symlink"):
        ReadOnlyGraphReader(link)

    directory = tmp_path / "a_directory"
    directory.mkdir()
    with pytest.raises(ConfigError, match="directory"):
        ReadOnlyGraphReader(directory)

    with pytest.raises(ConfigError, match="No SQLite database"):
        ReadOnlyGraphReader(tmp_path / "does_not_exist.db")


def test_reader_rejects_symlink_swapped_in_after_construction(tmp_path):
    """SEC-002 regression (TOCTOU): `_validate_path()` must re-run on every
    `_connect()`, not just once in `__init__`. Simulates another local process
    swapping ``db_path`` for a symlink after the reader has already been constructed
    and successfully used once."""
    real_db = tmp_path / "real.db"
    DualGraphStore(db_path=real_db)

    swappable = tmp_path / "swappable.db"
    swappable.write_bytes(real_db.read_bytes())

    reader = ReadOnlyGraphReader(swappable)
    # Works fine before the swap — same file, no symlink involved yet.
    assert reader.list_engagements() == []

    # Another local process (or attacker) with write access to the directory swaps
    # the file for a symlink mid-session.
    swappable.unlink()
    swappable.symlink_to(real_db)

    # Every subsequent call must fail closed, not silently follow the symlink.
    with pytest.raises(ConfigError, match="symlink"):
        reader.list_engagements()
    with pytest.raises(ConfigError, match="symlink"):
        reader._connect()


def test_reader_fails_closed_on_unsupported_future_schema(tmp_path):
    """ADR-016: PRAGMA user_version > 2 is rejected fail-closed."""
    future_db = tmp_path / "future.db"
    conn = sqlite3.connect(str(future_db))
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()

    with pytest.raises(ConfigError, match="user_version=99"):
        ReadOnlyGraphReader(future_db)


def test_reader_never_mutates_database(tmp_path):
    """AC-3, DF-2: PRAGMA query_only=ON — a write attempt through this connection fails."""
    db_path = tmp_path / "ro.db"
    DualGraphStore(db_path=db_path)
    reader = ReadOnlyGraphReader(db_path)
    conn = reader._connect()
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM engagements")
    finally:
        conn.close()


def test_reader_list_engagements_and_detail(tmp_path):
    """AC-1: summary counts and full engagement detail round-trip."""
    store, state, _ = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    summaries = reader.list_engagements()
    assert len(summaries) == 1
    summary = summaries[0]
    assert summary["engagement_id"] == state.engagement_id
    assert summary["finding_count"] == 1
    assert summary["chain_count"] == 1
    assert summary["http_evidence_count"] == 2

    detail = reader.get_engagement_detail(state.engagement_id)
    assert detail["goal"] == "assess a.example.com"
    assert len(detail["findings"]) == 1
    assert len(detail["chains"]) == 1
    assert len(detail["egress_probes"]) == 1
    assert detail["egress_probes"][0]["reachable"] is True
    assert len(detail["pivot_graph"]) == 1
    assert detail["pivot_graph"][0]["dest_target"] == "b.example.com"

    with pytest.raises(ConfigError, match="No engagement found"):
        reader.get_engagement_detail("a" * 32)

    with pytest.raises(ConfigError, match="Invalid engagement_id"):
        reader.get_engagement_detail("not-a-valid-id")


def test_reader_pagination_defaults_and_hard_ceiling(tmp_path):
    """DF-5: default limit 200, hard ceiling 1000, garbage input falls back to default."""
    store, _state, _ = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    assert (
        reader.list_engagements(limit=None) is not None
    )  # uses DEFAULT_LIMIT internally
    # Absurd limit is clamped to MAX_LIMIT rather than returning unbounded rows.
    from offensive_ai.console.reader import _clamp_limit

    assert _clamp_limit(10_000) == MAX_LIMIT
    assert _clamp_limit(0) == 1
    assert _clamp_limit("not-a-number") == 200
    assert _clamp_limit(None) == 200


def test_reader_get_finding_lineage_with_http_evidence(tmp_path):
    """AC-2: finding -> intent/asset/chains/http_evidence all surface together."""
    store, state, evidence_ref = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    lineage = reader.get_finding_lineage(state.engagement_id, "f-1")
    assert lineage["finding"]["finding_id"] == "f-1"
    assert lineage["finding"]["evidence_ref"] == evidence_ref
    assert lineage["asset"]["host"] == "a.example.com"
    assert lineage["chains"][0]["chain_id"] == "chain-1"
    assert lineage["http_evidence"] is not None
    assert lineage["http_evidence"]["evidence_ref"] == evidence_ref
    assert lineage["http_evidence"]["response_body"] == '{"token": "redacted-already"}'

    assert reader.get_finding_lineage(state.engagement_id, "no-such-finding") == {}


def test_reader_list_and_get_http_evidence(tmp_path):
    """AC-1, AC-2: list omits bodies; detail includes capped body snippets (DF-6)."""
    store, state, evidence_ref = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    rows = reader.list_http_evidence(state.engagement_id)
    assert len(rows) == 2
    assert all("response_body" not in r for r in rows)

    blocked = reader.list_http_evidence(state.engagement_id, blocked_only=True)
    assert len(blocked) == 1
    assert blocked[0]["redirect_blocked"] is True

    detail = reader.get_http_evidence_detail(evidence_ref)
    assert detail is not None
    assert detail["response_body"] == '{"token": "redacted-already"}'

    assert reader.get_http_evidence_detail("does-not-exist") is None
    with pytest.raises(ConfigError, match="Invalid evidence_ref"):
        reader.get_http_evidence_detail("not valid!")


def test_reader_v1_schema_returns_empty_http_evidence(tmp_path):
    """Reader must gracefully handle a SPEC-006 v1 (pre-SPEC-007) database."""
    db_path = tmp_path / "v1.db"
    conn = sqlite3.connect(str(db_path))
    try:
        for stmt in _DDL_STATEMENTS:
            conn.execute(stmt)
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    finally:
        conn.close()

    reader = ReadOnlyGraphReader(db_path)
    assert reader.schema_version == 1
    assert reader.list_http_evidence("a" * 32) == []
    assert reader.get_http_evidence_detail("ev-0123456789abcdef") is None
    # list_engagements must not blow up just because http_evidence doesn't exist yet.
    assert reader.list_engagements() == []


def test_reader_list_assets_host_and_kind_filter(tmp_path):
    """AC-1: global Asset Graph browsing with host/kind filters and connecting edges."""
    store, _state, _ = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    everything = reader.list_assets()
    assert len(everything["assets"]) > 0

    only_a = reader.list_assets(host="a.example.com")
    assert all(a["host"] == "a.example.com" for a in only_a["assets"])

    only_hosts = reader.list_assets(kind="host")
    assert all(a["kind"] == "host" for a in only_hosts["assets"])

    none_match = reader.list_assets(host="nowhere.invalid")
    assert none_match == {"assets": [], "edges": []}


def test_reader_concurrent_read_while_writer_active(tmp_path):
    """AC-3: mode=ro reads succeed alongside an active DualGraphStore writer."""
    store, state, _ = _build_fixture_db(tmp_path)
    reader = ReadOnlyGraphReader(store.db_path)

    errors: list[Exception] = []
    stop = threading.Event()

    def _writer() -> None:
        for i in range(25):
            try:
                state.findings.append(
                    Finding(
                        finding_id=f"f-extra-{i}",
                        source_tool="scan_k8s",
                        target="a.example.com",
                        severity="low",
                        title=f"extra {i}",
                    )
                )
                store.save(state)
            except Exception as exc:  # pragma: no cover - surfaced via assertion below
                errors.append(exc)
        stop.set()

    writer_thread = threading.Thread(target=_writer)
    writer_thread.start()
    reads = 0
    deadline = time.monotonic() + 10
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            reader.list_engagements()
            reader.get_engagement_detail(state.engagement_id)
            reads += 1
        except Exception as exc:  # pragma: no cover
            errors.append(exc)
    writer_thread.join(timeout=10)

    assert not errors, f"concurrent read/write raised: {errors}"
    assert reads > 0


# ----------------------------------------------------------------------
# aiohttp.web console app (AC-4, SDR-010, SDR-011)
# ----------------------------------------------------------------------


def _build_app(tmp_path):
    store, state, evidence_ref = _build_fixture_db(tmp_path)
    token = "unit-test-session-token-0123456789"
    app = create_console_app(
        db_path=store.db_path, token=token, configured_host="127.0.0.1"
    )
    return app, token, state.engagement_id, evidence_ref


def test_app_registers_zero_mutating_routes(tmp_path):
    """Route introspection: only GET/HEAD are ever registered (AC-4, G-1 metric)."""
    app, _token, _eng, _ev = _build_app(tmp_path)
    methods: set[str] = set()
    for route in app.router.routes():
        methods.add(route.method)
    assert methods <= {"GET", "HEAD"}
    assert (
        "POST" not in methods
        and "PUT" not in methods
        and "DELETE" not in methods
        and "PATCH" not in methods
    )


@pytest.mark.asyncio
async def test_app_rejects_missing_and_invalid_token(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    app, token, _eng, _ev = _build_app(tmp_path)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/api/health")
        assert resp.status == 401

        resp = await client.get(
            "/api/health", headers={"Authorization": "Bearer wrong-token"}
        )
        assert resp.status == 401

        resp = await client.get(
            "/api/health", headers={"Authorization": f"Bearer {token}"}
        )
        assert resp.status == 200
        body = await resp.json()
        assert body["status"] == "ok"


@pytest.mark.asyncio
async def test_app_rejects_disallowed_host_header(tmp_path):
    """SDR-010: anti-DNS-rebinding Host allowlist."""
    from aiohttp.test_utils import TestClient, TestServer

    app, token, _eng, _ev = _build_app(tmp_path)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get(
            "/api/health",
            headers={
                "Authorization": f"Bearer {token}",
                "Host": "evil.attacker.example",
            },
        )
        assert resp.status == 403


@pytest.mark.asyncio
async def test_app_token_query_exchange_sets_cookie_and_redirects(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    app, token, _eng, _ev = _build_app(tmp_path)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/", params={"token": token}, allow_redirects=False)
        assert resp.status in (302, 303, 307)
        assert resp.headers["Location"] == "/"
        set_cookie = resp.headers.get("Set-Cookie", "")
        assert "oai_console_token=" in set_cookie
        assert "HttpOnly" in set_cookie
        assert "Secure" in set_cookie  # SEC-003
        assert "SameSite=Strict" in set_cookie

        # The cookie is now Secure (SEC-003). Real browsers still send Secure cookies
        # over plain http://127.0.0.1 / http://localhost because both are treated as
        # "potentially trustworthy" secure contexts (W3C Secure Contexts spec) —
        # but aiohttp's own ClientSession/CookieJar (used here) does not implement
        # that loopback special-case and would silently drop the cookie from its jar
        # on this plain-http TestClient, which would be a test-only false negative.
        # Attach it explicitly to simulate real-browser behavior instead.
        resp2 = await client.get("/", headers={"Cookie": f"oai_console_token={token}"})
        assert resp2.status == 200
        html = await resp2.text()
        assert "offensive-ai console" in html
        assert "innerHTML" not in html


@pytest.mark.asyncio
async def test_app_security_headers_present(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    app, token, _eng, _ev = _build_app(tmp_path)
    async with TestClient(TestServer(app)) as client:
        resp = await client.get(
            "/api/health", headers={"Authorization": f"Bearer {token}"}
        )
        assert resp.status == 200
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "'nonce-" in csp
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "no-referrer"
        assert resp.headers.get("Cache-Control") == "no-store"
        assert "Access-Control-Allow-Origin" not in resp.headers


@pytest.mark.asyncio
async def test_app_strict_id_validation_returns_400(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    app, token, _eng, _ev = _build_app(tmp_path)
    headers = {"Authorization": f"Bearer {token}"}
    async with TestClient(TestServer(app)) as client:
        resp = await client.get("/api/engagements/not-a-valid-id", headers=headers)
        assert resp.status == 400

        resp = await client.get("/api/evidence/not valid!", headers=headers)
        assert resp.status == 400


@pytest.mark.asyncio
async def test_app_engagement_and_evidence_routes(tmp_path):
    from aiohttp.test_utils import TestClient, TestServer

    app, token, engagement_id, evidence_ref = _build_app(tmp_path)
    headers = {"Authorization": f"Bearer {token}"}
    async with TestClient(TestServer(app)) as client:
        resp = await client.get(f"/api/engagements/{engagement_id}", headers=headers)
        assert resp.status == 200
        detail = await resp.json()
        assert detail["engagement_id"] == engagement_id

        resp = await client.get(f"/api/engagements/{'a' * 32}", headers=headers)
        assert resp.status == 404

        resp = await client.get(
            f"/api/engagements/{engagement_id}/graph", headers=headers
        )
        assert resp.status == 200

        resp = await client.get(
            f"/api/engagements/{engagement_id}/findings/f-1/lineage", headers=headers
        )
        assert resp.status == 200
        lineage = await resp.json()
        assert lineage["http_evidence"]["evidence_ref"] == evidence_ref

        resp = await client.get(
            f"/api/engagements/{engagement_id}/findings/no-such-finding/lineage",
            headers=headers,
        )
        assert resp.status == 404

        resp = await client.get(f"/api/evidence/{evidence_ref}", headers=headers)
        assert resp.status == 200

        resp = await client.get(
            f"/api/engagements/{engagement_id}/evidence", headers=headers
        )
        assert resp.status == 200
        listing = await resp.json()
        assert len(listing["http_evidence"]) == 2

        resp = await client.get("/api/assets", headers=headers)
        assert resp.status == 200


# ----------------------------------------------------------------------
# static_ui.py — offline, zero-CDN, zero-innerHTML (SDR-011)
# ----------------------------------------------------------------------


def test_static_ui_has_no_innerhtml_or_external_resources():
    html = render_console_html("test-nonce-value")
    assert "innerHTML" not in html
    assert "insertAdjacentHTML" not in html
    assert "document.write" not in html
    for banned_host in (
        "cdn.",
        "googleapis.com",
        "jsdelivr",
        "unpkg.com",
        "http://",
        "https://",
    ):
        assert banned_host not in html
    assert 'nonce="test-nonce-value"' in html


def test_format_host_for_url_brackets_ipv6():
    assert format_host_for_url("127.0.0.1") == "127.0.0.1"
    assert format_host_for_url("::1") == "[::1]"
    assert format_host_for_url("[::1]") == "[::1]"


# ----------------------------------------------------------------------
# Browser auto-launch opt-in (SEC-001)
# ----------------------------------------------------------------------


def test_run_console_server_does_not_open_browser_by_default(
    tmp_path, monkeypatch, capsys
):
    """SEC-001 regression: `open_browser` defaults to False. The one-time link is
    always printed to stdout, but `webbrowser.open()` (which would leak the token via
    the browser-launcher subprocess's argv) must not be called unless opted in."""
    from offensive_ai.console import app as console_app_module

    store = DualGraphStore(db_path=tmp_path / "browser-default.db")

    opened: list[str] = []
    monkeypatch.setattr(
        console_app_module.webbrowser, "open", lambda url: opened.append(url)
    )
    monkeypatch.setattr(console_app_module.web, "run_app", lambda *a, **k: None)

    console_app_module.run_console_server(
        db_path=store.db_path, host="127.0.0.1", port=18787
    )

    assert opened == []
    out = capsys.readouterr().out
    assert "Open this one-time link to sign in" in out


def test_run_console_server_opens_browser_when_opted_in(tmp_path, monkeypatch):
    """SEC-001: passing `open_browser=True` (CLI: `--open-browser`) is the documented
    opt-in path that does call `webbrowser.open()`."""
    from offensive_ai.console import app as console_app_module

    store = DualGraphStore(db_path=tmp_path / "browser-optin.db")

    opened: list[str] = []
    monkeypatch.setattr(
        console_app_module.webbrowser, "open", lambda url: opened.append(url)
    )
    monkeypatch.setattr(console_app_module.web, "run_app", lambda *a, **k: None)

    console_app_module.run_console_server(
        db_path=store.db_path, host="127.0.0.1", port=18788, open_browser=True
    )

    assert len(opened) == 1
    assert "token=" in opened[0]


def test_cli_console_open_browser_flag_is_opt_in_and_documented():
    """SEC-001: `--open-browser` is the opt-in flag; `--help` documents the risk and
    default-off behavior. `--no-browser` remains accepted (hidden no-op)."""
    runner = CliRunner()
    result = runner.invoke(main, ["console", "--help"])
    assert result.exit_code == 0
    assert "--open-browser" in result.output
    assert "not the default" in result.output.lower() or "opt-in" in result.output.lower()


# ----------------------------------------------------------------------
# CLI wiring (AC-5, DF-1)
# ----------------------------------------------------------------------


def test_cli_console_rejects_non_loopback_host_without_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["console", "--host", "0.0.0.0"])
    assert result.exit_code != 0
    assert "--i-understand-non-loopback" in result.output


def test_cli_console_missing_db_path_reports_clear_error(tmp_path, monkeypatch):
    missing = tmp_path / "nope.db"
    runner = CliRunner()
    result = runner.invoke(main, ["console", "--db-path", str(missing), "--no-browser"])
    assert result.exit_code != 0
    assert "No SQLite database found" in result.output


def test_cli_console_rejects_out_of_range_port():
    """MNT-003: --port uses click.IntRange(1, 65535) for a clean CLI error instead of
    a raw OSError/OverflowError surfacing from the later socket bind."""
    runner = CliRunner()
    result = runner.invoke(main, ["console", "--port", "99999"])
    assert result.exit_code != 0
    assert "is not in the range" in result.output or "Invalid value" in result.output

    result = runner.invoke(main, ["console", "--port", "-1"])
    assert result.exit_code != 0


def test_cli_console_help_does_not_require_aiohttp_import_failure():
    """AC-5: --help must work even before any aiohttp-dependent import happens."""
    runner = CliRunner()
    result = runner.invoke(main, ["console", "--help"])
    assert result.exit_code == 0
    assert "console" in result.output.lower()


def test_cli_console_exits_nonzero_with_install_hint_when_aiohttp_missing(monkeypatch):
    """DEVIATION-001 (SPEC-008 Phase 7 QA): AC-5 requires that when the optional web
    server package is unavailable, `offensive-ai console` exits non-zero with a clear
    install hint. `aiohttp` happens to already be a mandatory runtime dependency (via
    SPEC-007's ``GovernedHttpTransport``), so this branch cannot trigger in any real
    install today -- but the code path in `cli.py::console_command`
    (``try: import aiohttp / except ImportError: ... sys.exit(1)``) must still behave
    correctly in case a future minimal-install profile ever drops it. Simulate that by
    forcing the lazy `import aiohttp` statement to raise `ImportError`, regardless of
    `aiohttp` already sitting in `sys.modules`, via a patched `builtins.__import__`."""
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "aiohttp" or name.startswith("aiohttp."):
            raise ImportError("No module named 'aiohttp'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)

    runner = CliRunner()
    result = runner.invoke(main, ["console"])
    assert result.exit_code != 0
    assert "pip install 'offensive-ai[console]'" in result.output
    assert "aiohttp" in result.output
