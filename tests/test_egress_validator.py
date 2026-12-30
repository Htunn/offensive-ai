"""Tests for EgressValidator (SPEC-002)."""

from __future__ import annotations

import asyncio
import inspect
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from offensive_ai.core import egress_validator as ev_mod
from offensive_ai.core.egress_validator import PROBE_MARKER, EgressValidator, _default_tcp_tls_probe
from offensive_ai.core.lateral_movement_planner import ScopeGuard
from offensive_ai.exceptions import ConfigError


@pytest.mark.asyncio
async def test_default_tcp_probe_sends_fixed_marker_and_closes():
    reader = MagicMock(spec=asyncio.StreamReader)
    reader.read = AsyncMock(side_effect=AssertionError("must never read response body"))

    written = bytearray()
    writer = MagicMock(spec=asyncio.StreamWriter)
    writer.write = MagicMock(side_effect=written.extend)
    writer.drain = AsyncMock()
    writer.close = MagicMock()
    writer.wait_closed = AsyncMock()

    with patch("offensive_ai.core.egress_validator.asyncio.open_connection", AsyncMock(return_value=(reader, writer))):
        reachable, rtt_ms = await _default_tcp_tls_probe("127.0.0.1", 80, "tcp", 2.0)

    assert reachable is True
    assert rtt_ms is not None and rtt_ms >= 0.0
    assert bytes(written) == f"{PROBE_MARKER}\r\n".encode("ascii")
    writer.drain.assert_awaited_once()
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()
    reader.read.assert_not_awaited()


def test_probe_marker_is_hardcoded_and_unconfigurable():
    assert PROBE_MARKER.startswith("offensive-ai-egress-probe/")
    validator = EgressValidator()
    assert validator.marker == PROBE_MARKER
    # Ensure no marker override parameter exists on __init__ or probe()
    assert "marker" not in inspect.signature(EgressValidator.__init__).parameters
    assert "marker" not in inspect.signature(EgressValidator.probe).parameters


def test_no_shell_or_subprocess_imports():
    source = inspect.getsource(ev_mod)
    for forbidden in ("import subprocess", "os.system", "os.popen", "pty.spawn", "eval(", "exec("):
        assert forbidden not in source


@pytest.mark.asyncio
async def test_egress_validator_refuses_undeclared_endpoint():
    guard = ScopeGuard(frozenset({"a.com"}), validation_endpoint="listener.example.com:443")
    validator = EgressValidator()
    with pytest.raises(ConfigError, match="immutable operator-declared"):
        await validator.probe(
            pivot_target="a.com",
            endpoint="attacker.example.org:443",
            ports=[80, 443],
            guard=guard,
        )


@pytest.mark.asyncio
async def test_egress_validator_records_metadata_only():
    called = []

    async def _fake_probe(host, port, protocol, timeout):
        called.append((host, port, protocol))
        return (port == 443), (12.5 if port == 443 else None)

    guard = ScopeGuard(frozenset({"a.com"}), validation_endpoint="listener.example.com:443")
    validator = EgressValidator(probe_fn=_fake_probe)
    results = await validator.probe(
        pivot_target="a.com",
        endpoint="listener.example.com:443",
        ports=[80, 443, 53],
        guard=guard,
    )

    assert len(results) == 3
    assert {(h, p, proto) for h, p, proto in called} == {
        ("listener.example.com", 80, "tcp"),
        ("listener.example.com", 443, "tls"),
        ("listener.example.com", 53, "tcp"),
    }
    by_port = {r.port: r for r in results}
    assert by_port[443].reachable is True
    assert by_port[443].rtt_ms == 12.5
    assert by_port[80].reachable is False
    assert by_port[80].rtt_ms is None
    assert all(r.validation_endpoint == "listener.example.com:443" for r in results)
    assert all("payload" not in r.to_dict() and "body" not in r.to_dict() for r in results)
