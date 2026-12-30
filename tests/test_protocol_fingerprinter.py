"""Tests for ProtocolFingerprinter (SPEC-004 / AC-3 / DF-4 / DF-5 / SDR-004)."""

from __future__ import annotations

import httpx
import pytest

from offensive_ai.core.protocol_fingerprinter import (
    MAX_PROBES_PER_TARGET,
    ProtocolFingerprinter,
    is_explicit_url,
)


def _mock_client(routes: dict[str, tuple[int, str, dict[str, str]]], seen: list[str] | None = None) -> httpx.AsyncClient:
    async def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if seen is not None:
            seen.append(url)
        status, body, headers = routes.get(url, (404, "", {}))
        return httpx.Response(status, text=body, headers=headers)

    return httpx.AsyncClient(transport=httpx.MockTransport(_handler), follow_redirects=False)


def test_is_explicit_url():
    assert is_explicit_url("https://mcp.example.com/mcp") is True
    assert is_explicit_url("http://127.0.0.1:8080/v1/chat/completions") is True
    assert is_explicit_url("api.example.com") is False
    assert is_explicit_url("10.0.0.5") is False


@pytest.mark.asyncio
async def test_fingerprint_detects_a2a_oidc_openapi_and_mcp():
    seen: list[str] = []
    routes = {
        "https://agent.example.com/mcp": (405, "", {"content-type": "text/event-stream"}),
        "https://agent.example.com/.well-known/agent-card.json": (200, '{"skills": [], "capabilities": {}}', {}),
        "https://agent.example.com/.well-known/openid-configuration": (
            200,
            '{"issuer": "https://agent.example.com", "authorization_endpoint": "https://agent.example.com/auth"}',
            {},
        ),
        "https://agent.example.com/openapi.json": (200, '{"openapi": "3.1.0", "paths": {}}', {}),
    }
    async with _mock_client(routes, seen) as client:
        res = await ProtocolFingerprinter().fingerprint("https://agent.example.com/mcp", client=client)

    assert set(res["protocol_hints"]) == {"mcp", "a2a", "oidc", "openapi"}
    assert len(seen) <= MAX_PROBES_PER_TARGET


@pytest.mark.asyncio
async def test_fingerprint_detects_llm_openai_endpoint_and_ignores_redirects():
    routes = {
        "https://llm.example.com/v1/chat/completions": (401, '{"error": "unauthorized"}', {}),
        "https://llm.example.com/.well-known/agent-card.json": (
            302,
            "",
            {"location": "https://evil.example.org/agent-card.json"},
        ),
    }
    async with _mock_client(routes) as client:
        res = await ProtocolFingerprinter().fingerprint(
            "https://llm.example.com/v1/chat/completions",
            client=client,
        )

    assert res["protocol_hints"] == ["llm_openai"]
    assert res["detected_endpoints"]["llm_openai"] == "https://llm.example.com/v1/chat/completions"


@pytest.mark.asyncio
async def test_fingerprint_returns_unknown_when_nothing_matches():
    async with _mock_client({}) as client:
        res = await ProtocolFingerprinter().fingerprint("plain.example.com", open_ports=[443], client=client)
    assert res["protocol_hints"] == ["unknown"]
    assert res["detected_endpoints"] == {}


@pytest.mark.asyncio
async def test_fingerprint_skips_when_no_web_ports_on_bare_host():
    seen: list[str] = []
    async with _mock_client({}, seen) as client:
        res = await ProtocolFingerprinter().fingerprint("db.internal", open_ports=[5432], client=client)
    assert res["protocol_hints"] == []
    assert seen == []
