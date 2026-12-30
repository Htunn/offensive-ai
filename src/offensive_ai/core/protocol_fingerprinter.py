"""
Bounded, non-crawling read-only L7 protocol fingerprinter (SPEC-004 / ADR-004).

Distinguishes AI, agent, identity, and API services sharing standard HTTP(S)
ports using a fixed well-known probe set with ``follow_redirects=False`` (DF-4,
DF-5) so cross-host redirects and out-of-scope links are never followed.
"""

from __future__ import annotations

import contextlib
from typing import Any
from urllib.parse import urlparse

import httpx

from ..utils.constants import USER_AGENT

#: Default probe timeout (DF-5) and web ports inspected for bare hostnames.
DEFAULT_FINGERPRINT_TIMEOUT_SECONDS = 5.0
WEB_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443})
MAX_PROBES_PER_TARGET = 6

#: Fixed well-known paths checked (read-only GET, no crawling).
_WELL_KNOWN_PROBES: tuple[tuple[str, str], ...] = (
    ("/.well-known/agent-card.json", "a2a"),
    ("/.well-known/openid-configuration", "oidc"),
    ("/openapi.json", "openapi"),
    ("/v3/api-docs", "openapi"),
)


def is_explicit_url(target: str) -> bool:
    """Return True when *target* explicitly specifies an http(s) scheme."""
    parsed = urlparse(target.strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _base_origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _looks_like_a2a(resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    text = resp.text[:2048].lower()
    return any(tok in text for tok in ('"skills"', '"capabilities"', '"agentcard"', '"protocolversion"'))


def _looks_like_oidc(resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    text = resp.text[:2048].lower()
    return '"issuer"' in text and ("authorization_endpoint" in text or "token_endpoint" in text)


def _looks_like_openapi(resp: httpx.Response) -> bool:
    if resp.status_code != 200:
        return False
    text = resp.text[:2048].lower()
    return '"openapi"' in text or '"swagger"' in text


def _looks_like_mcp(resp: httpx.Response, path: str) -> bool:
    content_type = resp.headers.get("content-type", "").lower()
    if "text/event-stream" in content_type:
        return True
    if resp.headers.get("mcp-session-id"):
        return True
    if "/mcp" in path.lower() and resp.status_code in (200, 400, 401, 405, 406):
        return True
    return False


def _looks_like_llm_openai(path: str, resp: httpx.Response) -> bool:
    path_lc = path.lower()
    if path_lc.endswith(("/chat/completions", "/v1/completions", "/v1/models")):
        return resp.status_code in (200, 400, 401, 403, 405, 422)
    return False


class ProtocolFingerprinter:
    """Runs bounded, read-only L7 probes against one declared URL or base origin."""

    def __init__(self, timeout_seconds: float = DEFAULT_FINGERPRINT_TIMEOUT_SECONDS) -> None:
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 15.0))

    async def fingerprint(
        self,
        target: str,
        *,
        open_ports: list[int] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        hints: list[str] = []
        detected_endpoints: dict[str, str] = {}

        base_urls: list[tuple[str, str]] = []
        if is_explicit_url(target):
            parsed = urlparse(target.strip())
            base_urls.append((_base_origin(target.strip()), parsed.path or "/"))
        else:
            ports = [p for p in (open_ports or []) if p in WEB_PORTS]
            if not ports:
                return {"protocol_hints": [], "detected_endpoints": {}}
            if 443 in ports:
                base_urls.append((f"https://{target.strip()}", "/"))
            elif 8443 in ports:
                base_urls.append((f"https://{target.strip()}:8443", "/"))
            elif 80 in ports:
                base_urls.append((f"http://{target.strip()}", "/"))
            elif 8080 in ports:
                base_urls.append((f"http://{target.strip()}:8080", "/"))

        owns_client = client is None
        http = client or httpx.AsyncClient(
            timeout=self.timeout_seconds,
            follow_redirects=False,  # SDR-004: never silently follow cross-host redirects
            trust_env=False,
            verify=True,
            headers={"User-Agent": USER_AGENT},
        )
        probes_used = 0
        try:
            for origin, path in base_urls:
                # 1. Inspect explicit path directly when present (no token consumption: GET only).
                if path and path != "/" and probes_used < MAX_PROBES_PER_TARGET:
                    probes_used += 1
                    full_url = f"{origin}{path}"
                    try:
                        resp = await http.get(full_url)
                        if _looks_like_mcp(resp, path) and "mcp" not in hints:
                            hints.append("mcp")
                            detected_endpoints["mcp"] = full_url
                        if _looks_like_llm_openai(path, resp) and "llm_openai" not in hints:
                            hints.append("llm_openai")
                            detected_endpoints["llm_openai"] = full_url
                    except Exception:
                        if path.lower().endswith("/chat/completions") and "llm_openai" not in hints:
                            hints.append("llm_openai")
                            detected_endpoints["llm_openai"] = full_url

                # 2. Fixed well-known paths (capped by MAX_PROBES_PER_TARGET).
                for probe_path, hint in _WELL_KNOWN_PROBES:
                    if probes_used >= MAX_PROBES_PER_TARGET:
                        break
                    probes_used += 1
                    probe_url = f"{origin}{probe_path}"
                    probe_resp: httpx.Response | None = None
                    with contextlib.suppress(httpx.HTTPError):
                        probe_resp = await http.get(probe_url)
                    if probe_resp is None:
                        continue
                    matched = (
                        (hint == "a2a" and _looks_like_a2a(probe_resp))
                        or (hint == "oidc" and _looks_like_oidc(probe_resp))
                        or (hint == "openapi" and _looks_like_openapi(probe_resp))
                    )
                    if matched and hint not in hints:
                        hints.append(hint)
                        detected_endpoints[hint] = probe_url
        finally:
            if owns_client:
                await http.aclose()

        return {
            "protocol_hints": hints if hints else ["unknown"],
            "detected_endpoints": detected_endpoints,
        }
