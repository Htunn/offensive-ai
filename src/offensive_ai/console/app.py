"""
``create_console_app`` / ``run_console_server`` (SPEC-008): the read-only
``aiohttp.web`` application for ``offensive-ai console`` (ADR-015, SDR-010, SDR-011).

Zero mutating routes: only ``GET`` (with automatic ``HEAD``) routes are registered.
Every route is guarded by ``_security_middleware``, which enforces, in order:

1. A ``Host`` header allowlist (anti-DNS-rebinding, SDR-010).
2. One-time ``?token=`` -> ``HttpOnly; SameSite=Strict`` cookie exchange on ``GET /``.
3. Constant-time ``Authorization: Bearer`` / cookie session-token auth on every route,
   ``/api/*`` included (DF-3).
4. Strict CSP (per-response nonce), ``X-Content-Type-Options``, ``X-Frame-Options``,
   ``Referrer-Policy: no-referrer``, and ``Cache-Control: no-store`` on every response.

This module is imported lazily from ``cli.py::console_command`` only — importing it
never touches ``aiohttp`` unless the operator actually runs ``offensive-ai console``
(AC-5 / G-3).
"""

from __future__ import annotations

import asyncio
import hmac
import secrets
import webbrowser
from pathlib import Path
from typing import Any

from aiohttp import web
from aiohttp.typedefs import Handler

from ..exceptions import ConfigError
from .reader import (
    DEFAULT_LIMIT,
    ENGAGEMENT_ID_RE,
    EVIDENCE_REF_RE,
    ReadOnlyGraphReader,
)
from .static_ui import render_console_html

COOKIE_NAME = "oai_console_token"

_READER_KEY = web.AppKey("reader", ReadOnlyGraphReader)
_CSP_NONCE_KEY = web.RequestKey("csp_nonce", str)

# REF-001: engagement_id / evidence_ref validation patterns now live solely in
# reader.py (the source-of-truth module per the STRIDE "Strict ID validation" row);
# this module imports them so the HTTP-layer pre-check can never silently diverge
# from the reader's own internal guard.
_ENGAGEMENT_ID_RE = ENGAGEMENT_ID_RE
_EVIDENCE_REF_RE = EVIDENCE_REF_RE

#: Hostnames always treated as loopback for the anti-DNS-rebinding Host allowlist,
#: regardless of the operator-configured ``--host`` (SDR-010).
_ALWAYS_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


# ----------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------


def _split_host_header(value: str) -> str:
    """Return the hostname portion of a ``Host`` header, lowercased, port stripped."""
    value = (value or "").strip()
    if not value:
        return ""
    if value.startswith("["):
        end = value.find("]")
        return value[1:end].lower() if end != -1 else value.lower()
    if ":" in value:
        return value.rsplit(":", 1)[0].lower()
    return value.lower()


def format_host_for_url(host: str) -> str:
    """Bracket a bare IPv6 literal for use in an ``http://host:port/`` URL."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _parse_int_query(value: str | None, default: int) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _apply_security_headers(response: web.StreamResponse, nonce: str | None) -> None:
    nonce_src = f" 'nonce-{nonce}'" if nonce else ""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        f"script-src 'self'{nonce_src}; "
        f"style-src 'self'{nonce_src}; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"


def _unauthorized() -> web.Response:
    return web.json_response({"error": "unauthorized"}, status=401)


def _bad_request(detail: str) -> web.Response:
    return web.json_response({"error": "bad_request", "detail": detail}, status=400)


def _not_found(detail: str) -> web.Response:
    return web.json_response({"error": "not_found", "detail": detail}, status=404)


def _extract_session_token(request: web.Request) -> str | None:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[len("Bearer ") :]
    return request.cookies.get(COOKIE_NAME)


# ----------------------------------------------------------------------
# Security middleware (SDR-010, SDR-011)
# ----------------------------------------------------------------------


def _make_security_middleware(token: str, allowed_hosts: frozenset[str]) -> Any:
    @web.middleware
    async def _security_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        nonce = secrets.token_urlsafe(16)
        request[_CSP_NONCE_KEY] = nonce

        host_header = request.headers.get("Host", "")
        if _split_host_header(host_header) not in allowed_hosts:
            response: web.StreamResponse = web.Response(
                status=403, text="Forbidden: Host header not allowed."
            )
            _apply_security_headers(response, nonce)
            return response

        # One-time ?token= -> HttpOnly cookie exchange, GET / only (DF-3).
        if (
            request.method == "GET"
            and request.path == "/"
            and "token" in request.rel_url.query
        ):
            supplied = request.rel_url.query.get("token", "")
            if hmac.compare_digest(supplied, token):
                redirect = web.Response(status=302, headers={"Location": "/"})
                redirect.set_cookie(
                    COOKIE_NAME,
                    token,
                    httponly=True,
                    secure=True,
                    samesite="Strict",
                    path="/",
                )
                _apply_security_headers(redirect, nonce)
                return redirect
            response = _unauthorized()
            _apply_security_headers(response, nonce)
            return response

        supplied_token = _extract_session_token(request)
        if supplied_token is None or not hmac.compare_digest(supplied_token, token):
            response = _unauthorized()
            _apply_security_headers(response, nonce)
            return response

        response = await handler(request)
        _apply_security_headers(response, nonce)
        return response

    return _security_middleware


# ----------------------------------------------------------------------
# Route handlers — strictly GET (aiohttp registers HEAD automatically)
# ----------------------------------------------------------------------


async def _handle_index(request: web.Request) -> web.Response:
    return web.Response(
        text=render_console_html(request[_CSP_NONCE_KEY]), content_type="text/html"
    )


async def _handle_health(request: web.Request) -> web.Response:
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    return web.json_response({"status": "ok", "schema_version": reader.schema_version})


async def _handle_list_engagements(request: web.Request) -> web.Response:
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    limit = _parse_int_query(request.rel_url.query.get("limit"), DEFAULT_LIMIT)
    rows = await asyncio.to_thread(reader.list_engagements, limit)
    return web.json_response({"engagements": rows})


async def _handle_engagement_detail(request: web.Request) -> web.Response:
    engagement_id = request.match_info["engagement_id"]
    if not _ENGAGEMENT_ID_RE.match(engagement_id):
        return _bad_request("invalid engagement_id")
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    try:
        detail = await asyncio.to_thread(reader.get_engagement_detail, engagement_id)
    except ConfigError as exc:
        return _not_found(str(exc))
    return web.json_response(detail)


async def _handle_engagement_graph(request: web.Request) -> web.Response:
    engagement_id = request.match_info["engagement_id"]
    if not _ENGAGEMENT_ID_RE.match(engagement_id):
        return _bad_request("invalid engagement_id")
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    graph = await asyncio.to_thread(reader.get_exploration_graph, engagement_id)
    return web.json_response(graph)


async def _handle_finding_lineage(request: web.Request) -> web.Response:
    engagement_id = request.match_info["engagement_id"]
    finding_id = request.match_info["finding_id"]
    if not _ENGAGEMENT_ID_RE.match(engagement_id):
        return _bad_request("invalid engagement_id")
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    lineage = await asyncio.to_thread(
        reader.get_finding_lineage, engagement_id, finding_id
    )
    if not lineage:
        return _not_found("finding not found")
    return web.json_response(lineage)


async def _handle_list_evidence(request: web.Request) -> web.Response:
    engagement_id = request.match_info["engagement_id"]
    if not _ENGAGEMENT_ID_RE.match(engagement_id):
        return _bad_request("invalid engagement_id")
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    intent_id = request.rel_url.query.get("intent_id") or None
    blocked_only = request.rel_url.query.get("blocked_only") in ("1", "true", "True")
    limit = _parse_int_query(request.rel_url.query.get("limit"), DEFAULT_LIMIT)
    rows = await asyncio.to_thread(
        reader.list_http_evidence,
        engagement_id,
        intent_id=intent_id,
        blocked_only=blocked_only,
        limit=limit,
    )
    return web.json_response({"http_evidence": rows})


async def _handle_evidence_detail(request: web.Request) -> web.Response:
    evidence_ref = request.match_info["evidence_ref"]
    if not _EVIDENCE_REF_RE.match(evidence_ref):
        return _bad_request("invalid evidence_ref")
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    record = await asyncio.to_thread(reader.get_http_evidence_detail, evidence_ref)
    if record is None:
        return _not_found("evidence not found")
    return web.json_response(record)


async def _handle_assets(request: web.Request) -> web.Response:
    reader: ReadOnlyGraphReader = request.app[_READER_KEY]
    host = request.rel_url.query.get("host") or None
    kind = request.rel_url.query.get("kind") or None
    limit = _parse_int_query(request.rel_url.query.get("limit"), DEFAULT_LIMIT)
    result = await asyncio.to_thread(
        reader.list_assets, host=host, kind=kind, limit=limit
    )
    return web.json_response(result)


# ----------------------------------------------------------------------
# App factory
# ----------------------------------------------------------------------


def create_console_app(
    *,
    db_path: Path | str,
    token: str,
    configured_host: str = "127.0.0.1",
) -> web.Application:
    """Build the read-only console ``aiohttp.web.Application`` (raises ``ConfigError``
    immediately if ``db_path`` is invalid/unsupported — fail fast before binding any
    socket)."""
    reader = ReadOnlyGraphReader(db_path)
    allowed_hosts = frozenset(
        _ALWAYS_ALLOWED_HOSTS | {_split_host_header(configured_host)}
    )

    app = web.Application(middlewares=[_make_security_middleware(token, allowed_hosts)])
    app[_READER_KEY] = reader

    app.router.add_get("/", _handle_index)
    app.router.add_get("/api/health", _handle_health)
    app.router.add_get("/api/engagements", _handle_list_engagements)
    app.router.add_get("/api/engagements/{engagement_id}", _handle_engagement_detail)
    app.router.add_get(
        "/api/engagements/{engagement_id}/graph", _handle_engagement_graph
    )
    app.router.add_get(
        "/api/engagements/{engagement_id}/findings/{finding_id}/lineage",
        _handle_finding_lineage,
    )
    app.router.add_get(
        "/api/engagements/{engagement_id}/evidence", _handle_list_evidence
    )
    app.router.add_get("/api/evidence/{evidence_ref}", _handle_evidence_detail)
    app.router.add_get("/api/assets", _handle_assets)
    return app


def run_console_server(
    *,
    db_path: Path | str,
    host: str = "127.0.0.1",
    port: int = 8787,
    open_browser: bool = False,
) -> None:
    """Build the console app and block running it (CLI entry point, DF-1/DF-3).

    SEC-001: ``open_browser`` defaults to ``False`` and is opt-in only. The one-time
    sign-in link is always printed to stdout, which is the safe default path. Passing
    ``open_browser=True`` (CLI: ``--open-browser``) calls ``webbrowser.open()``, which
    on most platforms spawns an OS browser-launcher subprocess with the *full URL —
    token included —* as a visible command-line argument. Any other local user on a
    shared/multi-user host can read that token for the brief window it is visible via
    `ps`/`/proc/<pid>/cmdline`, defeating the ephemeral-token design (SDR-010, DF-3).
    Auto-launch is therefore an explicit, documented opt-in trade-off rather than a
    silent default.
    """
    token = secrets.token_urlsafe(32)
    app = create_console_app(db_path=db_path, token=token, configured_host=host)

    display_host = format_host_for_url(host)
    one_time_url = f"http://{display_host}:{port}/?token={token}"
    # Print only to stdout — never written to the DB or any log file (DF-3 / SDR-010).
    print(f"offensive-ai console listening on http://{display_host}:{port}/")
    print(f"Open this one-time link to sign in: {one_time_url}")
    print(
        "The link exchanges the token for a session cookie and is then safe to close from history."
    )

    if open_browser:
        print(
            "Auto-opening browser (--open-browser): the one-time URL, including the "
            "token, is passed as a command-line argument to the browser launcher and "
            "may be briefly visible to other local users via `ps`/procfs."
        )
        try:
            webbrowser.open(one_time_url)
        except Exception:
            pass

    web.run_app(app, host=host, port=port, print=None)
