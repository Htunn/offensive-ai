"""
Centralized HTTP evidence recorder with secret redaction & body caps (SPEC-007).

Captures redacted HTTP exchanges into ``DualGraphStore``'s ``http_evidence`` table
(SQLite ``user_version = 2``) and tracks ``evidence_ref`` anchors for linkage back
to ``intents``, ``findings``, ``exploration_nodes``, and ``exploration_edges``.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from ..utils.secret_redaction import redact_secrets
from .dual_graph_store import DualGraphStore

#: Maximum captured bytes per request body and per response body (DF-3: 64 KB).
MAX_BODY_CAPTURE_BYTES = 64 * 1024

#: Sensitive HTTP headers whose values are always redacted before storage (SDR-008).
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

#: Sensitive URL query parameter keys whose values are always redacted (SDR-008).
SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "signature",
        "sig",
        "client_secret",
    }
)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_evidence_ref() -> str:
    return uuid.uuid4().hex


def redact_url(url: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact sensitive query parameter values and secret patterns inside *url*."""
    parsed = urlparse(url)
    if parsed.query:
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in SENSITIVE_QUERY_KEYS:
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, redact_secrets(v, extra_secrets=extra_secrets)))
        query = urlencode(redacted_pairs, doseq=True)
    else:
        query = ""
    # Strip any embedded userinfo credentials from netloc.
    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"
    rebuilt = urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, parsed.fragment))
    return redact_secrets(rebuilt, extra_secrets=extra_secrets)


def redact_headers(
    headers: dict[str, str] | list[tuple[str, str]],
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, str]:
    """Return a dict of headers with sensitive values replaced and secrets scrubbed."""
    items = headers.items() if isinstance(headers, dict) else headers
    out: dict[str, str] = {}
    for k, v in items:
        key_str = str(k)
        if key_str.lower() in SENSITIVE_HEADERS:
            out[key_str] = "[REDACTED]"
        else:
            out[key_str] = redact_secrets(str(v), extra_secrets=extra_secrets)
    return out


def capture_body(
    raw: bytes | str | None,
    *,
    extra_secrets: tuple[str, ...] = (),
    max_bytes: int = MAX_BODY_CAPTURE_BYTES,
) -> tuple[str | None, bool]:
    """Decode, redact, and truncate a body payload to *max_bytes* (DF-3 / SDR-008)."""
    if raw is None:
        return None, False
    if isinstance(raw, bytes):
        truncated = len(raw) > max_bytes
        clipped = raw[:max_bytes] if truncated else raw
        text = clipped.decode("utf-8", errors="replace")
    else:
        encoded = raw.encode("utf-8", errors="replace")
        truncated = len(encoded) > max_bytes
        clipped = encoded[:max_bytes] if truncated else encoded
        text = clipped.decode("utf-8", errors="replace")
    if not text and not truncated:
        return None, False
    return redact_secrets(text, extra_secrets=extra_secrets), truncated


@dataclass
class EvidenceContext:
    """Per-intent mutable anchor tracking the latest recorded ``evidence_ref``."""

    engagement_id: str
    intent_id: str | None = None
    source_tool: str = "unknown"
    evidence_refs: list[str] = field(default_factory=list)

    @property
    def last_evidence_ref(self) -> str | None:
        return self.evidence_refs[-1] if self.evidence_refs else None


@dataclass
class HttpEvidenceRecord:
    """Serialized shape for one row in ``http_evidence``."""

    evidence_ref: str
    engagement_id: str
    intent_id: str | None
    source_tool: str
    method: str
    url: str
    host: str
    request_headers: dict[str, str]
    request_body: str | None = None
    request_body_truncated: bool = False
    status_code: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str | None = None
    response_body_truncated: bool = False
    duration_ms: float | None = None
    redirect_blocked: bool = False
    blocked_reason: str | None = None
    origin: str = "live"
    created_at: str = field(default_factory=_utcnow_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_ref": self.evidence_ref,
            "engagement_id": self.engagement_id,
            "intent_id": self.intent_id,
            "source_tool": self.source_tool,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "request_body_truncated": self.request_body_truncated,
            "status_code": self.status_code,
            "response_headers": self.response_headers,
            "response_body": self.response_body,
            "response_body_truncated": self.response_body_truncated,
            "duration_ms": self.duration_ms,
            "redirect_blocked": self.redirect_blocked,
            "blocked_reason": self.blocked_reason,
            "origin": self.origin,
            "created_at": self.created_at,
        }


class HttpEvidenceRecorder:
    """Redacts and persists HTTP exchanges to ``DualGraphStore``."""

    def __init__(
        self,
        store: DualGraphStore,
        *,
        engagement_id: str,
        extra_secrets: tuple[str, ...] = (),
        max_body_bytes: int = MAX_BODY_CAPTURE_BYTES,
    ) -> None:
        self._store = store
        self._engagement_id = engagement_id
        self._extra_secrets = extra_secrets
        self._max_body_bytes = max_body_bytes

    def build_record(
        self,
        *,
        method: str,
        url: str,
        request_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        request_body: bytes | str | None = None,
        status_code: int | None = None,
        response_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        response_body: bytes | str | None = None,
        duration_ms: float | None = None,
        redirect_blocked: bool = False,
        blocked_reason: str | None = None,
        intent_id: str | None = None,
        source_tool: str = "unknown",
        origin: str = "live",
        evidence_ref: str | None = None,
    ) -> HttpEvidenceRecord:
        safe_url = redact_url(url, extra_secrets=self._extra_secrets)
        host = (urlparse(url).hostname or "").lower()
        req_body_text, req_trunc = capture_body(
            request_body,
            extra_secrets=self._extra_secrets,
            max_bytes=self._max_body_bytes,
        )
        resp_body_text, resp_trunc = capture_body(
            response_body,
            extra_secrets=self._extra_secrets,
            max_bytes=self._max_body_bytes,
        )
        return HttpEvidenceRecord(
            evidence_ref=evidence_ref or new_evidence_ref(),
            engagement_id=self._engagement_id,
            intent_id=intent_id,
            source_tool=source_tool,
            method=method.upper(),
            url=safe_url,
            host=host,
            request_headers=redact_headers(request_headers or {}, extra_secrets=self._extra_secrets),
            request_body=req_body_text,
            request_body_truncated=req_trunc,
            status_code=status_code,
            response_headers=redact_headers(response_headers or {}, extra_secrets=self._extra_secrets),
            response_body=resp_body_text,
            response_body_truncated=resp_trunc,
            duration_ms=round(duration_ms, 3) if duration_ms is not None else None,
            redirect_blocked=redirect_blocked,
            blocked_reason=blocked_reason,
            origin=origin,
        )

    def record_sync(
        self,
        record: HttpEvidenceRecord,
        *,
        ctx: EvidenceContext | None = None,
    ) -> str:
        ref = self._store.record_http_evidence(record.to_dict())
        if ctx is not None:
            ctx.evidence_refs.append(ref)
        return ref

    async def record(
        self,
        *,
        method: str,
        url: str,
        request_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        request_body: bytes | str | None = None,
        status_code: int | None = None,
        response_headers: dict[str, str] | list[tuple[str, str]] | None = None,
        response_body: bytes | str | None = None,
        duration_ms: float | None = None,
        redirect_blocked: bool = False,
        blocked_reason: str | None = None,
        ctx: EvidenceContext | None = None,
        origin: str = "live",
    ) -> str:
        rec = self.build_record(
            method=method,
            url=url,
            request_headers=request_headers,
            request_body=request_body,
            status_code=status_code,
            response_headers=response_headers,
            response_body=response_body,
            duration_ms=duration_ms,
            redirect_blocked=redirect_blocked,
            blocked_reason=blocked_reason,
            intent_id=ctx.intent_id if ctx is not None else None,
            source_tool=ctx.source_tool if ctx is not None else "unknown",
            origin=origin,
        )
        return await asyncio.to_thread(self.record_sync, rec, ctx=ctx)
