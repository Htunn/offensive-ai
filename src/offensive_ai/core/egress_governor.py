"""
Centralized outbound HTTP egress governor & transport (SPEC-007 / ADR-012 / SDR-009).

Enforces, in one shared ``httpx.AsyncBaseTransport`` layer:
1. Exact ``ScopeGuard`` host verification before every outbound request and redirect hop.
2. DNS resolution & private/loopback/link-local/metadata IP validation (``DF-4``),
   pinning the validated IP address (preserving ``Host`` header and TLS ``sni_hostname``)
   to prevent DNS-rebinding TOCTOU drift.
3. Explicit safe redirect handling (``DF-5``): never auto-follows cross-host redirects;
   same-host redirects capped at ``MAX_REDIRECT_HOPS = 3`` and re-validated.
4. Shared async ``TokenBucketRateLimiter`` (``DF-2``: per-host ``10`` RPS, global
   ``30`` RPS, burst ``5``) across concurrent ``PlannerWorkerEngine`` workers.
5. Automatic redacted recording through ``HttpEvidenceRecorder`` when active.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import time
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from ..exceptions import ConfigError
from .dual_graph_store import _normalize_host
from .http_evidence_recorder import SENSITIVE_HEADERS, EvidenceContext, HttpEvidenceRecorder
from .lateral_movement_planner import ScopeGuard

#: Default rate-limiting bounds (DF-2 / ADR-014).
DEFAULT_PER_HOST_RPS = 10.0
DEFAULT_GLOBAL_RPS = 30.0
DEFAULT_BURST = 5.0

#: Maximum consecutive same-host redirects followed (DF-5 / SDR-009).
MAX_REDIRECT_HOPS = 3

#: Refuse to buffer responses whose Content-Length exceeds this when capturing evidence (SEC-003).
MAX_IN_MEMORY_CAPTURE_BYTES = 1024 * 1024  # 1 MB

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_ALLOWED_REDIRECT_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_LOCALHOST_NAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})

#: Injectable DNS resolver signature: (host, port) -> list of IP strings.
DnsResolver = Callable[[str, int], Awaitable[list[str]]]


class EgressPolicyError(ConfigError):
    """Raised fail-closed when an outbound HTTP request violates scope, DNS, or redirect policy."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


CURRENT_GOVERNOR: ContextVar[EgressGovernor | None] = ContextVar("CURRENT_GOVERNOR", default=None)
CURRENT_RECORDER: ContextVar[HttpEvidenceRecorder | None] = ContextVar("CURRENT_RECORDER", default=None)
CURRENT_EVIDENCE_CONTEXT: ContextVar[EvidenceContext | None] = ContextVar(
    "CURRENT_EVIDENCE_CONTEXT", default=None
)


@contextlib.contextmanager
def egress_context(
    *,
    governor: EgressGovernor | None = None,
    recorder: HttpEvidenceRecorder | None = None,
    evidence_ctx: EvidenceContext | None = None,
) -> Iterator[None]:
    """Bind an ``EgressGovernor`` / ``HttpEvidenceRecorder`` / ``EvidenceContext`` to the current task."""
    t_gov = CURRENT_GOVERNOR.set(governor) if governor is not None else None
    t_rec = CURRENT_RECORDER.set(recorder) if recorder is not None else None
    t_ctx = CURRENT_EVIDENCE_CONTEXT.set(evidence_ctx) if evidence_ctx is not None else None
    try:
        yield
    finally:
        if t_ctx is not None:
            CURRENT_EVIDENCE_CONTEXT.reset(t_ctx)
        if t_rec is not None:
            CURRENT_RECORDER.reset(t_rec)
        if t_gov is not None:
            CURRENT_GOVERNOR.reset(t_gov)


class _Bucket:
    def __init__(self, rate: float, capacity: float, now: float) -> None:
        self.rate = rate
        self.capacity = capacity
        self.tokens = capacity
        self.updated = now

    def reserve(self, now: float) -> float:
        elapsed = max(0.0, now - self.updated)
        self.updated = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return 0.0
        needed = 1.0 - self.tokens
        self.tokens = 0.0
        return needed / self.rate


class TokenBucketRateLimiter:
    """Async per-host and global token-bucket rate limiter (ADR-014 / DF-2)."""

    def __init__(
        self,
        *,
        per_host_rps: float = DEFAULT_PER_HOST_RPS,
        global_rps: float = DEFAULT_GLOBAL_RPS,
        burst: float = DEFAULT_BURST,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.per_host_rps = max(0.1, float(per_host_rps))
        self.global_rps = max(self.per_host_rps, float(global_rps))
        self.burst = max(1.0, float(burst))
        self._clock = clock
        self._sleeper = sleeper
        self._lock = asyncio.Lock()
        self._global_bucket = _Bucket(self.global_rps, self.burst, self._clock())
        self._host_buckets: dict[str, _Bucket] = {}

    async def acquire(self, host: str) -> None:
        norm_host = host.lower().strip()
        async with self._lock:
            now = self._clock()
            host_bucket = self._host_buckets.get(norm_host)
            if host_bucket is None:
                host_bucket = _Bucket(self.per_host_rps, self.burst, now)
                self._host_buckets[norm_host] = host_bucket
            wait_global = self._global_bucket.reserve(now)
            wait_host = host_bucket.reserve(now)
            wait = max(wait_global, wait_host)
        if wait > 0.0:
            await self._sleeper(wait)


def _is_disallowed_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


async def _default_dns_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def _explicitly_declared_hosts(guard: ScopeGuard) -> set[str]:
    return {h for t in guard.declared_targets if (h := _normalize_host(t))}


def _host_in_scope(norm_host: str, guard: ScopeGuard) -> bool:
    """Exact lowercase hostname match against *guard.declared_targets* (zero wildcard expansion)."""
    return norm_host in _explicitly_declared_hosts(guard)


async def validate_and_resolve_host(
    host: str,
    port: int,
    guard: ScopeGuard,
    *,
    resolver: DnsResolver | None = None,
) -> str:
    """
    Validate *host* against *guard* and DF-4 private/loopback/metadata IP rules.

    Returns a pinned validated IP string so socket connect cannot drift via DNS rebinding.
    """
    norm_host = host.strip().lower()
    if not norm_host:
        raise EgressPolicyError("out_of_scope", "Empty outbound host rejected.")
    declared = _explicitly_declared_hosts(guard)
    if norm_host not in declared:
        raise EgressPolicyError(
            "out_of_scope",
            f"Outbound host {norm_host!r} is outside declared engagement scope.",
        )

    allow_loopback_declared = norm_host in _LOCALHOST_NAMES and norm_host in declared

    if _is_ip_literal(norm_host):
        if _is_disallowed_ip(norm_host) and norm_host not in declared:
            raise EgressPolicyError(
                "disallowed_ip",
                f"IP address {norm_host!r} is disallowed unless explicitly declared in --target.",
            )
        return norm_host

    resolve_fn = resolver or _default_dns_resolver
    try:
        ips = await resolve_fn(norm_host, port)
    except Exception as exc:
        raise EgressPolicyError(
            "dns_resolution_failed",
            f"Failed to resolve outbound host {norm_host!r}: {exc}",
        ) from exc

    if not ips:
        raise EgressPolicyError(
            "dns_resolution_failed",
            f"DNS returned no addresses for outbound host {norm_host!r}.",
        )

    for ip_str in ips:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise EgressPolicyError(
                "disallowed_ip",
                f"Invalid IP {ip_str!r} returned for host {norm_host!r}.",
            ) from exc
        if allow_loopback_declared and addr.is_loopback:
            continue
        if _is_disallowed_ip(ip_str):
            raise EgressPolicyError(
                "disallowed_ip",
                f"Host {norm_host!r} resolved to disallowed IP {ip_str!r} (DNS rebinding / SSRF guard).",
            )

    return ips[0]


def _pin_request_to_ip(request: httpx.Request, pinned_ip: str, original_host: str) -> httpx.Request:
    """Rewrite *request* URL to connect to *pinned_ip* while preserving ``Host`` & TLS SNI."""
    if _is_ip_literal(original_host):
        return request
    formatted_ip = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    port = request.url.port
    pinned_url = request.url.copy_with(raw_path=request.url.raw_path, host=formatted_ip)
    headers = request.headers.copy()
    headers["host"] = (
        f"{original_host}:{port}"
        if (port is not None and port not in (80, 443))
        else original_host
    )
    extensions = dict(request.extensions)
    if request.url.scheme == "https":
        extensions["sni_hostname"] = original_host
    return httpx.Request(
        method=request.method,
        url=pinned_url,
        headers=headers,
        stream=request.stream,
        extensions=extensions,
    )


class EgressGovernor:
    """Single outbound enforcement point for scope, DNS pinning, rate limiting, and redirect caps."""

    def __init__(
        self,
        guard: ScopeGuard,
        *,
        rate_limiter: TokenBucketRateLimiter | None = None,
        resolver: DnsResolver | None = None,
        pin_dns: bool = True,
        max_redirect_hops: int = MAX_REDIRECT_HOPS,
    ) -> None:
        self.guard = guard
        self.rate_limiter = rate_limiter or TokenBucketRateLimiter()
        self.resolver = resolver
        self.pin_dns = pin_dns
        self.max_redirect_hops = max(0, int(max_redirect_hops))

    async def prepare(self, request: httpx.Request) -> tuple[str, str | None]:
        """Validate scope, DNS policy, and acquire rate-limit token. Returns ``(host, pinned_ip)``."""
        host = (request.url.host or "").lower()
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        pinned_ip: str | None = None
        if self.pin_dns:
            pinned_ip = await validate_and_resolve_host(host, port, self.guard, resolver=self.resolver)
        elif not _host_in_scope(host, self.guard):
            raise EgressPolicyError(
                "out_of_scope",
                f"Outbound host {host!r} is outside declared engagement scope.",
            )
        await self.rate_limiter.acquire(host)
        return host, pinned_ip


class GovernedHttpTransport(httpx.AsyncBaseTransport):
    """``httpx`` transport enforcing ``EgressGovernor`` + ``HttpEvidenceRecorder``."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        *,
        governor: EgressGovernor | None = None,
        recorder: HttpEvidenceRecorder | None = None,
        evidence_ctx: EvidenceContext | None = None,
        allow_same_host_redirects: bool = True,
    ) -> None:
        self._inner = inner
        self._governor = governor
        self._recorder = recorder
        self._evidence_ctx = evidence_ctx
        self._allow_same_host_redirects = allow_same_host_redirects

    async def _read_request_body(self, request: httpx.Request) -> bytes | None:
        try:
            body = await request.aread()
            return body if body else None
        except Exception:
            return None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        current = request
        max_hops = self._governor.max_redirect_hops if self._governor is not None else MAX_REDIRECT_HOPS
        hops = 0

        while True:
            orig_url = str(current.url)
            orig_host = (current.url.host or "").lower()
            req_body = await self._read_request_body(current)
            start = time.monotonic()

            pinned_ip: str | None = None
            if self._governor is not None:
                try:
                    _, pinned_ip = await self._governor.prepare(current)
                except EgressPolicyError as exc:
                    if self._recorder is not None:
                        await self._recorder.record(
                            method=current.method,
                            url=orig_url,
                            request_headers=list(current.headers.items()),
                            request_body=req_body,
                            status_code=None,
                            duration_ms=(time.monotonic() - start) * 1000.0,
                            redirect_blocked=(exc.reason == "cross_host_redirect"),
                            blocked_reason=exc.reason,
                            ctx=self._evidence_ctx or CURRENT_EVIDENCE_CONTEXT.get(),
                        )
                    raise

            wire_request = (
                _pin_request_to_ip(current, pinned_ip, orig_host)
                if (self._governor is not None and self._governor.pin_dns and pinned_ip is not None)
                else current
            )
            response = await self._inner.handle_async_request(wire_request)
            duration_ms = (time.monotonic() - start) * 1000.0

            resp_body: bytes | None = None
            skip_reason_body: str | None = None
            if self._recorder is not None:
                cl_header = response.headers.get("content-length")
                content_length = int(cl_header) if (cl_header and cl_header.isdigit()) else None
                if content_length is not None and content_length > MAX_IN_MEMORY_CAPTURE_BYTES:
                    skip_reason_body = (
                        f"[SKIPPED: response Content-Length {content_length} exceeds "
                        f"{MAX_IN_MEMORY_CAPTURE_BYTES} byte capture cap]"
                    )
                else:
                    try:
                        resp_body = await response.aread()
                    except Exception:
                        resp_body = None

            # Inspect redirects explicitly (DF-5 / SDR-009 / SEC-001).
            redirect_blocked = False
            blocked_reason: str | None = None
            location = response.headers.get("location")
            is_redirect = response.status_code in _REDIRECT_STATUS_CODES and bool(location)
            next_url: str | None = None
            orig_scheme = current.url.scheme.lower()
            orig_port = current.url.port or (443 if orig_scheme == "https" else 80)
            strip_sensitive = False
            if is_redirect and location:
                resolved_url = urljoin(orig_url, location)
                parsed_next = urlparse(resolved_url)
                next_scheme = (parsed_next.scheme or "").lower()
                next_host = (parsed_next.hostname or "").lower()
                next_port = parsed_next.port or (443 if next_scheme == "https" else 80)
                if next_scheme not in _ALLOWED_REDIRECT_SCHEMES:
                    redirect_blocked = True
                    blocked_reason = "disallowed_redirect_scheme"
                elif next_host != orig_host:
                    redirect_blocked = True
                    blocked_reason = "cross_host_redirect"
                elif orig_scheme == "https" and next_scheme == "http":
                    redirect_blocked = True
                    blocked_reason = "scheme_downgrade_redirect"
                elif self._allow_same_host_redirects and hops < max_hops:
                    next_url = resolved_url
                    strip_sensitive = (next_scheme != orig_scheme or next_port != orig_port)
                elif self._allow_same_host_redirects and hops >= max_hops:
                    redirect_blocked = True
                    blocked_reason = "max_redirects_exceeded"

            if self._recorder is not None:
                await self._recorder.record(
                    method=current.method,
                    url=orig_url,
                    request_headers=list(current.headers.items()),
                    request_body=req_body,
                    status_code=response.status_code,
                    response_headers=list(response.headers.items()),
                    response_body=skip_reason_body if skip_reason_body is not None else resp_body,
                    duration_ms=duration_ms,
                    redirect_blocked=redirect_blocked,
                    blocked_reason=blocked_reason,
                    ctx=self._evidence_ctx or CURRENT_EVIDENCE_CONTEXT.get(),
                )

            if next_url is None:
                return response

            await response.aclose()
            hops += 1
            next_method = "GET" if response.status_code == 303 or (
                response.status_code in (301, 302) and current.method != "HEAD"
            ) else current.method
            next_headers = current.headers.copy()
            if strip_sensitive:
                for hdr in list(next_headers.keys()):
                    if hdr.lower() in SENSITIVE_HEADERS:
                        del next_headers[hdr]
            current = httpx.Request(
                method=next_method,
                url=next_url,
                headers=next_headers,
                content=None if next_method == "GET" else req_body,
            )

    async def aclose(self) -> None:
        await self._inner.aclose()


def create_governed_async_client(
    *,
    timeout: float | httpx.Timeout | None = 15.0,
    headers: dict[str, str] | None = None,
    verify: bool | Any = True,
    transport: httpx.AsyncBaseTransport | None = None,
    governor: EgressGovernor | None = None,
    recorder: HttpEvidenceRecorder | None = None,
    evidence_ctx: EvidenceContext | None = None,
    allow_same_host_redirects: bool = True,
) -> httpx.AsyncClient:
    """
    Create an ``httpx.AsyncClient`` wired to the active ``EgressGovernor`` & ``HttpEvidenceRecorder``.

    Always enforces ``trust_env=False`` and ``follow_redirects=False`` (so cross-host redirects
    can never bypass ``ScopeGuard`` even when invoked standalone outside an engagement).
    """
    active_gov = governor if governor is not None else CURRENT_GOVERNOR.get()
    active_rec = recorder if recorder is not None else CURRENT_RECORDER.get()
    active_ctx = evidence_ctx if evidence_ctx is not None else CURRENT_EVIDENCE_CONTEXT.get()

    if active_gov is not None or active_rec is not None:
        inner = transport or httpx.AsyncHTTPTransport(verify=verify)
        wrapped: httpx.AsyncBaseTransport = GovernedHttpTransport(
            inner,
            governor=active_gov,
            recorder=active_rec,
            evidence_ctx=active_ctx,
            allow_same_host_redirects=allow_same_host_redirects,
        )
        return httpx.AsyncClient(
            timeout=timeout,
            headers=headers,
            trust_env=False,
            follow_redirects=False,
            transport=wrapped,
        )

    kwargs: dict[str, Any] = {
        "timeout": timeout,
        "headers": headers,
        "trust_env": False,
        "follow_redirects": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    else:
        kwargs["verify"] = verify
    return httpx.AsyncClient(**kwargs)
