"""
Bounded, self-identifying outbound reachability probe (SPEC-002).

Strictly enforces the non-goals of SPEC-002:
- Connect-and-close TCP/TLS reachability check ONLY (no shell, no subprocess,
  no interactive session, no command execution, no retry/beacon loop).
- Targets ONLY the single operator-declared ``--egress-validation-endpoint``
  verified via ``ScopeGuard.is_declared_validation_endpoint()``.
- Always transmits the hardcoded, unconfigurable ``PROBE_MARKER`` — never
  files, credentials, or ``Finding.raw`` values.
- Executes from the **operator host** (DF-6) and labels results clearly as
  operator-host outbound reachability evidence, never as target-side RCE.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import time
from collections.abc import Callable
from typing import Any

from .. import __version__
from ..exceptions import ConfigError
from ..log_config import audit_log, get_correlation_id, new_correlation_id
from .engagement_models import (
    EgressProbeResult,
    EgressProtocol,
    new_engagement_id,
    normalize_egress_ports,
)
from .lateral_movement_planner import ScopeGuard, validate_egress_endpoint

#: Hardcoded, unconfigurable identifying marker required by SPEC-002 Non-Goals / SDR-002.
#: There is intentionally no CLI flag, env var, or parameter that can alter or omit this.
PROBE_MARKER: str = f"offensive-ai-egress-probe/{__version__}"

_TLS_PORTS = frozenset({443, 8443, 9443})
_DEFAULT_CONCURRENCY = 4
_MIN_CONCURRENCY = 1
_MAX_CONCURRENCY = 8
_DEFAULT_TIMEOUT_SECONDS = 3.0
_MIN_TIMEOUT_SECONDS = 0.5
_MAX_TIMEOUT_SECONDS = 15.0
_WAIT_CLOSED_TIMEOUT_SECONDS = 1.0


async def _default_tcp_tls_probe(
    host: str,
    port: int,
    protocol: EgressProtocol,
    timeout: float,
) -> tuple[bool, float | None]:
    """Perform one bounded connect-and-close probe carrying ``PROBE_MARKER``."""
    start = time.monotonic()
    ssl_ctx: ssl.SSLContext | None = None
    if protocol == "tls":
        ssl_ctx = ssl.create_default_context()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host=host, port=port, ssl=ssl_ctx, server_hostname=host if ssl_ctx else None),
            timeout=timeout,
        )
        # Transmit only the hardcoded, non-sensitive canary marker and immediately close.
        writer.write(f"{PROBE_MARKER}\r\n".encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=_WAIT_CLOSED_TIMEOUT_SECONDS)
        _ = reader  # never reads a response body
        rtt_ms = round((time.monotonic() - start) * 1000.0, 2)
        return True, rtt_ms
    except Exception:
        return False, None


ProbeFn = Callable[[str, int, EgressProtocol, float], Any]


class EgressValidator:
    """Runs bounded outbound reachability checks to one immutable declared endpoint."""

    def __init__(
        self,
        *,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        concurrent_limit: int = _DEFAULT_CONCURRENCY,
        probe_fn: ProbeFn | None = None,
    ) -> None:
        self.timeout_seconds = max(_MIN_TIMEOUT_SECONDS, min(float(timeout_seconds), _MAX_TIMEOUT_SECONDS))
        self.concurrent_limit = max(_MIN_CONCURRENCY, min(int(concurrent_limit), _MAX_CONCURRENCY))
        self._probe_fn = probe_fn or _default_tcp_tls_probe

    @property
    def marker(self) -> str:
        """Read-only accessor for the unconfigurable identifying marker."""
        return PROBE_MARKER

    async def probe(
        self,
        *,
        pivot_target: str,
        endpoint: str,
        ports: list[int],
        guard: ScopeGuard,
    ) -> list[EgressProbeResult]:
        if not guard.is_declared_validation_endpoint(endpoint):
            raise ConfigError(
                f"Refusing egress probe: endpoint {endpoint!r} does not match the "
                "immutable operator-declared --egress-validation-endpoint."
            )

        host, _declared_port = validate_egress_endpoint(endpoint)
        capped_ports = normalize_egress_ports(ports)
        if not get_correlation_id():
            new_correlation_id()

        sem = asyncio.Semaphore(self.concurrent_limit)
        results: list[EgressProbeResult] = []

        async def _run_one(port: int) -> EgressProbeResult:
            protocol: EgressProtocol = "tls" if port in _TLS_PORTS else "tcp"
            async with sem:
                reachable, rtt_ms = await self._probe_fn(host, port, protocol, self.timeout_seconds)
            audit_log(
                "egress_probe_completed",
                pivot_target,
                mode="egress_probe",
                module="egress_validator",
                extra={
                    "egress_validation_endpoint": endpoint,
                    "port": port,
                    "protocol": protocol,
                    "reachable": reachable,
                    "marker": PROBE_MARKER,
                },
            )
            return EgressProbeResult(
                probe_id=new_engagement_id(),
                pivot_target=pivot_target,
                validation_endpoint=endpoint,
                port=port,
                protocol=protocol,
                reachable=bool(reachable),
                rtt_ms=rtt_ms,
            )

        if capped_ports:
            results = list(await asyncio.gather(*(_run_one(p) for p in capped_ports)))
        return results
