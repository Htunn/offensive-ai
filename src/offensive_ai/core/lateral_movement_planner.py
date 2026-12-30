"""
Bounded, scope-locked lateral movement planner & immutable ScopeGuard (SPEC-002).

Strictly reuses existing toolkit scanner/attacker tools through
``AgentSession.execute_tool()`` (dual auth gate preserved verbatim). Never
expands scope, never extracts or dumps credentials, and never introduces OS-level
remote execution primitives.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..exceptions import ConfigError
from .engagement_models import (
    CredentialKind,
    EngagementState,
    Finding,
    PivotEdge,
    PlanStep,
    new_engagement_id,
    normalize_egress_ports,
)

#: Fixed mapping from the SPEC-002 CredentialKind enum to existing toolkit
#: (pivot_tool, post_pivot_scan_tool) pairs. No raw credential values are passed.
_CREDENTIAL_TOOL_MAP: dict[str, tuple[str, str | None]] = {
    "k8s_service_account_token": ("attack_k8s", "scan_k8s"),
    "mtls_client_cert": ("check_mtls", "check_mtls"),
    "oidc_refresh_token": ("attack_auth", "scan_auth"),
    "api_key": ("attack_mcp", "scan_mcp"),
}

_SOURCE_TOOL_FALLBACK_MAP: dict[str, tuple[str, str | None]] = {
    "scan_k8s": ("attack_k8s", "scan_k8s"),
    "scan_mcp": ("attack_mcp", "scan_mcp"),
    "scan_a2a": ("attack_a2a", "scan_a2a"),
    "scan_auth": ("attack_auth", "scan_auth"),
    "check_mtls": ("check_mtls", "check_mtls"),
    "check_hybrid_identity": ("check_hybrid_identity", "check_hybrid_identity"),
}

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def validate_egress_endpoint(endpoint: str) -> tuple[str, int]:
    """Validate a strict ``host:port`` literal (no URL scheme, path, query, or creds)."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise ConfigError("--egress-validation-endpoint must be a non-empty host:port literal.")
    raw = endpoint.strip()
    if any(ch in raw for ch in ("/", "?", "#", "@", " ")):
        raise ConfigError(
            f"Invalid --egress-validation-endpoint {raw!r}: expected strict host:port literal "
            "(no scheme, credentials, path, or query)."
        )
    if raw.startswith("["):
        # Bracketed IPv6 literal: [::1]:443
        if "]:" not in raw:
            raise ConfigError(f"Invalid IPv6 --egress-validation-endpoint {raw!r}: expected [host]:port.")
        host_part, port_str = raw[1:].rsplit("]:", 1)
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise ConfigError(f"Invalid IPv6 address in --egress-validation-endpoint: {host_part!r}") from exc
    else:
        if raw.count(":") != 1:
            raise ConfigError(f"Invalid --egress-validation-endpoint {raw!r}: expected host:port.")
        host_part, port_str = raw.rsplit(":", 1)
        is_ip = False
        try:
            ipaddress.ip_address(host_part)
            is_ip = True
        except ValueError:
            pass
        if not is_ip and not _HOSTNAME_RE.match(host_part):
            raise ConfigError(f"Invalid hostname in --egress-validation-endpoint: {host_part!r}")

    if not port_str.isdigit():
        raise ConfigError(f"Invalid port in --egress-validation-endpoint: {port_str!r}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ConfigError(f"Port out of range (1-65535) in --egress-validation-endpoint: {port}")
    return host_part, port


def parse_egress_ports(ports_csv: str) -> list[int]:
    """Parse, validate, deduplicate, and cap a comma-separated egress port list."""
    if not isinstance(ports_csv, str) or not ports_csv.strip():
        raise ConfigError("--egress-ports must be a comma-separated list of integers (1-65535).")
    raw_ports: list[int] = []
    for token in ports_csv.split(","):
        tok = token.strip()
        if not tok:
            continue
        if not tok.isdigit():
            raise ConfigError(f"Invalid port value in --egress-ports: {tok!r}")
        port = int(tok)
        if not (1 <= port <= 65535):
            raise ConfigError(f"Port out of range (1-65535) in --egress-ports: {port}")
        raw_ports.append(port)
    result = normalize_egress_ports(raw_ports)
    if not result:
        raise ConfigError("--egress-ports produced no valid ports.")
    return result


class ScopeGuard:
    """Immutable exact-match allowlist enforcing declared engagement scope (SPEC-002)."""

    def __init__(
        self,
        declared_targets: frozenset[str],
        validation_endpoint: str | None = None,
    ) -> None:
        self._declared_targets = frozenset(declared_targets)
        self._validation_endpoint = validation_endpoint

    @classmethod
    def from_state(cls, state: EngagementState) -> "ScopeGuard":
        return cls(
            declared_targets=frozenset(state.scope.targets),
            validation_endpoint=state.egress_validation_endpoint,
        )

    @property
    def declared_targets(self) -> frozenset[str]:
        return self._declared_targets

    @property
    def validation_endpoint(self) -> str | None:
        return self._validation_endpoint

    def is_in_scope(self, target: str) -> bool:
        """Exact membership match only — no wildcard, regex, or CIDR expansion."""
        return target in self._declared_targets

    def is_declared_validation_endpoint(self, endpoint: str | None) -> bool:
        """True only if *endpoint* matches the immutable CLI-declared listener verbatim."""
        return bool(
            self._validation_endpoint
            and endpoint is not None
            and endpoint == self._validation_endpoint
        )


def _tool_pair_for_finding(finding: Finding) -> tuple[str, str | None] | None:
    if finding.credential_kind is not None and finding.credential_kind in _CREDENTIAL_TOOL_MAP:
        return _CREDENTIAL_TOOL_MAP[finding.credential_kind]
    return _SOURCE_TOOL_FALLBACK_MAP.get(finding.source_tool)


def _build_arguments(tool_name: str, dest_target: str) -> dict[str, Any]:
    if tool_name == "check_hybrid_identity":
        return {"fqdn": dest_target}
    if tool_name.startswith("attack_"):
        return {"target": dest_target, "mode": "safe"}
    return {"target": dest_target}


def _hop_depth_for_target(state: EngagementState, target: str) -> int:
    """Return the shortest completed hop index reaching *target* (0 for initial foothold)."""
    depths = [e.hop_index for e in state.pivot_graph if e.dest_target == target and e.status == "done"]
    return min(depths) if depths else 0


class LateralMovementPlanner:
    """Produces bounded ``PlanStep(phase='pivot')`` proposals inside ``ScopeGuard``."""

    def next_pivot(self, state: EngagementState, guard: ScopeGuard) -> tuple[PlanStep, PivotEdge] | None:
        if not state.lateral_movement_enabled or not state.authorized:
            return None

        # Track already-attempted (source, dest, via_finding_id, tool_name) tuples to avoid retries.
        attempted = {
            (e.source_target, e.dest_target, e.via_finding_id, e.tool_name)
            for e in state.pivot_graph
        }

        reusable_findings = [f for f in state.findings if f.reusable_credential]
        for finding in reusable_findings:
            pair = _tool_pair_for_finding(finding)
            if pair is None:
                continue
            pivot_tool, _post_scan_tool = pair
            source_hop = _hop_depth_for_target(state, finding.target)
            next_hop = source_hop + 1

            for dest_target in state.scope.targets:
                if dest_target == finding.target:
                    continue
                if not guard.is_in_scope(dest_target):
                    continue
                key = (finding.target, dest_target, finding.finding_id, pivot_tool)
                if key in attempted:
                    continue
                if next_hop > state.max_pivot_hops:
                    state.hop_budget_exhausted = True
                    continue

                edge_id = new_engagement_id()
                credential_kind: CredentialKind | None = finding.credential_kind
                edge = PivotEdge(
                    edge_id=edge_id,
                    source_target=finding.target,
                    dest_target=dest_target,
                    via_finding_id=finding.finding_id,
                    tool_name=pivot_tool,
                    status="pending",
                    hop_index=next_hop,
                    credential_kind=credential_kind,
                )
                step = PlanStep(
                    step_id=new_engagement_id(),
                    phase="pivot",
                    tool_name=pivot_tool,
                    arguments=_build_arguments(pivot_tool, dest_target),
                    rationale=(
                        f"Pivot attempt (hop {next_hop}) from {finding.target} to declared "
                        f"in-scope target {dest_target} via finding {finding.finding_id}."
                    ),
                )
                return step, edge

        return None

    def next_post_pivot_scan(
        self,
        state: EngagementState,
        guard: ScopeGuard,
    ) -> PlanStep | None:
        """Per SPEC-002 OQ-2: schedule one authenticated-mode scan pass after a successful pivot."""
        if not state.lateral_movement_enabled or not state.authorized:
            return None

        finding_map = {f.finding_id: f for f in state.findings}
        for edge in state.pivot_graph:
            if edge.status != "done" or not guard.is_in_scope(edge.dest_target):
                continue
            finding = finding_map.get(edge.via_finding_id)
            if finding is None:
                continue
            pair = _tool_pair_for_finding(finding)
            if pair is None or pair[1] is None:
                continue
            post_scan_tool = pair[1]
            marker_rationale = f"Post-pivot scan pass for edge {edge.edge_id} on {edge.dest_target}."
            already_scheduled = any(
                s.phase == "pivot"
                and s.tool_name == post_scan_tool
                and s.rationale == marker_rationale
                for s in state.plan
            )
            if already_scheduled:
                continue
            return PlanStep(
                step_id=new_engagement_id(),
                phase="pivot",
                tool_name=post_scan_tool,
                arguments=_build_arguments(post_scan_tool, edge.dest_target),
                rationale=marker_rationale,
            )

        return None
