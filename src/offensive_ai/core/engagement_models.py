"""
Data model for the agentic pentest orchestrator (SPEC-001).

Plain ``dataclasses`` (consistent with ``ToolSpec``/``ToolCall``/``AgentTurn`` in
``agent_llm.py``) serialized to JSON by ``EngagementStore``. ``schema_version`` lets
future changes detect and reject incompatible engagement files instead of raising an
unhandled ``KeyError``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from ..exceptions import ConfigError
from .intent_models import Intent

SCHEMA_VERSION = 1

PlanPhase = Literal["recon", "scan", "attack", "pivot", "correlate", "report"]
PlanStepStatus = Literal["pending", "running", "done", "skipped", "failed"]
EngagementStatus = Literal["planning", "running", "budget_exhausted", "completed", "aborted"]
CredentialKind = Literal[
    "k8s_service_account_token",
    "mtls_client_cert",
    "oidc_refresh_token",
    "api_key",
]
EgressProtocol = Literal["tcp", "tls"]

VALID_PLAN_STEP_STATUSES: frozenset[str] = frozenset({"pending", "running", "done", "skipped", "failed"})
VALID_CREDENTIAL_KINDS: frozenset[str] = frozenset(
    {
        "k8s_service_account_token",
        "mtls_client_cert",
        "oidc_refresh_token",
        "api_key",
    }
)
VALID_EGRESS_PROTOCOLS: frozenset[str] = frozenset({"tcp", "tls"})

#: Hard ceilings enforced regardless of what the operator passes on the CLI
#: (Security Requirements > Input Validation Requirements).
_MAX_STEPS_CEILING = 500
_MAX_DURATION_CEILING_SECONDS = 24 * 3600.0
_MAX_ATTACK_CALLS_CEILING = 100
_MAX_PIVOT_HOPS_CEILING = 10
_MAX_EGRESS_PORTS_CEILING = 25
_MAX_WORKERS_CEILING = 8
DEFAULT_EGRESS_PORTS: tuple[int, ...] = (80, 443, 53, 22)


def normalize_egress_ports(ports: Iterable[int]) -> list[int]:
    """Filter valid TCP/UDP port numbers (1-65535), deduplicate, and enforce the hard ceiling."""
    deduped: list[int] = []
    for port in ports:
        p = int(port)
        if 1 <= p <= 65535 and p not in deduped:
            deduped.append(p)
    return deduped[:_MAX_EGRESS_PORTS_CEILING]


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_engagement_id() -> str:
    """A 32-char hex ID, matching the ``^[a-f0-9]{32}$`` pattern validated on ``--resume``."""
    return uuid.uuid4().hex


@dataclass
class EngagementBudget:
    """Bounds on an engagement run. Ceilings are enforced even if the caller asks for more."""

    max_steps: int = 40
    max_duration_seconds: float = 1800.0
    max_attack_calls: int = 10

    def __post_init__(self) -> None:
        self.max_steps = min(self.max_steps, _MAX_STEPS_CEILING)
        self.max_duration_seconds = min(self.max_duration_seconds, _MAX_DURATION_CEILING_SECONDS)
        self.max_attack_calls = min(self.max_attack_calls, _MAX_ATTACK_CALLS_CEILING)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_steps": self.max_steps,
            "max_duration_seconds": self.max_duration_seconds,
            "max_attack_calls": self.max_attack_calls,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EngagementBudget":
        return cls(
            max_steps=data.get("max_steps", 40),
            max_duration_seconds=data.get("max_duration_seconds", 1800.0),
            max_attack_calls=data.get("max_attack_calls", 10),
        )


@dataclass
class EngagementScope:
    """Targets and optional tool allow-list the operator declared in scope."""

    targets: list[str]
    allowed_tool_names: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"targets": list(self.targets), "allowed_tool_names": self.allowed_tool_names}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EngagementScope":
        return cls(targets=list(data.get("targets", [])), allowed_tool_names=data.get("allowed_tool_names"))


@dataclass
class PlanStep:
    """One planned (and eventually executed) tool call within an engagement."""

    step_id: str
    phase: PlanPhase
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    status: PlanStepStatus = "pending"
    result: dict[str, Any] | None = None
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "phase": self.phase,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "status": self.status,
            "result": self.result,
            "rationale": self.rationale,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PlanStep":
        return cls(
            step_id=data["step_id"],
            phase=data["phase"],
            tool_name=data["tool_name"],
            arguments=data.get("arguments", {}),
            status=data.get("status", "pending"),
            result=data.get("result"),
            rationale=data.get("rationale", ""),
        )


@dataclass
class Finding:
    """A normalized, cross-tool finding extracted from a scanner/attacker tool result."""

    finding_id: str
    source_tool: str
    target: str
    severity: str
    title: str
    raw: dict[str, Any] = field(default_factory=dict)
    reusable_credential: bool = False
    credential_kind: CredentialKind | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "finding_id": self.finding_id,
            "source_tool": self.source_tool,
            "target": self.target,
            "severity": self.severity,
            "title": self.title,
            "raw": self.raw,
        }
        if self.reusable_credential:
            data["reusable_credential"] = self.reusable_credential
        if self.credential_kind is not None:
            data["credential_kind"] = self.credential_kind
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        credential_kind = data.get("credential_kind")
        if credential_kind is not None and credential_kind not in VALID_CREDENTIAL_KINDS:
            raise ConfigError(
                f"Invalid credential_kind {credential_kind!r} in engagement finding "
                f"(expected one of {sorted(VALID_CREDENTIAL_KINDS)})."
            )
        return cls(
            finding_id=data["finding_id"],
            source_tool=data["source_tool"],
            target=data["target"],
            severity=data["severity"],
            title=data["title"],
            raw=data.get("raw", {}),
            reusable_credential=bool(data.get("reusable_credential", False)),
            credential_kind=credential_kind,
        )


@dataclass
class PivotEdge:
    """Directed graph edge representing a bounded credential-reuse pivot attempt (SPEC-002)."""

    edge_id: str
    source_target: str
    dest_target: str
    via_finding_id: str
    tool_name: str
    status: PlanStepStatus = "pending"
    hop_index: int = 1
    credential_kind: CredentialKind | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "edge_id": self.edge_id,
            "source_target": self.source_target,
            "dest_target": self.dest_target,
            "via_finding_id": self.via_finding_id,
            "tool_name": self.tool_name,
            "status": self.status,
            "hop_index": self.hop_index,
        }
        if self.credential_kind is not None:
            data["credential_kind"] = self.credential_kind
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PivotEdge":
        status = data.get("status", "pending")
        if status not in VALID_PLAN_STEP_STATUSES:
            raise ConfigError(
                f"Invalid PivotEdge status {status!r} (expected one of {sorted(VALID_PLAN_STEP_STATUSES)})."
            )
        credential_kind = data.get("credential_kind")
        if credential_kind is not None and credential_kind not in VALID_CREDENTIAL_KINDS:
            raise ConfigError(
                f"Invalid PivotEdge credential_kind {credential_kind!r} "
                f"(expected one of {sorted(VALID_CREDENTIAL_KINDS)})."
            )
        return cls(
            edge_id=data["edge_id"],
            source_target=data["source_target"],
            dest_target=data["dest_target"],
            via_finding_id=data["via_finding_id"],
            tool_name=data["tool_name"],
            status=status,
            hop_index=int(data.get("hop_index", 1)),
            credential_kind=credential_kind,
        )


@dataclass
class EgressProbeResult:
    """Metadata-only result of a bounded outbound reachability probe (SPEC-002).

    Contains no payload/body field by design — only the hardcoded canary marker
    is ever exchanged.
    """

    probe_id: str
    pivot_target: str
    validation_endpoint: str
    port: int
    protocol: EgressProtocol
    reachable: bool
    rtt_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "pivot_target": self.pivot_target,
            "validation_endpoint": self.validation_endpoint,
            "port": self.port,
            "protocol": self.protocol,
            "reachable": self.reachable,
            "rtt_ms": self.rtt_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EgressProbeResult":
        protocol = data["protocol"]
        if protocol not in VALID_EGRESS_PROTOCOLS:
            raise ConfigError(
                f"Invalid EgressProbeResult protocol {protocol!r} "
                f"(expected one of {sorted(VALID_EGRESS_PROTOCOLS)})."
            )
        return cls(
            probe_id=data["probe_id"],
            pivot_target=data["pivot_target"],
            validation_endpoint=data["validation_endpoint"],
            port=int(data["port"]),
            protocol=protocol,
            reachable=bool(data["reachable"]),
            rtt_ms=data.get("rtt_ms"),
        )


@dataclass
class ExploitChain:
    """A correlated set of findings that together represent a bigger risk than any single one."""

    chain_id: str
    finding_ids: list[str]
    narrative: str
    combined_severity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "finding_ids": self.finding_ids,
            "narrative": self.narrative,
            "combined_severity": self.combined_severity,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExploitChain":
        return cls(
            chain_id=data["chain_id"],
            finding_ids=list(data.get("finding_ids", [])),
            narrative=data.get("narrative", ""),
            combined_severity=data.get("combined_severity", "medium"),
        )


@dataclass
class EngagementState:
    """Full persisted state of one autonomous pentest engagement."""

    engagement_id: str
    goal: str
    scope: EngagementScope
    authorized: bool
    created_at: str
    updated_at: str
    status: EngagementStatus = "planning"
    budget: EngagementBudget = field(default_factory=EngagementBudget)
    plan: list[PlanStep] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    chains: list[ExploitChain] = field(default_factory=list)
    planner_mode: Literal["deterministic", "adaptive"] = "deterministic"
    planner_rejections: list[dict[str, Any]] = field(default_factory=list)
    planner_fallback_count: int = 0
    lateral_movement_enabled: bool = False
    max_pivot_hops: int = 3
    pivot_graph: list[PivotEdge] = field(default_factory=list)
    hop_budget_exhausted: bool = False
    egress_validation_enabled: bool = False
    egress_validation_endpoint: str | None = None
    egress_ports: list[int] = field(default_factory=lambda: list(DEFAULT_EGRESS_PORTS))
    egress_probe_results: list[EgressProbeResult] = field(default_factory=list)
    target_auth_env: str | None = None
    openapi_source: str | None = None
    engine_mode: Literal["sequential", "worker"] = "sequential"
    max_workers: int = 4
    intents: list[Intent] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        self.max_pivot_hops = max(0, min(int(self.max_pivot_hops), _MAX_PIVOT_HOPS_CEILING))
        self.max_workers = max(1, min(int(self.max_workers), _MAX_WORKERS_CEILING))
        self.egress_ports = normalize_egress_ports(self.egress_ports)

    @classmethod
    def new(
        cls,
        goal: str,
        targets: list[str],
        authorized: bool = False,
        budget: EngagementBudget | None = None,
        allowed_tool_names: list[str] | None = None,
        *,
        lateral_movement_enabled: bool = False,
        max_pivot_hops: int = 3,
        egress_validation_enabled: bool = False,
        egress_validation_endpoint: str | None = None,
        egress_ports: list[int] | None = None,
        planner_mode: Literal["deterministic", "adaptive"] = "deterministic",
        target_auth_env: str | None = None,
        openapi_source: str | None = None,
        engine_mode: Literal["sequential", "worker"] = "sequential",
        max_workers: int = 4,
    ) -> "EngagementState":
        now = _utcnow_iso()
        return cls(
            engagement_id=new_engagement_id(),
            goal=goal,
            scope=EngagementScope(targets=list(targets), allowed_tool_names=allowed_tool_names),
            authorized=authorized,
            created_at=now,
            updated_at=now,
            budget=budget or EngagementBudget(),
            planner_mode=planner_mode,
            lateral_movement_enabled=lateral_movement_enabled,
            max_pivot_hops=max_pivot_hops,
            egress_validation_enabled=egress_validation_enabled,
            egress_validation_endpoint=egress_validation_endpoint,
            egress_ports=list(egress_ports) if egress_ports is not None else list(DEFAULT_EGRESS_PORTS),
            target_auth_env=target_auth_env,
            openapi_source=openapi_source,
            engine_mode=engine_mode,
            max_workers=max_workers,
        )

    def touch(self) -> None:
        self.updated_at = _utcnow_iso()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "goal": self.goal,
            "scope": self.scope.to_dict(),
            "authorized": self.authorized,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "status": self.status,
            "budget": self.budget.to_dict(),
            "plan": [s.to_dict() for s in self.plan],
            "findings": [f.to_dict() for f in self.findings],
            "chains": [c.to_dict() for c in self.chains],
            "planner_mode": self.planner_mode,
            "planner_rejections": self.planner_rejections,
            "planner_fallback_count": self.planner_fallback_count,
            "lateral_movement_enabled": self.lateral_movement_enabled,
            "max_pivot_hops": self.max_pivot_hops,
            "pivot_graph": [e.to_dict() for e in self.pivot_graph],
            "hop_budget_exhausted": self.hop_budget_exhausted,
            "egress_validation_enabled": self.egress_validation_enabled,
            "egress_validation_endpoint": self.egress_validation_endpoint,
            "egress_ports": list(self.egress_ports),
            "egress_probe_results": [p.to_dict() for p in self.egress_probe_results],
            "target_auth_env": self.target_auth_env,
            "openapi_source": self.openapi_source,
            "engine_mode": self.engine_mode,
            "max_workers": self.max_workers,
            "intents": [i.to_dict() for i in self.intents],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EngagementState":
        version = data.get("schema_version")
        if version != SCHEMA_VERSION:
            raise ConfigError(
                f"Unsupported engagement schema_version={version!r} (expected {SCHEMA_VERSION}). "
                "This engagement file was created by an incompatible version of offensive-ai."
            )
        try:
            return cls(
                engagement_id=data["engagement_id"],
                goal=data["goal"],
                scope=EngagementScope.from_dict(data["scope"]),
                authorized=bool(data["authorized"]),
                created_at=data["created_at"],
                updated_at=data["updated_at"],
                status=data.get("status", "planning"),
                budget=EngagementBudget.from_dict(data.get("budget", {})),
                plan=[PlanStep.from_dict(s) for s in data.get("plan", [])],
                findings=[Finding.from_dict(f) for f in data.get("findings", [])],
                chains=[ExploitChain.from_dict(c) for c in data.get("chains", [])],
                planner_mode=data.get("planner_mode", "deterministic"),
                planner_rejections=list(data.get("planner_rejections", [])),
                planner_fallback_count=int(data.get("planner_fallback_count", 0)),
                lateral_movement_enabled=bool(data.get("lateral_movement_enabled", False)),
                max_pivot_hops=int(data.get("max_pivot_hops", 3)),
                pivot_graph=[PivotEdge.from_dict(e) for e in data.get("pivot_graph", [])],
                hop_budget_exhausted=bool(data.get("hop_budget_exhausted", False)),
                egress_validation_enabled=bool(data.get("egress_validation_enabled", False)),
                egress_validation_endpoint=data.get("egress_validation_endpoint"),
                egress_ports=list(data.get("egress_ports", DEFAULT_EGRESS_PORTS)),
                egress_probe_results=[EgressProbeResult.from_dict(p) for p in data.get("egress_probe_results", [])],
                target_auth_env=data.get("target_auth_env"),
                openapi_source=data.get("openapi_source"),
                engine_mode=data.get("engine_mode", "sequential"),
                max_workers=int(data.get("max_workers", 4)),
                intents=[Intent.from_dict(i) for i in data.get("intents", [])],
                schema_version=version,
            )
        except KeyError as exc:
            raise ConfigError(f"Engagement file is missing required field: {exc}") from exc


@dataclass
class EngagementReport:
    """JSON-serializable summary produced at the end of (or on-demand during) an engagement."""

    engagement_id: str
    goal: str
    status: EngagementStatus
    targets: list[str]
    steps_executed: int
    steps_total: int
    findings_by_severity: dict[str, int]
    findings: list[Finding]
    chains: list[ExploitChain]
    pivot_graph: list[PivotEdge] = field(default_factory=list)
    hop_budget_exhausted: bool = False
    egress_probe_results: list[EgressProbeResult] = field(default_factory=list)
    egress_validation_endpoint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "engagement_id": self.engagement_id,
            "goal": self.goal,
            "status": self.status,
            "targets": self.targets,
            "steps_executed": self.steps_executed,
            "steps_total": self.steps_total,
            "findings_by_severity": self.findings_by_severity,
            "findings": [f.to_dict() for f in self.findings],
            "chains": [c.to_dict() for c in self.chains],
        }
        # Only emit SPEC-002 keys when active/populated so SPEC-001 report schema stays identical.
        if self.pivot_graph or self.hop_budget_exhausted:
            data["pivot_graph"] = [e.to_dict() for e in self.pivot_graph]
            data["hop_budget_exhausted"] = self.hop_budget_exhausted
        if self.egress_probe_results:
            data["egress_probe_results"] = [p.to_dict() for p in self.egress_probe_results]
            data["egress_validation_endpoint"] = self.egress_validation_endpoint
        return data
