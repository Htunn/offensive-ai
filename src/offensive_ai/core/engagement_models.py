"""
Data model for the agentic pentest orchestrator (SPEC-001).

Plain ``dataclasses`` (consistent with ``ToolSpec``/``ToolCall``/``AgentTurn`` in
``agent_llm.py``) serialized to JSON by ``EngagementStore``. ``schema_version`` lets
future changes detect and reject incompatible engagement files instead of raising an
unhandled ``KeyError``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from ..exceptions import ConfigError

SCHEMA_VERSION = 1

PlanPhase = Literal["recon", "scan", "attack", "correlate", "report"]
PlanStepStatus = Literal["pending", "running", "done", "skipped", "failed"]
EngagementStatus = Literal["planning", "running", "budget_exhausted", "completed", "aborted"]

#: Hard ceilings enforced regardless of what the operator passes on the CLI
#: (Security Requirements > Input Validation Requirements).
_MAX_STEPS_CEILING = 500
_MAX_DURATION_CEILING_SECONDS = 24 * 3600.0
_MAX_ATTACK_CALLS_CEILING = 100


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "phase": self.phase,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "status": self.status,
            "result": self.result,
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "source_tool": self.source_tool,
            "target": self.target,
            "severity": self.severity,
            "title": self.title,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            finding_id=data["finding_id"],
            source_tool=data["source_tool"],
            target=data["target"],
            severity=data["severity"],
            title=data["title"],
            raw=data.get("raw", {}),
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
    schema_version: int = SCHEMA_VERSION

    @classmethod
    def new(
        cls,
        goal: str,
        targets: list[str],
        authorized: bool = False,
        budget: EngagementBudget | None = None,
        allowed_tool_names: list[str] | None = None,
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

    def to_dict(self) -> dict[str, Any]:
        return {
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
