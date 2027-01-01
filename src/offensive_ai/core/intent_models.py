"""
Discrete Intent data model for the Planner / Worker engine (SPEC-005).

Separates strategic planning from worker execution: the Planner emits typed
``Intent`` objects into an ``IntentStore``; disposable workers claim and
execute one intent at a time and report outcomes back.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from ..exceptions import ConfigError

IntentStatus = Literal[
    "pending",
    "awaiting_approval",
    "claimed",
    "running",
    "done",
    "skipped",
    "failed",
    "cancelled",
]

IntentPhase = Literal["recon", "scan", "attack", "pivot", "correlate", "report"]

VALID_INTENT_STATUSES: frozenset[str] = frozenset(
    {
        "pending",
        "awaiting_approval",
        "claimed",
        "running",
        "done",
        "skipped",
        "failed",
        "cancelled",
    }
)

TERMINAL_INTENT_STATUSES: frozenset[str] = frozenset(
    {"done", "skipped", "failed", "cancelled"}
)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Intent:
    """One discrete, validated unit of work emitted by the Planner for a Worker."""

    intent_id: str
    engagement_id: str
    phase: IntentPhase
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    requires_authorization: bool = False
    status: IntentStatus = "pending"
    worker_id: str | None = None
    rationale: str = ""
    result: dict[str, Any] | None = None
    error: str | None = None
    created_at: str = field(default_factory=_utcnow_iso)
    updated_at: str = field(default_factory=_utcnow_iso)

    def touch(self) -> None:
        self.updated_at = _utcnow_iso()

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "engagement_id": self.engagement_id,
            "phase": self.phase,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "requires_authorization": self.requires_authorization,
            "status": self.status,
            "worker_id": self.worker_id,
            "rationale": self.rationale,
            "result": self.result,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Intent":
        status = data.get("status", "pending")
        if status not in VALID_INTENT_STATUSES:
            raise ConfigError(
                f"Invalid Intent status {status!r} (expected one of {sorted(VALID_INTENT_STATUSES)})."
            )
        return cls(
            intent_id=data["intent_id"],
            engagement_id=data["engagement_id"],
            phase=data["phase"],
            tool_name=data["tool_name"],
            arguments=dict(data.get("arguments", {})),
            requires_authorization=bool(data.get("requires_authorization", False)),
            status=status,
            worker_id=data.get("worker_id"),
            rationale=str(data.get("rationale", "")),
            result=data.get("result"),
            error=data.get("error"),
            created_at=str(data.get("created_at") or _utcnow_iso()),
            updated_at=str(data.get("updated_at") or _utcnow_iso()),
        )
