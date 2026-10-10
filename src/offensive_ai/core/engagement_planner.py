"""
Deterministic (rule-based) planner for the agentic pentest orchestrator (SPEC-001).

See spec Implementation Notes: v1 intentionally uses a rule table instead of an LLM
to decide the next step — recon -> protocol-matched scan -> (optional, authorized)
matched attack. This keeps the loop-termination guarantees easy to verify and the
planner fully unit-testable without a live provider.
"""

from __future__ import annotations

from .engagement_models import EngagementState, Finding, PlanStep, new_engagement_id

#: Open port -> protocol hint. Deliberately conservative: only maps ports that are
#: strong, low-false-positive signals for a specific scanner in this toolkit.
_PORT_PROTOCOL_HINTS: dict[int, str] = {
    6443: "k8s",
    8080: "k8s",
    10250: "k8s",
    10255: "k8s",
    2379: "k8s",
    8545: "blockchain",
    18789: "openclaw",
    443: "owasp",
    80: "owasp",
}

#: protocol hint -> (scan tool name, attack tool name or None if no attacker tool exists)
_PROTOCOL_TOOL_MAP: dict[str, tuple[str, str | None]] = {
    "k8s": ("scan_k8s", "attack_k8s"),
    "blockchain": ("scan_blockchain", "attack_blockchain"),
    "openclaw": ("scan_openclaw", "attack_openclaw"),
    "owasp": ("scan_owasp", None),
}

_ATTACK_WORTHY_SEVERITIES = {"critical", "high"}


def protocol_hints_from_recon(recon_result: dict) -> list[str]:
    """Derive likely-protocol hints from a ``recon_target`` tool result (open ports)."""
    open_ports = recon_result.get("open_ports", [])
    hints: list[str] = []
    for port in open_ports:
        hint = _PORT_PROTOCOL_HINTS.get(port)
        if hint and hint not in hints:
            hints.append(hint)
    return hints


def _has_step(state: EngagementState, tool_name: str, target: str) -> bool:
    return any(s.tool_name == tool_name and s.arguments.get("target") == target for s in state.plan)


def _findings_for_target(state: EngagementState, target: str) -> list[Finding]:
    return [f for f in state.findings if f.target == target]


class EngagementPlanner:
    """Produces the next ``PlanStep`` for an engagement, or ``None`` when planning is complete."""

    def next_step(self, state: EngagementState) -> PlanStep | None:
        for target in state.scope.targets:
            # Phase 1: recon (always first for every target)
            if not _has_step(state, "recon_target", target):
                return PlanStep(
                    step_id=new_engagement_id(),
                    phase="recon",
                    tool_name="recon_target",
                    arguments={"target": target},
                )

        for target in state.scope.targets:
            recon_step = next(
                (s for s in state.plan if s.tool_name == "recon_target" and s.arguments.get("target") == target),
                None,
            )
            if recon_step is None or recon_step.status != "done" or recon_step.result is None:
                continue  # recon still pending/running/failed for this target

            hints = protocol_hints_from_recon(recon_step.result)
            for hint in hints:
                scan_tool, _attack_tool = _PROTOCOL_TOOL_MAP[hint]
                if not _has_step(state, scan_tool, target):
                    return PlanStep(
                        step_id=new_engagement_id(),
                        phase="scan",
                        tool_name=scan_tool,
                        arguments={"target": target},
                    )

        if state.authorized:
            attack_calls_used = sum(
                1 for s in state.plan if s.phase == "attack" and s.status in ("done", "skipped")
            )
            if attack_calls_used < state.budget.max_attack_calls:
                for target in state.scope.targets:
                    for hint, (scan_tool, attack_tool) in _PROTOCOL_TOOL_MAP.items():
                        if attack_tool is None:
                            continue
                        scan_step = next(
                            (s for s in state.plan if s.tool_name == scan_tool and s.arguments.get("target") == target),
                            None,
                        )
                        if scan_step is None or scan_step.status != "done":
                            continue
                        if _has_step(state, attack_tool, target):
                            continue
                        severities = {f.severity.lower() for f in _findings_for_target(state, target)}
                        if severities & _ATTACK_WORTHY_SEVERITIES:
                            return PlanStep(
                                step_id=new_engagement_id(),
                                phase="attack",
                                tool_name=attack_tool,
                                arguments={"target": target, "mode": "safe"},
                            )

        return None  # nothing left to plan — scan/attack coverage of scope is complete
