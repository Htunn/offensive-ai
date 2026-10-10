"""
Autonomous engagement loop for the agentic pentest orchestrator (SPEC-001).

Wraps ``AgentSession``/``AgentLLMClient`` rather than reimplementing tool
dispatch: every tool call (scan or attack) goes through
``AgentSession.execute_tool()``, which enforces the exact same dual
authorization gate (``authorized`` flag + per-call confirmation) used by the
interactive ``agent`` REPL, unchanged.
"""

from __future__ import annotations

import time
from typing import Any

from .agent_llm import AgentLLMClient, ToolSpec
from .agent_session import AgentSession, ConfirmCallback
from .agent_tools import ALL_TOOLS
from .engagement_models import EngagementBudget, EngagementState, Finding
from .engagement_planner import EngagementPlanner
from .engagement_reporter import build_report
from .engagement_store import EngagementStore
from .findings_correlator import FindingsCorrelator
from .llm_judge import LLMJudge

#: Error substrings that mean "the gate blocked/declined this call" (step should be
#: recorded as ``skipped``, not ``done`` with an error result).
_GATE_BLOCKED_MARKERS = ("requires explicit authorization", "declined to run")


def _extract_findings(source_tool: str, target: str, result: dict[str, Any]) -> list[Finding]:
    """Best-effort, duck-typed extraction of findings from any scanner/attacker result.

    Every vulnerability/finding model in this codebase (MCP, A2A, Auth, K8s,
    Blockchain, OpenClaw, Postman, OWASP, ...) exposes at least ``severity`` and
    ``title`` fields, so a generic recursive walk avoids per-protocol result-shape
    coupling in the orchestrator.
    """
    findings: list[Finding] = []
    counter = 0

    def walk(node: Any) -> None:
        nonlocal counter
        if isinstance(node, dict):
            severity = node.get("severity")
            title = node.get("title")
            if isinstance(severity, str) and isinstance(title, str):
                counter += 1
                findings.append(
                    Finding(
                        finding_id=f"{source_tool}-{target}-{counter}",
                        source_tool=source_tool,
                        target=target,
                        severity=severity.lower(),
                        title=title,
                        raw=node,
                    )
                )
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(result)
    return findings


def _is_gate_blocked(result: dict[str, Any]) -> bool:
    error = result.get("error")
    return isinstance(error, str) and any(marker in error for marker in _GATE_BLOCKED_MARKERS)


class EngagementOrchestrator:
    """Drives recon -> scan -> (optional) attack -> correlate -> report for an engagement."""

    def __init__(
        self,
        llm: AgentLLMClient | None = None,
        tools: list[ToolSpec] | None = None,
        authorized: bool = False,
        confirm_callback: ConfirmCallback | None = None,
        store: EngagementStore | None = None,
        planner: EngagementPlanner | None = None,
        judge: LLMJudge | None = None,
    ) -> None:
        self.llm = llm or AgentLLMClient()
        self.tools = tools if tools is not None else ALL_TOOLS
        self.authorized = authorized
        self.confirm_callback = confirm_callback
        self.store = store or EngagementStore()
        self.planner = planner or EngagementPlanner()
        self.correlator = FindingsCorrelator(judge=judge)

    async def run(
        self,
        goal: str = "",
        targets: list[str] | None = None,
        budget: EngagementBudget | None = None,
        resume_id: str | None = None,
    ) -> EngagementState:
        if resume_id is not None:
            state = self.store.load(resume_id)
            if budget is not None:
                # Allow a resumed (e.g. previously budget_exhausted) engagement to continue
                # with a fresh budget; without this, --resume would be useless once exhausted.
                state.budget = budget
        else:
            state = EngagementState.new(
                goal=goal, targets=targets or [], authorized=self.authorized, budget=budget or EngagementBudget()
            )
            self.store.save(state)

        # Fail closed: attack tools only run if BOTH this process run and the engagement's
        # own stored state were started with authorization — resuming never escalates it.
        effective_authorized = self.authorized and state.authorized
        session = AgentSession(
            llm=self.llm, tools=self.tools, authorized=effective_authorized, confirm_callback=self.confirm_callback
        )

        state.status = "running"
        self.store.save(state)
        start_time = time.monotonic()

        while True:
            if time.monotonic() - start_time >= state.budget.max_duration_seconds:
                state.status = "budget_exhausted"
                break

            executed = sum(1 for s in state.plan if s.status in ("done", "failed", "skipped"))
            if executed >= state.budget.max_steps:
                state.status = "budget_exhausted"
                break

            step = self.planner.next_step(state)
            if step is None:
                state.status = "completed"
                break

            state.plan.append(step)
            step.status = "running"
            self.store.save(state)

            try:
                result = await session.execute_tool(step.tool_name, step.arguments)
            except Exception as exc:  # tool handlers already self-catch; last-resort guard
                result = {"error": str(exc)}

            step.result = result
            step.status = "skipped" if _is_gate_blocked(result) else "done"

            target = str(step.arguments.get("target", ""))
            if step.status == "done" and target:
                state.findings.extend(_extract_findings(step.tool_name, target, result))

            self.store.save(state)

        state.chains = await self.correlator.correlate(state.findings)
        self.store.save(state)
        return state

    def build_report(self, state: EngagementState):
        return build_report(state)
