"""Tests for SPEC-003: AdaptiveEngagementPlanner & PlanProposalValidator."""

from __future__ import annotations

import json
import pytest

from offensive_ai.core.adaptive_planner import (
    AdaptiveEngagementPlanner,
    PlanProposalValidator,
    build_summarized_context,
)
from offensive_ai.core.agent_llm import AgentTurn, ToolSpec
from offensive_ai.core.engagement_models import EngagementState, Finding, PlanStep


class _DummyLLM:
    def __init__(self, responses: list[str] | None = None, *, available: bool = True, exc: Exception | None = None):
        self._responses = list(responses or [])
        self._available = available
        self._exc = exc

    def is_available(self) -> bool:
        return self._available

    async def chat(self, messages, tools):
        if self._exc is not None:
            raise self._exc
        content = self._responses.pop(0) if self._responses else '{"action": "stop"}'
        return AgentTurn(content=content)


def _dummy_tools() -> list[ToolSpec]:
    async def _noop(**kwargs):
        return {}

    return [
        ToolSpec(
            name="recon_target",
            description="Recon target",
            parameters={"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            handler=_noop,
        ),
        ToolSpec(
            name="scan_mcp",
            description="Scan MCP server",
            parameters={"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            handler=_noop,
        ),
        ToolSpec(
            name="attack_mcp",
            description="Attack MCP server",
            parameters={"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            handler=_noop,
            requires_authorization=True,
        ),
    ]


def _reconned_state(*, authorized: bool = False) -> EngagementState:
    state = EngagementState.new(goal="Assess MCP", targets=["mcp.example.com"], authorized=authorized)
    state.plan.append(
        PlanStep(
            step_id="r1",
            phase="recon",
            tool_name="recon_target",
            arguments={"target": "mcp.example.com"},
            status="done",
            result={"open_ports": [443]},
        )
    )
    return state


def test_summarized_context_excludes_raw_and_unauthorized_tools():
    state = _reconned_state(authorized=False)
    state.findings.append(
        Finding(
            finding_id="f1",
            source_tool="scan_mcp",
            target="mcp.example.com",
            severity="high",
            title="Unauthenticated MCP endpoint",
            raw={"secret_token": "SUPER_SECRET_SHOULD_NOT_APPEAR"},
        )
    )
    ctx = build_summarized_context(state, _dummy_tools())
    assert "SUPER_SECRET_SHOULD_NOT_APPEAR" not in ctx
    data = json.loads(ctx)
    tool_names = {t["name"] for t in data["available_tools"]}
    assert "scan_mcp" in tool_names
    assert "attack_mcp" not in tool_names


def test_validator_rejects_unknown_tool_out_of_scope_and_unauthorized():
    validator = PlanProposalValidator(_dummy_tools())
    state = _reconned_state(authorized=False)

    ok, reason = validator.validate({"tool_name": "nonexistent_tool", "arguments": {"target": "mcp.example.com"}}, state)
    assert not ok and "unknown tool" in reason

    ok, reason = validator.validate({"tool_name": "scan_mcp", "arguments": {"target": "evil.example.org"}}, state)
    assert not ok and "out-of-scope" in reason

    ok, reason = validator.validate({"tool_name": "attack_mcp", "arguments": {"target": "mcp.example.com"}}, state)
    assert not ok and "unauthorized" in reason


@pytest.mark.asyncio
async def test_adaptive_planner_proposes_valid_step_with_rationale():
    llm = _DummyLLM(
        [
            json.dumps(
                {
                    "action": "call_tool",
                    "tool_name": "scan_mcp",
                    "arguments": {"target": "mcp.example.com"},
                    "rationale": "Check MCP auth exposure on declared target.",
                }
            )
        ]
    )
    planner = AdaptiveEngagementPlanner(llm=llm, tools=_dummy_tools())
    step = await planner.next_step_async(_reconned_state(authorized=False))
    assert step is not None
    assert step.tool_name == "scan_mcp"
    assert step.phase == "scan"
    assert "MCP auth exposure" in step.rationale


@pytest.mark.asyncio
async def test_adaptive_planner_falls_back_on_llm_error():
    state = _reconned_state(authorized=False)
    llm = _DummyLLM(exc=RuntimeError("provider down"))
    planner = AdaptiveEngagementPlanner(llm=llm, tools=_dummy_tools())
    step = await planner.next_step_async(state)
    # Deterministic fallback sees port 443 -> scan_owasp
    assert step is not None
    assert step.tool_name == "scan_owasp"
    assert state.planner_fallback_count == 1
    assert len(state.planner_rejections) == 1
