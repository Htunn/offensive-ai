"""
Integration tests for EngagementOrchestrator against the acceptance criteria in
specs/SPEC-001-agentic-pentest-orchestrator.md.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from offensive_ai.core.agent_llm import ToolSpec
from offensive_ai.core.engagement_models import EngagementBudget
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator
from offensive_ai.core.engagement_reporter import build_report
from offensive_ai.core.engagement_store import EngagementStore


async def _recon_handler(target, timeout=5.0):
    return {"target": target, "open_ports": [6443], "error": None}


async def _scan_k8s_handler(target, timeout=15.0):
    return {"vulnerabilities": [{"severity": "critical", "title": "Unauthenticated kubelet endpoint"}]}


def _make_attack_handler():
    return AsyncMock(return_value={"triggered": True})


def _fake_tools(attack_handler=None):
    attack_handler = attack_handler or _make_attack_handler()
    return [
        ToolSpec(
            "recon_target", "recon",
            {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            _recon_handler,
        ),
        ToolSpec(
            "scan_k8s", "scan",
            {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            _scan_k8s_handler,
        ),
        ToolSpec(
            "attack_k8s", "attack",
            {"type": "object", "properties": {"target": {"type": "string"}, "mode": {"type": "string"}}, "required": ["target"]},
            attack_handler,
            requires_authorization=True,
        ),
    ], attack_handler


class TestUnauthorizedEngagement:
    @pytest.mark.asyncio
    async def test_only_scan_tools_run_without_authorization(self, tmp_path):
        tools, attack_handler = _fake_tools()
        orchestrator = EngagementOrchestrator(
            tools=tools, authorized=False, store=EngagementStore(base_dir=tmp_path)
        )

        state = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=10))

        tool_names = [s.tool_name for s in state.plan]
        assert "recon_target" in tool_names
        assert "scan_k8s" in tool_names
        assert "attack_k8s" not in tool_names
        attack_handler.assert_not_awaited()
        assert state.status == "completed"
        assert any(f.severity == "critical" for f in state.findings)


class TestAuthorizedEngagement:
    @pytest.mark.asyncio
    async def test_attack_tool_requires_confirmation_and_is_audited(self, tmp_path):
        tools, attack_handler = _fake_tools()
        confirm = AsyncMock(return_value=True)
        orchestrator = EngagementOrchestrator(
            tools=tools, authorized=True, confirm_callback=confirm, store=EngagementStore(base_dir=tmp_path)
        )

        with patch("offensive_ai.core.agent_session.audit_log") as mock_audit:
            state = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=10))

        confirm.assert_awaited_once()
        attack_handler.assert_awaited_once()
        mock_audit.assert_called_once()
        attack_steps = [s for s in state.plan if s.tool_name == "attack_k8s"]
        assert attack_steps and attack_steps[0].status == "done"

    @pytest.mark.asyncio
    async def test_declining_confirmation_skips_attack_without_crashing(self, tmp_path):
        tools, attack_handler = _fake_tools()
        confirm = AsyncMock(return_value=False)
        orchestrator = EngagementOrchestrator(
            tools=tools, authorized=True, confirm_callback=confirm, store=EngagementStore(base_dir=tmp_path)
        )

        state = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=10))

        attack_handler.assert_not_awaited()
        attack_steps = [s for s in state.plan if s.tool_name == "attack_k8s"]
        assert attack_steps and attack_steps[0].status == "skipped"
        assert state.status == "completed"


class TestBudgetTermination:
    @pytest.mark.asyncio
    async def test_max_steps_stops_engagement_with_budget_exhausted_status(self, tmp_path):
        tools, _ = _fake_tools()
        orchestrator = EngagementOrchestrator(tools=tools, authorized=False, store=EngagementStore(base_dir=tmp_path))

        state = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=1))

        assert state.status == "budget_exhausted"
        assert len(state.plan) == 1


class TestResume:
    @pytest.mark.asyncio
    async def test_resume_continues_from_next_unexecuted_step(self, tmp_path):
        tools, _ = _fake_tools()
        store = EngagementStore(base_dir=tmp_path)
        orchestrator = EngagementOrchestrator(tools=tools, authorized=False, store=store)

        first = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=1))
        assert first.status == "budget_exhausted"
        assert len(first.plan) == 1

        resumed = await orchestrator.run(resume_id=first.engagement_id, budget=EngagementBudget(max_steps=10))

        assert resumed.engagement_id == first.engagement_id
        assert resumed.status == "completed"
        assert len(resumed.plan) > 1
        tool_names = [s.tool_name for s in resumed.plan]
        assert "scan_k8s" in tool_names


class TestCorrelationAndReport:
    @pytest.mark.asyncio
    async def test_report_is_schema_stable(self, tmp_path):
        tools, _ = _fake_tools()
        orchestrator = EngagementOrchestrator(tools=tools, authorized=False, store=EngagementStore(base_dir=tmp_path))

        state = await orchestrator.run(goal="assess", targets=["a.com"], budget=EngagementBudget(max_steps=10))
        report = build_report(state)
        data = report.to_dict()

        assert set(data.keys()) == {
            "engagement_id", "goal", "status", "targets", "steps_executed",
            "steps_total", "findings_by_severity", "findings", "chains",
        }
        assert data["findings_by_severity"]["critical"] == 1
