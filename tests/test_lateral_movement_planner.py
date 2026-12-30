"""Tests for LateralMovementPlanner and orchestrator SPEC-002 integration."""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.core.agent_llm import ToolSpec
from offensive_ai.core.egress_validator import EgressValidator
from offensive_ai.core.engagement_models import EngagementBudget, EngagementState, Finding, PivotEdge
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator
from offensive_ai.core.engagement_reporter import build_report
from offensive_ai.core.engagement_store import EngagementStore
from offensive_ai.core.lateral_movement_planner import LateralMovementPlanner, ScopeGuard
from offensive_ai.exceptions import ConfigError


def _k8s_tools(*, attack_err: str | None = None):
    calls: list[tuple[str, str]] = []

    async def _recon(target: str):
        calls.append(("recon_target", target))
        return {"open_ports": [6443]}

    async def _scan_k8s(target: str):
        calls.append(("scan_k8s", target))
        if target == "a.com":
            return {"findings": [{"severity": "high", "title": "Exposed service account token"}]}
        return {"findings": []}

    async def _attack_k8s(target: str, mode: str = "safe"):
        calls.append(("attack_k8s", target))
        if attack_err:
            return {"error": attack_err}
        return {"findings": []}

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
        ToolSpec("scan_k8s", "s", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _scan_k8s),
        ToolSpec("attack_k8s", "a", {"type": "object", "properties": {"target": {"type": "string"}, "mode": {"type": "string"}}, "required": ["target"]}, _attack_k8s, requires_authorization=True),
    ]
    return tools, calls


def _make_state(*, authorized: bool = True, max_pivot_hops: int = 3) -> EngagementState:
    return EngagementState.new(
        goal="assess internal",
        targets=["a.com", "b.com", "c.com"],
        authorized=authorized,
        lateral_movement_enabled=True,
        max_pivot_hops=max_pivot_hops,
    )


def test_planner_proposes_pivot_only_to_other_in_scope_targets():
    state = _make_state()
    state.findings.append(
        Finding(
            finding_id="f1",
            source_tool="scan_k8s",
            target="a.com",
            severity="high",
            title="Exposed SA token",
            reusable_credential=True,
            credential_kind="k8s_service_account_token",
        )
    )
    guard = ScopeGuard.from_state(state)
    planner = LateralMovementPlanner()

    proposal = planner.next_pivot(state, guard)
    assert proposal is not None
    step, edge = proposal
    assert step.phase == "pivot"
    assert step.tool_name == "attack_k8s"
    assert step.arguments["target"] == "b.com"
    assert edge.source_target == "a.com"
    assert edge.dest_target == "b.com"
    assert edge.hop_index == 1
    assert edge.credential_kind == "k8s_service_account_token"


def test_planner_enforces_hop_budget():
    state = _make_state(max_pivot_hops=1)
    state.pivot_graph.append(
        PivotEdge(
            edge_id="e1",
            source_target="a.com",
            dest_target="b.com",
            via_finding_id="f0",
            tool_name="attack_k8s",
            status="done",
            hop_index=1,
        )
    )
    state.findings.append(
        Finding(
            finding_id="f1",
            source_tool="scan_k8s",
            target="b.com",
            severity="high",
            title="Reused token on b.com",
            reusable_credential=True,
            credential_kind="k8s_service_account_token",
        )
    )
    guard = ScopeGuard.from_state(state)
    planner = LateralMovementPlanner()

    assert planner.next_pivot(state, guard) is None
    assert state.hop_budget_exhausted is True


@pytest.mark.asyncio
async def test_orchestrator_rejects_unauthorized_lateral_movement(tmp_path):
    orch = EngagementOrchestrator(tools=[], authorized=False, store=EngagementStore(base_dir=tmp_path))
    with pytest.raises(ConfigError, match="i-have-authorization"):
        await orch.run(goal="g", targets=["a.com"], lateral_movement=True)


@pytest.mark.asyncio
async def test_orchestrator_rejects_egress_without_lateral_or_endpoint(tmp_path):
    orch = EngagementOrchestrator(tools=[], authorized=True, store=EngagementStore(base_dir=tmp_path))
    with pytest.raises(ConfigError, match="lateral-movement"):
        await orch.run(goal="g", targets=["a.com"], egress_validation=True)
    with pytest.raises(ConfigError, match="egress-validation-endpoint"):
        await orch.run(goal="g", targets=["a.com"], lateral_movement=True, egress_validation=True)


@pytest.mark.asyncio
async def test_orchestrator_records_skipped_pivot_when_declined(tmp_path):
    tools, _calls = _k8s_tools()

    async def _deny(name, args):
        return False

    orch = EngagementOrchestrator(
        tools=tools,
        authorized=True,
        confirm_callback=_deny,
        store=EngagementStore(base_dir=tmp_path),
    )
    state = await orch.run(
        goal="g",
        targets=["a.com", "b.com"],
        budget=EngagementBudget(max_steps=20),
        lateral_movement=True,
    )
    # _extract_findings() tags "Exposed service account token" as reusable_credential=True.
    tagged = [f for f in state.findings if f.reusable_credential]
    assert len(tagged) == 1
    assert tagged[0].credential_kind == "k8s_service_account_token"
    assert len(state.pivot_graph) == 1
    assert state.pivot_graph[0].status == "skipped"
    assert state.pivot_graph[0].dest_target == "b.com"
    assert not state.egress_probe_results
    report_dict = build_report(state).to_dict()
    assert "pivot_graph" in report_dict
    assert report_dict["pivot_graph"][0]["status"] == "skipped"


@pytest.mark.asyncio
async def test_orchestrator_pivot_triggers_post_scan_and_egress_probe(tmp_path):
    tools, calls = _k8s_tools()
    confirmed: list[str] = []

    async def _allow(name, args):
        confirmed.append(name)
        return True

    async def _fake_probe(host, port, protocol, timeout):
        return (port == 443), 5.2

    orch = EngagementOrchestrator(
        tools=tools,
        authorized=True,
        confirm_callback=_allow,
        store=EngagementStore(base_dir=tmp_path),
        egress_validator=EgressValidator(probe_fn=_fake_probe),
    )
    state = await orch.run(
        goal="g",
        targets=["a.com", "b.com"],
        budget=EngagementBudget(max_steps=20, max_attack_calls=10),
        lateral_movement=True,
        egress_validation=True,
        egress_validation_endpoint="listener.example.com:443",
        egress_ports=[80, 443],
    )
    assert len(state.pivot_graph) == 1
    assert state.pivot_graph[0].status == "done"
    # Post-pivot authenticated-mode scan pass scheduled on b.com (OQ-2 / DF-5).
    assert any(s.phase == "pivot" and s.tool_name == "scan_k8s" and s.arguments.get("target") == "b.com" for s in state.plan)
    # Egress probe is recorded as a PlanStep (SEC-001) and persisted in egress_probe_results.
    probe_steps = [s for s in state.plan if s.tool_name == "egress_probe"]
    assert len(probe_steps) == 1
    assert probe_steps[0].status == "done"
    assert "egress_probe" in confirmed
    assert len(state.egress_probe_results) == 2
    # Out-of-scope target was never touched.
    assert all(t in {"a.com", "b.com"} for _tool, t in calls)


@pytest.mark.asyncio
async def test_egress_probe_declined_and_no_callback_fails_closed(tmp_path):
    tools, _calls = _k8s_tools()

    async def _allow_pivot_deny_egress(name, args):
        return name != "egress_probe"

    async def _should_not_run(host, port, protocol, timeout):
        raise AssertionError("probe should not execute when declined")

    orch = EngagementOrchestrator(
        tools=tools,
        authorized=True,
        confirm_callback=_allow_pivot_deny_egress,
        store=EngagementStore(base_dir=tmp_path),
        egress_validator=EgressValidator(probe_fn=_should_not_run),
    )
    state = await orch.run(
        goal="g",
        targets=["a.com", "b.com"],
        budget=EngagementBudget(max_steps=20, max_attack_calls=10),
        lateral_movement=True,
        egress_validation=True,
        egress_validation_endpoint="listener.example.com:443",
        egress_ports=[443],
    )
    probe_steps = [s for s in state.plan if s.tool_name == "egress_probe"]
    assert len(probe_steps) == 1
    assert probe_steps[0].status == "skipped"
    assert state.egress_probe_results == []

    # Without confirm_callback, egress_probe must fail closed (never auto-approve).
    orch_no_cb = EngagementOrchestrator(
        tools=tools,
        authorized=True,
        confirm_callback=None,
        store=EngagementStore(base_dir=tmp_path),
        egress_validator=EgressValidator(probe_fn=_should_not_run),
    )
    state2 = await orch_no_cb.run(
        goal="g",
        targets=["a.com", "b.com"],
        budget=EngagementBudget(max_steps=20, max_attack_calls=10),
        lateral_movement=True,
        egress_validation=True,
        egress_validation_endpoint="listener.example.com:443",
        egress_ports=[443],
    )
    probe_steps2 = [s for s in state2.plan if s.tool_name == "egress_probe"]
    assert len(probe_steps2) == 1
    assert probe_steps2[0].status == "skipped"
    assert state2.egress_probe_results == []


@pytest.mark.asyncio
async def test_egress_probe_respects_max_attack_calls_budget(tmp_path):
    tools, _calls = _k8s_tools()

    async def _allow(name, args):
        return True

    async def _should_not_run(host, port, protocol, timeout):
        raise AssertionError("probe should be blocked when max_attack_calls is exhausted")

    orch = EngagementOrchestrator(
        tools=tools,
        authorized=True,
        confirm_callback=_allow,
        store=EngagementStore(base_dir=tmp_path),
        egress_validator=EgressValidator(probe_fn=_should_not_run),
    )
    # 1 attack_k8s on a.com + 1 pivot attack_k8s on b.com exhausts max_attack_calls=2.
    state = await orch.run(
        goal="g",
        targets=["a.com", "b.com"],
        budget=EngagementBudget(max_steps=20, max_attack_calls=2),
        lateral_movement=True,
        egress_validation=True,
        egress_validation_endpoint="listener.example.com:443",
        egress_ports=[443],
    )
    assert all(s.tool_name != "egress_probe" for s in state.plan)
    assert state.egress_probe_results == []


@pytest.mark.asyncio
async def test_resume_revalidates_endpoint_and_blocks_auth_escalation(tmp_path):
    store = EngagementStore(base_dir=tmp_path)
    state = EngagementState.new(
        goal="g",
        targets=["a.com", "b.com"],
        authorized=False,
        lateral_movement_enabled=True,
        egress_validation_enabled=True,
        egress_validation_endpoint="https://evil.example.com/smuggled",
    )
    store.save(state)
    orch = EngagementOrchestrator(tools=[], authorized=True, store=store)
    with pytest.raises(ConfigError, match="strict host:port"):
        await orch.run(resume_id=state.engagement_id)

    # Unauthorized stored state must never escalate on resume even when caller passes authorized=True.
    tools, _calls = _k8s_tools()
    state_ok = EngagementState.new(
        goal="g",
        targets=["a.com", "b.com"],
        authorized=False,
        lateral_movement_enabled=True,
    )
    state_ok.findings.append(
        Finding(
            finding_id="f1",
            source_tool="scan_k8s",
            target="a.com",
            severity="high",
            title="Exposed SA token",
            reusable_credential=True,
            credential_kind="k8s_service_account_token",
        )
    )
    store.save(state_ok)
    orch2 = EngagementOrchestrator(tools=tools, authorized=True, store=store)
    resumed = await orch2.run(resume_id=state_ok.engagement_id, budget=EngagementBudget(max_steps=10))
    assert resumed.pivot_graph == []


def test_cli_fail_closed_spec_002_flags():
    runner = CliRunner()
    res = runner.invoke(main, ["pentest", "--goal", "g", "--target", "a.com", "--lateral-movement"])
    assert res.exit_code != 0
    assert "i-have-authorization" in res.output

    res2 = runner.invoke(main, ["pentest", "--goal", "g", "--target", "a.com", "--i-have-authorization", "--egress-validation"])
    assert res2.exit_code != 0
    assert "lateral-movement" in res2.output

    res3 = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "a.com", "--i-have-authorization", "--lateral-movement", "--egress-validation"],
    )
    assert res3.exit_code != 0
    assert "egress-validation-endpoint" in res3.output

    res4 = runner.invoke(
        main,
        [
            "pentest", "--goal", "g", "--target", "a.com", "--i-have-authorization",
            "--lateral-movement", "--egress-validation",
            "--egress-validation-endpoint", "https://bad.example.com/path",
        ],
    )
    assert res4.exit_code != 0
    assert "strict host:port" in res4.output

    res5 = runner.invoke(
        main,
        [
            "pentest", "--goal", "g", "--target", "a.com", "--i-have-authorization",
            "--lateral-movement", "--egress-validation",
            "--egress-validation-endpoint", "listener.example.com:443",
            "--egress-ports", "80,notaport",
        ],
    )
    assert res5.exit_code != 0
    assert "Invalid port value" in res5.output
