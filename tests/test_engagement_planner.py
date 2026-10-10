"""Tests for the rule-based EngagementPlanner: recon -> scan -> attack phase ordering."""

from __future__ import annotations

from offensive_ai.core.engagement_models import EngagementBudget, EngagementState, Finding, PlanStep
from offensive_ai.core.engagement_planner import EngagementPlanner, protocol_hints_from_recon


class TestProtocolHints:
    def test_known_port_maps_to_hint(self):
        assert protocol_hints_from_recon({"open_ports": [6443]}) == ["k8s"]

    def test_unknown_ports_produce_no_hints(self):
        assert protocol_hints_from_recon({"open_ports": [9999]}) == []

    def test_dedupes_hints(self):
        assert protocol_hints_from_recon({"open_ports": [6443, 10250]}) == ["k8s"]


class TestPlannerRecon:
    def test_first_step_is_recon_for_each_target(self):
        state = EngagementState.new(goal="g", targets=["a.com", "b.com"])
        planner = EngagementPlanner()

        step = planner.next_step(state)

        assert step is not None
        assert step.phase == "recon"
        assert step.tool_name == "recon_target"
        assert step.arguments["target"] == "a.com"

    def test_recon_for_second_target_after_first_is_queued(self):
        state = EngagementState.new(goal="g", targets=["a.com", "b.com"])
        state.plan.append(
            PlanStep(step_id="s1", phase="recon", tool_name="recon_target", arguments={"target": "a.com"}, status="done", result={"open_ports": []})
        )
        planner = EngagementPlanner()

        step = planner.next_step(state)

        assert step is not None
        assert step.arguments["target"] == "b.com"


class TestPlannerScan:
    def test_scan_step_proposed_after_recon_hints(self):
        state = EngagementState.new(goal="g", targets=["a.com"])
        state.plan.append(
            PlanStep(
                step_id="s1", phase="recon", tool_name="recon_target",
                arguments={"target": "a.com"}, status="done", result={"open_ports": [6443]},
            )
        )
        planner = EngagementPlanner()

        step = planner.next_step(state)

        assert step is not None
        assert step.phase == "scan"
        assert step.tool_name == "scan_k8s"
        assert step.arguments["target"] == "a.com"

    def test_no_scan_step_when_recon_still_pending(self):
        state = EngagementState.new(goal="g", targets=["a.com"])
        state.plan.append(
            PlanStep(step_id="s1", phase="recon", tool_name="recon_target", arguments={"target": "a.com"}, status="running")
        )
        planner = EngagementPlanner()

        step = planner.next_step(state)

        assert step is None

    def test_returns_none_when_no_hints_and_recon_done(self):
        state = EngagementState.new(goal="g", targets=["a.com"])
        state.plan.append(
            PlanStep(
                step_id="s1", phase="recon", tool_name="recon_target",
                arguments={"target": "a.com"}, status="done", result={"open_ports": [9999]},
            )
        )
        planner = EngagementPlanner()

        assert planner.next_step(state) is None


class TestPlannerAttack:
    def _state_ready_for_attack(self, authorized: bool) -> EngagementState:
        state = EngagementState.new(goal="g", targets=["a.com"], authorized=authorized, budget=EngagementBudget(max_attack_calls=5))
        state.plan.append(
            PlanStep(step_id="s1", phase="recon", tool_name="recon_target", arguments={"target": "a.com"}, status="done", result={"open_ports": [6443]})
        )
        state.plan.append(
            PlanStep(step_id="s2", phase="scan", tool_name="scan_k8s", arguments={"target": "a.com"}, status="done", result={})
        )
        state.findings.append(Finding(finding_id="f1", source_tool="scan_k8s", target="a.com", severity="critical", title="Unauthenticated kubelet"))
        return state

    def test_attack_step_proposed_when_authorized_and_critical_finding(self):
        state = self._state_ready_for_attack(authorized=True)
        planner = EngagementPlanner()

        step = planner.next_step(state)

        assert step is not None
        assert step.phase == "attack"
        assert step.tool_name == "attack_k8s"

    def test_no_attack_step_when_not_authorized(self):
        state = self._state_ready_for_attack(authorized=False)
        planner = EngagementPlanner()

        assert planner.next_step(state) is None

    def test_no_attack_step_when_no_high_severity_finding(self):
        state = self._state_ready_for_attack(authorized=True)
        state.findings = [Finding(finding_id="f1", source_tool="scan_k8s", target="a.com", severity="low", title="info only")]
        planner = EngagementPlanner()

        assert planner.next_step(state) is None

    def test_no_duplicate_attack_step_once_already_planned(self):
        state = self._state_ready_for_attack(authorized=True)
        state.plan.append(
            PlanStep(step_id="s3", phase="attack", tool_name="attack_k8s", arguments={"target": "a.com"}, status="done")
        )
        planner = EngagementPlanner()

        assert planner.next_step(state) is None

    def test_attack_budget_exhausted_stops_further_attack_proposals(self):
        state = self._state_ready_for_attack(authorized=True)
        state.budget = EngagementBudget(max_attack_calls=1)
        state.plan.append(
            PlanStep(step_id="s3", phase="attack", tool_name="attack_blockchain", arguments={"target": "other"}, status="done")
        )
        planner = EngagementPlanner()

        assert planner.next_step(state) is None
