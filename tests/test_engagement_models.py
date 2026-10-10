"""Tests for engagement_models: serialization round-trips, schema versioning, budget ceilings."""

from __future__ import annotations

import pytest

from offensive_ai.core.engagement_models import (
    EngagementBudget,
    EngagementState,
    Finding,
    PlanStep,
)
from offensive_ai.exceptions import ConfigError


class TestEngagementBudget:
    def test_defaults(self):
        budget = EngagementBudget()
        assert budget.max_steps == 40
        assert budget.max_attack_calls == 10

    def test_ceilings_enforced_even_if_caller_asks_for_more(self):
        budget = EngagementBudget(max_steps=10_000, max_duration_seconds=10_000_000.0, max_attack_calls=10_000)
        assert budget.max_steps == 500
        assert budget.max_duration_seconds == 24 * 3600.0
        assert budget.max_attack_calls == 100


class TestEngagementStateRoundTrip:
    def test_new_creates_valid_state(self):
        state = EngagementState.new(goal="assess example.com", targets=["example.com"], authorized=True)
        assert state.status == "planning"
        assert state.scope.targets == ["example.com"]
        assert state.authorized is True
        assert len(state.engagement_id) == 32

    def test_to_dict_from_dict_round_trip(self):
        state = EngagementState.new(goal="g", targets=["t1", "t2"])
        state.plan.append(PlanStep(step_id="s1", phase="recon", tool_name="recon_target", arguments={"target": "t1"}))
        state.findings.append(Finding(finding_id="f1", source_tool="scan_k8s", target="t1", severity="high", title="x"))
        data = state.to_dict()

        restored = EngagementState.from_dict(data)

        assert restored.engagement_id == state.engagement_id
        assert restored.goal == state.goal
        assert restored.scope.targets == state.scope.targets
        assert len(restored.plan) == 1
        assert restored.plan[0].tool_name == "recon_target"
        assert len(restored.findings) == 1
        assert restored.findings[0].severity == "high"

    def test_from_dict_rejects_wrong_schema_version(self):
        state = EngagementState.new(goal="g", targets=["t"])
        data = state.to_dict()
        data["schema_version"] = 999

        with pytest.raises(ConfigError):
            EngagementState.from_dict(data)

    def test_from_dict_rejects_missing_required_field(self):
        state = EngagementState.new(goal="g", targets=["t"])
        data = state.to_dict()
        del data["goal"]

        with pytest.raises(ConfigError):
            EngagementState.from_dict(data)
