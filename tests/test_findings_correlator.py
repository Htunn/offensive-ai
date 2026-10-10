"""Tests for FindingsCorrelator: rule-based exploit-chain correlation + optional LLM enrichment."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from offensive_ai.core.engagement_models import Finding
from offensive_ai.core.findings_correlator import FindingsCorrelator


def _finding(fid, target, severity, title):
    return Finding(finding_id=fid, source_tool="scan_mcp", target=target, severity=severity, title=title)


class TestRuleBasedCorrelation:
    @pytest.mark.asyncio
    async def test_two_distinct_categories_on_same_target_form_a_chain(self):
        findings = [
            _finding("f1", "x.com", "high", "Unauthenticated MCP endpoint"),
            _finding("f2", "x.com", "critical", "Leaked API key in tool description"),
        ]
        correlator = FindingsCorrelator()

        chains = await correlator.correlate(findings)

        assert len(chains) == 1
        assert set(chains[0].finding_ids) == {"f1", "f2"}
        assert chains[0].combined_severity == "critical"

    @pytest.mark.asyncio
    async def test_single_category_does_not_form_a_chain(self):
        findings = [_finding("f1", "x.com", "high", "Unauthenticated MCP endpoint")]
        correlator = FindingsCorrelator()

        chains = await correlator.correlate(findings)

        assert chains == []

    @pytest.mark.asyncio
    async def test_different_targets_are_not_chained_together(self):
        findings = [
            _finding("f1", "x.com", "high", "Unauthenticated MCP endpoint"),
            _finding("f2", "y.com", "critical", "Leaked API key"),
        ]
        correlator = FindingsCorrelator()

        chains = await correlator.correlate(findings)

        assert chains == []


class TestOptionalLLMEnrichment:
    @pytest.mark.asyncio
    async def test_narrative_enriched_when_judge_available(self):
        judge = MagicMock()
        judge.is_available.return_value = True
        judge.evaluate.return_value = {"vulnerable": True, "confidence": 0.9, "reason": "Custom LLM narrative."}
        findings = [
            _finding("f1", "x.com", "high", "Unauthenticated MCP endpoint"),
            _finding("f2", "x.com", "critical", "Leaked API key"),
        ]
        correlator = FindingsCorrelator(judge=judge)

        chains = await correlator.correlate(findings)

        assert chains[0].narrative == "Custom LLM narrative."
        judge.evaluate.assert_called_once()

    @pytest.mark.asyncio
    async def test_falls_back_to_rule_based_narrative_when_judge_unavailable(self):
        judge = MagicMock()
        judge.is_available.return_value = False
        findings = [
            _finding("f1", "x.com", "high", "Unauthenticated MCP endpoint"),
            _finding("f2", "x.com", "critical", "Leaked API key"),
        ]
        correlator = FindingsCorrelator(judge=judge)

        chains = await correlator.correlate(findings)

        assert "x.com" in chains[0].narrative
        judge.evaluate.assert_not_called()
