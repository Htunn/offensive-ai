"""Builds a JSON-serializable ``EngagementReport`` from an ``EngagementState`` (SPEC-001)."""

from __future__ import annotations

from .engagement_models import EngagementReport, EngagementState

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def build_report(state: EngagementState) -> EngagementReport:
    counts: dict[str, int] = {sev: 0 for sev in _SEVERITY_ORDER}
    for finding in state.findings:
        key = finding.severity.lower()
        counts[key] = counts.get(key, 0) + 1

    executed = sum(1 for s in state.plan if s.status in ("done", "failed", "skipped"))

    return EngagementReport(
        engagement_id=state.engagement_id,
        goal=state.goal,
        status=state.status,
        targets=list(state.scope.targets),
        steps_executed=executed,
        steps_total=len(state.plan),
        findings_by_severity=counts,
        findings=list(state.findings),
        chains=list(state.chains),
        pivot_graph=list(state.pivot_graph),
        hop_budget_exhausted=state.hop_budget_exhausted,
        egress_probe_results=list(state.egress_probe_results),
        egress_validation_endpoint=state.egress_validation_endpoint,
    )
