"""
Cross-tool finding correlation into exploit chains (SPEC-001).

Rule-based pattern matching runs unconditionally (no provider required). When an
``LLMJudge`` is available (same opt-in pattern as every other ``--llm-judge`` flag in
the toolkit: ``LLMJudge.from_env()`` + ``is_available()``), each chain's narrative is
additionally enriched with a one-paragraph reasoning pass — never used as the sole
detector, only to enrich the narrative text of chains already found by the rule table.
"""

from __future__ import annotations

import asyncio
from typing import Any

from .engagement_models import ExploitChain, Finding
from .llm_judge import LLMJudge

#: Keyword categories used to recognize chain-worthy combinations of findings on the
#: same target. Deliberately coarse/lowercase-substring matching, consistent with the
#: style of existing rule-based advisory matching elsewhere in the toolkit.
_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "missing_auth": (
        "unauthenticated", "no auth", "missing auth", "auth bypass",
        "anonymous access", "without authentication",
    ),
    "secret_disclosure": (
        "secret", "api key", "leaked", "credential", "token disclosed",
        "wallet address", "exposed key",
    ),
    "dangerous_capability": (
        "admin", "debug", "exec", "shell", "dashboard", "kubelet",
        "command injection", "tool-poisoning", "tool poisoning",
    ),
    "prompt_injection": (
        "prompt injection", "indirect injection", "jailbreak",
        "goal hijack", "system prompt",
    ),
    "guardrail_bypass": (
        "guardrail", "content filter", "refusal rate", "safety filter",
    ),
    "tool_abuse": (
        "tool injection", "tool poisoning", "tool-poisoning",
        "excessive agency", "mcp tool",
    ),
    "bola_idor": (
        "bola", "idor", "broken object", "object level authorization",
    ),
    "mass_assignment": (
        "mass assignment", "excessive data", "privileged field",
    ),
    "ssrf": (
        "ssrf", "server-side request forgery", "webhook",
    ),
}

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _severity_rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index(severity.lower())
    except ValueError:
        return 0


def _categorize(finding: Finding) -> set[str]:
    title = finding.title.lower()
    return {cat for cat, keywords in _CATEGORY_KEYWORDS.items() if any(k in title for k in keywords)}


class FindingsCorrelator:
    """Groups findings by target and links categorically distinct findings into chains."""

    def __init__(self, judge: LLMJudge | None = None) -> None:
        self._judge = judge

    async def correlate(self, findings: list[Finding]) -> list[ExploitChain]:
        chains: list[ExploitChain] = []
        by_target: dict[str, list[Finding]] = {}
        for f in findings:
            by_target.setdefault(f.target, []).append(f)

        for target, target_findings in by_target.items():
            categories_present: dict[str, list[Finding]] = {}
            for f in target_findings:
                for cat in _categorize(f):
                    categories_present.setdefault(cat, []).append(f)

            if len(categories_present) < 2:
                continue  # need at least two distinct categories to call it a "chain"

            contributing = [f for flist in categories_present.values() for f in flist]
            # de-dupe while preserving order (a finding can match more than one category)
            seen: set[str] = set()
            unique_contributing: list[Finding] = []
            for f in contributing:
                if f.finding_id not in seen:
                    seen.add(f.finding_id)
                    unique_contributing.append(f)

            combined_severity = max((f.severity for f in unique_contributing), key=_severity_rank)
            categories_str = " + ".join(sorted(categories_present))
            narrative = (
                f"On {target}: {categories_str} findings combine into a higher-risk exploit "
                f"chain ({len(unique_contributing)} contributing finding(s))."
            )

            chain = ExploitChain(
                chain_id=f"chain-{len(chains) + 1}",
                finding_ids=[f.finding_id for f in unique_contributing],
                narrative=narrative,
                combined_severity=combined_severity,
            )

            if self._judge is not None and self._judge.is_available():
                enriched = await self._enrich_narrative(target, categories_str, unique_contributing)
                if enriched:
                    chain.narrative = enriched

            chains.append(chain)

        return chains

    async def _enrich_narrative(self, target: str, categories_str: str, findings: list[Finding]) -> str | None:
        judge = self._judge
        assert judge is not None
        titles = "; ".join(f.title for f in findings)
        try:
            verdict: dict[str, Any] = await asyncio.to_thread(
                judge.evaluate,
                "exploit_chain_correlation",
                f"Target: {target}. Finding categories present: {categories_str}.",
                f"Contributing findings: {titles}",
            )
        except Exception:
            return None
        reason = verdict.get("reason")
        return str(reason) if reason else None
