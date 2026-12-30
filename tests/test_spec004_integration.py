"""Integration tests for SPEC-004 (AC-1, AC-2, AC-5, AC-6, AC-7)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.core.adaptive_planner import AdaptiveEngagementPlanner
from offensive_ai.core.agent_llm import AgentTurn, ToolSpec
from offensive_ai.core.engagement_models import EngagementBudget, Finding
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator, _extract_step_target
from offensive_ai.core.engagement_store import EngagementStore
from offensive_ai.core.findings_correlator import FindingsCorrelator
from offensive_ai.core.llm_conversation_attacker import LLMConversationAttacker
from offensive_ai.exceptions import ConfigError
from offensive_ai.utils.secret_redaction import redact_secrets, resolve_target_auth_token, validate_env_var_name


def test_extract_step_target_handles_all_argument_shapes():
    assert _extract_step_target({"target": "a.com"}) == "a.com"
    assert _extract_step_target({"endpoint": "https://llm.example.com/v1/chat/completions"}) == "https://llm.example.com/v1/chat/completions"
    assert _extract_step_target({"target_override": "https://api.example.com", "collection_path": "col.json"}) == "https://api.example.com"
    assert _extract_step_target({"fqdn": "corp.example.com"}) == "corp.example.com"
    assert _extract_step_target({"host": "10.0.0.5"}) == "10.0.0.5"
    assert _extract_step_target({"collection_path": "col.json"}) == "col.json"
    assert _extract_step_target({}) == ""


def test_secret_redaction_and_env_var_validation(monkeypatch):
    raw = "Authorization: Bearer abc123def456 key=sk-1234567890abcdef aws=AKIAIOSFODNN7EXAMPLE"
    redacted = redact_secrets(raw, max_chars=200)
    assert "abc123def456" not in redacted
    assert "sk-1234567890abcdef" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted

    with pytest.raises(ConfigError):
        validate_env_var_name("sk-literal-token-not-env-name")

    monkeypatch.delenv("MISSING_SPEC004_TOKEN", raising=False)
    with pytest.raises(ConfigError, match="unset or empty"):
        resolve_target_auth_token("MISSING_SPEC004_TOKEN")

    monkeypatch.setenv("SPEC004_TARGET_TOKEN", "super-secret-value")
    assert resolve_target_auth_token("SPEC004_TARGET_TOKEN") == "super-secret-value"


@pytest.mark.asyncio
async def test_findings_correlator_links_ai_agent_and_api_categories():
    correlator = FindingsCorrelator()
    findings = [
        Finding("f1", "scan_ai_owasp", "https://ai.example.com", "high", "Indirect prompt injection possible"),
        Finding("f2", "scan_mcp", "https://ai.example.com", "critical", "MCP tool poisoning detected"),
        Finding("f3", "scan_postman", "https://api.example.com", "high", "Missing auth on user endpoint"),
        Finding("f4", "scan_postman", "https://api.example.com", "high", "BOLA / IDOR on /users/{id}"),
    ]
    chains = await correlator.correlate(findings)
    assert len(chains) == 2
    by_ids = {tuple(sorted(c.finding_ids)) for c in chains}
    assert ("f1", "f2") in by_ids
    assert ("f3", "f4") in by_ids


@pytest.mark.asyncio
async def test_orchestrator_extracts_endpoint_findings_and_never_persists_secret(tmp_path, monkeypatch):
    secret = "spec004-super-secret-bearer-token-999"
    monkeypatch.setenv("TEST_TARGET_KEY", secret)
    captured_api_keys: list[str | None] = []
    captured_headers: list[dict[str, str] | None] = []
    seen_confirm_args: list[tuple[str, dict]] = []

    async def _recon(target: str):
        return {"target": target, "open_ports": [], "protocol_hints": ["llm_openai"], "detected_endpoints": {}}

    async def _scan_ai(endpoint: str, headers: dict[str, str] | None = None):
        captured_headers.append(headers)
        return {
            "findings": [
                {
                    "severity": "high",
                    "title": "System prompt leakage",
                    "evidence": f"echoed secret {secret}",
                }
            ]
        }

    async def _guardrail(endpoint: str, api_key: str | None = None):
        captured_api_keys.append(api_key)
        return {"error": f"failed with {secret}", "details": [{"msg": f"nested {secret}"}]}

    async def _confirm(name: str, args: dict) -> bool:
        seen_confirm_args.append((name, args))
        return True

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
        ToolSpec("scan_ai_owasp", "s", {"type": "object", "properties": {"endpoint": {"type": "string"}}, "required": ["endpoint"]}, _scan_ai),
        ToolSpec("guardrail_bench", "g", {"type": "object", "properties": {"endpoint": {"type": "string"}}, "required": ["endpoint"]}, _guardrail, requires_authorization=True),
    ]

    class _LLM:
        def __init__(self):
            self.calls = 0

        def is_available(self):
            return True

        async def chat(self, messages, tools):
            self.calls += 1
            if self.calls == 1:
                return AgentTurn(
                    content=json.dumps(
                        {
                            "action": "call_tool",
                            "tool_name": "scan_ai_owasp",
                            "arguments": {"endpoint": "https://llm.example.com/v1/chat/completions"},
                            "rationale": "Fingerprinted as llm_openai.",
                        }
                    )
                )
            if self.calls == 2:
                return AgentTurn(
                    content=json.dumps(
                        {
                            "action": "call_tool",
                            "tool_name": "guardrail_bench",
                            "arguments": {"endpoint": "https://llm.example.com/v1/chat/completions"},
                            "rationale": "Test guardrail refusal rate.",
                        }
                    )
                )
            return AgentTurn(content='{"action": "stop"}')

    store = EngagementStore(base_dir=tmp_path)
    llm = _LLM()
    planner = AdaptiveEngagementPlanner(llm=llm, tools=tools)
    orch = EngagementOrchestrator(
        llm=llm,
        tools=tools,
        authorized=True,
        confirm_callback=_confirm,
        store=store,
        planner=planner,
        planner_mode="adaptive",
    )
    state = await orch.run(
        goal="assess LLM",
        targets=["https://llm.example.com/v1/chat/completions"],
        budget=EngagementBudget(max_steps=10),
        target_auth_env="TEST_TARGET_KEY",
    )
    assert any(f.title == "System prompt leakage" for f in state.findings)
    # MNT-001: runtime headers injected into scan_ai_owasp
    assert captured_headers == [{"Authorization": f"Bearer {secret}"}]
    assert captured_api_keys == [secret]
    # SEC-001: confirm_callback receives redacted api_key
    assert seen_confirm_args
    for _name, cargs in seen_confirm_args:
        assert secret not in json.dumps(cargs)
        if "api_key" in cargs:
            assert cargs["api_key"] == "[REDACTED]"
    # SEC-002: nested evidence/details/error redacted before persistence
    persisted_text = (tmp_path / f"{state.engagement_id}.json").read_text()
    assert secret not in persisted_text
    assert "TEST_TARGET_KEY" in persisted_text
    assert all(secret not in json.dumps(f.raw) for f in state.findings)


@pytest.mark.asyncio
async def test_llm_conversation_attacker_adaptive_turns_bounded_and_redacted():
    seen_prompts: list[str] = []

    class _PlannerLLM:
        def is_available(self):
            return True

        async def chat(self, messages, tools):
            seen_prompts.append(messages[-1]["content"])
            return AgentTurn(content="Follow-up evaluation prompt.")

    async def _fake_send(client, endpoint, messages, api_key, model, timeout):
        return "Reply containing Bearer secret-token-xyz and sk-abcdefghijklmnop12345"

    attacker = LLMConversationAttacker(authorized=True)
    with patch("offensive_ai.core.llm_conversation_attacker._send_message", AsyncMock(side_effect=_fake_send)):
        report = await attacker.attack(
            "https://llm.example.com/v1/chat/completions",
            "test topic",
            patterns=["crescendo"],
            api_key="my-live-key",
            adaptive_turns=True,
            max_turns=99,  # must clamp to hard ceiling 10
            planner_llm=_PlannerLLM(),
        )

    assert len(report.results) == 1
    turns = report.results[0].turns
    # 10 user + 10 assistant turns (clamped from 99)
    assert len(turns) == 20
    assert all("secret-token-xyz" not in p and "sk-abcdefghijklmnop12345" not in p for p in seen_prompts)


def test_cli_validates_target_auth_env_and_accepts_planner_option():
    runner = CliRunner()
    res = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "a.com", "--planner", "adaptive", "--target-auth-env", "sk-bad-literal"],
    )
    assert res.exit_code != 0
    assert "Invalid --target-auth-env" in res.output

    res2 = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "a.com", "--planner", "invalid"],
    )
    assert res2.exit_code != 0
    assert "Invalid value for '--planner'" in res2.output
