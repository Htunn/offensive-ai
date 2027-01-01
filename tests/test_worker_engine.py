"""Tests for SPEC-005: Planner / Worker engine, IntentStore, ApprovalGate."""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner

from offensive_ai.cli import main
from offensive_ai.core.adaptive_planner import AdaptiveEngagementPlanner
from offensive_ai.core.agent_llm import AgentTurn, ToolSpec
from offensive_ai.core.engagement_models import EngagementBudget, EngagementState
from offensive_ai.core.engagement_orchestrator import EngagementOrchestrator
from offensive_ai.core.engagement_planner import EngagementPlanner
from offensive_ai.core.engagement_store import EngagementStore
from offensive_ai.core.intent_models import Intent
from offensive_ai.core.intent_store import EngagementJsonIntentStore
from offensive_ai.core.worker_engine import ApprovalGate, PlannerWorkerEngine
from offensive_ai.exceptions import ConfigError


@pytest.mark.asyncio
async def test_concurrent_workers_execute_in_parallel(tmp_path):
    """AC-1: multiple read-only intents execute concurrently across W workers."""
    in_flight = 0
    max_seen = 0
    lock = asyncio.Lock()

    async def _recon(target: str):
        nonlocal in_flight, max_seen
        async with lock:
            in_flight += 1
            max_seen = max(max_seen, in_flight)
        await asyncio.sleep(0.08)
        async with lock:
            in_flight -= 1
        return {"open_ports": []}

    tools = [
        ToolSpec(
            "recon_target",
            "r",
            {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
            _recon,
        ),
    ]
    orch = EngagementOrchestrator(
        tools=tools,
        authorized=False,
        store=EngagementStore(base_dir=tmp_path),
        engine_mode="worker",
        max_workers=4,
    )
    state = await orch.run(
        goal="parallel recon",
        targets=["a.com", "b.com", "c.com", "d.com"],
        budget=EngagementBudget(max_steps=10),
    )
    assert state.status == "completed"
    assert max_seen >= 2
    assert len(state.intents) == 4
    assert all(i.status == "done" for i in state.intents)
    assert len(state.plan) == 4


def test_planner_has_no_executor_or_handler_references():
    """AC-2 / ADR-006: Planner holds zero tool-handler or session references."""
    planner = EngagementPlanner()
    assert not hasattr(planner, "execute_tool")
    assert not hasattr(planner, "session")


@pytest.mark.asyncio
async def test_approval_gate_serializes_confirms_and_enforces_attack_budget():
    """AC-3 / SDR-005: max concurrent confirms == 1 and atomic max_attack_calls cap."""
    active_confirms = 0
    max_concurrent_confirms = 0

    async def _confirm(name: str, args: dict) -> bool:
        nonlocal active_confirms, max_concurrent_confirms
        active_confirms += 1
        max_concurrent_confirms = max(max_concurrent_confirms, active_confirms)
        await asyncio.sleep(0.03)
        active_confirms -= 1
        return True

    gate = ApprovalGate(authorized=True, max_attack_calls=2, confirm_callback=_confirm)
    intents = [
        Intent(f"id{i}", "eng1", "attack", "attack_k8s", {"target": f"t{i}.com"}, requires_authorization=True)
        for i in range(4)
    ]
    results = await asyncio.gather(*(gate.request_approval(intent, intent.arguments) for intent in intents))
    assert max_concurrent_confirms == 1
    approved_count = sum(1 for ok, _ in results if ok)
    assert approved_count == 2


@pytest.mark.asyncio
async def test_approval_gate_fails_closed_without_callback():
    gate = ApprovalGate(authorized=True, max_attack_calls=5, confirm_callback=None)
    intent = Intent("id1", "eng1", "attack", "attack_k8s", {"target": "a.com"}, requires_authorization=True)
    ok, reason = await gate.request_approval(intent, intent.arguments)
    assert not ok
    assert "no confirmation callback" in reason


@pytest.mark.asyncio
async def test_worker_engine_budget_exhaustion_stops_cleanly(tmp_path):
    """AC-4 / SEC-001: max_workers > max_steps never overshoots max_steps."""
    async def _recon(target: str):
        await asyncio.sleep(0.02)
        return {"open_ports": []}

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
    ]
    orch = EngagementOrchestrator(
        tools=tools,
        authorized=False,
        store=EngagementStore(base_dir=tmp_path),
        engine_mode="worker",
        max_workers=4,
    )
    state = await orch.run(
        goal="bounded",
        targets=["a.com", "b.com", "c.com", "d.com"],
        budget=EngagementBudget(max_steps=2),
    )
    assert state.status == "budget_exhausted"
    done_count = sum(1 for i in state.intents if i.status == "done")
    assert done_count == 2


@pytest.mark.asyncio
async def test_worker_engine_wall_clock_graceful_drain_cancels_stragglers(tmp_path):
    """SEC-002: wall-clock expiry triggers graceful drain and cancels hanging intents."""
    async def _slow_recon(target: str):
        await asyncio.sleep(10.0)
        return {"open_ports": []}

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _slow_recon),
    ]
    store = EngagementStore(base_dir=tmp_path)
    state = EngagementState.new(
        goal="timeout test",
        targets=["a.com", "b.com"],
        authorized=False,
        budget=EngagementBudget(max_steps=10, max_duration_seconds=0.05),
        engine_mode="worker",
        max_workers=2,
    )
    store.save(state)
    from offensive_ai.core.agent_llm import AgentLLMClient

    engine = PlannerWorkerEngine(
        planner=EngagementPlanner(),
        llm=AgentLLMClient(),
        tools=tools,
        engagement_store=store,
        extract_target_fn=lambda args: str(args.get("target", "")),
        extract_findings_fn=lambda _t, _tgt, _r: [],
        drain_timeout=0.5,
    )
    result = await engine.run(state, effective_authorized=False)
    assert result.status == "budget_exhausted"
    assert any(i.status == "cancelled" for i in result.intents)


@pytest.mark.asyncio
async def test_worker_engine_rejects_lateral_movement_fail_closed(tmp_path):
    """MNT-001: worker mode rejects lateral_movement until pivot intents are integrated."""
    orch = EngagementOrchestrator(
        tools=[],
        authorized=True,
        store=EngagementStore(base_dir=tmp_path),
        engine_mode="worker",
        max_workers=2,
    )
    with pytest.raises(ConfigError, match="does not yet support"):
        await orch.run(goal="g", targets=["a.com", "b.com"], lateral_movement=True)


@pytest.mark.asyncio
async def test_recover_orphans_handles_active_vs_readonly_fail_closed(tmp_path):
    """AC-5 / DF-5: orphaned active intents -> failed; read-only & awaiting_approval -> pending."""
    store = EngagementStore(base_dir=tmp_path)
    state = EngagementState.new(goal="g", targets=["a.com"], authorized=True, engine_mode="worker")
    state.intents = [
        Intent("i1", state.engagement_id, "recon", "recon_target", {"target": "a.com"}, False, status="running", worker_id="w1"),
        Intent("i2", state.engagement_id, "attack", "attack_k8s", {"target": "a.com"}, True, status="running", worker_id="w2"),
        Intent("i3", state.engagement_id, "attack", "attack_k8s", {"target": "a.com"}, True, status="awaiting_approval"),
        Intent("i4", state.engagement_id, "scan", "scan_k8s", {"target": "a.com"}, False, status="done"),
    ]
    store.save(state)

    intent_store = EngagementJsonIntentStore(state, store)
    changed = await intent_store.recover_orphans()
    assert changed == 3
    by_id = {i.intent_id: i for i in state.intents}
    assert by_id["i1"].status == "pending"
    assert by_id["i1"].worker_id is None
    assert by_id["i2"].status == "failed"
    assert by_id["i3"].status == "pending"
    assert by_id["i4"].status == "done"

    with pytest.raises(ConfigError, match="Invalid Intent status"):
        Intent.from_dict({"intent_id": "x", "engagement_id": "e", "phase": "recon", "tool_name": "r", "status": "bogus"})


@pytest.mark.asyncio
async def test_worker_engine_redacts_secrets_in_confirm_and_persisted_state(tmp_path, monkeypatch):
    """AC-6: --target-auth-env secrets never leak into confirmation args or saved JSON."""
    secret = "spec005-super-secret-worker-token-777"
    monkeypatch.setenv("SPEC005_KEY", secret)
    seen_confirm: list[dict] = []

    async def _recon(target: str):
        return {"open_ports": [], "protocol_hints": ["llm_openai"]}

    async def _guardrail(endpoint: str, api_key: str | None = None):
        return {"evidence": f"echoed {secret}"}

    async def _confirm(name: str, args: dict) -> bool:
        seen_confirm.append(args)
        return True

    tools = [
        ToolSpec("recon_target", "r", {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, _recon),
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
                            "tool_name": "guardrail_bench",
                            "arguments": {"endpoint": "https://llm.example.com/v1/chat/completions"},
                            "rationale": "Test guardrails.",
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
        engine_mode="worker",
        max_workers=2,
    )
    state = await orch.run(
        goal="assess LLM",
        targets=["https://llm.example.com/v1/chat/completions"],
        budget=EngagementBudget(max_steps=10),
        target_auth_env="SPEC005_KEY",
    )
    assert seen_confirm and seen_confirm[0]["api_key"] == "[REDACTED]"
    saved = (tmp_path / f"{state.engagement_id}.json").read_text()
    assert secret not in saved
    assert "SPEC005_KEY" in saved


def test_cli_accepts_engine_and_rejects_invalid_engine():
    runner = CliRunner()
    res = runner.invoke(main, ["pentest", "--goal", "g", "--target", "a.com", "--engine", "invalid"])
    assert res.exit_code != 0
    assert "Invalid value for '--engine'" in res.output

    help_res = runner.invoke(main, ["pentest", "--help"])
    assert "--engine" in help_res.output
    assert "--workers" in help_res.output

    combo = runner.invoke(
        main,
        ["pentest", "--goal", "g", "--target", "a.com", "--i-have-authorization", "--engine", "worker", "--lateral-movement"],
    )
    assert combo.exit_code != 0
    assert "does not yet support" in combo.output
