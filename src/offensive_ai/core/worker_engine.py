"""
ARTEX-inspired Planner / Worker engine with serialized ApprovalGate (SPEC-005).

Strict role separation:
- The Planner receives only engagement state (zero tool handler callables and
  zero ``AgentSession`` reference — ADR-006) and proposes validated ``Intent``
  objects in batches up to ``max_workers * 2``.
- Disposable async workers claim one ``Intent`` at a time, route active intents
  through a single serialized ``ApprovalGate`` with atomic ``max_attack_calls``
  reservation (SDR-005), execute via ``AgentSession.execute_tool()``, redact
  secrets before persistence, and mirror results back into ``state.plan``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import Callable
from typing import Any

from ..utils.secret_redaction import redact_recursive, redact_secrets, redact_sensitive_args
from .adaptive_planner import AdaptiveEngagementPlanner, PlanProposalValidator
from .agent_llm import AgentLLMClient, ToolSpec
from .agent_session import AgentSession, ConfirmCallback
from .dual_graph_store import DualGraphStore
from .egress_governor import EgressGovernor, egress_context
from .engagement_models import EngagementState, Finding, PlanStep, PlanStepStatus, new_engagement_id
from .engagement_planner import EngagementPlanner
from .engagement_store import EngagementStore
from .http_evidence_recorder import EvidenceContext, HttpEvidenceRecorder
from .intent_models import TERMINAL_INTENT_STATUSES, Intent
from .intent_store import EngagementJsonIntentStore, IntentStore
from .lateral_movement_planner import ScopeGuard
from .sqlite_intent_store import SqliteIntentStore

MAX_WORKERS_CEILING = 8
DEFAULT_PER_INTENT_TIMEOUT_SECONDS = 60.0
MIN_PER_INTENT_TIMEOUT_SECONDS = 5.0
MAX_PER_INTENT_TIMEOUT_SECONDS = 300.0
GRACEFUL_DRAIN_SECONDS = 5.0
MAX_TOTAL_INTENTS = 500

_GATE_BLOCKED_MARKERS = ("requires explicit authorization", "declined to run")


def _normalize_args(arguments: dict[str, Any]) -> str:
    return json.dumps(arguments, sort_keys=True, default=str)


def _is_gate_blocked(result: dict[str, Any]) -> bool:
    error = result.get("error")
    return isinstance(error, str) and any(marker in error for marker in _GATE_BLOCKED_MARKERS)


class ApprovalGate:
    """Serializes human confirmations and atomically reserves ``max_attack_calls`` (ADR-008 / SDR-005)."""

    def __init__(
        self,
        *,
        authorized: bool,
        max_attack_calls: int,
        initial_active_calls: int = 0,
        confirm_callback: ConfirmCallback | None = None,
    ) -> None:
        self._authorized = authorized
        self._max_attack_calls = max_attack_calls
        self._active_calls_reserved = initial_active_calls
        self._confirm_callback = confirm_callback
        self._lock = asyncio.Lock()

    async def request_approval(self, intent: Intent, exec_args: dict[str, Any]) -> tuple[bool, str]:
        """Return ``(approved, denial_reason)`` strictly one call at a time."""
        async with self._lock:
            if not self._authorized:
                return False, f"Tool '{intent.tool_name}' requires explicit authorization."
            if self._active_calls_reserved >= self._max_attack_calls:
                return False, "Active attack call budget exhausted."
            if self._confirm_callback is None:
                return False, f"User declined to run tool '{intent.tool_name}' (no confirmation callback)."
            safe_args = redact_sensitive_args(exec_args)
            approved = bool(await self._confirm_callback(intent.tool_name, safe_args))
            if not approved:
                return False, f"User declined to run tool '{intent.tool_name}'."
            self._active_calls_reserved += 1
            return True, ""


def _build_validated_intent(
    state: EngagementState,
    step: PlanStep,
    *,
    tool_map: dict[str, ToolSpec],
    validator: PlanProposalValidator,
    guard: ScopeGuard,
    seen_keys: set[tuple[str, str]],
) -> Intent | None:
    """Validate a planner-proposed step outside the LLM before enqueueing."""
    norm_args = _normalize_args(step.arguments)
    key = (step.tool_name, norm_args)
    if key in seen_keys:
        return None

    spec = tool_map.get(step.tool_name)
    if spec is None:
        return None

    # Validate target-like arguments against immutable ScopeGuard (Constitution §2)
    for arg_key in ("target", "endpoint", "fqdn", "host", "url", "target_override"):
        val = step.arguments.get(arg_key)
        if isinstance(val, str) and val.strip():
            # Allow exact match or matching declared hostname (for explicit URLs)
            if not guard.is_in_scope(val):
                ok_url, _reason = validator.validate(
                    {"tool_name": step.tool_name, "arguments": step.arguments},
                    state,
                )
                if not ok_url:
                    return None

    ok, _reason = validator.validate(
        {"tool_name": step.tool_name, "arguments": step.arguments},
        state,
    )
    if not ok:
        return None

    seen_keys.add(key)
    return Intent(
        intent_id=new_engagement_id(),
        engagement_id=state.engagement_id,
        phase=step.phase,
        tool_name=step.tool_name,
        arguments=dict(step.arguments),
        requires_authorization=spec.requires_authorization,
        status="pending",
        rationale=step.rationale,
    )


class PlannerWorkerEngine:
    """Runs a Planner -> IntentStore -> bounded concurrent Workers execution loop."""

    def __init__(
        self,
        *,
        planner: EngagementPlanner | AdaptiveEngagementPlanner,
        llm: AgentLLMClient,
        tools: list[ToolSpec],
        engagement_store: EngagementStore | DualGraphStore,
        extract_target_fn: Callable[[dict[str, Any]], str],
        extract_findings_fn: Callable[[str, str, dict[str, Any]], list[Finding]],
        confirm_callback: ConfirmCallback | None = None,
        per_intent_timeout: float = DEFAULT_PER_INTENT_TIMEOUT_SECONDS,
        drain_timeout: float = GRACEFUL_DRAIN_SECONDS,
        intent_store_factory: Callable[[EngagementState, EngagementStore | DualGraphStore, asyncio.Lock], IntentStore] | None = None,
        governor: EgressGovernor | None = None,
        recorder: HttpEvidenceRecorder | None = None,
    ) -> None:
        # Planner intentionally holds NO tool handlers or AgentSession handle (ADR-006).
        self._planner = planner
        self._llm = llm
        self._tools = list(tools)
        self._tool_map = {t.name: t for t in tools}
        self._validator = PlanProposalValidator(self._tools)
        self._engagement_store = engagement_store
        self._extract_target = extract_target_fn
        self._extract_findings = extract_findings_fn
        self._confirm_callback = confirm_callback
        self._per_intent_timeout = max(
            MIN_PER_INTENT_TIMEOUT_SECONDS,
            min(float(per_intent_timeout), MAX_PER_INTENT_TIMEOUT_SECONDS),
        )
        self._drain_timeout = max(0.5, float(drain_timeout))
        self._intent_store_factory = intent_store_factory
        self._governor = governor
        self._recorder = recorder

    def _seen_keys(self, state: EngagementState) -> set[tuple[str, str]]:
        keys: set[tuple[str, str]] = set()
        for s in state.plan:
            keys.add((s.tool_name, _normalize_args(s.arguments)))
        for intent in state.intents:
            keys.add((intent.tool_name, _normalize_args(intent.arguments)))
        return keys

    def _snapshot_for_planner(self, state: EngagementState) -> EngagementState:
        """Return a shallow state view combining executed steps and active intents for dedup."""
        synthetic_plan = list(state.plan)
        existing_ids = {s.step_id for s in synthetic_plan}
        for intent in state.intents:
            if intent.intent_id in existing_ids:
                continue
            if intent.status not in TERMINAL_INTENT_STATUSES:
                synthetic_plan.append(
                    PlanStep(
                        step_id=intent.intent_id,
                        phase=intent.phase,
                        tool_name=intent.tool_name,
                        arguments=dict(intent.arguments),
                        status="running",
                        rationale=intent.rationale,
                    )
                )
        return EngagementState(
            engagement_id=state.engagement_id,
            goal=state.goal,
            scope=state.scope,
            authorized=state.authorized,
            created_at=state.created_at,
            updated_at=state.updated_at,
            status=state.status,
            budget=state.budget,
            plan=synthetic_plan,
            findings=list(state.findings),
            chains=list(state.chains),
            planner_mode=state.planner_mode,
            planner_rejections=list(state.planner_rejections),
            planner_fallback_count=state.planner_fallback_count,
            lateral_movement_enabled=state.lateral_movement_enabled,
            max_pivot_hops=state.max_pivot_hops,
            pivot_graph=list(state.pivot_graph),
            hop_budget_exhausted=state.hop_budget_exhausted,
            egress_validation_enabled=state.egress_validation_enabled,
            egress_validation_endpoint=state.egress_validation_endpoint,
            egress_ports=list(state.egress_ports),
            egress_probe_results=list(state.egress_probe_results),
            target_auth_env=state.target_auth_env,
            openapi_source=state.openapi_source,
            engine_mode=state.engine_mode,
            max_workers=state.max_workers,
            intents=list(state.intents),
            schema_version=state.schema_version,
        )

    async def _plan_batch(
        self,
        state: EngagementState,
        guard: ScopeGuard,
        intent_store: IntentStore,
        *,
        batch_limit: int,
    ) -> int:
        added = 0
        seen_keys = self._seen_keys(state)
        while added < batch_limit and len(state.intents) < MAX_TOTAL_INTENTS:
            snapshot = self._snapshot_for_planner(state)
            if isinstance(self._planner, AdaptiveEngagementPlanner):
                step = await self._planner.next_step_async(snapshot)
                # Copy planner telemetry back onto real state
                state.planner_rejections = snapshot.planner_rejections
                state.planner_fallback_count = snapshot.planner_fallback_count
            else:
                step = self._planner.next_step(snapshot)
            if step is None:
                break
            intent = _build_validated_intent(
                state,
                step,
                tool_map=self._tool_map,
                validator=self._validator,
                guard=guard,
                seen_keys=seen_keys,
            )
            if intent is None:
                break
            await intent_store.enqueue(intent)
            added += 1
        return added

    async def run(
        self,
        state: EngagementState,
        *,
        effective_authorized: bool,
        resolved_auth_token: str | None = None,
    ) -> EngagementState:
        state_lock = asyncio.Lock()
        guard = ScopeGuard.from_state(state)
        intent_store: IntentStore
        if self._intent_store_factory is not None:
            intent_store = self._intent_store_factory(state, self._engagement_store, state_lock)
        elif isinstance(self._engagement_store, DualGraphStore):
            extra = (resolved_auth_token,) if resolved_auth_token else ()
            intent_store = SqliteIntentStore(state, self._engagement_store, lock=state_lock, extra_secrets=extra)
        else:
            intent_store = EngagementJsonIntentStore(state, self._engagement_store, lock=state_lock)

        # Recover orphaned intents left over from any prior interruption (AC-5 / DF-5).
        await intent_store.recover_orphans()

        num_workers = max(1, min(int(state.max_workers), MAX_WORKERS_CEILING))
        initial_active = sum(
            1 for s in state.plan if s.phase in ("attack", "pivot") and s.status in ("done", "skipped")
        )
        approval_gate = ApprovalGate(
            authorized=effective_authorized,
            max_attack_calls=state.budget.max_attack_calls,
            initial_active_calls=initial_active,
            confirm_callback=self._confirm_callback,
        )

        # Create a single-shot pre-approved session used ONLY after ApprovalGate succeeds,
        # preserving AgentSession's public signature and audit logging unchanged (ADR-008).
        async def _already_approved(_name: str, _args: dict[str, Any]) -> bool:
            return True

        approved_session = AgentSession(
            llm=self._llm,
            tools=self._tools,
            authorized=effective_authorized,
            confirm_callback=_already_approved,
        )

        save_secrets: tuple[str, ...] = (resolved_auth_token,) if resolved_auth_token else ()

        async def _save_state() -> None:
            if isinstance(self._engagement_store, DualGraphStore):
                await asyncio.to_thread(self._engagement_store.save, state, extra_secrets=save_secrets)
            else:
                self._engagement_store.save(state)

        state.status = "running"
        await _save_state()
        start_time = time.monotonic()
        budget_hit = asyncio.Event()
        stop_workers = asyncio.Event()

        def _budget_exceeded() -> bool:
            if time.monotonic() - start_time >= state.budget.max_duration_seconds:
                return True
            reserved = sum(1 for i in state.intents if i.status != "pending")
            return reserved >= state.budget.max_steps

        async def _mirror_to_plan(intent: Intent) -> None:
            async with state_lock:
                plan_status: PlanStepStatus = (
                    "done" if intent.status == "done" else ("skipped" if intent.status == "skipped" else "failed")
                )
                step = PlanStep(
                    step_id=intent.intent_id,
                    phase=intent.phase,
                    tool_name=intent.tool_name,
                    arguments=dict(intent.arguments),
                    status=plan_status,
                    result=intent.result,
                    rationale=intent.rationale,
                )
                state.plan.append(step)
                if intent.status == "done" and intent.result is not None:
                    target = self._extract_target(intent.arguments)
                    if target:
                        state.findings.extend(
                            self._extract_findings(intent.tool_name, target, intent.result)
                        )
                await _save_state()

        async def _worker(worker_id: str) -> None:
            while not stop_workers.is_set() and not budget_hit.is_set():
                if _budget_exceeded():
                    budget_hit.set()
                    return
                intent = await intent_store.claim_next(worker_id, max_steps=state.budget.max_steps)
                if intent is None:
                    if _budget_exceeded():
                        budget_hit.set()
                    return
                exec_args = dict(intent.arguments)
                if resolved_auth_token and intent.tool_name in ("guardrail_bench", "llm_conversation_attack"):
                    exec_args["api_key"] = resolved_auth_token
                elif resolved_auth_token and intent.tool_name == "scan_ai_owasp":
                    exec_args["headers"] = {"Authorization": f"Bearer {resolved_auth_token}"}

                if intent.requires_authorization:
                    intent.status = "awaiting_approval"
                    await intent_store.update(intent)
                    approved, reason = await approval_gate.request_approval(intent, exec_args)
                    if not approved:
                        intent.status = "skipped"
                        intent.result = {"error": reason}
                        intent.error = reason
                        await intent_store.update(intent)
                        await _mirror_to_plan(intent)
                        continue

                intent.status = "running"
                await intent_store.update(intent)

                ev_ctx = EvidenceContext(
                    engagement_id=state.engagement_id,
                    intent_id=intent.intent_id,
                    source_tool=intent.tool_name,
                )
                try:
                    with egress_context(
                        governor=self._governor,
                        recorder=self._recorder,
                        evidence_ctx=ev_ctx,
                    ):
                        raw_result = await asyncio.wait_for(
                            approved_session.execute_tool(intent.tool_name, exec_args),
                            timeout=self._per_intent_timeout,
                        )
                    result = (
                        redact_recursive(raw_result, extra_secrets=(resolved_auth_token,))
                        if resolved_auth_token
                        else raw_result
                    )
                    intent.result = result
                    if _is_gate_blocked(result):
                        intent.status = "skipped"
                    elif isinstance(result.get("error"), str):
                        intent.status = "failed"
                        intent.error = result["error"]
                    else:
                        intent.status = "done"
                except asyncio.TimeoutError:
                    intent.status = "failed"
                    intent.error = f"Intent timed out after {self._per_intent_timeout}s"
                    intent.result = {"error": intent.error}
                except asyncio.CancelledError:
                    intent.status = "cancelled"
                    intent.error = "Cancelled during graceful drain"
                    await intent_store.update(intent)
                    raise
                except Exception as exc:  # noqa: BLE001 — isolate single worker failures
                    err = redact_secrets(str(exc), extra_secrets=(resolved_auth_token or "",))
                    intent.status = "failed"
                    intent.error = err
                    intent.result = {"error": err}

                await intent_store.update(intent)
                await _mirror_to_plan(intent)
                if isinstance(self._engagement_store, DualGraphStore) and ev_ctx.last_evidence_ref:
                    target = self._extract_target(intent.arguments)
                    await asyncio.to_thread(
                        self._engagement_store.attach_evidence_ref,
                        state.engagement_id,
                        intent_id=intent.intent_id,
                        evidence_ref=ev_ctx.last_evidence_ref,
                        target=target or None,
                    )

        try:
            while not budget_hit.is_set():
                if _budget_exceeded():
                    budget_hit.set()
                    break

                pending_count = sum(1 for i in state.intents if i.status == "pending")
                if pending_count == 0:
                    added = await self._plan_batch(
                        state,
                        guard,
                        intent_store,
                        batch_limit=num_workers * 2,
                    )
                    if added == 0:
                        break

                tasks = [
                    asyncio.create_task(_worker(f"worker-{idx + 1}"))
                    for idx in range(num_workers)
                ]
                remaining = max(0.0, state.budget.max_duration_seconds - (time.monotonic() - start_time))
                done, pending = await asyncio.wait(tasks, timeout=remaining, return_when=asyncio.ALL_COMPLETED)
                for t in done:
                    with contextlib.suppress(asyncio.CancelledError):
                        exc = t.exception()
                        if exc is not None:
                            raise exc
                if pending:
                    budget_hit.set()
                    stop_workers.set()
                    drain_done, still_pending = await asyncio.wait(pending, timeout=self._drain_timeout)
                    for t in drain_done:
                        with contextlib.suppress(asyncio.CancelledError):
                            exc = t.exception()
                            if exc is not None:
                                raise exc
                    for t in still_pending:
                        t.cancel()
                    for t in still_pending:
                        with contextlib.suppress(asyncio.CancelledError):
                            await t

            state.status = "budget_exhausted" if budget_hit.is_set() else "completed"
        except asyncio.CancelledError:
            stop_workers.set()
            state.status = "budget_exhausted"
            raise
        finally:
            await _save_state()

        return state
