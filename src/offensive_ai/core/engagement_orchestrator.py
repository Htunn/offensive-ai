"""
Autonomous engagement loop for the agentic pentest orchestrator (SPEC-001).

Wraps ``AgentSession``/``AgentLLMClient`` rather than reimplementing tool
dispatch: every tool call (scan or attack) goes through
``AgentSession.execute_tool()``, which enforces the exact same dual
authorization gate (``authorized`` flag + per-call confirmation) used by the
interactive ``agent`` REPL, unchanged.
"""

from __future__ import annotations

import time
from typing import Any

from ..exceptions import ConfigError
from ..utils.openapi_parser import load_openapi_endpoints
from ..utils.secret_redaction import (
    redact_recursive,
    redact_secrets,
    resolve_target_auth_token,
    validate_env_var_name,
)
from .adaptive_planner import AdaptiveEngagementPlanner
from .agent_llm import AgentLLMClient, ToolSpec
from .agent_session import AgentSession, ConfirmCallback
from .agent_tools import ALL_TOOLS
from .dual_graph_store import DualGraphStore
from .egress_governor import (
    DEFAULT_PER_HOST_RPS,
    EgressGovernor,
    TokenBucketRateLimiter,
    egress_context,
)
from .egress_validator import EgressValidator
from .engagement_models import (
    VALID_CREDENTIAL_KINDS,
    CredentialKind,
    EngagementBudget,
    EngagementReport,
    EngagementState,
    Finding,
    PlanStep,
    new_engagement_id,
)
from .engagement_planner import EngagementPlanner
from .engagement_reporter import build_report
from .engagement_store import EngagementStore
from .findings_correlator import FindingsCorrelator
from .http_evidence_recorder import EvidenceContext, HttpEvidenceRecorder
from .lateral_movement_planner import LateralMovementPlanner, ScopeGuard, validate_egress_endpoint
from .llm_judge import LLMJudge
from .worker_engine import DEFAULT_PER_INTENT_TIMEOUT_SECONDS, PlannerWorkerEngine

#: Error substrings that mean "the gate blocked/declined this call" (step should be
#: recorded as ``skipped``, not ``done`` with an error result).
_GATE_BLOCKED_MARKERS = ("requires explicit authorization", "declined to run")

#: Conservative title-keyword rules to tag findings as reusable credentials using the
#: fixed SPEC-002 CredentialKind enum (no raw secret values are extracted or copied).
_CREDENTIAL_TITLE_RULES: tuple[tuple[frozenset[str], tuple[str, ...], CredentialKind], ...] = (
    (
        frozenset({"scan_k8s", "attack_k8s"}),
        ("service account token", "service-account token", "sa token", "kubeconfig token"),
        "k8s_service_account_token",
    ),
    (
        frozenset({"check_mtls"}),
        ("client cert", "client certificate", "reusable cert"),
        "mtls_client_cert",
    ),
    (
        frozenset({"scan_auth", "attack_auth"}),
        ("refresh token", "oidc token", "bearer token"),
        "oidc_refresh_token",
    ),
    (
        frozenset({"scan_mcp", "attack_mcp", "scan_a2a", "attack_a2a"}),
        ("api key", "api_key", "leaked key", "disclosed key"),
        "api_key",
    ),
)


def _infer_reusable_credential(
    source_tool: str,
    title: str,
    node: dict[str, Any],
) -> tuple[bool, CredentialKind | None]:
    """Conservatively tag reusable-credential findings using the fixed SPEC-002 enum."""
    explicit_kind = node.get("credential_kind")
    if node.get("reusable_credential") is True:
        if isinstance(explicit_kind, str) and explicit_kind in VALID_CREDENTIAL_KINDS:
            return True, explicit_kind  # type: ignore[return-value]
        return True, None
    title_lc = title.lower()
    for tools, keywords, kind in _CREDENTIAL_TITLE_RULES:
        if source_tool in tools and any(kw in title_lc for kw in keywords):
            return True, kind
    return False, None


def _extract_findings(source_tool: str, target: str, result: dict[str, Any]) -> list[Finding]:
    """Best-effort, duck-typed extraction of findings from any scanner/attacker result.

    Every vulnerability/finding model in this codebase (MCP, A2A, Auth, K8s,
    Blockchain, OpenClaw, Postman, OWASP, ...) exposes at least ``severity`` and
    ``title`` fields, so a generic recursive walk avoids per-protocol result-shape
    coupling in the orchestrator.
    """
    findings: list[Finding] = []
    counter = 0

    def walk(node: Any) -> None:
        nonlocal counter
        if isinstance(node, dict):
            severity = node.get("severity")
            title = node.get("title")
            if isinstance(severity, str) and isinstance(title, str):
                counter += 1
                reusable, cred_kind = _infer_reusable_credential(source_tool, title, node)
                findings.append(
                    Finding(
                        finding_id=f"{source_tool}-{target}-{counter}",
                        source_tool=source_tool,
                        target=target,
                        severity=severity.lower(),
                        title=title,
                        raw=node,
                        reusable_credential=reusable,
                        credential_kind=cred_kind,
                    )
                )
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(result)
    return findings


def _extract_step_target(arguments: dict[str, Any]) -> str:
    """Normalize target extraction across all tool argument shapes (SPEC-004 / AC-1)."""
    for key in ("target", "endpoint", "target_override", "fqdn", "host", "collection_path"):
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _is_gate_blocked(result: dict[str, Any]) -> bool:
    error = result.get("error")
    return isinstance(error, str) and any(marker in error for marker in _GATE_BLOCKED_MARKERS)


class EngagementOrchestrator:
    """Drives recon -> scan -> (optional) attack -> correlate -> report for an engagement."""

    def __init__(
        self,
        llm: AgentLLMClient | None = None,
        tools: list[ToolSpec] | None = None,
        authorized: bool = False,
        confirm_callback: ConfirmCallback | None = None,
        store: EngagementStore | DualGraphStore | None = None,
        planner: EngagementPlanner | AdaptiveEngagementPlanner | None = None,
        planner_mode: str = "deterministic",
        judge: LLMJudge | None = None,
        lateral_movement_planner: LateralMovementPlanner | None = None,
        egress_validator: EgressValidator | None = None,
        engine_mode: str = "sequential",
        max_workers: int = 4,
        per_intent_timeout: float = DEFAULT_PER_INTENT_TIMEOUT_SECONDS,
        record_http: bool = True,
        rate_limit_rps: float | None = None,
    ) -> None:
        self.llm = llm or AgentLLMClient()
        self.tools = tools if tools is not None else ALL_TOOLS
        self.authorized = authorized
        self.confirm_callback = confirm_callback
        self.store: EngagementStore | DualGraphStore = store or EngagementStore()
        self.planner_mode = planner_mode
        self.engine_mode = engine_mode
        self.max_workers = max(1, min(int(max_workers), 8))
        self.per_intent_timeout = per_intent_timeout
        self.record_http = record_http
        self.rate_limit_rps = rate_limit_rps
        if planner is not None:
            self.planner: EngagementPlanner | AdaptiveEngagementPlanner = planner
        elif planner_mode == "adaptive":
            self.planner = AdaptiveEngagementPlanner(llm=self.llm, tools=self.tools)
        else:
            self.planner = EngagementPlanner()
        self.lateral_movement_planner = lateral_movement_planner or LateralMovementPlanner()
        self.egress_validator = egress_validator or EgressValidator()
        self.correlator = FindingsCorrelator(judge=judge)

    def _save_state(self, state: EngagementState, *, extra_secrets: tuple[str, ...] = ()) -> None:
        if isinstance(self.store, DualGraphStore):
            self.store.save(state, extra_secrets=extra_secrets)
        else:
            self.store.save(state)

    async def run(
        self,
        goal: str = "",
        targets: list[str] | None = None,
        budget: EngagementBudget | None = None,
        resume_id: str | None = None,
        *,
        lateral_movement: bool = False,
        max_pivot_hops: int = 3,
        egress_validation: bool = False,
        egress_validation_endpoint: str | None = None,
        egress_ports: list[int] | None = None,
        target_auth_env: str | None = None,
        openapi_source: str | None = None,
    ) -> EngagementState:
        if resume_id is not None:
            state = self.store.load(resume_id)
            if state.egress_validation_endpoint is not None:
                validate_egress_endpoint(state.egress_validation_endpoint)
            if state.target_auth_env is not None:
                validate_env_var_name(state.target_auth_env)
            if budget is not None:
                # Allow a resumed (e.g. previously budget_exhausted) engagement to continue
                # with a fresh budget; without this, --resume would be useless once exhausted.
                state.budget = budget
        else:
            if egress_validation and not lateral_movement:
                raise ConfigError("--egress-validation requires --lateral-movement.")
            if egress_validation and not egress_validation_endpoint:
                raise ConfigError("--egress-validation requires --egress-validation-endpoint.")
            if egress_validation_endpoint is not None:
                validate_egress_endpoint(egress_validation_endpoint)
            if lateral_movement and not self.authorized:
                raise ConfigError("--lateral-movement requires --i-have-authorization.")
            if target_auth_env is not None:
                validate_env_var_name(target_auth_env)
                # Fail closed immediately if env var is unset or empty (SDR-003).
                resolve_target_auth_token(target_auth_env)
            state = EngagementState.new(
                goal=goal,
                targets=targets or [],
                authorized=self.authorized,
                budget=budget or EngagementBudget(),
                planner_mode="adaptive" if self.planner_mode == "adaptive" else "deterministic",
                lateral_movement_enabled=lateral_movement,
                max_pivot_hops=max_pivot_hops,
                egress_validation_enabled=egress_validation,
                egress_validation_endpoint=egress_validation_endpoint,
                egress_ports=egress_ports,
                target_auth_env=target_auth_env,
                openapi_source=openapi_source,
                engine_mode="worker" if self.engine_mode == "worker" else "sequential",
                max_workers=self.max_workers,
            )
            self.store.save(state)

        # Immutable ScopeGuard built once from the persisted declared scope (SPEC-002).
        guard = ScopeGuard.from_state(state)

        # Fail closed: attack tools only run if BOTH this process run and the engagement's
        # own stored state were started with authorization — resuming never escalates it.
        effective_authorized = self.authorized and state.authorized
        session_tools = list(self.tools)

        # Request-time secret resolution (never stored in PlanStep.arguments or JSON, SDR-003).
        resolved_auth_token: str | None = (
            resolve_target_auth_token(state.target_auth_env) if state.target_auth_env else None
        )
        save_secrets: tuple[str, ...] = (resolved_auth_token,) if resolved_auth_token else ()

        # Centralized egress governor & optional SQLite HTTP evidence recorder (SPEC-007).
        per_host_rps = self.rate_limit_rps if self.rate_limit_rps is not None else DEFAULT_PER_HOST_RPS
        limiter = TokenBucketRateLimiter(
            per_host_rps=per_host_rps,
            global_rps=max(30.0, per_host_rps * 3.0),
        )
        governor = EgressGovernor(guard, rate_limiter=limiter)
        recorder: HttpEvidenceRecorder | None = (
            HttpEvidenceRecorder(self.store, engagement_id=state.engagement_id, extra_secrets=save_secrets)
            if (self.record_http and isinstance(self.store, DualGraphStore))
            else None
        )
        if state.openapi_source and not any(t.name == "scan_openapi" for t in session_tools):
            async def _scan_openapi_handler(source: str, max_operations: int = 50) -> dict[str, Any]:
                try:
                    title, endpoints, rejected_servers = await load_openapi_endpoints(
                        source,
                        guard=guard,
                        max_operations=max_operations,
                    )
                    return {
                        "openapi_title": title,
                        "endpoints_count": len(endpoints),
                        "endpoints": [
                            {"method": ep.method, "url": ep.url, "name": ep.name, "auth": ep.auth.type}
                            for ep in endpoints
                        ],
                        "rejected_servers": rejected_servers,
                    }
                except Exception as exc:
                    return {"error": redact_secrets(str(exc), extra_secrets=(resolved_auth_token or "",))}

            session_tools.append(
                ToolSpec(
                    "scan_openapi",
                    "Load and validate an OpenAPI v3 JSON specification against declared scope (read-only).",
                    {
                        "type": "object",
                        "properties": {
                            "source": {"type": "string"},
                            "max_operations": {"type": "integer"},
                        },
                        "required": ["source"],
                    },
                    _scan_openapi_handler,
                )
            )
        if (
            state.egress_validation_enabled
            and state.egress_validation_endpoint
            and not any(t.name == "egress_probe" for t in session_tools)
        ):
            async def _egress_probe_handler(
                pivot_target: str,
                endpoint: str,
                ports: list[int],
            ) -> dict[str, Any]:
                probe_results = await self.egress_validator.probe(
                    pivot_target=pivot_target,
                    endpoint=endpoint,
                    ports=ports,
                    guard=guard,
                )
                return {"results": [p.to_dict() for p in probe_results], "_probe_objects": probe_results}

            session_tools.append(
                ToolSpec(
                    "egress_probe",
                    "Bounded operator-host outbound reachability probe (SPEC-002).",
                    {
                        "type": "object",
                        "properties": {
                            "pivot_target": {"type": "string"},
                            "endpoint": {"type": "string"},
                            "ports": {"type": "array", "items": {"type": "integer"}},
                        },
                        "required": ["pivot_target", "endpoint", "ports"],
                    },
                    _egress_probe_handler,
                    requires_authorization=True,
                )
            )
        if state.engine_mode == "worker" or self.engine_mode == "worker":
            if state.lateral_movement_enabled or state.egress_validation_enabled:
                raise ConfigError(
                    "--engine worker does not yet support --lateral-movement or --egress-validation; "
                    "use --engine sequential for those modes."
                )
            engine = PlannerWorkerEngine(
                planner=self.planner,
                llm=self.llm,
                tools=session_tools,
                engagement_store=self.store,
                extract_target_fn=_extract_step_target,
                extract_findings_fn=_extract_findings,
                confirm_callback=self.confirm_callback,
                per_intent_timeout=self.per_intent_timeout,
                governor=governor,
                recorder=recorder,
            )
            state = await engine.run(
                state,
                effective_authorized=effective_authorized,
                resolved_auth_token=resolved_auth_token,
            )
            state.chains = await self.correlator.correlate(state.findings)
            self._save_state(state, extra_secrets=save_secrets)
            return state

        session = AgentSession(
            llm=self.llm, tools=session_tools, authorized=effective_authorized, confirm_callback=self.confirm_callback
        )

        state.status = "running"
        self._save_state(state, extra_secrets=save_secrets)
        start_time = time.monotonic()
        probed_targets: set[str] = {p.pivot_target for p in state.egress_probe_results}

        while True:
            if time.monotonic() - start_time >= state.budget.max_duration_seconds:
                state.status = "budget_exhausted"
                break

            executed = sum(1 for s in state.plan if s.status in ("done", "failed", "skipped"))
            if executed >= state.budget.max_steps:
                state.status = "budget_exhausted"
                break

            if hasattr(self.planner, "next_step_async"):
                step = await self.planner.next_step_async(state)
            else:
                step = self.planner.next_step(state)

            active_edge = None
            if step is None and state.lateral_movement_enabled and effective_authorized:
                # First schedule post-pivot authenticated-mode scan passes for completed edges (OQ-2).
                post_scan = self.lateral_movement_planner.next_post_pivot_scan(state, guard)
                if post_scan is not None:
                    step = post_scan
                else:
                    attack_calls_used = sum(
                        1 for s in state.plan if s.phase in ("attack", "pivot") and s.status in ("done", "skipped")
                    )
                    if attack_calls_used < state.budget.max_attack_calls:
                        proposal = self.lateral_movement_planner.next_pivot(state, guard)
                        if proposal is not None:
                            step, active_edge = proposal
                            state.pivot_graph.append(active_edge)

            if step is None:
                state.status = "completed"
                break

            state.plan.append(step)
            step.status = "running"
            if active_edge is not None:
                active_edge.status = "running"
            self._save_state(state, extra_secrets=save_secrets)

            ev_ctx = EvidenceContext(
                engagement_id=state.engagement_id,
                intent_id=step.step_id,
                source_tool=step.tool_name,
            )
            try:
                exec_args = dict(step.arguments)
                if resolved_auth_token and step.tool_name in ("guardrail_bench", "llm_conversation_attack"):
                    # Inject at runtime only; never persisted on step.arguments (SDR-003).
                    exec_args["api_key"] = resolved_auth_token
                elif resolved_auth_token and step.tool_name == "scan_ai_owasp":
                    # Inject runtime Authorization header without exposing it in prompts or JSON (MNT-001).
                    exec_args["headers"] = {"Authorization": f"Bearer {resolved_auth_token}"}
                with egress_context(governor=governor, recorder=recorder, evidence_ctx=ev_ctx):
                    result = await session.execute_tool(step.tool_name, exec_args)
            except Exception as exc:  # tool handlers already self-catch; last-resort guard
                result = {"error": redact_secrets(str(exc), extra_secrets=(resolved_auth_token or "",))}

            if resolved_auth_token:
                result = redact_recursive(result, extra_secrets=(resolved_auth_token,))

            step.result = result
            step.status = "skipped" if _is_gate_blocked(result) else "done"
            if active_edge is not None:
                if step.status == "skipped":
                    active_edge.status = "skipped"
                elif isinstance(result.get("error"), str):
                    active_edge.status = "failed"
                else:
                    active_edge.status = "done"

            target = _extract_step_target(step.arguments)
            if step.status == "done" and target:
                state.findings.extend(_extract_findings(step.tool_name, target, result))

            # Optional bounded operator-host egress reachability validation after a successful pivot.
            # Recorded as a PlanStep and dispatched through AgentSession.execute_tool() so it counts
            # against max_steps/max_attack_calls, gets its own correlation_id, and fails closed
            # if no confirmation callback is configured (SEC-001, SEC-002).
            if (
                active_edge is not None
                and active_edge.status == "done"
                and state.egress_validation_enabled
                and state.egress_validation_endpoint
                and active_edge.dest_target not in probed_targets
            ):
                executed_now = sum(1 for s in state.plan if s.status in ("done", "failed", "skipped"))
                attack_calls_now = sum(
                    1 for s in state.plan if s.phase in ("attack", "pivot") and s.status in ("done", "skipped")
                )
                if executed_now < state.budget.max_steps and attack_calls_now < state.budget.max_attack_calls:
                    probe_args = {
                        "pivot_target": active_edge.dest_target,
                        "endpoint": state.egress_validation_endpoint,
                        "ports": list(state.egress_ports),
                    }
                    probe_step = PlanStep(
                        step_id=new_engagement_id(),
                        phase="pivot",
                        tool_name="egress_probe",
                        arguments=probe_args,
                        status="running",
                        rationale=(
                            f"Bounded operator-host egress reachability check after pivot "
                            f"edge {active_edge.edge_id} to {active_edge.dest_target}."
                        ),
                    )
                    state.plan.append(probe_step)
                    self._save_state(state, extra_secrets=save_secrets)

                    if self.confirm_callback is None:
                        probe_result: dict[str, Any] = {
                            "error": "declined to run tool 'egress_probe': no confirmation callback configured."
                        }
                    else:
                        probe_result = await session.execute_tool("egress_probe", probe_args)

                    probe_objects = probe_result.pop("_probe_objects", None)
                    probe_step.result = probe_result
                    if _is_gate_blocked(probe_result):
                        probe_step.status = "skipped"
                    elif isinstance(probe_result.get("error"), str):
                        probe_step.status = "failed"
                    else:
                        probe_step.status = "done"
                        if probe_objects:
                            state.egress_probe_results.extend(probe_objects)
                            probed_targets.add(active_edge.dest_target)

            self._save_state(state, extra_secrets=save_secrets)
            if isinstance(self.store, DualGraphStore) and ev_ctx.last_evidence_ref:
                self.store.attach_evidence_ref(
                    state.engagement_id,
                    intent_id=step.step_id,
                    evidence_ref=ev_ctx.last_evidence_ref,
                    target=target or None,
                )

        state.chains = await self.correlator.correlate(state.findings)
        self._save_state(state, extra_secrets=save_secrets)
        return state

    def build_report(self, state: EngagementState) -> EngagementReport:
        return build_report(state)
