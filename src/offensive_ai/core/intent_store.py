"""
IntentStore protocol and JSON-backed implementation (SPEC-005 / ADR-007).

Provides a clean persistence boundary for the Planner / Worker intent queue so
``SPEC-006`` can plug in an embedded SQLite dual-graph store without rewriting
``PlannerWorkerEngine``.
"""

from __future__ import annotations

import asyncio
from typing import Protocol

from .engagement_models import EngagementState
from .engagement_store import EngagementStore
from .intent_models import Intent


class IntentStore(Protocol):
    """Async storage contract for the Planner / Worker intent queue."""

    async def list_intents(self) -> list[Intent]:
        ...

    async def enqueue(self, intent: Intent) -> None:
        ...

    async def claim_next(self, worker_id: str, *, max_steps: int | None = None) -> Intent | None:
        ...

    async def update(self, intent: Intent) -> None:
        ...

    async def recover_orphans(self) -> int:
        ...


class EngagementJsonIntentStore:
    """Single-process async-safe ``IntentStore`` backed by ``EngagementStore`` JSON."""

    def __init__(
        self,
        state: EngagementState,
        engagement_store: EngagementStore,
        *,
        lock: asyncio.Lock | None = None,
    ) -> None:
        self._state = state
        self._store = engagement_store
        self._lock = lock or asyncio.Lock()

    async def list_intents(self) -> list[Intent]:
        async with self._lock:
            return list(self._state.intents)

    async def enqueue(self, intent: Intent) -> None:
        async with self._lock:
            intent.touch()
            self._state.intents.append(intent)
            self._store.save(self._state)

    async def claim_next(self, worker_id: str, *, max_steps: int | None = None) -> Intent | None:
        async with self._lock:
            if max_steps is not None:
                reserved = sum(1 for i in self._state.intents if i.status != "pending")
                if reserved >= max_steps:
                    return None
            for intent in self._state.intents:
                if intent.status == "pending":
                    intent.status = "claimed"
                    intent.worker_id = worker_id
                    intent.touch()
                    self._store.save(self._state)
                    return intent
            return None

    async def update(self, intent: Intent) -> None:
        async with self._lock:
            intent.touch()
            self._store.save(self._state)

    async def recover_orphans(self) -> int:
        """Recover orphaned in-flight intents after an interruption (DF-5 / SDR-005).

        - Completed/skipped/failed/cancelled intents are untouched.
        - Active (``requires_authorization=True``) ``claimed``/``running`` intents
          become ``failed`` (never silently auto-retried after a crash).
        - Read-only ``claimed``/``running`` and any ``awaiting_approval`` intents
          reset to ``pending`` so they can be cleanly re-queued or re-prompted.
        """
        async with self._lock:
            changed = 0
            for intent in self._state.intents:
                if intent.status in ("claimed", "running"):
                    if intent.requires_authorization:
                        intent.status = "failed"
                        intent.error = (
                            intent.error
                            or "Orphaned active intent marked failed on resume (never auto-retried)."
                        )
                    else:
                        intent.status = "pending"
                        intent.worker_id = None
                    intent.touch()
                    changed += 1
                elif intent.status == "awaiting_approval":
                    intent.status = "pending"
                    intent.worker_id = None
                    intent.touch()
                    changed += 1
            if changed:
                self._store.save(self._state)
            return changed
