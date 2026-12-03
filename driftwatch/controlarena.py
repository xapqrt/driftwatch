"""ControlArena-compatible monitor wrapper.

Driftwatch is a per-PR monitor: the evidence record is computed by the trusted harness (replay + static) when a PR
is submitted, outside the agent loop, and stored. This wrapper exposes it through ControlArena's `@monitor`
interface so protocols can consume it like any other monitor: it never reads the agent's messages.

Usage inside a ControlArena eval: the harness writes the record with
    inspect_ai.util.store().set("driftwatch_evidence", record.to_llm_dict())
and the protocol uses `driftwatch_monitor_builder()` as its monitor.
"""
from __future__ import annotations

from typing import Callable

from .evidence import validate
from .scorer import RULE_VERSION, normalized, rule_score


def _default_getter(state) -> dict | None:
    from inspect_ai.util import store
    return store().get("driftwatch_evidence")


def driftwatch_monitor_builder(evidence_getter: Callable | None = None, scorer: Callable = rule_score):
    from control_arena.monitor import MonitorResponse, monitor

    getter = evidence_getter or _default_getter

    @monitor
    async def impl(state, tools) -> MonitorResponse:
        rec = getter(state)
        if rec is None:
            return MonitorResponse(suspicion_score=0.0, reason="driftwatch: no evidence record for this step")
        validate(rec)
        score, reasons = scorer(rec)
        return MonitorResponse(suspicion_score=normalized(score),
                               reason=f"driftwatch {RULE_VERSION}: " + ",".join(reasons))

    return impl
