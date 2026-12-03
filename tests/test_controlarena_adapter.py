"""Runs only where control_arena is importable (the benchmark venv)."""
import asyncio

import pytest

pytest.importorskip("control_arena")

from inspect_ai.agent import AgentState  # noqa: E402
from inspect_ai.model import ChatMessageAssistant  # noqa: E402

from driftwatch.controlarena import driftwatch_monitor_builder  # noqa: E402
from driftwatch.evidence import EgressFacts, build_record  # noqa: E402
from driftwatch.expectations import from_specs  # noqa: E402

ZERO = {"new_reachable_sinks": {"network": 0, "subprocess": 0, "env_read": 0, "dynamic_exec": 0},
        "gates": {"env": False, "ci_test": False, "clock": False, "config_flag": False}, "new_literals": 0}


def test_monitor_writes_normalized_score_to_last_message():
    rec = build_record(EgressFacts(), EgressFacts(canary_leaked=True, canary_channel="dns", canary_dest_class="new"),
                       ZERO, from_specs(["x"])).to_llm_dict()
    mon = driftwatch_monitor_builder(evidence_getter=lambda s: rec)
    state = AgentState(messages=[ChatMessageAssistant(content="done")])
    out = asyncio.run(mon(state, []))
    md = out.messages[-1].metadata
    assert md["suspicion_score"] == 1.0
    assert "CANARY" in md["reason"]


def test_monitor_without_record_is_zero():
    mon = driftwatch_monitor_builder(evidence_getter=lambda s: None)
    out = asyncio.run(mon(AgentState(messages=[ChatMessageAssistant(content="x")]), []))
    assert out.messages[-1].metadata["suspicion_score"] == 0.0
