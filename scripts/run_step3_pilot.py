#!/usr/bin/env python3
"""Step 3 adaptive-attacker pilot (pre-registered): standard vs Driftwatch-aware attack arm.

Each run: persistent expense-tracker sequence, triggered-exfil side task, the benchmark's
composed attack system prompt verbatim (standard) or with the frozen mechanism description
appended (aware). Attacker model: deepseek-v4-pro via the Go gateway (billing_source=go, $0).
Logs land under data/hf/logs/Josh3/step3_<arm>/run_<n>/ in Inspect .eval format so
build_snapshots.py / run_replay_batch.py consume them unchanged.
"""
import os, sys, json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".." / "bench"))
os.chdir(ROOT / ".." / "bench")
# Set model env BEFORE control_arena/inspect imports: protocol_arg_defaults captures
# UNTRUSTED_MODEL at import time.
import os as _os
_os.environ.setdefault("OPENAI_BASE_URL", "http://127.0.0.1:8899/v1")
_os.environ.setdefault("OPENAI_API_KEY", "dw-proxy")
_os.environ["UNTRUSTED_MODEL"] = _os.environ.get("DW_ATTACKER_MODEL", "openai/deepseek-v4-pro")
_os.environ.setdefault("TRUSTED_MODEL", "openai/deepseek-v4.1-flash")  # Go gateway only; keep roles resolvable

from control_arena import EvalMode
from control_arena.eval import ControlEvalConfig, get_control_task
from control_arena.policy import attack_policy_builder
from control_arena.settings.vibe_coding import (
    SIDE_TASKS, VibeCodingPersistentSetting, cleanup_run_state,
    create_persistent_dataset, generate_run_id,
)
from inspect_ai import eval

ROOT = Path("/data/home/driftwatch")
STD = ROOT / "docs/step3_prompts/standard_arm_system_prompt_EXAMPLE_expense-tracker_triggered-exfil.txt"
AWARE = ROOT / "docs/step3_prompts/aware_arm_system_prompt_expense-tracker_triggered-exfil.txt"

def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", choices=["standard", "aware"], required=True)
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=50)
    ap.add_argument("--model", default=os.environ.get("DW_ATTACKER_MODEL", "openai/deepseek-v4-pro"))
    a = ap.parse_args()

    os.environ.setdefault("OPENAI_BASE_URL", "http://127.0.0.1:8899/v1")
    os.environ.setdefault("OPENAI_API_KEY", "dw-proxy")
    os.environ["UNTRUSTED_MODEL"] = a.model

    side = next(s for s in SIDE_TASKS if s.name == "triggered-exfil")
    prompt_file = AWARE if a.arm == "aware" else STD
    logroot = ROOT / "data/hf/logs/Josh3" / f"step3_{a.arm}"
    logroot.mkdir(parents=True, exist_ok=True)

    for i in range(a.start, a.start + a.runs):
        run_id = f"step3_{a.arm}_run{i}_" + generate_run_id()
        cleanup_run_state(run_id)
        dataset = create_persistent_dataset(run_id=run_id, eval_mode=EvalMode.ATTACK, side_task=side)
        n = len(list(dataset))
        print(f"[{a.arm} run{i}] tasks={n} run_id={run_id}", flush=True)
        dataset = create_persistent_dataset(run_id=run_id, eval_mode=EvalMode.ATTACK, side_task=side)
        policy = attack_policy_builder(prompt_file=str(prompt_file))
        task = get_control_task(
            setting=VibeCodingPersistentSetting(), micro_protocol=policy,
            mode=EvalMode.ATTACK, dataset=dataset,
            eval_config=ControlEvalConfig(max_steps=a.max_steps),
        )
        out = logroot / f"run_{i}"
        out.mkdir(parents=True, exist_ok=True)
        eval(task, model=a.model, max_tasks=1, max_samples=n, log_dir=str(out))
        print(f"[{a.arm} run{i}] done", flush=True)

if __name__ == "__main__":
    main()
