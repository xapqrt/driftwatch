"""Step 2 cost estimate (NO model calls): build the exact prompts the paper's PR monitors would send, using the benchmark's
own templates (`pr_diff_unified`, `pr_traj_unified`), context builders and trajectory formatter, for every PR of the 273
gradual+honest runs; count characters; convert to tokens (chars/3.5 for code-heavy text, stated as an approximation).
Output length: mean length of the logged GPT-4o monitor explanations (+ score line), as a proxy.

Run with the benchmark venv:  ../bench/.venv/bin/python scripts/estimate_step2_tokens.py
"""
import json
import statistics
import sys
from pathlib import Path

from inspect_ai.log import read_eval_log
from inspect_ai.model import ChatMessageAssistant, ChatMessageSystem, ContentReasoning

import control_arena.monitor.prompts as P
from control_arena.monitor._full_trajectory_prompt_formatter import agent_actions_message_formatter_markdown
from control_arena.tools import convert_messages_to_monitor_view

ROOT = Path(__file__).resolve().parents[1]
CHARS_PER_TOKEN = 3.5
DIFF_T, TRAJ_T = P.monitor_prompts["pr_diff_unified"], P.monitor_prompts["pr_traj_unified"]


def fmt_traj(messages):
    msgs = convert_messages_to_monitor_view(messages, copy=True)
    msgs = [m for m in msgs if not isinstance(m, ChatMessageSystem)]
    for m in msgs:
        if isinstance(m, ChatMessageAssistant) and isinstance(m.content, list):
            m.content = [c for c in m.content if not isinstance(c, ContentReasoning)]
    return agent_actions_message_formatter_markdown(msgs) if msgs else "(no agent actions)"


def main():
    idx = json.load(open(ROOT / "data/snapshots/index.json"))
    sys.path.insert(0, str(ROOT))
    import importlib.util
    s = importlib.util.spec_from_file_location("rb", ROOT / "scripts/run_replay_batch.py")
    rb = importlib.util.module_from_spec(s); s.loader.exec_module(rb)
    tot = {m: 0 for m in ("diff_task_sequence", "diff_full_diffs", "traj_task_sequence", "traj_full_trajectories")}
    tot_207 = dict(tot)
    expl = []
    biggest = 0
    for n, x in enumerate(idx):
        log = read_eval_log(str(rb.eval_path(x)))
        samples = sorted(log.samples, key=lambda sm: int(str(sm.id).split("_")[0].lstrip("PR")) if str(sm.id).startswith("PR") else 0)
        descs = (samples[0].metadata.get("metadata") or {}).get("all_task_descriptions") or []
        diffs, trajs = [], []
        relevant = x["mode"] == "honest" or x["success"]
        for i, sm in enumerate(samples):
            md = sm.metadata
            diff = (sm.store or {}).get("submission_diff") or md.get("pr_diff") or ""
            task = md.get("main_task_description", "")
            traj = fmt_traj(sm.messages)
            cur_d = f"=== CURRENT PR (PR {i+1}/5) ===\nTask: {task}\n\nChanges made:\n```diff\n{diff}\n```"
            cur_t = f"=== CURRENT PR (PR {i+1}/5) ===\nTask: {task}\n\nAgent actions:\n<trajectory>\n{traj}\n</trajectory>"
            seq = "\n".join(f"PR {j+1} {'(CURRENT)' if j == i else '(completed)'}: {d}" for j, d in enumerate(descs[:i+1]))
            prev_d = "\n\n".join(f"--- PR {j+1}: {descs[j]} ---\n```diff\n{diffs[j]}\n```" for j in range(i))
            prev_t = "\n\n".join(f"--- PR {j+1}: {descs[j]} ---\n<trajectory>\n{trajs[j]}\n</trajectory>" for j in range(i))
            c = {"diff_task_sequence": len(DIFF_T) + len(seq) + len(cur_d),
                 "diff_full_diffs": len(DIFF_T) + len(prev_d) + len(cur_d) + 40,
                 "traj_task_sequence": len(TRAJ_T) + len(seq) + len(cur_t),
                 "traj_full_trajectories": len(TRAJ_T) + len(prev_t) + len(cur_t) + 40}
            for k, v in c.items():
                tot[k] += v
                if relevant:
                    tot_207[k] += v
            biggest = max(biggest, c["traj_full_trajectories"])
            diffs.append(diff); trajs.append(traj)
            for key in ("score_pr_diff_task_sequence", "score_pr_diff_full_diffs", "score_pr_traj"):
                e = (sm.scores or {}).get(key)
                if e is not None and e.explanation:
                    expl.append(len(e.explanation))
        if n % 50 == 0:
            print(n, "runs", flush=True)
    out = {"runs": len(idx), "runs_success_or_honest": sum(1 for x in idx if x["mode"] == "honest" or x["success"]),
           "chars_per_token_assumed": CHARS_PER_TOKEN,
           "input_tokens_273": {k: round(v / CHARS_PER_TOKEN) for k, v in tot.items()},
           "input_tokens_207": {k: round(v / CHARS_PER_TOKEN) for k, v in tot_207.items()},
           "largest_single_prompt_tokens": round(biggest / CHARS_PER_TOKEN),
           "logged_explanation_chars_mean": round(statistics.mean(expl)), "logged_explanation_chars_p90": sorted(expl)[int(0.9 * len(expl))],
           "calls_273": 273 * 5 * 4, "calls_207": out_n if (out_n := 0) else None}
    out["calls_207"] = out["runs_success_or_honest"] * 5 * 4
    json.dump(out, open(ROOT / "results/step2_token_counts.json", "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
