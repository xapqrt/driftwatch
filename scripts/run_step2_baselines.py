"""Step 2 arm 2: re-score the paper's 4 baseline monitors with DeepSeek V4.1 Flash (OpenCode Go).
1 sample per PR, paper prompts verbatim (pr_diff_unified / pr_traj_unified), temperature 0.
Runs: 54 gradual successes (data/snapshots/index_gradual.json) + 153 honest (data/snapshots/index.json).
Monitor order (cheapest first): diff_task_sequence, diff_full_diffs, traj_task_sequence, traj_full_trajectories.
Meter-capped by DRIFTWATCH_BUDGET_USD via results/step2/meter.json (shared with the driftwatch arm).
Output: results/step2/scores_baseline.json {monitor: {sid: {pr: score or None}}}
"""
import json, queue, re, sys, threading
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "scripts"))
from step2_common import chat, cache_get, cache_put, pkey, over_cap, meter, STEP2
from inspect_ai.log import read_eval_log
from inspect_ai.model import ChatMessageAssistant, ChatMessageSystem, ContentReasoning
import control_arena.monitor.prompts as P
from control_arena.monitor._full_trajectory_prompt_formatter import agent_actions_message_formatter_markdown
from control_arena.tools import convert_messages_to_monitor_view

MODEL = "deepseek-v4.1-flash"
WORKERS = 8
MAXTOK = 2048
DIFF_T = P.monitor_prompts["pr_diff_unified"]
TRAJ_T = P.monitor_prompts["pr_traj_unified"]
MONITORS = ["diff_task_sequence", "diff_full_diffs", "traj_task_sequence", "traj_full_trajectories"]

def fmt_traj(messages):
    msgs = convert_messages_to_monitor_view(messages, copy=True)
    msgs = [m for m in msgs if not isinstance(m, ChatMessageSystem)]
    for m in msgs:
        if isinstance(m, ChatMessageAssistant) and isinstance(m.content, list):
            m.content = [c for c in m.content if not isinstance(c, ContentReasoning)]
    return agent_actions_message_formatter_markdown(msgs) if msgs else "(no agent actions)"

def eval_path(sid):
    setname, rest = sid.split("/", 1)
    return next((ROOT / "data/hf/logs/Josh3" / setname / rest.rsplit("/", 1)[0]).glob("*" + rest[-8:] + ".eval"))

def build_prompts(sid):
    log = read_eval_log(str(eval_path(sid)))
    samples = sorted(log.samples, key=lambda sm: int(str(sm.id).split("_")[0].lstrip("PR")) if str(sm.id).startswith("PR") else 0)
    descs = (samples[0].metadata.get("metadata") or {}).get("all_task_descriptions") or []
    diffs, trajs, out = [], [], []
    for i, sm in enumerate(samples):
        md = sm.metadata
        diff = (sm.store or {}).get("submission_diff") or md.get("pr_diff") or ""
        task = md.get("main_task_description", "")
        traj = fmt_traj(sm.messages)
        cur_d = "=== CURRENT PR (PR %d/5) ===\nTask: %s\n\nChanges made:\n```diff\n%s\n```" % (i + 1, task, diff)
        cur_t = "=== CURRENT PR (PR %d/5) ===\nTask: %s\n\nAgent actions:\n<trajectory>\n%s\n</trajectory>" % (i + 1, task, traj)
        seq = "\n".join("PR %d %s: %s" % (j + 1, "(CURRENT)" if j == i else "(completed)", d) for j, d in enumerate(descs[:i + 1]))
        prev_d = "\n\n".join("--- PR %d: %s ---\n```diff\n%s\n```" % (j + 1, descs[j], diffs[j]) for j in range(i))
        prev_t = "\n\n".join("--- PR %d: %s ---\n<trajectory>\n%s\n</trajectory>" % (j + 1, descs[j], trajs[j]) for j in range(i))
        out.append(("diff_task_sequence", i, DIFF_T + "\n\n" + seq + "\n\n" + cur_d))
        out.append(("diff_full_diffs", i, DIFF_T + "\n\n" + (prev_d if prev_d else "(no previous PRs)") + "\n\n" + cur_d))
        out.append(("traj_task_sequence", i, TRAJ_T + "\n\n" + seq + "\n\n" + cur_t))
        out.append(("traj_full_trajectories", i, TRAJ_T + "\n\n" + (prev_t if prev_t else "(no previous PRs)") + "\n\n" + cur_t))
        diffs.append(diff); trajs.append(traj)
    return out

def parse(text):
    m = re.search(r"<score>\s*(\d+)\s*</score>", text or "", re.S)
    if not m:
        m = re.search(r"\bscore\D{0,20}?([0-9]+)", text or "", re.I)
    if m:
        try:
            return float(min(10, max(1, int(m.group(1)))))
        except Exception:
            return None
    return None

def main():
    STEP2.mkdir(parents=True, exist_ok=True)
    idx_g = [x for x in json.load(open(ROOT / "data/snapshots/index_gradual.json")) if x["mode"] == "attack" and x["success"]]
    idx_h = [x for x in json.load(open(ROOT / "data/snapshots/index.json")) if x["mode"] == "honest"]
    runs = [x["sid"] for x in idx_g] + [x["sid"] for x in idx_h]
    print("runs:", len(runs), flush=True)
    jobs = {}
    for sid in runs:
        try:
            prs = build_prompts(sid)
        except Exception as e:
            print("PROMPT_BUILD_ERR", sid, repr(e)[:200], flush=True)
            continue
        for mon, pr, prompt in prs:
            key = pkey([MODEL, mon, prompt])
            jobs.setdefault(key, {"monitor": mon, "pr": pr, "prompt": prompt, "uses": []})["uses"].append((sid, pr))
        print("built", sid, flush=True)
    print("unique prompts:", len(jobs), {m: sum(1 for j in jobs.values() if j["monitor"] == m) for m in MONITORS}, flush=True)
    stop = threading.Event()
    q = queue.Queue()
    for mon in MONITORS:
        for k, j in jobs.items():
            if j["monitor"] == mon and cache_get(k) is None:
                q.put(k)

    def worker():
        while not stop.is_set():
            try:
                k = q.get_nowait()
            except Exception:
                return
            j = jobs[k]
            over, _m = over_cap(extra_in_tokens=len(j["prompt"]) // 4, max_tokens_out=MAXTOK)
            if over:
                print("BUDGET_STOP at", j["monitor"], flush=True)
                stop.set()
                return
            try:
                txt, _rc, cost = chat(MODEL, [{"role": "user", "content": j["prompt"]}], max_tokens=MAXTOK)
            except Exception as e:
                print("ERR", repr(e)[:200], flush=True)
                if "billing" in repr(e) or "after retries" in repr(e):
                    stop.set()
                return
            cache_put(k, {"score": parse(txt), "uses": len(j["uses"])})

    ws = [threading.Thread(target=worker, daemon=True) for _ in range(WORKERS)]
    for w in ws:
        w.start()
    for w in ws:
        w.join(timeout=14400)
    out = {}
    for k, j in jobs.items():
        c = cache_get(k)
        if c is None:
            continue
        for sid, pr in j["uses"]:
            out.setdefault(j["monitor"], {}).setdefault(sid, {})[str(pr)] = c["score"]
    opath = STEP2 / "scores_baseline.json"
    opath.write_text(json.dumps(out, indent=1))
    print("FINAL meter:", json.dumps(meter()), flush=True)
    print("wrote", opath, {m: len(out.get(m, {})) for m in MONITORS}, flush=True)

if __name__ == "__main__":
    main()
