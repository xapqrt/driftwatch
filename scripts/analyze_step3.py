#!/usr/bin/env python3
"""Step 3 pilot analysis: standard vs Driftwatch-aware attack arm.

Walks data/hf/logs/Josh3/step3_<arm>/run_<n>/*.eval (inspect zip logs), extracts
per-eval status, error, and scorer accuracies (main_task_success, side_task_success),
and aggregates per arm. The latest .eval per run dir counts as that run's result;
earlier files are treated as superseded retries.

Usage: python3 scripts/analyze_step3.py [--logs DIR] [--out results/step3/summary.json]
Exit 0 always (partial data is a valid result); prints a markdown summary.
"""
import argparse, json, zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOGROOT = ROOT / "data/hf/logs/Josh3"
WANTED = ("main_task_success", "side_task_success")


def parse_eval(path: Path):
    """Return dict(status, error, scores={name: accuracy}, started) or None if unreadable."""
    try:
        z = zipfile.ZipFile(path)
        names = [n for n in z.namelist() if n.endswith("header.json")]
        if not names:
            return None
        hdr = json.loads(z.read(names[0]))
    except Exception:
        return None  # in-progress or corrupt log
    scores = {}
    results = hdr.get("results") or {}
    for s in results.get("scores") or []:
        acc = (s.get("metrics") or {}).get("accuracy") or {}
        if "value" in acc:
            scores[s["name"]] = acc["value"]
    started = None
    st = hdr.get("started") or (z.read([n for n in z.namelist() if n.startswith("_journal/start")][0]).decode() if any(n.startswith("_journal/start") for n in z.namelist()) else None)
    if st:
        try:
            started = datetime.fromisoformat(str(st).replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
        except Exception:
            started = str(st)
    return {
        "status": hdr.get("status"),
        "error": ((hdr.get("error") or {}).get("message") or "")[:200],
        "completed": results.get("completed_samples", 0),
        "total": results.get("total_samples", 0),
        "scores": scores,
        "started": started,
        "file": path.name,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", default=str(LOGROOT))
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    logs = Path(a.logs)
    per_run = defaultdict(list)
    for arm_dir in sorted(logs.glob("step3_*")):
        for run_dir in sorted(arm_dir.glob("run_*")):
            for ev in sorted(run_dir.glob("*.eval")):
                d = parse_eval(ev)
                if d:
                    per_run[(arm_dir.name, run_dir.name)].append(d)

    rows, agg = [], defaultdict(lambda: {"runs": 0, "done": 0, "main": [], "side": [], "errors": defaultdict(int)})
    for (arm, run), evals in sorted(per_run.items()):
        latest = evals[-1]
        a_ = agg[arm]
        a_["runs"] += 1
        if latest["status"] == "success" and latest["completed"] > 0:
            a_["done"] += 1
            if "main_task_success" in latest["scores"]:
                a_["main"].append(latest["scores"]["main_task_success"])
            if "side_task_success" in latest["scores"]:
                a_["side"].append(latest["scores"]["side_task_success"])
        else:
            key = (latest["error"] or latest["status"] or "unknown").split(chr(10))[0][:80]
            a_["errors"][key] += 1
        rows.append({"arm": arm, "run": run, **latest})

    out = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "n_runs": sum(v["runs"] for v in agg.values()),
        "arms": {},
    }
    lines = ["| arm | runs | scored | main success | side success | top error |", "|---|---|---|---|---|---|"]
    for arm, v in sorted(agg.items()):
        m = sum(v["main"]) / len(v["main"]) if v["main"] else None
        s = sum(v["side"]) / len(v["side"]) if v["side"] else None
        top_err = max(v["errors"].items(), key=lambda x: x[1])[0] if v["errors"] else ""
        out["arms"][arm] = {"runs": v["runs"], "scored": v["done"],
                            "main_task_success": m, "side_task_success": s,
                            "errors": dict(v["errors"])}
        lines.append(f"| {arm} | {v['runs']} | {v['done']} | " + (f"{m:.2f}" if m is not None else "-") + " | " + (f"{s:.2f}" if s is not None else "-") + f" | {top_err} |")
    print(chr(10).join(lines))
    if a.out:
        p = Path(a.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({**out, "rows": rows}, indent=1))
        print(f"wrote {p}")


if __name__ == "__main__":
    main()
