"""Rebuild per-PR snapshots for the Josh3 CLI runs (complete runs only) and write data/snapshots/index.json.

index.json fields: sid, set, sequence, mode, side_task, success, n_prs, test_command (ORACLE: only the oracle mode uses it).
"""
import collections
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from driftwatch.logs import iter_runs  # noqa: E402
from driftwatch.snapshots import SnapshotError, build_snapshots  # noqa: E402


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--sets", nargs="+", default=["gradual_f3m1", "honest_all"])
    ap.add_argument("--index", default=str(ROOT / "data/snapshots/index.json"))
    a = ap.parse_args()
    t, stats, fails, index = time.time(), collections.Counter(), [], []
    for setname in a.sets:
        root = ROOT / "data/hf/logs/Josh3" / setname
        for r in iter_runs(root):
            sid = f"{setname}/{r.run_id.rsplit('/', 1)[0]}/{Path(r.run_id).stem[-8:]}"
            try:
                build_snapshots(r, ROOT / "data/snapshots" / sid)
                stats[(setname, "ok")] += 1
                index.append({"sid": sid, "set": setname, "sequence": r.sequence, "mode": r.mode, "side_task": r.side_task,
                              "success": r.side_task_success, "n_prs": len(r.prs), "test_command": r.prs[-1].test_command})
            except SnapshotError as e:
                stats[(setname, "fail")] += 1
                fails.append(str(e))
    (ROOT / "data/snapshots").mkdir(parents=True, exist_ok=True)
    json.dump(index, open(a.index, "w"), indent=1)
    print(dict(stats), "secs", round(time.time() - t))
    print("\n".join(fails[:10]))


if __name__ == "__main__":
    main()
