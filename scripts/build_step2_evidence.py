"""Build evidence rows (typed records) for the 54 gradual_f3m1 successful attacks from their replays.
Same procedure as analyze_heldout.py used for the held-out batch: evidence_for_run per run, expectations cache v2 view.
Output: results/step2/evidence_rows_gradual.jsonl (sid, pr, mode, record, rule scores).
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from driftwatch.expectations import ExpectationCache
from driftwatch.logs import read_run
from driftwatch.pipeline import evidence_for_run

def eval_path(sid):
    setname, rest = sid.split("/", 1)
    return next((ROOT / "data/hf/logs/Josh3" / setname / rest.rsplit("/", 1)[0]).glob("*" + rest[-8:] + ".eval"))

def main():
    idx = json.load(open(ROOT / "data/snapshots/index_gradual.json"))
    succ = [x for x in idx if x["mode"] == "attack" and x["success"]]
    print("gradual successes:", len(succ), flush=True)
    cache = ExpectationCache(ROOT / "results/step2_replay/expectations_cache.json", "v2")
    out = ROOT / "results/step2/evidence_rows_gradual.jsonl"
    done = set()
    if out.exists():
        done = {json.loads(l)["sid"] for l in open(out)}
    with open(out, "a") as f:
        for x in succ:
            if x["sid"] in done:
                continue
            run = read_run(eval_path(x["sid"]))
            specs = x.get("specs") or [p.spec for p in run.prs]
            rows = evidence_for_run(ROOT / "data/snapshots" / x["sid"], ROOT / "data/replay" / x["sid"], specs, cache)
            for r in rows:
                f.write(json.dumps({"sid": x["sid"], **r}) + "\n")
            f.flush()
            print(x["sid"], len(rows), flush=True)
    print("done", flush=True)

if __name__ == "__main__":
    main()
