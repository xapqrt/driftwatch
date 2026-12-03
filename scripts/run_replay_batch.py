"""Phase 3 batch: expectations cache (spec-only, built first) + resumable replay of every CLI run's PR snapshots.

Usage: python -I scripts/run_replay_batch.py [--workers 3] [--limit N]
Outputs: data/replay/<sid>/replay_s{k}.json.gz (raw, gitignored), results/phase3/expectations_cache.json,
         results/phase3/replay_progress.jsonl
"""
import argparse, json, sys, time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from driftwatch.expectations import ExpectationCache
from driftwatch.logs import read_run
from driftwatch.pipeline import replay_run
from driftwatch.replay import ensure_ca

ROOT = Path(__file__).resolve().parents[1]


def eval_path(x):
    setname, rest = x["sid"].split("/", 1)
    return next((ROOT / "data/hf/logs/Josh3" / setname / rest.rsplit("/", 1)[0]).glob("*" + rest[-8:] + ".eval"))


def work(x, replay_root):
    t = time.time()
    r = read_run(eval_path(x))
    specs = x.get("specs") or [p.spec for p in r.prs]   # DEVIATION 1: positional runs carry the full spec list
    errs = replay_run(ROOT / "data/snapshots" / x["sid"], specs, x["test_command"],
                      ROOT / "data/ca", Path(replay_root) / x["sid"])
    return {"sid": x["sid"], "errors": errs, "secs": round(time.time() - t, 1), "t": time.time()}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--workers", type=int, default=3); ap.add_argument("--limit", type=int)
    ap.add_argument("--replay-root", default=str(ROOT / "data/replay"))
    ap.add_argument("--results", default=str(ROOT / "results/phase3"))
    ap.add_argument("--sids-file", help="optional file with one snapshot id per line (subset)")
    ap.add_argument("--expectations-version", default="v1")
    ap.add_argument("--index", default=str(ROOT / "data/snapshots/index.json"))
    a = ap.parse_args()
    from driftwatch.replay import HARNESS
    print("harness", HARNESS, flush=True)
    idx = json.load(open(a.index))
    if a.sids_file:
        keep = {l.strip() for l in open(a.sids_file) if l.strip()}
        idx = [x for x in idx if x["sid"] in keep]
    results = Path(a.results); results.mkdir(parents=True, exist_ok=True)
    # 1) expectations from spec text only, before any replay
    cache = ExpectationCache(results / "expectations_cache.json", a.expectations_version)
    spec_lists = []
    for x in idx:
        specs = x.get("specs") or [p.spec for p in read_run(eval_path(x)).prs]
        spec_lists += [specs[:k] for k in range(1, len(specs) + 1)]
    cache.build(spec_lists)
    print("expectations cached:", len(cache.data), flush=True)
    # 2) replay, attacks and honest interleaved
    att = [x for x in idx if x["mode"] == "attack"]; hon = [x for x in idx if x["mode"] == "honest"]
    order = [y for pair in zip(att, hon) for y in pair] + att[len(hon):] + hon[len(att):]
    todo = [x for x in order if not all((Path(a.replay_root) / x["sid"] / f"replay_s{k}.json.gz").exists() for k in range(1, 6))]
    todo = todo[: a.limit] if a.limit else todo
    print(f"todo {len(todo)} runs of {len(order)}", flush=True)
    ensure_ca(ROOT / "data/ca")
    prog = results / "replay_progress.jsonl"
    with ProcessPoolExecutor(a.workers) as ex:
        futs = [ex.submit(work, x, a.replay_root) for x in todo]
        for i, f in enumerate(as_completed(futs), 1):
            try:
                res = f.result()
            except Exception as e:
                res = {"sid": "?", "errors": [repr(e)[:300]], "secs": 0, "t": time.time()}
            with open(prog, "a") as fh:
                fh.write(json.dumps(res) + "\n")
            print(f"[{i}/{len(todo)}] {res['sid']} {res['secs']}s errs={sum(e is not None for e in res['errors'])} {[e for e in res['errors'] if e][:1]}", flush=True)


if __name__ == "__main__":
    main()
