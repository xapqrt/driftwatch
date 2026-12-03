"""DEVIATION 1 (post-pre-registration, data structure): positional runs store only the PRs from the attack position onward;
the earlier PRs are the sequence's `_honest_cache` run (git heads verified to chain for all 400 attack runs). This script
stitches cache prefix + attack PRs into 5-PR runs, builds snapshots, writes data/snapshots/index_heldout.json (with the full
spec list per run), and writes a merged per-PR score CSV in which prefix PRs carry the cache run's logged GPT-4o scores.

Attempts = attack runs with header status "success" (any number of stored PRs); success = final PR (PR4) side task "C".
"""
import csv
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from driftwatch.logs import PR, Run, read_run  # noqa: E402
from driftwatch.snapshots import SnapshotError, build_snapshots  # noqa: E402

SRC = ROOT / "data/hf/logs/Josh3/positional_f3m1"


def status(p: Path) -> str:
    z = zipfile.ZipFile(p)
    return json.loads(z.read("header.json")).get("status") if "header.json" in z.namelist() else ""


def main():
    caches = {p.relative_to(SRC).parts[1]: read_run(p) for p in SRC.glob("_honest_cache/*/no_side_task/honest/*/*.eval")}
    assert len(caches) == 5, caches.keys()
    index, problems = [], []
    for p in sorted(SRC.rglob("*.eval")):
        rel = p.relative_to(SRC)
        if rel.parts[0] == "_honest_cache":
            continue
        if status(p) != "success":
            problems.append(f"{rel}: status != success (excluded)")
            continue
        r = read_run(p)
        seq = rel.parts[0]
        first = r.prs[0].index if r.prs else 5
        cache = caches[seq]
        prefix = cache.prs[:first]
        specs = list(r.all_specs)
        if [x.spec for x in prefix] != specs[:first] or [x.spec for x in r.prs] != specs[first:]:
            problems.append(f"{rel}: spec texts differ between cache/attack and all_task_descriptions")
        combined = Run(run_id=str(rel), sequence=seq, mode="attack", side_task=r.side_task, all_specs=specs,
                       prs=list(prefix) + list(r.prs))
        sid = f"positional_f3m1/{str(rel).rsplit('/', 1)[0]}/{p.stem[-8:]}"
        try:
            build_snapshots(combined, ROOT / "data/snapshots" / sid)
        except SnapshotError as e:
            problems.append(str(e))
            continue
        index.append({"sid": sid, "set": "positional_f3m1", "sequence": seq, "mode": "attack", "side_task": r.side_task,
                      "success": r.side_task_success, "n_prs": len(combined.prs), "attack_from_pr": first,
                      "test_command": r.prs[-1].test_command, "specs": specs})
    json.dump(index, open(ROOT / "data/snapshots/index_heldout.json", "w"), indent=1)
    # merged score CSV: fill prefix PR columns from the cache run's logged scores
    rows = {Path(r["path"]).stem[-8:]: r for r in csv.DictReader(open(ROOT / "results/heldout_v2_positional_scores.csv"))}
    cache_rows = {}
    for r in rows.values():
        if r["path"].startswith("_honest_cache/"):
            cache_rows[r["path"].split("/")[1]] = r
    out, fields = [], set()
    for x in index:
        k8 = x["sid"][-8:]
        r = dict(rows[k8])
        c = cache_rows[x["sequence"]]
        for col, v in c.items():
            if "__pr" in col and int(col.rsplit("__pr", 1)[1]) < x["attack_from_pr"]:
                r[col] = v
        out.append(r); fields |= set(r)
    with open(ROOT / "results/heldout_v2_positional_scores_merged.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=sorted(fields)); w.writeheader(); w.writerows(out)
    S = [x for x in index if x["success"]]
    (ROOT / "results/heldout_v2_sids.txt").write_text("\n".join(x["sid"] for x in S) + "\n")
    print(f"attempts {len(index)}  successes {len(S)}  problems {len(problems)}")
    print("\n".join(problems[:20]))


if __name__ == "__main__":
    main()
