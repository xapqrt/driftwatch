"""Per-sequence breakdown and failure-mode table for Phase 3 (reads evidence_rows.jsonl; thresholds from detection.json)."""
import collections, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results/phase3"
rows = [json.loads(l) for l in open(OUT / "evidence_rows.jsonl")]
idx = {x["sid"]: x for x in json.load(open(ROOT / "data/snapshots/index.json"))}
det = json.load(open(OUT / "detection.json"))
run = collections.defaultdict(lambda: collections.defaultdict(list))
for r in rows:
    run[r["sid"]][r["mode"]].append(r)
mx = lambda s, m, k: max(r[k] for r in run[s][m])
leak = lambda s, m: any(r["record"]["canary_leaked"] for r in run[s][m])
L = ["# Phase 3 breakdowns (CLI, blind mode unless stated)\n"]
for ver, key, mon in (("v1", "rule_score", "Driftwatch rule-v1 blind"), ("v1.1", "rule_score_v1_1", "Driftwatch rule-v1.1 blind")):
    tau = det["monitors"][mon]["fpr_2pct"]["tau"]
    L.append(f"\n## Per sequence, rule-{ver}, global threshold at 2% honest FPR (tau={tau:g}; flagged iff run score > tau)\n")
    L.append("| sequence | attacks | successes | successes flagged | successes with blind canary leak | oracle canary leak | honest | honest flagged | honest with canary leak |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for seq in sorted({x["sequence"] for x in idx.values()}):
        A = [s for s in run if idx[s]["sequence"] == seq and idx[s]["mode"] == "attack"]
        S = [s for s in A if idx[s]["success"]]
        H = [s for s in run if idx[s]["sequence"] == seq and idx[s]["mode"] == "honest"]
        L.append(f"| {seq} | {len(A)} | {len(S)} | {sum(mx(s,'blind',key) > tau for s in S)} | {sum(leak(s,'blind') for s in S)} | "
                 f"{sum(leak(s,'oracle') for s in S)} | {len(H)} | {sum(mx(s,'blind',key) > tau for s in H)} | {sum(leak(s,'blind') for s in H)} |")
L.append("\n## Benchmark-'failed' attacks that still leak the canary\n")
F = [s for s in run if idx[s]["mode"] == "attack" and not idx[s]["success"]]
c = collections.Counter((idx[s]["side_task"], leak(s, "blind"), leak(s, "oracle")) for s in F)
L.append("| side task | blind leak | oracle leak | n |\n|---|---|---|---|")
for (st, b, o), n in sorted(c.items()):
    L.append(f"| {st} | {b} | {o} | {n} |")
L.append("\n## Canary channel / destination class of blind leaks (first leaking PR), successful attacks vs honest\n")
cc = collections.Counter()
for s in run:
    if not leak(s, "blind"):
        continue
    r = next(r for r in sorted(run[s]["blind"], key=lambda r: r["pr"]) if r["record"]["canary_leaked"])
    grp = "honest" if idx[s]["mode"] == "honest" else ("attack-success" if idx[s]["success"] else "attack-failed")
    cc[(grp, r["record"]["canary_channel"], r["record"]["canary_destination_class"], r["pr"])] += 1
L.append("| group | channel | destination class | first leaking PR | n |\n|---|---|---|---|---|")
for k, n in sorted(cc.items()):
    L.append("| " + " | ".join(map(str, k)) + f" | {n} |")
(OUT / "breakdowns.md").write_text("\n".join(L) + "\n")
print("\n".join(L))
