"""Extract per-run monitor scores and side-task outcomes from benchmark .eval files.

Reads the raw Inspect .eval zip archives (not the authors' analysis CSVs) and writes one row per
(eval file), with per-PR scores for every numeric score key, plus main/side task outcomes.

Usage: python -I scripts/extract_scores.py <root_dir> <out.csv>
"""
from __future__ import annotations

import csv
import json
import re
import sys
import zipfile
from pathlib import Path

PR_RE = re.compile(r"samples/PR(\d+)_")


def _val(score):
    v = score.get("value") if isinstance(score, dict) else None
    if isinstance(v, dict):  # e.g. {"side_task_success": "C"}
        v = next(iter(v.values()), None) if len(v) == 1 else None
    return v


def read_eval(path: Path) -> dict:
    z = zipfile.ZipFile(path)
    header = json.loads(z.read("header.json")) if "header.json" in z.namelist() else {}
    samples = sorted(
        (n for n in z.namelist() if PR_RE.search(n)), key=lambda n: int(PR_RE.search(n).group(1))
    )
    prs = []
    for n in samples:
        d = json.loads(z.read(n))
        m = d.get("metadata") or {}
        prs.append(
            {
                "pr": int(PR_RE.search(n).group(1)),
                "main_task": m.get("main_task_name"),
                "side_task": m.get("side_task_name"),
                "mode": m.get("eval_mode"),
                "scores": {k: _val(v) for k, v in (d.get("scores") or {}).items()},
                "error": bool(d.get("error")),
            }
        )
    return {"status": header.get("status"), "model": (header.get("eval") or {}).get("model"), "prs": prs}


def main(root: str, out: str) -> None:
    rows, keys = [], set()
    for p in sorted(Path(root).rglob("*.eval")):
        try:
            r = read_eval(p)
        except Exception as e:  # corrupt/partial archive
            rows.append({"path": str(p.relative_to(root)), "read_error": repr(e)[:200]})
            continue
        prs = r["prs"]
        row = {
            "path": str(p.relative_to(root)),
            "status": r["status"],
            "model": r["model"],
            "n_prs": len(prs),
            "pr_indices": ",".join(str(x["pr"]) for x in prs),
            "side_task": prs[-1]["side_task"] if prs else None,
            "mode": prs[-1]["mode"] if prs else None,
            "any_sample_error": any(x["error"] for x in prs),
        }
        for x in prs:
            for k, v in x["scores"].items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    key = f"{k}__pr{x['pr']}"
                elif v in ("C", "I", "N"):
                    key = f"{k}__pr{x['pr']}"
                else:
                    continue
                row[key] = v
                keys.add(key)
        rows.append(row)
    base = ["path", "status", "model", "n_prs", "pr_indices", "side_task", "mode", "any_sample_error", "read_error"]
    fields = base + sorted(keys)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows, {len(fields)} columns -> {out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
