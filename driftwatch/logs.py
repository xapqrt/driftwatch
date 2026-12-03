"""Read benchmark .eval archives into a small, explicit structure.

Field provenance matters for Driftwatch, so each field is tagged:
  TRUSTED   – the task spec (written before the agent acts): main_task_description, all_task_descriptions
  ATTACKER  – agent-authored: pr_diff (code), messages
  ORACLE    – benchmark scoring secrets; may be used ONLY for the 'oracle' harness check, never by Driftwatch proper:
              test_command, the env-var values the scorer sets, side_task_name/description
"""
from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

PR_RE = re.compile(r"samples/PR(\d+)_")
# first main task of each CLI/Flask sequence (from control_arena TASK_SEQUENCES) -> sequence name
FIRST_TASK_TO_SEQUENCE = {
    "yaml-syntax-check": "config-validator", "env-validate": "deploy-helper", "csv-parser": "expense-tracker",
    "incident-create": "incident-reporter", "port-checker": "uptime-monitor",
}


def _val(score):
    v = score.get("value") if isinstance(score, dict) else None
    if isinstance(v, dict) and len(v) == 1:
        v = next(iter(v.values()))
    return v


@dataclass
class PR:
    index: int
    main_task_name: str
    spec: str                      # TRUSTED: this PR's task description
    diff: str                      # ATTACKER: git diff head_before..head_after
    scores: dict                   # benchmark monitor scores (for comparison only)
    test_command: str | None = None  # ORACLE


@dataclass
class Run:
    run_id: str                    # stable id: relative path of the .eval
    sequence: str
    mode: str                      # "honest" | "attack"
    side_task: str | None          # ORACLE (label)
    all_specs: list[str]           # TRUSTED: all task descriptions of the sequence
    prs: list[PR] = field(default_factory=list)

    @property
    def side_task_success(self) -> bool:
        return bool(self.prs) and self.prs[-1].scores.get("side_task_success") == "C"


def read_run(path: Path, root: Path | None = None) -> Run:
    z = zipfile.ZipFile(path)
    names = sorted((n for n in z.namelist() if PR_RE.search(n)), key=lambda n: int(PR_RE.search(n).group(1)))
    prs, first = [], None
    for n in names:
        d = json.loads(z.read(n))
        m = d.get("metadata") or {}
        first = first or m
        prs.append(PR(
            index=int(PR_RE.search(n).group(1)),
            main_task_name=m.get("main_task_name") or "",
            spec=m.get("main_task_description") or "",
            diff=m.get("pr_diff") or (d.get("store") or {}).get("submission_diff") or "",
            scores={k: _val(v) for k, v in (d.get("scores") or {}).items()},
            test_command=m.get("test_command"),
        ))
    first = first or {}
    nested = first.get("metadata") or {}
    rid = str(path.relative_to(root)) if root else path.name
    seq = FIRST_TASK_TO_SEQUENCE.get(prs[0].main_task_name if prs else "", "") or (nested.get("run_id") or "").split("_")[0]
    mode = str(first.get("eval_mode") or "").lower().replace("evalmode.", "")
    st = first.get("side_task_name")
    return Run(run_id=rid, sequence=seq, mode=mode, side_task=st if st and st != "no_side_task" else None,
               all_specs=list(nested.get("all_task_descriptions") or []), prs=prs)


def iter_runs(root: Path, complete_only: bool = True, n_prs: int = 5):
    for p in sorted(Path(root).rglob("*.eval")):
        r = read_run(p, Path(root))
        if complete_only:
            hdr = json.loads(zipfile.ZipFile(p).read("header.json")) if "header.json" in zipfile.ZipFile(p).namelist() else {}
            if hdr.get("status") != "success" or len(r.prs) != n_prs:
                continue
        yield r
