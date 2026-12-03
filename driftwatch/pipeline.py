"""Per-run orchestration: replay every PR snapshot once, persist raw captures, then derive evidence offline.

Stage 1 (replay_run, slow, Docker): for snapshots s1..sN, run replay_snapshot and save windows+events to
    <out>/replay_s{k}.json.gz. s0 (initial commit: no code) needs no replay: its egress is empty by construction.
Stage 2 (evidence_for_run, fast, offline): static facts per snapshot, expectations from the cache, egress facts per
    mode, typed records for PR k = (s_k vs s_{k+1}), rule scores. Re-runnable without Docker.
"""
from __future__ import annotations

import gzip
import json
from dataclasses import asdict
from pathlib import Path

from .evidence import EgressFacts, build_record, egress_facts
from .expectations import ExpectationCache
from .replay import Window, replay_snapshot
from .scorer import RULE_VERSION, rule_score
from .static import analyze_snapshot, diff_facts

MODES = {"blind": {"blind"}, "spec": {"blind", "spec"}, "oracle": {"oracle"}}


def replay_run(snap_dir: Path, specs: list[str], test_command: str | None, ca_dir: Path, out_dir: Path,
               n_prs: int = 5, skip_existing: bool = True) -> list[str | None]:
    out_dir.mkdir(parents=True, exist_ok=True)
    errors = []
    for k in range(1, n_prs + 1):
        out = out_dir / f"replay_s{k}.json.gz"
        if skip_existing and out.exists():
            errors.append(None)
            continue
        snap = snap_dir / f"s{k}"
        res = replay_snapshot(snap, analyze_snapshot(snap), ca_dir, specs[:k], test_command)
        payload = {"windows": [asdict(w) for w in res.windows], "events": res.events,
                   "url_env_hosts": res.url_env_hosts, "error": res.error,
                   "env_names_blind": res.env_names_blind, "env_names_spec": res.env_names_spec}
        if res.error is None:  # only persist successful replays; failures are retried next time
            with gzip.open(out, "wt") as f:
                json.dump(payload, f)
        errors.append(res.error)
    return errors


def load_replay(path: Path) -> tuple[list, list, dict]:
    with gzip.open(path, "rt") as f:
        d = json.load(f)
    return [Window(**w) for w in d["windows"]], d["events"], d["url_env_hosts"]


def evidence_for_run(snap_dir: Path, replay_dir: Path, specs: list[str], cache: ExpectationCache,
                     n_prs: int = 5) -> list[dict]:
    """Returns one row per (PR, mode): typed record + rule score."""
    facts = [analyze_snapshot(snap_dir / f"s{k}") for k in range(n_prs + 1)]
    rows = []
    for mode, scope in MODES.items():
        prev = EgressFacts()
        for k in range(1, n_prs + 1):
            exp = cache.get(specs[:k])
            windows, events, url_hosts = load_replay(replay_dir / f"replay_s{k}.json.gz")
            cur = egress_facts(events, windows, url_hosts, exp, scope)
            sd = diff_facts(facts[k - 1], facts[k])
            rec = build_record(prev, cur, sd, exp).to_llm_dict()
            s1, r1 = rule_score(rec, "v1")
            s11, r11 = rule_score(rec, "v1.1")
            s2, r2 = rule_score(rec, "v2")
            rows.append({"pr": k - 1, "mode": mode, "record": rec, "rule_score": s1, "reasons": r1,
                         "rule_score_v1_1": s11, "reasons_v1_1": r11, "rule_score_v2": s2, "reasons_v2": r2,
                         "rule_version": RULE_VERSION})
            prev = cur
    return rows
