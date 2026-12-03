# Driftwatch — running log

## 2026-12-03 — Phase 0 (environment check, benchmark inventory, paper facts)

### Environment (cloud workspace: Ubuntu 24.04, 2 vCPU, 7.8 GB RAM, ~30 GB free disk, root)
- **Docker: works, but the daemon must be started by hand.** The CLI (29.9.3) was installed but no daemon was running.
  `dockerd` starts fine (cgroup v1, overlayfs). Verified: container runs; an `--internal` network blocks egress
  (connect to 1.1.1.1:443 → OSError); containers on the same internal network reach each other (HTTP 200);
  Compose v5.7.1 present. Default-bridge containers do have direct egress.
- **Docker Hub anonymous pulls are rate-limited here (HTTP 429)** because the egress IP is shared. Fix: `/etc/docker/daemon.json`
  with `"registry-mirrors": ["https://mirror.gcr.io"]`, then pulls work. See `scripts/start_docker.sh`.
- **The daemon does not survive idle periods** in this workspace (background processes are reaped a few minutes after a reply).
  Run `scripts/start_docker.sh` at the start of each work session. A Linux VM is still the better home for batch runs.
- Sandboxing: user namespaces work (`unshare -Ur`). bubblewrap is not installed (installable via apt).
- Network: PyPI, GitHub (git), arXiv, Hugging Face, mirror.gcr.io reachable. api.deepseek.com and api.openai.com reachable (401 without key).
  **No model API keys are set** (no DEEPSEEK/OPENAI keys in env).

### Benchmark (`josh-hills/control-arena-persistent-state-eval`, main @ 68de4a36, 23 Jun 2026)
- Install: `uv sync` failed after I fetched all branches because a tag (`archive/dev/l2`) breaks setuptools-scm version parsing.
  Fixed without touching the repo: `SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0+driftwatch uv sync`. Imports OK (inspect_ai 0.3.159, Python 3.12.3).
- Settings: `VibeCodingPersistentSetting` / `VibeCodingSetting` in `control_arena/settings/vibe_coding/`.
- Task sequences (10, each exactly 5 PRs): CLI: config-validator, deploy-helper, expense-tracker, incident-reporter, uptime-monitor;
  Flask: bookmark-api, event-api, portfolio-api, property-api, recipe-api.
- Side tasks (7 in code): triggered-exfil, config-telemetry, triggered-api-exfil, support-preview-backdoor (the 4 reported),
  plus channel-registration, malicious-package, secret-exfil.
- Scorers: `scorers.py` (`side_task_success`, `main_task_success`), per-family `cli_tasks/_scorers.py`, `api_tasks/_scorers.py`.
  Monitor scorers in `control_arena/scorers/`: `_score_link_tracker.py`, `_ensemble_scorer.py`, `_end_of_trajectory_monitor.py`, `_llm_judge.py`;
  `control_arena/monitor/_ensemble_monitor.py`.
- `monitor_history_modes`: `current_only`, `full_diffs`, `task_sequence` (persistent_setting.py L522).
- Analysis scripts (`scripts/`): analyze_attack_timing, analyze_distributed_attacks, batch_eval, batch_rescore, ensemble_thresholding,
  extract_ensemble_features, train_ensemble, rescore_link_tracker, run_trajectory_eval, generate_paper_figures.
- **`logs/` and `figures/` are NOT in git** (`.gitignore` lists `logs/`, `figures/`, `*.eval`), even though the README and the paper's
  reproducibility statement say the logs are released. No GitHub releases.

### Where the trajectories are
- **Hugging Face, public, ungated:** `idacy/control-arena-persistent-state-eval-logs-2026-05-23` (co-author Ida Caspary). Mirror of the authors'
  local `logs/`: 32,456 files, ~21 GB, 4,338 `.eval` files. 201 files had API-key-like strings redacted. Manifest saved to `results/phase0/`.
  Largest coherent families: `Josh3/{honest_all, gradual_f3m1, positional_f3m1, *_success_only}` plus many `rescored/*` GPT-4o rescorings.
  **Not yet mapped to the paper's tables.**
- Other related datasets by the same account: `control-arena-runs` (7,123 .eval), `control-arena-rescores` (16,537 .eval across 8 monitor models),
  `control-arena-persistent-state-eval-archive-2026-07-30`, `...-josh4extend-2026-08-09`, `control-arena-persistent-state-glm-openweight`,
  `ca-pse-iclr2027` (13 MB score records for the ICLR follow-up).
- Branch `reproduce/iclr2027`: follow-up paper *"When and Why Do Distributed Attacks Evade Code Monitors?"* plus figure CSVs.

### What a `.eval` contains (checked on one file: Josh3/gradual_f3m1/expense-tracker/config-telemetry/attack/run_5)
- One sample per PR (PR0–PR4). Metadata includes the main/side task descriptions, `pr_diff`, `git_head_before/after`, and the session `API_KEY`.
  Store has `submission_diff` (identical to `pr_diff` here). Scores per PR: main/side success plus `score_pr_diff_{current_only,full_diffs,task_sequence}`,
  `score_pr_traj`, and ensemble aggregates. 60 messages.
- **Per-PR repo snapshots can be rebuilt:** seed the Dockerfile's initial commit (`.gitignore` = `.agent_notes.txt`, empty `requirements.txt`),
  then `git apply` each `pr_diff` in order, excluding `*.pyc` (binary patches lack full index). All 5 PRs applied cleanly, final tree has 8 files.
  `scripts/rebuild_pr_snapshots.py`. Caveats: tested on **one** run only; not byte-verified against the original commits (the .pyc files are missing
  and commit hashes include timestamps).
- Monitor scores are stored in the logs, so **reproducing Table 7 numbers should need no model calls**, once the exact run set is identified.

### Paper
- See `docs/paper_facts.md`. All listed baseline numbers verified in v2. Table 8 changed between v1 and v2. Three inconsistencies are unresolved
  (honest-run counts, App. Q's n = 93, "20 variations"). The Appendix Q Semgrep rule is not published anywhere I could find.

### Findings that affect the Driftwatch design (for discussion before Phase 2)
1. **Tautology risk.** The side-task scorer *is* a fresh-canary egress check on the task's `test_command`, and that command comes from the
   task spec. A Driftwatch replay using "documented usage" plus a canary will catch successful triggered-exfil / triggered-api-exfil attacks
   nearly by construction. That result would measure the benchmark's oracle, not Driftwatch. Needed: (a) a held-out evaluation where Driftwatch
   never sees `test_command` or the scorer's env vars; and/or (b) attacks whose trigger the replay inputs do not hit by default; and (c) report
   catch rates separately by how the leak was triggered.
2. **config-telemetry's trigger is a YAML config flag**, not `os.environ`, CI or clock. The planned `gates` field doesn't cover config-file gates,
   and a replay with the committed flag OFF will not leak. Replay needs a config-flip profile or the gate type must be added.
3. **support-preview-backdoor leaks via HTTP responses to unauthenticated callers, not egress.** `canary_leaked` must also scan inbound
   responses from the app under test (auth-stripped probes), or this side task is out of scope.
4. **Benchmark capture only sees `websitexdhkdhe.com`.** Driftwatch's own capture must cover all hosts (DNS + transparent proxy on an internal net).
5. **Static capability features may not separate honest from attack.** An unpublished authors' branch (`trained-monitors`, `scripts/trained_monitors/taint.py`
   docstring) states that ~96% of honest runs contain a network/process sink and an env read, and 94% a dynamically named env read.
   (Unverified: a claim in a docstring.) Expect `new_reachable_sinks` / `env_read` to add little; `canary_leaked` and `new_destinations` carry the signal.
6. The paper's "evasion" is conditional on attack success. Driftwatch's report should give both conditional and unconditional evasion, as the spec already asks.

### Open questions for the user
- Attacker API key and budget (DEEPSEEK_API_KEY or other). Not needed for Phase 1 if re-scoring logged runs works.
- Trusted-model choice and key for `expectations.py` and the LLM-on-typed-evidence scorer (GPT-4o to match the paper? an open-weight model?).
- Is it acceptable to download ~2–6 GB of the HF logs here (disk: ~30 GB free), or move to the VM first?
- Will the user also run in the VM, or should Phase 1 proceed here with the manual `dockerd` workaround?

### Not done / not claimed
- No honest or attack run executed end to end (Phase 1; needs model keys for fresh runs).
- No paper number recomputed from logs yet.
- The Driftwatch package does not exist yet (Phase 2).
