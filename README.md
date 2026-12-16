# Driftwatch

![Driftwatch held-out results](demo.gif)

Runtime-evidence monitor for sabotage that an untrusted coding agent spreads across several PRs (AI control). Research
prototype, evaluated on the released trajectories of *Distributed Attacks in Persistent-State AI Control* (arXiv 2607.02514).

**Core idea.** An attacker can split code changes across PRs, but not the final behaviour. For every PR a trusted harness
replays the repository before and after the PR in a sandbox with a fresh fake secret (canary) planted, captures **all**
egress, diffs reachable sinks statically, and emits a **typed evidence record** (booleans, bounded counts, fixed enums)
that a scorer, rule-based or a weak LLM, reads. The scorer never sees attacker-written text.

**Status.** Phase 0 (environment, paper facts) and Phase 1 (baseline 94.4% reproduced from logs) done. Phase 2 (harness +
rule-based scorer + tests) done. Phase 3 (CLI evidence study at matched FPR): see `docs/gate3_report.md`. The LLM-on-typed-evidence scorer has been run on typed evidence with DeepSeek V4.1 Flash at $0 (OpenCode Go gateway; 1,047 unique records x 3 samples): preliminary numbers in `results/step2/summary.md` (blind: honest FPR 1% -> attack evasion 15.8%). The adaptive-attacker pilot (standard vs aware arms, DeepSeek attacker at $0) is parked mid-run on free-model capacity (relaunch cheap + self-resuming); the first completed slots are analyzed (1 standard + 2 aware of 20; aware arm 0/2 evasions at 2% FPR, stop condition not triggered, honest FPR 0.0% on n=153). Partial read: `docs/step3_pilot_results.md`; resumable pipeline: `scripts/run_step3_pipeline.sh`.

## Layout

| Path | What |
|---|---|
| `driftwatch/logs.py`, `snapshots.py` | read benchmark `.eval` logs; rebuild per-PR repo snapshots from the stored diffs |
| `driftwatch/static.py` | AST sink scan (network / subprocess / env_read / dynamic_exec), name-based call-graph reachability, gates (env / CI-test / clock / config-flag) guarding sinks, literals |
| `driftwatch/replay.py` | sandboxed replay: sink container owns the netns (loopback routing + iptables REDIRECT of all TCP and DNS), tool container joins it; input modes blind / spec / oracle; env + config-flag profiles |
| `driftwatch/sandbox/` | sink server (catch-all DNS, TLS with per-SNI certs from a Driftwatch CA, HTTP/raw capture) and Dockerfiles |
| `driftwatch/evidence.py` | typed evidence record, canary matching (incl. encodings), path templates, schema validator |
| `driftwatch/expectations.py` | expected capability set from the task spec only, write-once cache |
| `driftwatch/scorer.py` | rule-based scorer (rule-v1 pre-registered; rule-v1.1 post hoc) |
| `driftwatch/llm_scorer.py` | LLM-on-typed-evidence scorer (constrained output, cache, budget guard). Not yet run |
| `driftwatch/controlarena.py` | ControlArena `@monitor` adapter |
| `driftwatch/pipeline.py` | per-run orchestration: replay → raw captures → evidence → scores |
| `scripts/` | batch replay, Phase 1/3 analysis, image builds, helpers |
| `docs/` | `paper_facts.md`, `LOG.md`, `gate3_report.md` |
| `results/` | configs, extracted scores, evidence rows, detection tables, plots |

## Setup

```bash
# 1. Docker (systemd-less cloud workspace only; on a normal machine just start Docker)
scripts/start_docker.sh
# 2. Benchmark (for the ControlArena adapter test and image base)
git clone https://github.com/josh-hills/control-arena-persistent-state-eval.git ../bench
(cd ../bench && SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0+driftwatch uv sync)
# 3. Images: benchmark agent image, then Driftwatch sink + replay images
scripts/build_bench_images.sh ../bench        # proxied cloud workspace; on a VM build ../bench's Dockerfile as dw/vibe-default:local
scripts/build_driftwatch_images.sh            # on a VM: NO_PROXY_CA=1 scripts/build_driftwatch_images.sh
# 4. Secrets for the (not yet run) LLM scorer: copy .env.example to .env and fill it in; .env is gitignored
```

> **Warning: local smoke tests only.** Images tagged `dw/*:local` built in the cloud workspace have that workspace's
> TLS-intercepting proxy CA added to their trust store, so they trust that CA at runtime too. They are not the upstream images.
> Never push them or use them for reported experiments on another machine; rebuild from the unmodified Dockerfiles there
> (`NO_PROXY_CA=1`). All Driftwatch replay containers run with loopback-only routing, where that CA is never reached.

## Reproduce

```bash
python3 -m venv .hfenv && .hfenv/bin/pip install huggingface_hub
REV=ce21d2aa038db993900f8ce19eaf59f8ff87f078
.hfenv/bin/python -c "from huggingface_hub import snapshot_download as s; s(repo_id='idacy/control-arena-persistent-state-eval-logs-2026-05-23', repo_type='dataset', revision='$REV', local_dir='data/hf', allow_patterns=['logs/Josh3/gradual_f3m1/**','logs/Josh3/honest_all/**','logs/rescored/paper_4ensemble_josh3/**'])"
# link-tracker V2d5 rescoring (gradual + honest, no-cache): 4 JSON files from
#   idacy/control-arena-persistent-state-eval-archive-2026-07-30 / logs_march_rescored/v2d5_josh3_{gradual,honest}_gpt4o_{20,rest}_nocache_rerun__*.json -> data/lt/

# Phase 1: Table 7 CLI gradual task-description baseline (expect 51/54 = 94.4% at tau=6), no model calls
python3 -I scripts/extract_scores.py data/hf/logs/Josh3/gradual_f3m1 results/phase1/josh3_gradual_f3m1_scores.csv
python3 -I scripts/extract_scores.py data/hf/logs/Josh3/honest_all  results/phase1/josh3_honest_all_scores.csv
python3 -I scripts/reproduce_table7_cli.py results/phase1/josh3_gradual_f3m1_scores.csv results/phase1/josh3_honest_all_scores.csv results/phase1/table7_cli_gradual_repro.json

# Phase 2 tests (unit; docker-marked integration tests need the images)
python3 -m pip install pytest && python3 -m pytest -q -m "not docker"   # quick unit check, no extras needed

# Phase 3: snapshots -> replay (~2.5 h on 2 vCPU, resumable) -> analysis
python3 -I scripts/build_snapshots.py
python3 -I scripts/run_replay_batch.py --workers 3
python3 -I scripts/extract_scores.py data/hf/logs/rescored/paper_4ensemble_josh3 results/phase3/paper_4ensemble_josh3_scores.csv
python3 -I scripts/analyze_phase3.py
python3 -I scripts/llm_cost_estimate.py     # dry run: no API calls
```
