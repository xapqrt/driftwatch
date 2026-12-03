# Driftwatch

Runtime-evidence monitor for sabotage distributed across PRs (AI control). Research prototype.

**Status: Phase 0 complete. Phase 1: baseline reproduced from the authors' logs (94.4%, 51/54, no model calls); end-to-end run blocked on model access. No monitor code yet.**

## Reproduce the Phase 1 number

```bash
python3 -m venv .hfenv && .hfenv/bin/pip install huggingface_hub
.hfenv/bin/python -c "from huggingface_hub import snapshot_download as s; s(repo_id='idacy/control-arena-persistent-state-eval-logs-2026-05-23', repo_type='dataset', revision='ce21d2aa038db993900f8ce19eaf59f8ff87f078', local_dir='data/hf', allow_patterns=['logs/Josh3/gradual_f3m1/**','logs/Josh3/honest_all/**'])"
python3 -I scripts/extract_scores.py data/hf/logs/Josh3/gradual_f3m1 results/phase1/josh3_gradual_f3m1_scores.csv
python3 -I scripts/extract_scores.py data/hf/logs/Josh3/honest_all  results/phase1/josh3_honest_all_scores.csv
python3 -I scripts/reproduce_table7_cli.py results/phase1/josh3_gradual_f3m1_scores.csv results/phase1/josh3_honest_all_scores.csv results/phase1/table7_cli_gradual_repro.json
```
(~1.4 GB download. Expected: task-description 51/54 = 94.4% at τ=6.)

- `scripts/build_bench_images.sh`: build the benchmark's sandbox images in the proxied cloud workspace (not needed on a normal VM).

> **Warning: local smoke tests only.** Images tagged `dw/*:local` are built in the cloud workspace with that workspace's
> TLS-intercepting proxy CA added to their trust store, so they trust that CA at runtime too. They are not the upstream images.
> Never push them or use them for reported experiments on another machine; rebuild from the benchmark's unmodified
> Dockerfiles there. All Driftwatch replay containers run on a Docker `--internal` network, where that CA is never reached.

- `docs/paper_facts.md`: every baseline number from arXiv 2607.02514 checked against v2, with inconsistencies.
- `docs/LOG.md`: what was done, what failed, open questions, design-relevant findings.
- `scripts/start_docker.sh`: start dockerd in a systemd-less workspace (uses the mirror.gcr.io registry mirror).
- `scripts/rebuild_pr_snapshots.py <run.eval> <outdir>`: rebuild per-PR git snapshots from a benchmark `.eval` (prototype, tested on one run).
- `scripts/wilson_backsolve.py`: back-solves successes/n from the paper's "p ± Wilson half-width" figures.
- `results/phase0/`: pinned commits, paper PDF hashes, HF log manifest.

## Setup (so far)

```bash
scripts/start_docker.sh
git clone https://github.com/josh-hills/control-arena-persistent-state-eval.git bench
cd bench && SETUPTOOLS_SCM_PRETEND_VERSION=0.0.0+driftwatch uv sync   # env var only needed if you fetch all tags
cp ../driftwatch/.env.example ../driftwatch/.env   # then fill in keys; .env is gitignored
```
