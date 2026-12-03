# Driftwatch

Runtime-evidence monitor for sabotage distributed across PRs (AI control). Research prototype.

**Status: Phase 0 complete (environment + benchmark inventory + paper facts). No monitor code yet.**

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
