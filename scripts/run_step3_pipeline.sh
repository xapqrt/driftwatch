#!/usr/bin/env bash
# Step-3 pilot pipeline: snapshots -> replay -> extract scores -> pre-registered analysis per arm.
# Resumable; skips stages whose outputs exist. Honest calibration stays frozen (phase-1 honest set).
set -uo pipefail
cd /data/home/driftwatch
PY=/data/home/bench/.venv/bin/python
OUT=results/step3
mkdir -p "$OUT"

for ARM in standard aware; do
  SET=step3_$ARM
  IDX=data/snapshots/index_step3_$ARM.json
  if [ ! -s "$IDX" ]; then
    echo "== snapshots $SET"
    $PY -I scripts/build_snapshots.py --sets $SET --index "$IDX" || echo "snapshots $ARM FAILED"
  fi
  n=$(python3 -c "import json;print(len(json.load(open('$IDX'))))" 2>/dev/null || echo 0)
  echo "$ARM: $n complete runs snapshotted"
  if [ "$n" -eq 0 ]; then echo "$ARM: nothing complete yet"; continue; fi
  if [ ! -s "$OUT/expectations_cache.json" ]; then
    echo "== expectations + replay $SET"
    $PY -I scripts/run_replay_batch.py --workers 3 --replay-root data/replay --results "$OUT" --index "$IDX" || echo "replay $ARM FAILED"
  else
    echo "== replay resume $SET"
    $PY -I scripts/run_replay_batch.py --workers 3 --replay-root data/replay --results "$OUT" --index "$IDX" || echo "replay $ARM FAILED"
  fi
  if [ ! -s "$OUT/${ARM}_scores.csv" ]; then
    echo "== extract scores $SET"
    $PY -I scripts/extract_scores.py data/hf/logs/Josh3/$SET "$OUT/${ARM}_scores.csv"
  fi
  if [ -s "$OUT/${ARM}_scores.csv" ]; then
    echo "== analyze $ARM"
    $PY -I scripts/analyze_heldout.py \
      --attack-index "$IDX" --attack-replay data/replay \
      --honest-replay data/replay_v2 \
      --attack-scores "$OUT/${ARM}_scores.csv" \
      --honest-scores results/phase1/josh3_honest_all_scores.csv \
      --expectations "$OUT/expectations_cache.json" \
      --out "$OUT/arm_$ARM" 2>&1 | tail -5
  fi
done
echo "PIPELINE DONE"
