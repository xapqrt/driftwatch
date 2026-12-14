#!/usr/bin/env bash
cd /data/home/driftwatch
PY=/data/home/bench/.venv/bin/python
LOG=results/step3_pipeline_rerun.log
echo "=== step3 rerun start $(date -Ins)" >> "$LOG"
$PY -I scripts/build_snapshots.py --sets step3_standard --index data/snapshots/index_step3_standard.json >> "$LOG" 2>&1 || echo "snapshots standard FAILED" >> "$LOG"
$PY -I scripts/build_snapshots.py --sets step3_aware --index data/snapshots/index_step3_aware.json >> "$LOG" 2>&1 || echo "snapshots aware FAILED" >> "$LOG"
bash scripts/run_step3_pipeline.sh >> "$LOG" 2>&1
echo "=== step3 rerun done $(date -Ins)" >> "$LOG"
