#!/bin/bash
cd ~/driftwatch
PY=../bench/.venv/bin/python
mkdir -p results/step2
exec >> results/step2/pipeline.log 2>&1
echo "=== step2 pipeline start $(date -Is)"
for i in 1 2 3 4 5 6 7 8; do
  echo "--- loop $i $(date -Is)"
  docker info >/dev/null 2>&1 || bash scripts/start_docker.sh >/dev/null 2>&1
  if [ "$(find data/hf/logs/Josh3/gradual_f3m1_success_only -name '*.eval' 2>/dev/null | wc -l)" -lt 54 ]; then
    $PY -c "from huggingface_hub import snapshot_download; snapshot_download('idacy/control-arena-persistent-state-eval-logs-2026-05-23', repo_type='dataset', revision='ce21d2aa', allow_patterns=['logs/Josh3/gradual_f3m1_success_only/*'], local_dir='data/hf', max_workers=4)" && echo DL_OK || { echo DL_FAIL; sleep 90; continue; }
  else
    echo DL_OK
  fi
  if [ ! -s data/snapshots/index_gradual.json ]; then
    $PY -I scripts/build_snapshots.py --sets gradual_f3m1_success_only --index data/snapshots/index_gradual.json && echo SNAP_OK || { echo SNAP_FAIL; sleep 30; continue; }
  else
    echo SNAP_OK
  fi
  $PY -I scripts/run_replay_batch.py --index data/snapshots/index_gradual.json --replay-root data/replay --results results/step2_replay --workers 3 && echo REPLAY_OK || { echo REPLAY_FAIL; sleep 60; continue; }
  $PY -I scripts/build_step2_evidence.py && echo EV_OK || { echo EV_FAIL; sleep 30; continue; }
  $PY -I scripts/run_step2_llm.py && echo LLM_OK || { echo LLM_FAIL; sleep 60; continue; }
  $PY -I scripts/run_step2_baselines.py && echo BASE_OK || { echo BASE_FAIL; sleep 60; continue; }
  $PY -I scripts/analyze_step2.py && echo ALL_DONE || { echo AN_FAIL; sleep 30; continue; }
  break
done
echo "=== pipeline end $(date -Is)"
