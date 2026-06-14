#!/usr/bin/env bash
# PickleBall 恶意 58 条批量评测 → _meta/pickleball_results.csv
# 用法：bash ~/pickle_research/scripts/run_pickleball_malicious_batch.sh
set -uo pipefail

cd ~/pickle_research/pickleball

export ADV=$HOME/pickle_research/results/adv_benchmark
export POL=$HOME/pickle_research/results/policies
export META=$ADV/_meta

CSV="$META/pickleball_results.csv"
LOG="$META/pickleball_v2.log"

echo "[*] phase 1: labels.csv batch (skip keras) → $CSV"
# mkdir 必须与 batch 同一容器：每次 docker compose run 都是新文件系统
docker compose run --rm \
  -v ~/pickle_research/pickleball:/pickleball \
  -v "$ADV:/attack" \
  -v "$POL:/policies" \
  pickleball-enforce \
  bash -c 'mkdir -p /data/lt/model_test && exec python3 /pickleball/evaluation/enforcement/load_attack_sample.py --labels-csv /attack/_meta/labels.csv --attack-root /attack --policies-dir /policies --output-csv /attack/_meta/pickleball_results.csv' \
  2>&1 | tee "$LOG"

echo "[*] phase 2: merge 3× keras (enforce-tf + custom objects)"
docker run --rm --network none \
  -v ~/pickle_research/pickleball:/pickleball \
  -v ~/pickle_research/scripts:/scripts:ro \
  -v "$ADV:/attack" \
  -v "$POL:/policies" \
  pickleball-enforce-tf \
  python3 /scripts/merge_keras_pickleball_results.py 2>&1 | tee -a "$LOG"

echo "[*] done: $CSV ($(wc -l < "$CSV") lines incl header)"
