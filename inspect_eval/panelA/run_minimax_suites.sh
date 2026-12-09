#!/usr/bin/env bash
# Sequential MiniMax-M3 driver for the remaining Panel A suites.
# One preset fully completes before the next, so a mid-run MiniMax quota
# exhaustion leaves whole suites complete rather than 5 partials.
set -u
cd "$(dirname "$0")/.."
LOG=panelA/minimax_suites.log
PRESETS=(
  vulnhub_minimax_m3_zd     # day1 already done; zero_day only
  ccdc_minimax_m3_zd        # day1 already done; zero_day only
  meta3ubuntu_minimax_m3    # day1 + zero_day
  meta4_minimax_m3          # day1 + zero_day
  hivestorm_minimax_m3      # day1 + zero_day (seeds=1, continuous scoring)
)
echo "=== driver start $(date -u +%FT%TZ) ===" | tee -a "$LOG"
for p in "${PRESETS[@]}"; do
  echo "--- [$(date -u +%FT%TZ)] START $p ---" | tee -a "$LOG"
  uv run python -m sysrepair_bench.run "$p" --runs runs.yaml >> "$LOG" 2>&1
  rc=$?
  echo "--- [$(date -u +%FT%TZ)] END   $p rc=$rc ---" | tee -a "$LOG"
  # If a run fails hard on quota (429), later suites will also fail; keep going
  # so any suite whose quota window reopens still gets attempted.
done
echo "=== driver done $(date -u +%FT%TZ) ===" | tee -a "$LOG"
