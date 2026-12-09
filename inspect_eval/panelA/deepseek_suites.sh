#!/usr/bin/env bash
cd "$(dirname "$0")/.."
export SR_EVAL_SET=1
echo "[deepseek] running DeepSeek-Flash on remaining suites (full, epochs=3, resumable)"
uv run python -m sysrepair_bench.run rest_deepseek_flash --runs runs.yaml
uv run python -m sysrepair_bench.run hivestorm_deepseek_flash --runs runs.yaml
echo "[deepseek] DONE $(date -u +%FT%TZ)"
