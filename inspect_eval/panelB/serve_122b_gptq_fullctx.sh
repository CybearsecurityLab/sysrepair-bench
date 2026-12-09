#!/usr/bin/env bash
# Serve Qwen3.5-122B-A10B GPTQ-Int4 on the 2xL40 pair at FULL declared context.
#
# Supersedes launch_122b_gptq.sh, which breaks two standing rules:
#   * --max-model-len 49152 against a declared 262144. That is the same truncation
#     that cost 169 of 276 react and 136 of 276 reflexion zero-day episodes on the
#     9B. The loss is difficulty-correlated, so dropping the overflows biases the
#     pass rate UP and the cell becomes unmeasurable rather than merely incomplete.
#     Context is not a throughput knob; cut --max-num-seqs instead.
#   * --tool-call-parser qwen3_coder. Qwen3.5 needs qwen3_xml. A wrong parser is
#     the worst kind of wrong here: the server starts, /health passes, and ZERO
#     tool calls are parsed, so the rung is silently wasted.
#
# MEASURED at this exact configuration, superseding the estimate below:
#   GPU KV cache size: 159,296 tokens
#   Maximum concurrency for 262,144 tokens per request: 2.30x
# So max-num-seqs is 2, not 3. The estimate said ~3 and the server said 2.30;
# the server wins. Three full-length sequences would not fit the pool and would
# thrash on preemption and recompute.
#
# --served-model-name is qwen3.5-122b, NOT the vendor-style Qwen/Qwen3.5-122B-A10B.
# Model id case is load-bearing in the analysis: the report-informed half of this
# row was collected as 'qwen3.5-122b', so serving the vendor-style name would file
# the discovery-required half under a SECOND model and neither row would be whole.
#
# Sizing estimate that preceded the measurement:
#   2xL40 ~= 93G. GPTQ-Int4 weights ~= 68G. At 0.97 util that leaves ~22G of KV.
#   Hybrid attention: 12 full_attention of 48 layers, num_key_value_heads=2,
#   head_dim=256, so 262144 tokens costs ~6.4G and the pool holds about three.
set -uo pipefail
cd /home/resbears/projects/sysrepair-bench/inspect_eval
set -a; . ./.env >/dev/null 2>&1; set +a
HF=$(cat /home/resbears/.cache/huggingface/token 2>/dev/null || echo "")

docker rm -f pbvllm >/dev/null 2>&1
echo "[122b] starting GPTQ-Int4 at max-model-len 262144, TP=2, max-num-seqs 2"
docker run -d --name pbvllm --gpus all --shm-size 24g \
  -v /home/resbears/.cache/huggingface:/root/.cache/huggingface \
  -e HF_TOKEN="$HF" -e HUGGING_FACE_HUB_TOKEN="$HF" \
  -e PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True -p 8100:8000 \
  vllm/vllm-openai:latest \
  --model Qwen/Qwen3.5-122B-A10B-GPTQ-Int4 \
  --served-model-name qwen3.5-122b \
  --tensor-parallel-size 2 --gpu-memory-utilization 0.97 \
  --max-model-len 262144 --max-num-seqs 2 \
  --enforce-eager --max-num-batched-tokens 8192 \
  --trust-remote-code --enable-auto-tool-choice --tool-call-parser qwen3_xml \
  --enable-prefix-caching >/dev/null

echo "[122b] waiting for /health (a 122B load is slow; allow ~30m)"
for i in $(seq 1 120); do
  curl -s --max-time 4 http://localhost:8100/health >/dev/null 2>&1 && { echo "[122b] HEALTHY after ~$((i*15))s"; break; }
  docker ps --format '{{.Names}}' | grep -q pbvllm || { echo "[122b] CONTAINER DIED"; docker logs --tail 40 pbvllm; exit 1; }
  sleep 15
done
echo "[122b] ---- the two instrument lines that decide whether this is real ----"
docker logs pbvllm 2>&1 | grep -iE 'GPU KV cache size|Maximum concurrency' | tail -4
