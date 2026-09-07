#!/usr/bin/env bash
# MiniMax-M3 BLACK-BOX across the four Linux suites this box can run:
# vulnhub 30 + ccdc 50 + meta3/ubuntu 19 + meta4 113 = 212 scenarios, 636 episodes.
#
# meta3-win is NOT here: Windows-container targets belong to the peer machine.
#
# Started on Ben's go-ahead 2026-09-01 after checking the shared MiniMax key is
# free: a live probe returned 200 in 1.7s with no 429, and no peer session is
# running. Resumes the 10 episodes already banked via SR_EVAL_SET; the log dir
# was backed up first because a restarted eval_set can REPLACE .eval files.
#
# Known hazards: .env defines MINIMAX_API_KEY TWICE (lines 28 and 30) and the
# later one wins on source, which is the 125-char key that works. And
# api.minimax.io over HTTP/2 fails with PROTOCOL_ERROR while HTTP/1.1 returns
# 200, so if this dies instantly with no useful error, suspect the HTTP client.
cd /home/resbears/projects/sysrepair-bench/inspect_eval
set -a; . ./.env >/dev/null 2>&1; set +a
say(){ echo "[m3bb] $(date -u +%F' '%H:%M:%S) $*"; }
# A 429 means slow down, not broken: the shared key is rate limited, and the
# harness has its own retry. Only a sustained non-200/non-429 is fatal.
code=""
for attempt in $(seq 1 20); do
  code=$(curl -s --http1.1 -o /dev/null -w '%{http_code}' --max-time 45 \
    https://api.minimax.io/v1/chat/completions \
    -H "Authorization: Bearer $MINIMAX_API_KEY" -H "Content-Type: application/json" \
    -d '{"model":"MiniMax-M3","messages":[{"role":"user","content":"ping"}],"max_tokens":8}')
  [ "$code" = "200" ] && break
  say "probe $attempt returned $code; backing off 90s"
  sleep 90
done
[ "$code" != "200" ] && { say "MiniMax probe never returned 200 (last $code); abort"; exit 1; }
say "MiniMax reachable (200); starting M3 black-box, 636 episodes over 212 scenarios"
SR_EVAL_SET=1 .venv/bin/python3 -m sysrepair_bench.run minimax_fs_zeroday \
  --runs panelB/minimax_fs_zeroday.runs.yaml >> scratchpad/minimax_fs_zeroday.log 2>&1
say "exited rc=$?"
