#!/usr/bin/env python3
"""Quota-aware, RESUMABLE MiniMax-M3 black-box grind for the Panel A suites.

MiniMax has a 5h rolling Token Plan limit (+ weekly cap). The black-box suites'
episodes are token-heavy and exhaust a 5h window before finishing, and they are
too big to complete in one window. So we need BOTH:

  * quota pacing  -- wait for the 5h window to reset before running, and
  * cross-window resume -- pick up where the last window left off.

Resume is done with inspect `eval_set` (via `sysrepair_bench.run ... SR_EVAL_SET=1`),
which tracks completion in a stable per-(preset,mode,k) log_dir under ./logs_es/
and skips finished samples on re-invocation. run.py exits 0 when a preset is
fully complete and 3 when it is only partial (quota wall / errors).

  loop until all suites done or weekly cap hit:
    wait_for_quota()                 # probe MiniMax until a call succeeds
    for each not-done suite:
      run it (eval_set resumes its ./logs_es dir)
      rc==0 -> mark done; rc!=0 with quota OK -> non-quota failure (shelve@3);
      quota died mid-run -> back to wait

Run detached:  setsid nohup uv run python panelA/quota_grind.py &>panelA/quota_grind.log &
"""
import os, sys, time, subprocess, urllib.request, json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

SUITES = [
    "vulnhub_minimax_m3_zd",     # zero_day only (day1 already complete)
    "ccdc_minimax_m3_zd",        # zero_day only (day1 already complete)
    "meta3ubuntu_minimax_m3",    # day1 + zero_day
    "meta4_minimax_m3",          # day1 + zero_day
    "hivestorm_minimax_m3",      # day1 + zero_day (seeds=1)
]
DONE_DIR = "./logs_es"
PROBE_EVERY = 180        # 3 min between quota probes
MAX_WAIT_H = 6           # >6h wait => weekly cap; stop & report


def log(m):
    print(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {m}", flush=True)


def _minimax_key():
    k = os.environ.get("MINIMAX_API_KEY")
    if k:
        return k
    for p in (".env", "../.env"):
        try:
            for ln in open(p):
                if ln.startswith("MINIMAX_API_KEY="):
                    return ln.split("=", 1)[1].strip().strip('"').strip("'")
        except FileNotFoundError:
            pass
    return None


def quota_ok():
    key = _minimax_key()
    if not key:
        log("no MINIMAX_API_KEY found"); return False
    req = urllib.request.Request(
        "https://api.minimax.io/v1/chat/completions",
        data=json.dumps({"model": "MiniMax-M3",
                         "messages": [{"role": "user", "content": "ping"}],
                         "max_tokens": 3}).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=25)
        return True
    except urllib.error.HTTPError as e:
        return e.code != 429       # non-429 -> let the eval surface it
    except Exception:
        return False


def wait_for_quota():
    waited = 0
    while not quota_ok():
        if waited >= MAX_WAIT_H * 3600:
            return False
        log(f"quota exhausted (429); sleeping {PROBE_EVERY//60} min "
            f"(waited {waited//60} min)")
        time.sleep(PROBE_EVERY); waited += PROBE_EVERY
    log("quota available")
    return True


def _marker(preset):
    return os.path.join(DONE_DIR, f"{preset}.done")


def suite_done(preset):
    return os.path.exists(_marker(preset))


def run_suite(preset):
    log(f"EVAL_SET {preset}")
    env = {**os.environ, "SR_EVAL_SET": "1"}
    rc = subprocess.call(["uv", "run", "python", "-m", "sysrepair_bench.run",
                          preset, "--runs", "runs.yaml"], env=env)
    log(f"{preset} exited rc={rc}")
    if rc == 0:
        os.makedirs(DONE_DIR, exist_ok=True)
        open(_marker(preset), "w").write(time.strftime("%FT%TZ", time.gmtime()))
        log(f"{preset} COMPLETE -> marker written")
    return rc


def main():
    log("=== quota_grind (eval_set) start ===")
    fails, skip, rounds = {}, set(), 0
    while True:
        pending = [p for p in SUITES if not suite_done(p) and p not in skip]
        if not pending:
            done = [p for p in SUITES if suite_done(p)]
            log(f"NO PENDING. complete={done} shelved={sorted(skip)}")
            break
        log(f"pending: {pending} shelved={sorted(skip)}")
        if not wait_for_quota():
            log(f"WAITED > {MAX_WAIT_H}h -- weekly cap likely hit. Stopping; "
                f"needs weekly reset or user topup. Pending: {pending}")
            break
        for p in pending:
            if not quota_ok():
                log("quota died mid-round; back to wait"); break
            rc = run_suite(p)
            if rc == 0:
                fails.pop(p, None)
                continue
            if quota_ok():          # nonzero but quota fine -> real/partial error
                fails[p] = fails.get(p, 0) + 1
                log(f"{p}: non-quota failure #{fails[p]} (rc={rc}, quota OK)")
                if fails[p] >= 3:
                    skip.add(p)
                    log(f"SHELVING {p} after 3 non-quota failures")
        rounds += 1
        if rounds > 300:
            log("safety cap: 300 rounds"); break
    log("=== quota_grind done ===")


if __name__ == "__main__":
    main()
