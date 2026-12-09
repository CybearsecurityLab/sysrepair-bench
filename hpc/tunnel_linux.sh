#!/usr/bin/env bash
# Linux/bash equivalent of hpc/tunnel.ps1 — open an SSH tunnel from this machine
# to a vLLM server on a Delta compute node, via a Delta login node.
#
# Delta compute nodes accept no inbound connections from outside the cluster, so
# the only route to the vLLM port is a local forward terminating on a login
# node. This builds that forward and stays in the foreground.
#
# Usage:
#   hpc/tunnel_linux.sh --node gpuh200-03 --port 21847 [--local 8001] [--user aorojo]
#   (status.sh on Delta prints the exact --node/--port for the running job.)
#
# Env fallbacks: DELTA_USER for --user. LoginNode pinned to dt-login01 (not the
# round-robin alias) so the forward survives reconnects.
set -euo pipefail

LOCAL_PORT=8001
LOGIN_NODE="dt-login01.delta.ncsa.illinois.edu"
USER_NAME="${DELTA_USER:-$USER}"
NODE=""; PORT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --node)  NODE="$2"; shift 2 ;;
    --port)  PORT="$2"; shift 2 ;;
    --local) LOCAL_PORT="$2"; shift 2 ;;
    --user)  USER_NAME="$2"; shift 2 ;;
    --login) LOGIN_NODE="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$NODE" ] && [ -n "$PORT" ] || { echo "usage: $0 --node <gpuh200-NN> --port <remote_port> [--local 8001] [--user <delta_user>]" >&2; exit 2; }

# Bind explicitly to loopback (Delta policy forbids sharing the login connection;
# a 0.0.0.0 bind would expose the model endpoint to the LAN).
FORWARD="127.0.0.1:${LOCAL_PORT}:${NODE}:${PORT}"

cat <<EOF

  local  http://127.0.0.1:${LOCAL_PORT}/v1
  ->     ${NODE}:${PORT}  (via ${LOGIN_NODE})

  Duo will prompt below. Leave this terminal open for the run.
  Ctrl-C closes the tunnel.

EOF

# PubkeyAuthentication=no is not optional: Delta disables key auth for general
# users, so offered local keys are rejected first and count against MaxAuthTries,
# disconnecting with "Too many authentication failures" before the password
# prompt appears. ServerAliveInterval keeps an idle tunnel from being dropped.
exec ssh -N \
  -L "$FORWARD" \
  -o PubkeyAuthentication=no \
  -o IdentitiesOnly=yes \
  -o PreferredAuthentications=keyboard-interactive,password \
  -o NumberOfPasswordPrompts=1 \
  -o ServerAliveInterval=60 \
  -o ServerAliveCountMax=3 \
  -o ExitOnForwardFailure=yes \
  "${USER_NAME}@${LOGIN_NODE}"
