#!/usr/bin/env bash
# Browser E2E for the embedded console against real Axion daemons.
#
# Usage: bash scripts/console-e2e.sh [path/to/axion]
#
# Phase 1 starts `axion start` with the bootstrap (first-boot) config and drives
# the setup wizard, token sign-in and error recovery. Phase 2 starts
# `axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve` and drives the
# flow list, Decision Trace, policy preview, keyboard access and mobile layout.
#
# Requires Node with Playwright's Chromium available (web/node_modules +
# `npx playwright install chromium`), or set AXION_E2E_CHANNEL=chrome /
# AXION_E2E_BROWSER=/path/to/chrome. Everything uses loopback and a temp dir.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/release/axion}"
NODE="${AXION_E2E_NODE:-node}"
cd "$ROOT"

if [ ! -x "$BIN" ]; then
  echo "console-e2e: binary not executable: $BIN" >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "console-e2e: python3 is required to pick a free loopback port" >&2
  exit 2
fi

D="$(mktemp -d "${TMPDIR:-/tmp}/axion-console-e2e.XXXXXX")"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$D"
}
trap cleanup EXIT

free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_health() {
  local port="$1" log="$2"
  for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:${port}/api/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "console-e2e: daemon did not become healthy; log:" >&2
  tail -n 60 "$log" >&2 || true
  return 1
}

TOKEN="axion-e2e-$(python3 -c 'import secrets; print(secrets.token_hex(12))')"

# ------------------------------------------------------------------ phase 1
PORT1="$(free_port)"
mkdir -p "$D/state1"
sed "s/127.0.0.1:8787/127.0.0.1:${PORT1}/" config/axion.bootstrap.toml > "$D/bootstrap.toml"
"$BIN" --config "$D/bootstrap.toml" start --state-dir "$D/state1" > "$D/setup-daemon.log" 2>&1 &
PID1=$!
PIDS+=("$PID1")
wait_health "$PORT1" "$D/setup-daemon.log"

AXION_E2E_URL="http://127.0.0.1:${PORT1}" \
AXION_E2E_TOKEN="$TOKEN" \
  "$NODE" tests/console-e2e.mjs --phase setup

kill "$PID1" 2>/dev/null || true
wait "$PID1" 2>/dev/null || true
PIDS=()

# ------------------------------------------------------------------ phase 2
PORT2="$(free_port)"
"$BIN" --config "$D/bootstrap.toml" inspect \
  --pcap tests/fixtures/proxy_socks5.pcap \
  --serve --bind "127.0.0.1:${PORT2}" > "$D/inspect-daemon.log" 2>&1 &
PID2=$!
PIDS+=("$PID2")
wait_health "$PORT2" "$D/inspect-daemon.log"

AXION_E2E_URL="http://127.0.0.1:${PORT2}" \
  "$NODE" tests/console-e2e.mjs --phase inspect

echo "console-e2e: all browser checks passed"
