#!/usr/bin/env bash
# Release-binary smoke test. Runs without root: API-only mode, offline pcap,
# embedded console and the status/rules CLI paths.
set -euo pipefail

BIN="${1:-target/release/axion}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
PID=""

cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "[smoke] binary: $BIN"
"$BIN" --version
"$BIN" --help >/dev/null

echo "[smoke] bootstrap config validates"
"$BIN" --config "$ROOT/config/axion.bootstrap.toml" config check >/dev/null

echo "[smoke] offline pcap inspection"
"$BIN" inspect --pcap "$ROOT/tests/fixtures/benign_tls.pcap" --json > "$TMP/tls.json"
python3 - "$TMP/tls.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report["records"] == 1, report
assert report["flows"][0]["sni"] == "www.example.com", report["flows"]
assert report["events"] == [], "benign TLS must not emit a security event"
print("[smoke] TLS fixture parsed, SNI extracted, no false-positive event")
PY

PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"

cat > "$TMP/axion.toml" <<EOF
[general]
mode = "monitor"
max_flows = 1000
event_capacity = 64

[capture]
backend = "none"
interface = "lo"

[api]
enabled = true
bind = "127.0.0.1:$PORT"

[telemetry]
sample_interval_ms = 200
history_seconds = 10

[firewall]
bypass_tcp_ports = []
bypass_cidrs = ["127.0.0.0/8"]
EOF

"$BIN" --config "$TMP/axion.toml" config check >/dev/null
"$BIN" --config "$TMP/axion.toml" start >"$TMP/axion.log" 2>&1 &
PID=$!

ready=0
for _ in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "[smoke] axion exited early:" >&2
    cat "$TMP/axion.log" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ "$ready" -ne 1 ]]; then
  echo "[smoke] API did not become ready" >&2
  cat "$TMP/axion.log" >&2
  exit 1
fi

echo "[smoke] embedded console"
curl -fsS "http://127.0.0.1:$PORT/" > "$TMP/index.html"
grep -q "Axion Console" "$TMP/index.html"
BUNDLE="$(python3 - "$TMP/index.html" <<'SMOKEPY'
import re, sys
html = open(sys.argv[1]).read()
match = re.search(r'src="\./(assets/[^"]+\.js)"', html)
assert match, "console bundle reference missing"
print(match.group(1))
SMOKEPY
)"
curl -fsS "http://127.0.0.1:$PORT/$BUNDLE" > "$TMP/console.js"
grep -q "Demo Lab" "$TMP/console.js"
grep -q "DEMO DATA" "$TMP/console.js"
grep -q "Integrations" "$TMP/console.js"
curl -fsS "http://127.0.0.1:$PORT/api/status" > "$TMP/status.json"
python3 - "$TMP/status.json" <<'PY'
import json, sys
status = json.load(open(sys.argv[1]))
assert status["mode"] == "monitor", status
assert status["can_enforce"] is False, status
assert status["metrics"]["packets_total"] == 0, status
print("[smoke] API status valid")
PY

curl -fsS "http://127.0.0.1:$PORT/api/v1/session" > "$TMP/session.json"
curl -fsS "http://127.0.0.1:$PORT/api/v1/overview" > "$TMP/overview.json"
python3 - "$TMP/session.json" "$TMP/overview.json" <<'PY'
import json, sys
session = json.load(open(sys.argv[1]))
overview = json.load(open(sys.argv[2]))
assert session["read_only"] is True, session
assert session["authenticated"] is False, session
assert overview["mode"] == "monitor", overview
assert overview["runtime"]["available"] is True, overview
print("[smoke] read-only console API session/overview valid")
PY
if curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d '{"mode":"enforce"}' "http://127.0.0.1:$PORT/api/v1/enforcement/mode" | grep -q '^403$'; then
  echo "[smoke] tokenless mutations rejected with 403"
else
  echo "[smoke] tokenless mutation was not rejected" >&2
  exit 1
fi

curl -fsS "http://127.0.0.1:$PORT/api/v1/integrations/pihole/health" > "$TMP/pihole-health.json"
python3 - "$TMP/pihole-health.json" <<'PY'
import json, sys
health = json.load(open(sys.argv[1]))["health"]
assert health["enabled"] is False, health
assert health["state"] == "disabled", health
assert health["has_password"] is False, health
print("[smoke] Pi-hole integration available, disabled by default")
PY

echo "[smoke] CLI status / rules list"
"$BIN" --config "$TMP/axion.toml" status > "$TMP/cli-status.txt"
grep -q "mode=monitor" "$TMP/cli-status.txt"
"$BIN" --config "$TMP/axion.toml" rules list > "$TMP/cli-rules.txt"
grep -q "rules compiled" "$TMP/cli-rules.txt"

echo "[smoke] detection fixture"
"$BIN" inspect --pcap "$ROOT/tests/fixtures/proxy_socks5.pcap" --json > "$TMP/socks.json"
python3 - "$TMP/socks.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report["events"], "expected SOCKS5 detection"
assert report["events"][0]["protocols"][0] == "socks5"
assert report["events"][0]["blocked"] is False
print("[smoke] SOCKS5 detection reported in monitor-only inspection")
PY

kill -TERM "$PID"
wait "$PID" || true
PID=""
echo "[smoke] OK"
