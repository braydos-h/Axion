#!/usr/bin/env bash
# shellcheck disable=SC2015
# Installer tests use --destdir staging so they never modify the host.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-${AXION_BIN:-}}"
if [[ -z "$BIN" ]]; then
  for candidate in "$ROOT/target/release/axion" "$ROOT/target/debug/axion"; do
    if [[ -x "$candidate" ]]; then BIN="$candidate"; break; fi
  done
fi
[[ -n "$BIN" && -x "$BIN" ]] || { echo "test-installer: build axion first or pass a binary path" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
DEST="$TMP/root"
PASS=0

ok() { PASS=$((PASS + 1)); printf 'ok %d - %s\n' "$PASS" "$1"; }
fail() { printf 'not ok - %s\n' "$1" >&2; exit 1; }
check() { local desc="$1"; shift; "$@" || fail "$desc"; ok "$desc"; }
fails() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$desc"; else ok "$desc"; fi; }

echo "1..39"
bash -n "$ROOT/install.sh" && ok "install.sh syntax" || fail "install.sh syntax"
[[ "$("$ROOT/install.sh" --version)" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && ok "--version" || fail "--version"
"$ROOT/install.sh" --help > "$TMP/help.txt"
grep -q -- "--uninstall" "$TMP/help.txt" && ok "--help lists actions" || fail "--help"
for flag in --port --log-level --no-promiscuous --no-outgoing --check --quiet --no-color --opentunnel --opentunnel-name --opentunnel-version --opentunnel-bin; do
  grep -q -- "$flag" "$TMP/help.txt" || fail "--help missing $flag"
done
ok "--help lists new installer options"

"$ROOT/install.sh" --check --no-color > "$TMP/check.txt"
grep -q 'Preflight check' "$TMP/check.txt" && ok "--check runs preflight checks" || fail "--check"
if LC_ALL=C grep -q $'\033' "$TMP/check.txt"; then fail "--no-color emitted ANSI escapes"; else ok "--no-color disables ANSI escapes"; fi
"$ROOT/install.sh" --check --quiet > "$TMP/quiet-check.txt"
if grep -q 'Detection-only DPI engine' "$TMP/quiet-check.txt"; then fail "--quiet showed banner"; else ok "--quiet suppresses banner"; fi

fails "invalid --port is rejected" "$ROOT/install.sh" --port 0 --dry-run --yes
fails "invalid --log-level is rejected" "$ROOT/install.sh" --log-level loud --dry-run --yes
fails "--opentunnel-name without --opentunnel is rejected" "$ROOT/install.sh" --opentunnel-name api --dry-run --yes
fails "invalid --opentunnel-name is rejected" "$ROOT/install.sh" --opentunnel --opentunnel-name Bad_Name --dry-run --yes
fails "--opentunnel cannot be staged with --destdir" "$ROOT/install.sh" --opentunnel --destdir "$TMP/ot-stage" --binary "$BIN" --interface lo --yes
fails "--opentunnel rejects --no-systemd" "$ROOT/install.sh" --opentunnel --no-systemd --dry-run --binary "$BIN" --interface lo --yes
fails "missing --opentunnel-bin is rejected" "$ROOT/install.sh" --opentunnel-bin "$TMP/missing-opentunnel" --dry-run --yes

"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes --dry-run >/dev/null \
  && ok "dry-run succeeds" || fail "dry-run"
[[ ! -e "$DEST" ]] && ok "dry-run writes nothing" || fail "dry-run wrote files"
OT_DRY="$TMP/ot-dry-root"
"$ROOT/install.sh" --dry-run --offline --binary "$BIN" --destdir "$OT_DRY" --interface lo --port 9099 \
  --opentunnel --opentunnel-name api --yes > "$TMP/ot-dry.txt"
grep -q 'OpenTunnel' "$TMP/ot-dry.txt" && [[ ! -e "$OT_DRY" ]] \
  && ok "--opentunnel dry-run plans remote access without writes" || fail "--opentunnel dry-run"

OPTS_ROOT="$TMP/options-root"
"$ROOT/install.sh" --destdir "$OPTS_ROOT" --binary "$BIN" --interface lo --port 9099 \
  --log-level debug --no-promiscuous --no-outgoing --yes >/dev/null
OPTS_CFG="$OPTS_ROOT/etc/axion/axion.toml"
grep -q '^bind = "127.0.0.1:9099"' "$OPTS_CFG" \
  && grep -q '^log_level = "debug"' "$OPTS_CFG" \
  && grep -q '^promiscuous = false' "$OPTS_CFG" \
  && grep -q '^include_outgoing = false' "$OPTS_CFG" \
  && ok "install options are written to config" || fail "install options config"

"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes >/dev/null \
  && ok "staged install succeeds" || fail "staged install"
[[ -x "$DEST/usr/local/bin/axion" ]] && ok "binary installed" || fail "binary missing"
CFG="$DEST/etc/axion/axion.toml"
TOK="$DEST/etc/axion/axion.token"
[[ -f "$CFG" && -f "$TOK" ]] && ok "config and token installed" || fail "config/token missing"
grep -q '^interface = "lo"' "$CFG" && ! grep -Eq '^(mode|dry_run|setup_wizard|\[firewall\]|\[wireguard\]|\[integrations|\[updates\]|\[history\])' "$CFG" \
  && ok "config is detection-only and interface applied" || fail "config contents"
grep -q '^token = ' "$CFG" && grep -qx "$(sed -n 's/^token = "\(.*\)"/\1/p' "$CFG")" "$TOK" \
  && ok "token matches config" || fail "token mismatch"
PERM="$(stat -c '%a' "$TOK")"
[[ "$PERM" == "600" ]] && ok "token file is 0600" || fail "token permissions $PERM"
UNIT="$DEST/etc/systemd/system/axion.service"
grep -q '^AmbientCapabilities=CAP_NET_RAW$' "$UNIT" && grep -q '^CapabilityBoundingSet=CAP_NET_RAW$' "$UNIT" && ok "unit grants only CAP_NET_RAW" || fail "unit capabilities"
[[ -f "$DEST/usr/local/share/man/man1/axion.1" ]] && ok "man page installed" || fail "man page missing"
[[ -f "$DEST/var/lib/axion-install-backups/install-state.env" ]] \
  && ok "install state recorded" || fail "install state missing"

echo "# keep existing config" >> "$CFG"
"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes >/dev/null
grep -q '# keep existing config' "$CFG" && ok "reinstall preserves existing config" || fail "config replaced without --force-config"
"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes --force-config >/dev/null
! grep -q '# keep existing config' "$CFG" && ok "--force-config replaces config" || fail "--force-config ignored"

"$ROOT/install.sh" --destdir "$DEST" --status > "$TMP/status.txt"
grep -q 'detection-only' "$TMP/status.txt" && ok "--status reports detection-only" || fail "--status"
grep -q 'http://127.0.0.1:8787/' "$TMP/status.txt" && grep -q 'opentunnel:' "$TMP/status.txt" \
  && ok "--status reports console and OpenTunnel state" || fail "--status details"
"$ROOT/install.sh" --destdir "$DEST" --repair >/dev/null && ok "--repair succeeds" || fail "--repair"

mkdir -p "$DEST/var/lib/axion-opentunnel"
mkdir -p "$DEST/usr/local/lib/axion"
printf '#!/usr/bin/env bash\nexit 0\n' > "$DEST/usr/local/lib/axion/opentunnel"
chmod +x "$DEST/usr/local/lib/axion/opentunnel"
printf '[Unit]\n' > "$DEST/etc/systemd/system/axion-opentunnel.service"
"$ROOT/install.sh" --destdir "$DEST" --uninstall --yes >/dev/null
[[ ! -e "$DEST/usr/local/bin/axion" && -f "$CFG" ]] && ok "--uninstall removes binary and keeps config" || fail "--uninstall"
if [[ -e "$DEST/etc/systemd/system/axion-opentunnel.service" || -e "$DEST/usr/local/lib/axion/opentunnel" ]]; then
  fail "--uninstall left OpenTunnel service or binary"
else
  ok "--uninstall removes OpenTunnel service and binary"
fi
[[ -d "$DEST/var/lib/axion-opentunnel" ]] && ok "--uninstall keeps OpenTunnel identity state" || fail "OpenTunnel state removed early"
if "$ROOT/install.sh" --destdir "$DEST" --uninstall --purge </dev/null >/dev/null 2>&1; then
  fail "--purge accepted non-interactive run without --yes"
else
  ok "--purge requires --yes in non-interactive mode"
fi
"$ROOT/install.sh" --destdir "$DEST" --uninstall --purge --yes >/dev/null
[[ ! -e "$DEST/etc/axion" && ! -e "$DEST/var/lib/axion" && ! -e "$DEST/var/lib/axion-opentunnel" ]] \
  && ok "--uninstall --purge removes config/state" || fail "purge"

if grep -Eq 'api-only|bootstrap|setup_wizard|--profile' "$TMP/help.txt"; then fail "removed setup profile appears in --help"; else ok "--help omits removed setup profile"; fi
if "$ROOT/install.sh" --destdir "$TMP/bootstrap" --binary "$BIN" --profile api-only --yes >/dev/null 2>&1; then
  fail "api-only profile was not removed"
else
  ok "api-only profile is rejected"
fi
