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

echo "1..20"
bash -n "$ROOT/install.sh" && ok "install.sh syntax" || fail "install.sh syntax"
[[ "$("$ROOT/install.sh" --version)" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && ok "--version" || fail "--version"
"$ROOT/install.sh" --help > "$TMP/help.txt"
grep -q -- "--uninstall" "$TMP/help.txt" && ok "--help lists actions" || fail "--help"

"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes --dry-run >/dev/null \
  && ok "dry-run succeeds" || fail "dry-run"
[[ ! -e "$DEST" ]] && ok "dry-run writes nothing" || fail "dry-run wrote files"

"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes >/dev/null \
  && ok "staged install succeeds" || fail "staged install"
[[ -x "$DEST/usr/local/bin/axion" ]] && ok "binary installed" || fail "binary missing"
CFG="$DEST/etc/axion/axion.toml"
TOK="$DEST/etc/axion/axion.token"
[[ -f "$CFG" && -f "$TOK" ]] && ok "config and token installed" || fail "config/token missing"
grep -q '^interface = "lo"' "$CFG" && ! grep -Eq '^(mode|dry_run|\[firewall\]|\[wireguard\]|\[integrations|\[updates\]|\[history\])' "$CFG" \
  && ok "config is detection-only and interface applied" || fail "config contents"
grep -q '^token = ' "$CFG" && grep -qx "$(sed -n 's/^token = "\(.*\)"/\1/p' "$CFG")" "$TOK" \
  && ok "token matches config" || fail "token mismatch"
PERM="$(stat -c '%a' "$TOK")"
[[ "$PERM" == "600" ]] && ok "token file is 0600" || fail "token permissions $PERM"
UNIT="$DEST/etc/systemd/system/axion.service"
grep -q '^AmbientCapabilities=CAP_NET_RAW$' "$UNIT" && grep -q '^CapabilityBoundingSet=CAP_NET_RAW$' "$UNIT" && ok "unit grants only CAP_NET_RAW" || fail "unit capabilities"
[[ -f "$DEST/usr/local/share/man/man1/axion.1" ]] && ok "man page installed" || fail "man page missing"

echo "# keep existing config" >> "$CFG"
"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes >/dev/null
grep -q '# keep existing config' "$CFG" && ok "reinstall preserves existing config" || fail "config replaced without --force-config"
"$ROOT/install.sh" --destdir "$DEST" --binary "$BIN" --interface lo --yes --force-config >/dev/null
! grep -q '# keep existing config' "$CFG" && ok "--force-config replaces config" || fail "--force-config ignored"

"$ROOT/install.sh" --destdir "$DEST" --status > "$TMP/status.txt"
grep -q 'detection-only' "$TMP/status.txt" && ok "--status reports detection-only" || fail "--status"
"$ROOT/install.sh" --destdir "$DEST" --repair >/dev/null && ok "--repair succeeds" || fail "--repair"
"$ROOT/install.sh" --destdir "$DEST" --uninstall --yes >/dev/null
[[ ! -e "$DEST/usr/local/bin/axion" && -f "$CFG" ]] && ok "--uninstall removes binary and keeps config" || fail "--uninstall"
"$ROOT/install.sh" --destdir "$DEST" --uninstall --purge --yes >/dev/null
[[ ! -e "$DEST/etc/axion" && ! -e "$DEST/var/lib/axion" ]] && ok "--uninstall --purge removes config/state" || fail "purge"

echo "# api-only profile" > "$TMP/marker"
"$ROOT/install.sh" --destdir "$TMP/bootstrap" --binary "$BIN" --profile api-only --yes >/dev/null
BCFG="$TMP/bootstrap/etc/axion/axion.toml"
grep -q 'setup_wizard = true' "$BCFG" && grep -q 'backend = "none"' "$BCFG" && [[ ! -e "$TMP/bootstrap/etc/axion/axion.token" ]] \
  && ok "api-only profile writes bootstrap config without token" || fail "api-only profile"
