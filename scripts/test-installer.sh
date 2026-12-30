#!/usr/bin/env bash
# Unprivileged installer test suite for Axion.
#
# Runs on Linux and on Git Bash/MSYS with --destdir staging (no root needed).
# It exercises: bash -n, standalone --help/--version, --dry-run, offline
# --binary staging, config/unit/token assertions, repeat run/backup, archive
# manifest signature/digest/unsafe-member rejection, auto-discovery, bundled
# installs, mocked downloads, rollback, api-only and uninstall/purge behavior.
#
# NOT covered here (require a real Linux host with live systemd, root, real
# ELF binaries and network): live install/start, service user permissions,
# API health/readiness traffic test, systemd unit verification, auto-rollback
# after failed health check, border enforcement (nftables/NFQUEUE is never
# touched by the installer), package/firewall behavior, remote SSH display and
# download of published release assets. Exercise those on a disposable VPS.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
INSTALL="$ROOT/install.sh"
MANIFEST_TOOL="$ROOT/scripts/release-manifest.sh"
NFQUEUE_HELPER="$ROOT/scripts/install-nfqueue.sh"
TEST_SCRIPT="$ROOT/scripts/test-installer.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axion-installer-test.XXXXXX")"
chmod 700 "$WORK" 2>/dev/null || true
trap 'rm -rf -- "$WORK"' EXIT

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); printf 'ok %d - %s\n' "$PASS" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'not ok %d - %s\n' "$FAIL" "$*" >&2; }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi; }
assert_file() { if [[ -f "$1" ]]; then pass "$2"; else fail "$2 (missing $1)"; fi; }
assert_contains() { if grep -qF -- "$2" "$1" 2>/dev/null; then pass "$3"; else fail "$3 (expected '$2' in $1)"; fi; }
assert_fails() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$desc (expected non-zero exit)"; else pass "$desc"; fi; }

require_commands() {
  local c missing=()
  for c in bash awk sed base64 tar sha256sum openssl chmod cp cmp mkdir mktemp; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  if [[ "${#missing[@]}" -gt 0 ]]; then
    echo "test-installer.sh: missing required commands: ${missing[*]}" >&2
    exit 2
  fi
}
require_commands

make_fake_binary() {
  local path="$1" version="$2"
  cat > "$path" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "--version" ]]; then echo "axion ${version}"; exit 0; fi
if [[ "\$*" == *"config check"* ]]; then exit 0; fi
if [[ "\${1:-}" == "doctor" ]]; then echo '{"checks":[]}'; exit 0; fi
if [[ "\${1:-}" == "readiness" ]]; then echo '{"state":"waiting_for_traffic","ready":false}'; exit 1; fi
exit 0
EOF
  chmod +x "$path" 2>/dev/null || true
}

copy_standalone() {
  local dst="$1"
  mkdir -p -- "$dst"
  cp -- "$INSTALL" "$dst/install.sh"
}

echo "# 1. syntax checks"
for script in "$INSTALL" "$MANIFEST_TOOL" "$NFQUEUE_HELPER" "$TEST_SCRIPT"; do
  check "bash -n $(basename -- "$script")" bash -n "$script"
done

echo "# 1b. NFQUEUE preview with mock nft"
NFT_MOCK="$WORK/nft-mock"
mkdir -p "$NFT_MOCK"
printf '#!/usr/bin/env bash\nexit 1\n' > "$NFT_MOCK/nft"
chmod +x "$NFT_MOCK/nft"
NFT_PREVIEW="$WORK/nfqueue-preview.nft"
PATH="$NFT_MOCK:$PATH" AXION_NFQUEUE_PORTS=all AXION_MANAGEMENT_PORTS='' \
  bash "$NFQUEUE_HELPER" --preview --hook all --interfaces lan0,wan0 > "$NFT_PREVIEW" 2>/dev/null
for hook in forward input output; do
  awk -v hook="$hook" '
    $1 == "chain" { active = ($2 == hook) }
    active { print }
  ' "$NFT_PREVIEW" > "$WORK/nft-$hook"
  assert_contains "$WORK/nft-$hook" 'tcp dport { 22 , 8787 } accept' "$hook preserves management bypass"
done
assert_contains "$WORK/nft-forward" 'iifname { lan0 , wan0 } counter queue' "forward queue matches ingress interfaces"
assert_contains "$WORK/nft-forward" 'oifname { lan0 , wan0 } counter queue' "forward queue matches egress interfaces"
assert_contains "$WORK/nft-input" 'iifname { lan0 , wan0 } counter queue' "input queue matches only selected ingress interfaces"
assert_contains "$WORK/nft-output" 'oifname { lan0 , wan0 } counter queue' "output queue matches only selected egress interfaces"

echo "# 2. standalone help/version and dry-run"
STANDALONE="$WORK/standalone"
copy_standalone "$STANDALONE"
check "--help exits 0 in an empty directory" bash -c "cd '$STANDALONE' && bash ./install.sh --help >/dev/null"
HELP_OUT="$WORK/help.txt"
bash "$STANDALONE/install.sh" --help > "$HELP_OUT" 2>&1
for flag in --offline --binary --archive --bundle --manifest --release-key --version --profile --destdir --prefix --config --force-config --build --no-build --no-systemd --no-enable --start --no-start --update --repair --rollback --status --diagnostics --uninstall --purge --yes --non-interactive --dry-run --interface --opentunnel --opentunnel-name; do
  assert_contains "$HELP_OUT" "$flag" "--help documents $flag"
done
assert_fails "--opentunnel-name without --opentunnel is rejected" bash "$STANDALONE/install.sh" --dry-run --opentunnel-name api
assert_fails "--opentunnel cannot be staged with --destdir" bash "$STANDALONE/install.sh" --offline --binary /bin/true --opentunnel --destdir "$WORK/ot-stage"
VER_OUT="$WORK/version.txt"
bash "$STANDALONE/install.sh" --version > "$VER_OUT" 2>&1
assert_contains "$VER_OUT" "Axion installer" "--version prints installer version info"
assert_contains "$VER_OUT" "2.4.3" "--version prints version"
check "--version does not install anything" bash -c "[[ ! -e '$WORK/standalone/usr' ]]"

FAKE1="$WORK/fake-axion-2.4.3"
make_fake_binary "$FAKE1" "2.4.3"
DRY_ROOT="$WORK/dry-root"
DRY_LOG="$WORK/dry.log"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --dry-run --offline --binary "$FAKE1" --destdir "$DRY_ROOT" --interface lo --yes > "$DRY_LOG" 2>&1
assert_contains "$DRY_LOG" "dry-run" "dry-run reports it made no changes"
if [[ -e "$DRY_ROOT" ]]; then fail "dry-run created destdir"; else pass "dry-run made no filesystem changes"; fi
OT_DRY_LOG="$WORK/opentunnel-dry.log"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --dry-run --offline --binary "$FAKE1" --destdir "$DRY_ROOT" --interface lo --opentunnel --yes > "$OT_DRY_LOG" 2>&1
assert_contains "$OT_DRY_LOG" "OpenTunnel" "--opentunnel dry-run plans remote HTTPS access"
if [[ -e "$DRY_ROOT" ]]; then fail "--opentunnel dry-run created destdir"; else pass "--opentunnel dry-run made no filesystem changes"; fi

echo "# 3. offline --binary staging (Quick Monitor defaults)"
ROOT1="$WORK/root1"
LOG1="$WORK/install1.log"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --destdir "$ROOT1" --interface lo --profile monitor --yes > "$LOG1" 2>&1
assert_file "$ROOT1/usr/local/bin/axion" "binary installed"
assert_file "$ROOT1/etc/axion/axion.toml" "config installed"
assert_file "$ROOT1/etc/axion/axion.token" "root-only token copy installed"
assert_file "$ROOT1/etc/systemd/system/axion.service" "systemd unit installed"
assert_file "$ROOT1/usr/local/share/man/man1/axion.1" "man page installed"
assert_file "$ROOT1/var/lib/axion/install-state.env" "install state recorded"
assert_file "$ROOT1/usr/local/lib/axion/install.sh" "protected updater installer copy installed"
assert_file "$ROOT1/etc/systemd/system/axion-updater.path" "updater path unit installed"
assert_file "$ROOT1/etc/systemd/system/axion-updater.service" "updater helper service installed"
assert_file "$ROOT1/var/lib/axion-updater/state/helper.json" "updater helper marker installed"
assert_contains "$ROOT1/etc/systemd/system/axion-updater.path" 'PathExists=/var/lib/axion-updater/requests/request.json' "updater path watches the request file"
assert_contains "$ROOT1/etc/systemd/system/axion-updater.service" 'ExecStart=/usr/local/bin/axion updater-helper --request-dir /var/lib/axion-updater/requests --state-dir /var/lib/axion-updater/state --installer /usr/local/lib/axion/install.sh' "updater service runs the narrow helper with fixed paths"
assert_contains "$ROOT1/etc/systemd/system/axion-updater.service" 'User=root' "updater helper runs as root"
if [[ "$(stat -c '%a' "$ROOT1/var/lib/axion-updater/requests" 2>/dev/null)" == "730" ]]; then pass "updater request directory is group-write-only (730)"; else fail "updater request directory mode is $(stat -c '%a' "$ROOT1/var/lib/axion-updater/requests" 2>/dev/null)"; fi
if [[ "$(stat -c '%a' "$ROOT1/var/lib/axion-updater/state" 2>/dev/null)" == "750" ]]; then pass "updater state directory is read-only for the service group (750)"; else fail "updater state directory mode is $(stat -c '%a' "$ROOT1/var/lib/axion-updater/state" 2>/dev/null)"; fi
CFG1="$ROOT1/etc/axion/axion.toml"
assert_contains "$CFG1" 'mode = "monitor"' "quick config mode=monitor"
assert_contains "$CFG1" 'dry_run = false' "quick config dry_run=false"
assert_contains "$CFG1" 'setup_wizard = false' "quick config setup_wizard=false"
assert_contains "$CFG1" 'backend = "auto"' "quick config backend=auto (never none)"
assert_contains "$CFG1" 'interface = "lo"' "quick config uses selected interface"
assert_contains "$CFG1" 'promiscuous = true' "quick config promiscuous=true"
assert_contains "$CFG1" 'include_outgoing = true' "quick config include_outgoing=true"
assert_contains "$CFG1" 'bind = "127.0.0.1:8787"' "quick config loopback bind"
TOKEN1="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/{print $2; exit}' "$CFG1")"
if [[ "$TOKEN1" =~ ^[0-9a-f]{64}$ ]]; then pass "generated token is 64 hex characters"; else fail "generated token format"; fi
if [[ "$(tr -d '\r\n' < "$ROOT1/etc/axion/axion.token" 2>/dev/null)" == "$TOKEN1" ]]; then pass "token copy matches config"; else fail "token copy matches config"; fi
if grep -qF -- "$TOKEN1" "$LOG1"; then fail "token must never be printed"; else pass "token never appears in installer output"; fi
UNIT1="$ROOT1/etc/systemd/system/axion.service"
assert_contains "$UNIT1" 'ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start' "unit ExecStart has no mode override"
assert_contains "$UNIT1" 'AmbientCapabilities=CAP_NET_RAW' "monitor unit grants CAP_NET_RAW"
assert_contains "$UNIT1" '# Managed by Axion install.sh' "unit has installer marker"
if grep -q 'CAP_NET_ADMIN' "$UNIT1"; then fail "monitor unit must not grant CAP_NET_ADMIN"; else pass "monitor unit does not grant CAP_NET_ADMIN"; fi
if grep -q -- '--mode monitor' "$UNIT1"; then fail "unit must not force --mode monitor"; else pass "unit does not force --mode monitor"; fi
assert_contains "$LOG1" "Blocking" "status/plan mentions blocking state"

echo "# 4. repeat run keeps config, creates backup, status/diagnostics"
sleep 1
LOG2="$WORK/install2.log"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --destdir "$ROOT1" --interface lo --yes > "$LOG2" 2>&1
TOKEN2="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/{print $2; exit}' "$CFG1")"
if [[ "$TOKEN2" == "$TOKEN1" ]]; then pass "repeat run preserves existing config token"; else fail "repeat run changed existing token"; fi
if find "$ROOT1/var/lib/axion-install-backups" -mindepth 2 -maxdepth 2 -name axion 2>/dev/null | grep -q .; then pass "repeat run backed up previous binary snapshot outside service state dir"; else fail "no backup snapshot found"; fi
if find "$ROOT1/var/lib/axion-install-backups" -mindepth 2 -maxdepth 2 -name updater-install.sh 2>/dev/null | grep -q .; then pass "repeat run backed up the protected updater installer copy"; else fail "updater installer copy not included in backup snapshot"; fi
if [[ -e "$ROOT1/var/lib/axion/install-backups" || -L "$ROOT1/var/lib/axion/install-backups" ]]; then fail "backup snapshots must not live under service-owned state dir"; else pass "backups are outside service-owned /var/lib/axion"; fi
STATUS_LOG="$WORK/status.log"
bash "$STANDALONE/install.sh" --status --destdir "$ROOT1" > "$STATUS_LOG" 2>&1
assert_contains "$STATUS_LOG" "configured=monitor" "status shows configured mode"
assert_contains "$STATUS_LOG" "restart_pending" "status shows restart_pending"
assert_contains "$STATUS_LOG" "Readiness" "status shows readiness line"
if grep -qF -- "$TOKEN1" "$STATUS_LOG"; then fail "status must not print token"; else pass "status never prints token"; fi
DIAG_LOG="$WORK/diag.log"
bash "$STANDALONE/install.sh" --diagnostics --destdir "$ROOT1" > "$DIAG_LOG" 2>&1
assert_contains "$DIAG_LOG" "config summary" "diagnostics shows redacted config summary"
if grep -qF -- "$TOKEN1" "$DIAG_LOG"; then fail "diagnostics must not print token"; else pass "diagnostics never prints token"; fi

echo "# 4b. setuid/setgid/sticky/write bits stripped from installed binary"
SUID_BIN="$WORK/fake-axion-suid"
make_fake_binary "$SUID_BIN" "2.4.3"
chmod 4777 "$SUID_BIN"
SUID_ROOT="$WORK/suid-root"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$SUID_BIN" --destdir "$SUID_ROOT" --interface lo --profile monitor --yes > "$WORK/suid-install.log" 2>&1
SUID_MODE="$(stat -c '%a' "$SUID_ROOT/usr/local/bin/axion" 2>/dev/null || echo missing)"
if [[ "$SUID_MODE" == "755" ]]; then pass "installed binary mode strips setuid/setgid/sticky/world-write (755)"; else fail "installed binary mode is $SUID_MODE, expected 755"; fi

echo "# 4c. rollback refuses symlinked backup directory"
SYM_ROOT="$WORK/symlink-root"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --destdir "$SYM_ROOT" --interface lo --profile monitor --yes > "$WORK/symlink-install.log" 2>&1
mkdir -p "$WORK/attacker-backup/snap" "$SYM_ROOT/var/lib"
printf 'binary=no\nconfig=no\ntoken=no\nunit=no\nman=no\nstate=no\n' > "$WORK/attacker-backup/snap/snapshot.meta"
printf 'snap\n' > "$WORK/attacker-backup/latest-known-good"
ln -s "$WORK/attacker-backup" "$SYM_ROOT/var/lib/axion-install-backups"
if AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --rollback --destdir "$SYM_ROOT" > "$WORK/symlink-rollback.log" 2>&1; then
  fail "rollback must refuse symlinked backup directory"
else
  pass "rollback refuses symlinked backup directory"
fi

echo "# 5. rollback restores previous known-good version"
FAKE2="$WORK/fake-axion-2.3.1"
make_fake_binary "$FAKE2" "2.3.1"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE2" --destdir "$ROOT1" --interface lo --yes > "$WORK/install3.log" 2>&1
if [[ "$("$ROOT1/usr/local/bin/axion" --version 2>/dev/null)" == "axion 2.3.1" ]]; then pass "upgrade installed local v2.3.1"; else fail "upgrade did not install v2.3.1"; fi
ROLLBACK_LOG="$WORK/rollback.log"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --rollback --destdir "$ROOT1" > "$ROLLBACK_LOG" 2>&1
if [[ "$("$ROOT1/usr/local/bin/axion" --version 2>/dev/null)" == "axion 2.4.3" ]]; then pass "rollback restored previous v2.4.3 binary"; else fail "rollback did not restore v2.4.3"; fi
if [[ -f "$ROOT1/usr/local/lib/axion/install.sh" && -f "$ROOT1/etc/systemd/system/axion-updater.path" && -f "$ROOT1/var/lib/axion-updater/state/helper.json" ]]; then pass "rollback preserved updater helper files"; else fail "rollback lost updater helper files"; fi
if [[ "$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/{print $2; exit}' "$CFG1")" == "$TOKEN1" ]]; then pass "rollback preserved config"; else fail "rollback changed config"; fi

echo "# 6. archive manifest signing and rejection cases"
KEYS="$WORK/keys"
OTHER_KEYS="$WORK/other-keys"
bash "$MANIFEST_TOOL" keygen --out-dir "$KEYS" >/dev/null
bash "$MANIFEST_TOOL" keygen --out-dir "$OTHER_KEYS" >/dev/null
ARCHDIR="$WORK/archive-src"
mkdir -p "$ARCHDIR"
cp "$FAKE1" "$ARCHDIR/axion"
chmod +x "$ARCHDIR/axion"
ARCHIVE_NAME="axion-v2.4.3-linux-x86_64.tar.gz"
ARCHIVE="$WORK/$ARCHIVE_NAME"
tar -C "$ARCHDIR" -czf "$ARCHIVE" axion
# For manifest/verification tests we need a host-architecture archive; on
# aarch64 hosts only the manifest architecture differs, so skip negative
# verification if the host arch is aarch64.
HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  aarch64|arm64)
    ARCHIVE_NAME="axion-v2.4.3-linux-aarch64.tar.gz"
    rm -f "$ARCHIVE"
    ARCHIVE="$WORK/$ARCHIVE_NAME"
    tar -C "$ARCHDIR" -czf "$ARCHIVE" axion
    ;;
esac
if [[ "$HOST_ARCH" == "x86_64" || "$HOST_ARCH" == "amd64" || "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]]; then
  MANIFEST="$WORK/manifest.json"
  AXION_RELEASE_SIGNING_KEY="$KEYS/release-key.pem" bash "$MANIFEST_TOOL" create \
    --version 2.4.3 --arch "$([[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]] && echo aarch64 || echo x86_64)" \
    --file "$ARCHIVE" --output "$MANIFEST" --git-commit 0123456789abcdef >/dev/null
  check "manifest verifies with test public key" bash "$MANIFEST_TOOL" verify --manifest "$MANIFEST" --public-key "$KEYS/release-key.pub" --archive "$ARCHIVE"
  assert_fails "manifest rejected with wrong public key" bash "$MANIFEST_TOOL" verify --manifest "$MANIFEST" --public-key "$OTHER_KEYS/release-key.pub" --archive "$ARCHIVE"

  ARCHIVE_ROOT="$WORK/archive-root"
  AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --archive "$ARCHIVE" --manifest "$MANIFEST" --release-key "$KEYS/release-key.pub" --destdir "$ARCHIVE_ROOT" --interface lo --yes > "$WORK/archive-install.log" 2>&1
  assert_file "$ARCHIVE_ROOT/usr/local/bin/axion" "offline archive installs staged binary"
  assert_file "$ARCHIVE_ROOT/etc/axion/axion.toml" "offline archive installs config"

  echo "# 6a. auto-discovery, simulated release download and portable installer"
  CHECKOUT="$WORK/checkout"
  DIST="$CHECKOUT/dist"
  MOCKS="$WORK/mock-tools"
  copy_standalone "$CHECKOUT"
  mkdir -p "$CHECKOUT/src" "$DIST" "$MOCKS" "$WORK/portable"
  printf '[package]\nname = "axion"\nversion = "2.4.3"\n' > "$CHECKOUT/Cargo.toml"
  touch "$CHECKOUT/src/main.rs" "$CHECKOUT/Cargo.lock"
  cp "$ARCHIVE" "$MANIFEST" "$MANIFEST.sig" "$DIST/"
  (cd "$DIST" && sha256sum "$ARCHIVE_NAME" > SHA256SUMS)
  printf '#!/usr/bin/env bash\nexit 1\n' > "$MOCKS/cargo"
  cat > "$MOCKS/curl" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ -n "${MOCK_RELEASE:-}" ]] || exit 1
while (( $# )); do
  case "$1" in
    -o) output="$2"; shift ;;
    https://github.com/braydos-h/Axion/releases/download/v2.4.3/*) asset="${1##*/}" ;;
  esac
  shift
done
cp -- "$MOCK_RELEASE/$asset" "$output"
EOF
  chmod +x "$MOCKS/cargo" "$MOCKS/curl"
  TEST_ENV=(env PATH="$MOCKS:$PATH" MOCK_RELEASE="" AXION_INSTALLER_TEST_BINARY=1)
  GOOD_KEY=(--release-key "$KEYS/release-key.pub")
  BAD_KEY=(--release-key "$OTHER_KEYS/release-key.pub")
  STAGE=(--interface lo --yes --destdir)
  check "auto prefers signed dist over cargo" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    "${GOOD_KEY[@]}" "${STAGE[@]}" "$WORK/auto-root"
  check "offline auto discovers signed dist" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --offline "${GOOD_KEY[@]}" "${STAGE[@]}" "$WORK/auto-offline"
  assert_fails "auto rejects untrusted dist" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    "${BAD_KEY[@]}" "${STAGE[@]}" "$WORK/untrusted-dist"
  check "standalone installs a verified download" "${TEST_ENV[@]}" MOCK_RELEASE="$DIST" \
    bash "$STANDALONE/install.sh" "${GOOD_KEY[@]}" "${STAGE[@]}" "$WORK/download-root"
  assert_file "$WORK/download-root/usr/local/bin/axion" "downloaded binary installed"

  BUNDLE="$WORK/portable/axion-install.sh"
  assert_fails "bundle rejects install-time profile choices" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --bundle "$BUNDLE" --profile api-only "${GOOD_KEY[@]}"
  assert_fails "bundle rejects invalid signing key" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --bundle "$BUNDLE" "${BAD_KEY[@]}"
  check "bundle dry-run checks the archive" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --bundle "$BUNDLE" --dry-run "${GOOD_KEY[@]}"
  check "bundle dry-run leaves no output" test ! -e "$BUNDLE"
  check "bundle signed local release" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --bundle "$BUNDLE" "${GOOD_KEY[@]}"
  check "portable script is executable" test -x "$BUNDLE"
  assert_fails "bundle refuses to overwrite an existing file" "${TEST_ENV[@]}" bash "$CHECKOUT/install.sh" \
    --bundle "$BUNDLE" "${GOOD_KEY[@]}"
  mv "$CHECKOUT" "$WORK/original-checkout"
  check "portable script installs by itself offline" "${TEST_ENV[@]}" "$BUNDLE" \
    --offline "${GOOD_KEY[@]}" "${STAGE[@]}" "$WORK/bundle-root"
  check "bundled binary matches signed fixture" cmp -s "$FAKE1" "$WORK/bundle-root/usr/local/bin/axion"
  assert_fails "portable script rechecks signature at install time" "${TEST_ENV[@]}" "$BUNDLE" \
    --offline "${BAD_KEY[@]}" "${STAGE[@]}" "$WORK/untrusted-bundle"
  sed '$d' "$BUNDLE" > "$WORK/truncated.sh"
  assert_fails "portable script rejects truncated payload" "${TEST_ENV[@]}" bash "$WORK/truncated.sh" \
    --offline "${GOOD_KEY[@]}" "${STAGE[@]}" "$WORK/truncated-root"
  check "truncated bundle leaves no install" test ! -e "$WORK/truncated-root/usr/local/bin/axion"
  mkdir "$WORK/unsigned"
  cp "$ARCHIVE" "$WORK/unsigned/"
  check "dry-run previews missing metadata without curl" "${TEST_ENV[@]}" bash "$STANDALONE/install.sh" \
    --dry-run --archive "$WORK/unsigned/$ARCHIVE_NAME" "${STAGE[@]}" "$WORK/missing-manifest"

  BAD_SIG_ROOT="$WORK/bad-sig-root"
  SIG_LOG="$WORK/badsig.log"
  if AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --archive "$ARCHIVE" --manifest "$MANIFEST" --release-key "$OTHER_KEYS/release-key.pub" --destdir "$BAD_SIG_ROOT" --interface lo --yes > "$SIG_LOG" 2>&1; then
    fail "bad manifest signature must fail"
  else
    if grep -qi 'signature' "$SIG_LOG"; then pass "bad signature rejected with clear message"; else fail "bad signature failure message unclear"; fi
  fi
  if [[ -e "$BAD_SIG_ROOT/etc/axion/axion.toml" || -e "$BAD_SIG_ROOT/usr/local/bin/axion" ]]; then fail "bad signature left system changes"; else pass "bad signature made no system changes"; fi

  TAMPERED="$WORK/tampered/axion-v2.4.3-linux-$( [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]] && echo aarch64 || echo x86_64).tar.gz"
  mkdir -p "$WORK/tampered"
  cp "$ARCHIVE" "$TAMPERED"
  printf 'x' >> "$TAMPERED"
  BAD_DIGEST_ROOT="$WORK/bad-digest-root"
  DIGEST_LOG="$WORK/baddigest.log"
  if AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --archive "$TAMPERED" --manifest "$MANIFEST" --release-key "$KEYS/release-key.pub" --destdir "$BAD_DIGEST_ROOT" --interface lo --yes > "$DIGEST_LOG" 2>&1; then
    fail "tampered archive digest must fail"
  else
    if grep -Eqi 'SHA-256|size mismatch|digest' "$DIGEST_LOG"; then pass "tampered archive rejected before extraction"; else fail "tampered digest failure message unclear"; fi
  fi
  if [[ -e "$BAD_DIGEST_ROOT/etc/axion/axion.toml" ]]; then fail "bad digest left system changes"; else pass "bad digest made no system changes"; fi

  # Unsafe archive member path: rebuild a validly signed manifest for an
  # archive containing ../axion; extraction must be refused.
  EVIL_SRC="$WORK/evil-src"
  mkdir -p "$EVIL_SRC"
  cp "$FAKE1" "$EVIL_SRC/axion"
  EVIL_ARCHIVE="$WORK/axion-v2.4.3-linux-$( [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]] && echo aarch64 || echo x86_64).tar.gz"
  mkdir -p "$WORK/evil-tar"
  cp "$FAKE1" "$WORK/evil-tar/axion"
  if tar -C "$WORK/evil-tar" --transform='s|^|../|' -czf "$EVIL_ARCHIVE" axion 2>/dev/null; then
    EVIL_MANIFEST="$WORK/evil-manifest.json"
    AXION_RELEASE_SIGNING_KEY="$KEYS/release-key.pem" bash "$MANIFEST_TOOL" create --version 2.4.3 \
      --arch "$([[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]] && echo aarch64 || echo x86_64)" \
      --file "$EVIL_ARCHIVE" --output "$EVIL_MANIFEST" --git-commit 0123456789abcdef >/dev/null
    EVIL_ROOT="$WORK/evil-root"
    EVIL_LOG="$WORK/evil.log"
    if AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --archive "$EVIL_ARCHIVE" --manifest "$EVIL_MANIFEST" --release-key "$KEYS/release-key.pub" --destdir "$EVIL_ROOT" --interface lo --yes > "$EVIL_LOG" 2>&1; then
      fail "archive with .. member must be rejected"
    else
      if grep -qi 'unsafe archive' "$EVIL_LOG"; then pass "archive traversal rejected safely"; else fail "unsafe archive failure message unclear"; fi
    fi
  else
    pass "archive traversal test skipped (tar --transform unavailable)"
  fi
else
  pass "manifest/archive tests skipped on host arch $HOST_ARCH"
fi

echo "# 7. api-only browser setup profile and enforcement capabilities"
API_ROOT="$WORK/api-root"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --destdir "$API_ROOT" --profile api-only --yes > "$WORK/api.log" 2>&1
assert_contains "$API_ROOT/etc/axion/axion.toml" 'setup_wizard = true' "api-only bootstrap enables browser setup"
assert_contains "$API_ROOT/etc/axion/axion.toml" 'backend = "none"' "api-only bootstrap has backend none explicitly"
if [[ -e "$API_ROOT/etc/axion/axion.token" ]]; then fail "bootstrap config should not have token copy"; else pass "bootstrap has no management token yet"; fi
sed -i 's/127\.0\.0\.1:8787/127.0.0.1:18879/' "$API_ROOT/etc/axion/axion.toml"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" \
  --destdir "$API_ROOT" --profile monitor --interface lo --force-config --yes > "$WORK/switch.log" 2>&1
assert_contains "$API_ROOT/etc/axion/axion.toml" 'bind = "127.0.0.1:18879"' "profile switch keeps private dashboard URL"
assert_file "$API_ROOT/etc/axion/axion.token" "switching to Quick Monitor creates a token"
ENF_ROOT="$WORK/enforce-root"
ENF_CFG="$WORK/enforce.toml"
cat > "$ENF_CFG" <<'EOF'
[general]
mode = "enforce"
dry_run = true
setup_wizard = false
[capture]
backend = "auto"
interface = "eth0"
[api]
enabled = true
bind = "127.0.0.1:8787"
EOF
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --config "$ENF_CFG" --destdir "$ENF_ROOT" --interface lo --yes > "$WORK/enforce.log" 2>&1
assert_contains "$ENF_ROOT/etc/systemd/system/axion.service" 'AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN' "enforce unit grants CAP_NET_ADMIN"
assert_contains "$ENF_ROOT/etc/systemd/system/axion.service" 'ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start' "enforce unit starts without mode override"

echo "# 8. uninstall keeps config by default; --purge removes it"
UN_ROOT="$WORK/uninstall-root"
AXION_INSTALLER_TEST_BINARY=1 bash "$STANDALONE/install.sh" --offline --binary "$FAKE1" --destdir "$UN_ROOT" --interface lo --yes > "$WORK/un-install.log" 2>&1
mkdir -p "$UN_ROOT/var/lib/axion-opentunnel"
printf '#!/usr/bin/env bash\nexit 0\n' > "$UN_ROOT/usr/local/lib/axion/opentunnel"
chmod +x "$UN_ROOT/usr/local/lib/axion/opentunnel"
printf '[Unit]\n' > "$UN_ROOT/etc/systemd/system/axion-opentunnel.service"
bash "$STANDALONE/install.sh" --uninstall --destdir "$UN_ROOT" --yes > "$WORK/un.log" 2>&1
if [[ -e "$UN_ROOT/usr/local/bin/axion" || -e "$UN_ROOT/etc/systemd/system/axion.service" ]]; then fail "uninstall left binary/unit"; else pass "uninstall removed binary and unit"; fi
if [[ -e "$UN_ROOT/etc/systemd/system/axion-updater.path" || -e "$UN_ROOT/etc/systemd/system/axion-updater.service" || -e "$UN_ROOT/usr/local/lib/axion/install.sh" || -e "$UN_ROOT/var/lib/axion-updater" ]]; then fail "uninstall left updater helper support"; else pass "uninstall removed updater helper support"; fi
if [[ -e "$UN_ROOT/etc/systemd/system/axion-opentunnel.service" || -e "$UN_ROOT/usr/local/lib/axion/opentunnel" ]]; then fail "uninstall left OpenTunnel service or binary"; else pass "uninstall removed OpenTunnel service and binary"; fi
check "uninstall keeps OpenTunnel identity state until purge" test -d "$UN_ROOT/var/lib/axion-opentunnel"
assert_file "$UN_ROOT/etc/axion/axion.toml" "uninstall keeps config by default"
assert_file "$UN_ROOT/var/lib/axion/install-state.env" "uninstall keeps state by default"
if bash "$STANDALONE/install.sh" --uninstall --purge --non-interactive --destdir "$UN_ROOT" >/dev/null 2>&1; then
  fail "--purge without --yes/confirmation in noninteractive mode must fail"
else
  pass "--purge refuses noninteractive run without --yes"
fi
bash "$STANDALONE/install.sh" --uninstall --purge --yes --destdir "$UN_ROOT" > "$WORK/un-purge.log" 2>&1
if [[ -e "$UN_ROOT/etc/axion" || -e "$UN_ROOT/var/lib/axion" || -e "$UN_ROOT/var/lib/axion-opentunnel" ]]; then fail "purge left config/state"; else pass "purge removed config and state"; fi

echo
echo "installer tests: ${PASS} passed, ${FAIL} failed"
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
