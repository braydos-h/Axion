#!/usr/bin/env bash
# Offline tests for the signed release pipeline.
#
# Uses isolated throwaway Ed25519 keys, temporary trust fixtures, dummy
# archives and a stubbed `gh` publisher. Never contacts a release endpoint and
# never modifies the committed trust anchors.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
SIGN="$ROOT/scripts/release-sign.sh"
PUBLISH="$ROOT/scripts/release-publish.sh"
MANIFEST_TOOL="$ROOT/scripts/release-manifest.sh"
RELEASE_YML="$ROOT/.github/workflows/release.yml"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axion-release-test.XXXXXX")"
chmod 700 "$WORK"
trap 'rm -rf -- "$WORK"' EXIT

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); printf 'ok %d - %s\n' "$PASS" "$*"; }
fail() { FAIL=$((FAIL + 1)); printf 'not ok %d - %s\n' "$FAIL" "$*" >&2; }
check() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi; }
check_fails() { local desc="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$desc (expected failure)"; else pass "$desc"; fi; }

for tool in openssl sha256sum base64 tar awk sed; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing required command: $tool" >&2; exit 2; }
done

COMMITTED_PUB_SHA="$(sha256sum "$ROOT/packaging/release-key.pub" | awk '{print $1}')"
COMMITTED_INSTALLER_SHA="$(sha256sum "$ROOT/install.sh" | awk '{print $1}')"

# Throwaway key pairs live outside the repository.
KEYGEN="$WORK/keys"
mkdir -p "$KEYGEN"
bash "$MANIFEST_TOOL" keygen --out-dir "$KEYGEN/one" >/dev/null
bash "$MANIFEST_TOOL" keygen --out-dir "$KEYGEN/two" >/dev/null
KEY1="$KEYGEN/one/release-key.pem"
PUB1="$KEYGEN/one/release-key.pub"
KEY2="$KEYGEN/two/release-key.pem"
PUB2="$KEYGEN/two/release-key.pub"
PEM1="$(cat "$KEY1")"
PEM2="$(cat "$KEY2")"

# Temporary trust fixtures. Copy install.sh and replace only the embedded key
# line in the fixture; the committed file is never touched.
B64_1="$(openssl pkey -pubin -in "$PUB1" -outform DER | base64 -w0)"
B64_2="$(openssl pkey -pubin -in "$PUB2" -outform DER | base64 -w0)"
FIXTURE_INSTALLER="$WORK/install.sh"
sed "s|^EMBEDDED_RELEASE_PUBKEY_B64=.*|EMBEDDED_RELEASE_PUBKEY_B64=\"$B64_1\"|" "$ROOT/install.sh" > "$FIXTURE_INSTALLER"
grep -qF "EMBEDDED_RELEASE_PUBKEY_B64=\"$B64_1\"" "$FIXTURE_INSTALLER"
FIXTURE_INSTALLER_MISMATCH="$WORK/install-mismatch.sh"
sed "s|^EMBEDDED_RELEASE_PUBKEY_B64=.*|EMBEDDED_RELEASE_PUBKEY_B64=\"$B64_2\"|" "$ROOT/install.sh" > "$FIXTURE_INSTALLER_MISMATCH"

VERSION="9.8.7"
TAG="v$VERSION"
X86_NAME="axion-${TAG}-linux-x86_64.tar.gz"
ARM_NAME="axion-${TAG}-linux-aarch64.tar.gz"

make_archives() {
  local dist="$1"
  rm -rf -- "$dist"
  mkdir -p "$dist/seed-x86" "$dist/seed-arm"
  printf 'x86 payload\n' > "$dist/seed-x86/axion"
  printf 'arm payload\n' > "$dist/seed-arm/axion"
  tar -C "$dist/seed-x86" -czf "$dist/$X86_NAME" axion
  tar -C "$dist/seed-arm" -czf "$dist/$ARM_NAME" axion
  rm -rf -- "$dist/seed-x86" "$dist/seed-arm"
  cp -- "$FIXTURE_INSTALLER" "$dist/install.sh"
  (cd "$dist" && sha256sum "$X86_NAME" "$ARM_NAME" install.sh > SHA256SUMS)
}

new_dist() {
  local dist="$1"
  make_archives "$dist"
}

# Reliable stubbed publisher. Records every call and simulates GitHub's draft
# asset listing from the files passed to `release create`.
GH_STUB="$WORK/gh-stub"
GH_STATE="$WORK/gh-state"
cat > "$GH_STUB" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
state="${GH_STUB_STATE:?}"
printf '%s\n' "$*" >> "$state/calls.log"
cmd1="${1:-}"; cmd2="${2:-}"
case "$cmd1:$cmd2" in
  release:create)
    tag="$3"
    : > "$state/assets"
    shift 3
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --*) shift ;;
        *)
          if [[ -f "$1" ]]; then basename -- "$1" >> "$state/assets"; fi
          shift ;;
      esac
    done
    # Ensure expected signed manifest + archive assets are staged.
    for required in install.sh SHA256SUMS manifest.json manifest.json.sig "axion-${tag}-linux-x86_64.tar.gz" "axion-${tag}-linux-aarch64.tar.gz"; do
      grep -qxF -- "$required" "$state/assets" || { echo "stub: missing asset $required" >&2; exit 1; }
    done
    if [[ -n "${GH_STUB_EXTRA_ASSET:-}" ]]; then printf '%s\n' "$GH_STUB_EXTRA_ASSET" >> "$state/assets"; fi
    ;;
  release:view)
    cat "$state/assets"
    ;;
  release:edit)
    if [[ " $* " == *" --draft=false "* ]]; then
      date -u +%FT%TZ > "$state/published"
    fi
    ;;
  *)
    echo "unexpected stub gh invocation: $*" >&2
    exit 1
    ;;
esac
STUB
chmod +x "$GH_STUB"

reset_gh_state() {
  rm -rf -- "$GH_STATE"
  mkdir -p "$GH_STATE"
  : > "$GH_STATE/calls.log"
}

run_publish() {
  local dist="$1" pub="$2" tmp="$3"
  GH_STUB_STATE="$GH_STATE" TMPDIR="$tmp" bash "$PUBLISH" \
    --dist "$dist" --tag "$TAG" --public-key "$pub" --gh "$GH_STUB"
}

run_sign() {
  local dist="$1" pub="$2" installer="$3" pem="$4" tmp="$5"
  AXION_RELEASE_SIGNING_KEY_PEM="$pem" TMPDIR="$tmp" bash "$SIGN" \
    --dist "$dist" --tag "$TAG" --git-commit "0123456789abcdef0123456789abcdef01234567" \
    --public-key "$pub" --installer "$installer"
}

echo "# 1. workflow structure"
if grep -Eq '^  publish:' "$RELEASE_YML"; then pass "publish job exists"; else fail "publish job exists"; fi
check "publish requires verify-tag, checks and binaries" \
  grep -Eq '^[[:space:]]*needs:[[:space:]]*\[verify-tag, checks, binaries\]' "$RELEASE_YML"
check_fails "no job-wide signing secret" \
  grep -Eq '^    env:' "$RELEASE_YML"
check "signing secret referenced exactly once (signing step only)" \
  bash -c "[[ \$(grep -c 'secrets.AXION_RELEASE_SIGNING_KEY' '$RELEASE_YML') -eq 1 ]]"
check "no unsigned publication branch" \
  bash -c "! grep -Eq 'Signed manifest assets are not attached|if: env.RELEASE_SIGNING_KEY|if: env.RELEASE_SIGNING_KEY|manifest.json.*\|\|' '$RELEASE_YML'"
check "workflow requires manifest.json and manifest.json.sig" \
  grep -q 'test -s dist/manifest.json' "$RELEASE_YML"
check "workflow requires offline installer smoke test" \
  grep -q 'Release installer smoke test' "$RELEASE_YML"
check "workflow covers installed updater verification path" \
  grep -q 'usr/local/lib/axion/install.sh' "$RELEASE_YML"
check "workflow smoke step has no signing secret" \
  bash -c "python3 - '$RELEASE_YML' <<'PY'
import sys
text = open(sys.argv[1], encoding='utf-8').read()
blocks = text.split('\n      - name: ')
for b in blocks:
    if b.startswith('Release installer smoke test') or b.startswith('Verify staged assets'):
        assert 'AXION_RELEASE_SIGNING_KEY' not in b, b[:80]
PY"

echo "# 2. signing success and temp cleanup"
DIST="$WORK/dist"
new_dist "$DIST"
SIGN_TMP="$WORK/sign-tmp"
mkdir -p "$SIGN_TMP"
if run_sign "$DIST" "$PUB1" "$FIXTURE_INSTALLER" "$PEM1" "$SIGN_TMP" >/dev/null; then
  pass "successful signing with matching throwaway key and both trust fixtures"
else
  fail "successful signing with matching throwaway key and both trust fixtures"
fi
if [[ -s "$DIST/manifest.json" && -s "$DIST/manifest.json.sig" ]]; then pass "manifest and signature created"; else fail "manifest and signature created"; fi
if [[ -z "$(find "$SIGN_TMP" -mindepth 1 -print -quit)" ]]; then pass "temporary private key directory cleaned on exit"; else fail "private key temp cleanup"; fi
check "signed manifest verifies with fixture trust anchor (x86_64)" \
  bash "$MANIFEST_TOOL" verify --manifest "$DIST/manifest.json" --signature "$DIST/manifest.json.sig" \
    --public-key "$PUB1" --archive "$DIST/$X86_NAME" --arch x86_64 --version "$VERSION"
check "signed manifest verifies with fixture trust anchor (aarch64)" \
  bash "$MANIFEST_TOOL" verify --manifest "$DIST/manifest.json" --signature "$DIST/manifest.json.sig" \
    --public-key "$PUB1" --archive "$DIST/$ARM_NAME" --arch aarch64 --version "$VERSION"
check "pre-signed verification with wrong key fails" \
  bash -c "! bash '$MANIFEST_TOOL' verify --manifest '$DIST/manifest.json' --signature '$DIST/manifest.json.sig' --public-key '$PUB2' --archive '$DIST/$X86_NAME' --arch x86_64 --version '$VERSION'"
if grep -qF -e "$PEM1" "$DIST/manifest.json" "$DIST/manifest.json.sig"; then fail "private key material leaked"; else pass "private key material absent from published artifacts"; fi

echo "# 3. signing key validation failures"
MISSING_TMP="$WORK/sign-missing"
mkdir -p "$MISSING_TMP"
rm -f -- "$DIST/manifest.json" "$DIST/manifest.json.sig"
check_fails "missing signing secret refused before draft" \
  env -u AXION_RELEASE_SIGNING_KEY_PEM TMPDIR="$MISSING_TMP" bash "$SIGN" \
    --dist "$DIST" --tag "$TAG" --git-commit "0123456789abcdef" \
    --public-key "$PUB1" --installer "$FIXTURE_INSTALLER"
check "no manifest generated on missing secret" test ! -e "$DIST/manifest.json"
check_fails "malformed signing secret refused" \
  env AXION_RELEASE_SIGNING_KEY_PEM="not a pem" TMPDIR="$MISSING_TMP" bash "$SIGN" \
    --dist "$DIST" --tag "$TAG" --git-commit "0123456789abcdef" \
    --public-key "$PUB1" --installer "$FIXTURE_INSTALLER"
check_fails "wrong signing key vs repository public trust anchor refused" \
  env AXION_RELEASE_SIGNING_KEY_PEM="$PEM2" TMPDIR="$MISSING_TMP" bash "$SIGN" \
    --dist "$DIST" --tag "$TAG" --git-commit "0123456789abcdef" \
    --public-key "$PUB1" --installer "$FIXTURE_INSTALLER"
check_fails "signing key vs install.sh embedded trust anchor mismatch refused" \
  env AXION_RELEASE_SIGNING_KEY_PEM="$PEM1" TMPDIR="$MISSING_TMP" bash "$SIGN" \
    --dist "$DIST" --tag "$TAG" --git-commit "0123456789abcdef" \
    --public-key "$PUB1" --installer "$FIXTURE_INSTALLER_MISMATCH"
if [[ -z "$(find "$MISSING_TMP" -mindepth 1 -print -quit)" ]]; then pass "private key cleaned after failed signing"; else fail "private key cleanup after failed signing"; fi
# Re-sign good dist for publish tests.
run_sign "$DIST" "$PUB1" "$FIXTURE_INSTALLER" "$PEM1" "$SIGN_TMP" >/dev/null

echo "# 4. publish rejects bad or incomplete assets before drafting"
reset_gh_state
PUB_TMP="$WORK/pub-tmp"
mkdir -p "$PUB_TMP"

# Tampered archive: signature no longer matches size/digest.
cp -a "$DIST" "$WORK/dist-tampered"
printf 'tamper' >> "$WORK/dist-tampered/$X86_NAME"
check_fails "tampered archive rejected (signature/digest)" \
  run_publish "$WORK/dist-tampered" "$PUB1" "$PUB_TMP"
check "no publisher invoked for tampered archive" test ! -s "$GH_STATE/calls.log"

# Wrong key cannot verify the manifest.
check_fails "wrong trust key rejected" run_publish "$DIST" "$PUB2" "$PUB_TMP"
check "no publisher invoked for wrong key" test ! -s "$GH_STATE/calls.log"

# Absent signature.
cp -a "$DIST" "$WORK/dist-nosig"
rm -f -- "$WORK/dist-nosig/manifest.json.sig"
check_fails "absent manifest signature rejected" \
  run_publish "$WORK/dist-nosig" "$PUB1" "$PUB_TMP"
check "no publisher invoked for absent signature" test ! -s "$GH_STATE/calls.log"

# Missing manifest entirely.
cp -a "$DIST" "$WORK/dist-nomanifest"
rm -f -- "$WORK/dist-nomanifest/manifest.json" "$WORK/dist-nomanifest/manifest.json.sig"
check_fails "absent manifest rejected" \
  run_publish "$WORK/dist-nomanifest" "$PUB1" "$PUB_TMP"

# Wrong version: sign a manifest for a different tag, leave archive names.
cp -a "$DIST" "$WORK/dist-wrongver"
rm -f -- "$WORK/dist-wrongver/manifest.json" "$WORK/dist-wrongver/manifest.json.sig"
bash "$MANIFEST_TOOL" create --version "9.8.6" --arch x86_64 \
  --file "$WORK/dist-wrongver/$X86_NAME" --extra-file "aarch64=$WORK/dist-wrongver/$ARM_NAME" \
  --output "$WORK/dist-wrongver/manifest.json" --git-commit "0123456789abcdef" \
  --private-key "$KEY1" >/dev/null
check_fails "wrong manifest version rejected" \
  run_publish "$WORK/dist-wrongver" "$PUB1" "$PUB_TMP"
check "no publisher invoked for wrong version" test ! -s "$GH_STATE/calls.log"

# Wrong architecture mapping: sign manifest with x86_64 pointing at arm archive.
cp -a "$DIST" "$WORK/dist-wrongarch"
rm -f -- "$WORK/dist-wrongarch/manifest.json" "$WORK/dist-wrongarch/manifest.json.sig"
bash "$MANIFEST_TOOL" create --version "$VERSION" --arch x86_64 \
  --file "$WORK/dist-wrongarch/$ARM_NAME" \
  --extra-file "aarch64=$WORK/dist-wrongarch/$ARM_NAME" \
  --output "$WORK/dist-wrongarch/manifest.json" --git-commit "0123456789abcdef" \
  --private-key "$KEY1" >/dev/null
check_fails "wrong architecture mapping rejected" \
  run_publish "$WORK/dist-wrongarch" "$PUB1" "$PUB_TMP"
check "no publisher invoked for wrong architecture" test ! -s "$GH_STATE/calls.log"

# SHA256SUMS must cover exactly both archives and install.sh.
cp -a "$DIST" "$WORK/dist-badsums"
printf 'deadbeef  install.sh\n' > "$WORK/dist-badsums/SHA256SUMS"
check_fails "incomplete SHA256SUMS rejected" \
  run_publish "$WORK/dist-badsums" "$PUB1" "$PUB_TMP"
check "no publisher invoked for bad sums" test ! -s "$GH_STATE/calls.log"

# Staged asset mismatch (publisher returns an extra asset): never promote.
reset_gh_state
if GH_STUB_EXTRA_ASSET="stray.txt" run_publish "$DIST" "$PUB1" "$PUB_TMP" >/dev/null 2>&1; then
  fail "staged extra asset blocked"
else
  pass "staged extra asset blocked"
fi
if [[ ! -e "$GH_STATE/published" ]]; then pass "draft not promoted after staged asset mismatch"; else fail "draft promoted despite asset mismatch"; fi

echo "# 5. successful publish path (stubbed publisher, no network)"
reset_gh_state
if run_publish "$DIST" "$PUB1" "$PUB_TMP" >/dev/null; then
  pass "verified staged assets published"
else
  fail "verified staged assets published"
fi
if [[ -e "$GH_STATE/published" ]]; then pass "draft promoted only after staged asset check"; else fail "draft promotion missing"; fi
check "publisher call order create -> view -> edit" \
  bash -c "mapfile -t lines < '$GH_STATE/calls.log'; [[ \${#lines[@]} -eq 3 && \"\${lines[0]}\" == release\\ create* && \"\${lines[1]}\" == release\\ view* && \"\${lines[2]}\" == 'release edit v9.8.7 --draft=false' ]]"

echo "# 6. committed trust anchors unchanged"
if [[ "$(sha256sum "$ROOT/packaging/release-key.pub" | awk '{print $1}')" == "$COMMITTED_PUB_SHA" ]]; then
  pass "packaging/release-key.pub untouched"
else
  fail "packaging/release-key.pub modified"
fi
if [[ "$(sha256sum "$ROOT/install.sh" | awk '{print $1}')" == "$COMMITTED_INSTALLER_SHA" ]]; then
  pass "install.sh untouched"
else
  fail "install.sh modified"
fi

echo "# summary: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
