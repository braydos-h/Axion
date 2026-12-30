#!/usr/bin/env bash
# Validate the production signing key and create/verify the signed release
# manifest for both supported architectures.
#
# This script is the ONLY release step allowed to receive the production
# AXION_RELEASE_SIGNING_KEY secret. The workflow passes the PEM through the
# step-local environment variable AXION_RELEASE_SIGNING_KEY_PEM (never a
# job-wide env and never build/smoke-test code). The private key is written to
# a private temporary directory with mode 0700/0600 and removed on every exit
# path (EXIT/INT/TERM/HUP traps).
#
# Usage:
#   AXION_RELEASE_SIGNING_KEY_PEM="$(...)" scripts/release-sign.sh \
#       --dist DIR --tag vX.Y.Z --git-commit SHA \
#       [--public-key packaging/release-key.pub] [--installer install.sh]
#   scripts/release-sign.sh --derive-public-key [--public-key-out FILE]
#
# Tests use throwaway keys and temporary trust fixtures via --public-key and
# --installer. Committed trust anchors are never modified.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
DEFAULT_PUBLIC_KEY="$REPO_ROOT/packaging/release-key.pub"
DEFAULT_INSTALLER="$REPO_ROOT/install.sh"
MANIFEST_TOOL="$SCRIPT_DIR/release-manifest.sh"

die() {
  echo "release-sign.sh: $*" >&2
  exit 1
}

usage() {
  sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

DIST=""
TAG=""
GIT_COMMIT=""
PUBLIC_KEY="$DEFAULT_PUBLIC_KEY"
INSTALLER="$DEFAULT_INSTALLER"
DERIVE_ONLY=0
PUBLIC_KEY_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist) DIST="${2:-}"; shift 2 ;;
    --tag) TAG="${2:-}"; shift 2 ;;
    --git-commit) GIT_COMMIT="${2:-}"; shift 2 ;;
    --public-key) PUBLIC_KEY="${2:-}"; shift 2 ;;
    --installer) INSTALLER="${2:-}"; shift 2 ;;
    --derive-public-key) DERIVE_ONLY=1; shift ;;
    --public-key-out) PUBLIC_KEY_OUT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}
require_command openssl
require_command sha256sum
require_command base64

if [[ "$DERIVE_ONLY" == "1" ]]; then
  [[ -n "${AXION_RELEASE_SIGNING_KEY_PEM:-}" ]] || die "AXION_RELEASE_SIGNING_KEY_PEM is empty"
  TMP="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/axion-release-key.XXXXXX")"
  chmod 700 "$TMP"
  trap 'rm -rf -- "${TMP:-}"' EXIT INT TERM HUP
  printf '%s\n' "$AXION_RELEASE_SIGNING_KEY_PEM" > "$TMP/key.pem"
  chmod 600 "$TMP/key.pem"
  openssl pkey -in "$TMP/key.pem" -noout >/dev/null 2>&1 \
    || die "AXION_RELEASE_SIGNING_KEY_PEM is not a valid private key PEM"
  openssl pkey -in "$TMP/key.pem" -pubout > "$TMP/derived.pub" 2>/dev/null \
    || die "could not derive public key from AXION_RELEASE_SIGNING_KEY_PEM"
  if [[ -n "$PUBLIC_KEY_OUT" ]]; then
    cp -- "$TMP/derived.pub" "$PUBLIC_KEY_OUT"
  else
    cat "$TMP/derived.pub"
  fi
  exit 0
fi

[[ -n "${AXION_RELEASE_SIGNING_KEY_PEM:-}" ]] \
  || die "repository secret AXION_RELEASE_SIGNING_KEY is missing/empty; refusing to prepare a release without verified signing material"
[[ -n "$DIST" && -d "$DIST" ]] || die "--dist DIR is required"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--tag must be vX.Y.Z"
[[ "$GIT_COMMIT" =~ ^[0-9a-fA-F]{7,64}$ ]] || die "--git-commit must be a commit SHA"
[[ -f "$PUBLIC_KEY" ]] || die "trust anchor public key not found: $PUBLIC_KEY"
[[ -f "$INSTALLER" ]] || die "installer trust anchor not found: $INSTALLER"

if [[ "$PUBLIC_KEY" == "$DEFAULT_PUBLIC_KEY" && "$INSTALLER" == "$DEFAULT_INSTALLER" ]]; then
  if [[ -d "$REPO_ROOT/.git" ]]; then
    if ! git -C "$REPO_ROOT" ls-files --error-unmatch packaging/release-key.pub >/dev/null 2>&1; then
      die "packaging/release-key.pub is not tracked in the repository"
    fi
  fi
fi

X86="$DIST/axion-${TAG}-linux-x86_64.tar.gz"
ARM="$DIST/axion-${TAG}-linux-aarch64.tar.gz"
[[ -s "$X86" ]] || die "required archive missing: $X86"
[[ -s "$ARM" ]] || die "required archive missing: $ARM"
[[ -s "$INSTALLER" ]] || die "installer is missing or empty: $INSTALLER"

TMP="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/axion-release-sign.XXXXXX")"
chmod 700 "$TMP"
cleanup() {
  rm -f -- "${TMP:-}/key.pem" "${TMP:-}/derived.pub" "${TMP:-}/embedded.pub" 2>/dev/null || true
  rm -rf -- "${TMP:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM HUP

printf '%s\n' "$AXION_RELEASE_SIGNING_KEY_PEM" > "$TMP/key.pem"
chmod 600 "$TMP/key.pem"

# Malformed/empty key fails here, before any release draft exists.
openssl pkey -in "$TMP/key.pem" -noout >/dev/null 2>&1 \
  || die "AXION_RELEASE_SIGNING_KEY is malformed (not an OpenSSL private key PEM)"
openssl pkey -in "$TMP/key.pem" -pubout > "$TMP/derived.pub" 2>/dev/null \
  || die "AXION_RELEASE_SIGNING_KEY is not a usable Ed25519 private key"

# Trust anchor 1: repository public key file.
if ! cmp -s "$PUBLIC_KEY" "$TMP/derived.pub"; then
  echo "release-sign.sh: signing key does not match trust anchor $PUBLIC_KEY" >&2
  exit 1
fi

# Trust anchor 2: public key embedded in install.sh. The embedded value is
# base64-encoded DER (the PEM body); compare canonical DER for both keys.
EMBEDDED_B64="$(sed -n 's/^EMBEDDED_RELEASE_PUBKEY_B64="\([^"]*\)"[[:space:]]*$/\1/p' "$INSTALLER" | awk 'NR == 1 { print; exit }')"
[[ -n "$EMBEDDED_B64" ]] || die "could not read EMBEDDED_RELEASE_PUBKEY_B64 from $INSTALLER"
printf '%s' "$EMBEDDED_B64" | base64 -d > "$TMP/embedded.der" 2>/dev/null \
  || die "embedded release key in $INSTALLER is not valid base64"
openssl pkey -pubin -inform DER -in "$TMP/embedded.der" -outform DER > "$TMP/embedded.norm.der" 2>/dev/null \
  || die "embedded release key in $INSTALLER is not a valid public key"
openssl pkey -pubin -in "$TMP/derived.pub" -outform DER > "$TMP/derived.der" 2>/dev/null \
  || die "could not encode derived public key as DER"
if ! cmp -s "$TMP/embedded.norm.der" "$TMP/derived.der"; then
  echo "release-sign.sh: signing key does not match the key embedded in $INSTALLER" >&2
  exit 1
fi

VERSION="${TAG#v}"
rm -f -- "$DIST/manifest.json" "$DIST/manifest.json.sig"

# scripts/release-manifest.sh refuses private keys inside the repository; the
# temp key lives under RUNNER_TEMP/TMPDIR. Pass it explicitly, never via env.
bash "$MANIFEST_TOOL" create \
  --version "$VERSION" \
  --arch x86_64 \
  --file "$X86" \
  --extra-file "aarch64=$ARM" \
  --output "$DIST/manifest.json" \
  --git-commit "$GIT_COMMIT" \
  --private-key "$TMP/key.pem" >/dev/null

# Remove the private key immediately after signing, before any later step.
rm -f -- "$TMP/key.pem"

[[ -s "$DIST/manifest.json" ]] || die "manifest.json was not created"
[[ -s "$DIST/manifest.json.sig" ]] || die "manifest.json.sig was not created"

bash "$MANIFEST_TOOL" verify \
  --manifest "$DIST/manifest.json" \
  --signature "$DIST/manifest.json.sig" \
  --public-key "$PUBLIC_KEY" \
  --archive "$X86" --arch x86_64 --version "$VERSION" >/dev/null
bash "$MANIFEST_TOOL" verify \
  --manifest "$DIST/manifest.json" \
  --signature "$DIST/manifest.json.sig" \
  --public-key "$PUBLIC_KEY" \
  --archive "$ARM" --arch aarch64 --version "$VERSION" >/dev/null

echo "release-sign.sh: signing key validated against both trust anchors; manifest signed and verified for x86_64 and aarch64"
