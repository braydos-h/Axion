#!/usr/bin/env bash
# Verify the complete staged release asset set again, create a draft release
# with a publishable/stubbable gh client, verify the staged asset names, and
# only then promote the draft. Signed manifests are mandatory: there is no
# unsigned publication branch.
#
# Usage:
#   scripts/release-publish.sh --dist DIR --tag vX.Y.Z \
#       [--public-key packaging/release-key.pub] [--gh gh]
#
# Set GH_REPO/GH_TOKEN in the environment as usual. Tests replace --gh with a
# stub that never contacts GitHub.
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
MANIFEST_TOOL="$SCRIPT_DIR/release-manifest.sh"
DEFAULT_PUBLIC_KEY="$REPO_ROOT/packaging/release-key.pub"

die() {
  echo "release-publish.sh: $*" >&2
  exit 1
}

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

DIST=""
TAG=""
PUBLIC_KEY="$DEFAULT_PUBLIC_KEY"
GH_BIN="${GH_BIN:-gh}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dist) DIST="${2:-}"; shift 2 ;;
    --tag) TAG="${2:-}"; shift 2 ;;
    --public-key) PUBLIC_KEY="${2:-}"; shift 2 ;;
    --gh) GH_BIN="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ -n "$DIST" && -d "$DIST" ]] || die "--dist DIR is required"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--tag must be vX.Y.Z"
[[ -f "$PUBLIC_KEY" ]] || die "trust anchor public key not found: $PUBLIC_KEY"
[[ -x "$(command -v "$GH_BIN" 2>/dev/null || true)" || -f "$GH_BIN" ]] \
  || die "publisher executable not found: $GH_BIN"
VERSION="${TAG#v}"

X86_NAME="axion-${TAG}-linux-x86_64.tar.gz"
ARM_NAME="axion-${TAG}-linux-aarch64.tar.gz"
X86="$DIST/$X86_NAME"
ARM="$DIST/$ARM_NAME"
MANIFEST="$DIST/manifest.json"
SIGNATURE="$DIST/manifest.json.sig"
INSTALLER="$DIST/install.sh"
SUMS="$DIST/SHA256SUMS"

for required in "$X86" "$ARM" "$INSTALLER" "$SUMS" "$MANIFEST" "$SIGNATURE"; do
  [[ -s "$required" ]] || die "required staged asset missing or empty: $required"
done

# Validate manifest signature and both architecture records (version, file
# name, size and SHA-256) before creating any draft.
bash "$MANIFEST_TOOL" verify \
  --manifest "$MANIFEST" --signature "$SIGNATURE" \
  --public-key "$PUBLIC_KEY" \
  --archive "$X86" --arch x86_64 --version "$VERSION" >/dev/null
bash "$MANIFEST_TOOL" verify \
  --manifest "$MANIFEST" --signature "$SIGNATURE" \
  --public-key "$PUBLIC_KEY" \
  --archive "$ARM" --arch aarch64 --version "$VERSION" >/dev/null

# SHA256SUMS must cover both archives and install.sh and verify cleanly.
expected_sums="$(printf '%s\n' "$ARM_NAME" "$X86_NAME" install.sh | sort)"
actual_sums="$(awk '{print $2}' "$SUMS" | sort)"
[[ "$actual_sums" == "$expected_sums" ]] \
  || die "SHA256SUMS does not cover exactly install.sh and both release archives"
(cd "$DIST" && sha256sum --check --strict SHA256SUMS >/dev/null) \
  || die "SHA256SUMS verification failed"

# The staged installer must embed the same trust anchor used to verify the
# manifest. This keeps the published bootstrap installer consistent.
EMBEDDED_B64="$(sed -n 's/^EMBEDDED_RELEASE_PUBKEY_B64="\([^"]*\)"[[:space:]]*$/\1/p' "$INSTALLER" | awk 'NR == 1 { print; exit }')"
[[ -n "$EMBEDDED_B64" ]] || die "staged install.sh has no embedded release public key"
TMP_KEY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/axion-publish-key.XXXXXX")"
trap 'rm -rf -- "${TMP_KEY_DIR:-}"' EXIT INT TERM HUP
printf '%s' "$EMBEDDED_B64" | base64 -d > "$TMP_KEY_DIR/embedded.der" 2>/dev/null \
  || die "staged install.sh embedded release key is not valid base64"
openssl pkey -pubin -inform DER -in "$TMP_KEY_DIR/embedded.der" -outform DER \
  > "$TMP_KEY_DIR/embedded.norm.der" 2>/dev/null \
  || die "staged install.sh embedded release key is not a valid public key"
openssl pkey -pubin -in "$PUBLIC_KEY" -outform DER > "$TMP_KEY_DIR/public.der" 2>/dev/null \
  || die "could not encode trust anchor $PUBLIC_KEY as DER"
if ! cmp -s "$TMP_KEY_DIR/embedded.norm.der" "$TMP_KEY_DIR/public.der"; then
  die "staged install.sh embedded trust anchor does not match $PUBLIC_KEY"
fi
rm -rf -- "$TMP_KEY_DIR"
TMP_KEY_DIR=""

assets=("$INSTALLER" "$X86" "$ARM" "$SUMS" "$MANIFEST" "$SIGNATURE")
expected_names="$(printf '%s\n' "install.sh" "$X86_NAME" "$ARM_NAME" "SHA256SUMS" "manifest.json" "manifest.json.sig" | sort)"

# Traps clean temporary files; never delete a successfully published release.
notes_args=(--generate-notes)
if [[ -f "$REPO_ROOT/docs/RELEASE_NOTES_${TAG}.md" ]]; then
  notes_args=(--notes-file "$REPO_ROOT/docs/RELEASE_NOTES_${TAG}.md")
fi

"$GH_BIN" release create "$TAG" --draft --verify-tag "${notes_args[@]}" "${assets[@]}"

staged_names="$("$GH_BIN" release view "$TAG" --json assets --jq '.assets[].name' | sort)"
if [[ "$staged_names" != "$expected_names" ]]; then
  echo "release-publish.sh: staged asset set does not match the verified release assets" >&2
  echo "expected:" >&2
  printf '%s\n' "$expected_names" >&2
  echo "staged:" >&2
  printf '%s\n' "$staged_names" >&2
  exit 1
fi

# Re-verify local assets immediately before promotion.
(cd "$DIST" && sha256sum --check --strict SHA256SUMS >/dev/null) \
  || die "staged asset checksum changed before promotion"
bash "$MANIFEST_TOOL" verify \
  --manifest "$MANIFEST" --signature "$SIGNATURE" \
  --public-key "$PUBLIC_KEY" \
  --archive "$X86" --arch x86_64 --version "$VERSION" >/dev/null
bash "$MANIFEST_TOOL" verify \
  --manifest "$MANIFEST" --signature "$SIGNATURE" \
  --public-key "$PUBLIC_KEY" \
  --archive "$ARM" --arch aarch64 --version "$VERSION" >/dev/null

"$GH_BIN" release edit "$TAG" --draft=false
echo "release-publish.sh: verified and published $TAG with signed manifest assets"
