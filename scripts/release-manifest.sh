#!/usr/bin/env bash
# Generate, sign and verify Axion release manifests.
#
# Manifest JSON schema (schema 1):
#   version, arch, file, size, sha256, git_commit, created_utc
# An optional "artifacts" array carries additional architectures in the same
# signed document (the top-level fields always describe the primary archive).
#
# Usage:
#   scripts/release-manifest.sh create --version X.Y.Z --arch x86_64 \
#       --file PATH [--extra-file ARCH=PATH ...] [--output manifest.json] \
#       [--git-commit SHA] [--created-utc TIMESTAMP]
#   scripts/release-manifest.sh verify --manifest manifest.json \
#       [--signature manifest.json.sig] --public-key KEY \
#       [--archive PATH] [--version X.Y.Z] [--arch ARCH]
#   scripts/release-manifest.sh keygen --out-dir DIR
#
# Signing uses the Ed25519 private key PEM at $AXION_RELEASE_SIGNING_KEY (or
# --private-key FILE):
#   openssl pkeyutl -sign -inkey "$AXION_RELEASE_SIGNING_KEY" -rawin \
#       -in manifest.json -out manifest.json.sig
# Private keys are refused when they reside inside the repository working tree.
# keygen creates an ephemeral key pair OUTSIDE the repository for tests.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

die() {
  echo "release-manifest.sh: $*" >&2
  exit 1
}

usage() {
  sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

canonical_dir() {
  local dir="$1"
  if [[ -d "$dir" ]]; then
    (cd -- "$dir" && pwd -P)
  else
    echo "$dir"
  fi
}

canonical_path() {
  local target="$1"
  local dir base
  dir="$(dirname -- "$target")"
  base="$(basename -- "$target")"
  if [[ -d "$dir" ]]; then
    printf '%s/%s\n' "$(cd -- "$dir" && pwd -P)" "$base"
  else
    printf '%s\n' "$target"
  fi
}

path_inside_repo() {
  local resolved repo
  resolved="$(canonical_path "$1")"
  repo="$(canonical_dir "$REPO_ROOT")"
  case "$resolved" in
    "$repo"|"$repo"/*) return 0 ;;
    *) return 1 ;;
  esac
}

refuse_repo_secret() {
  local path="$1" label="$2"
  if path_inside_repo "$path"; then
    die "refusing to use $label inside the repository working tree ($REPO_ROOT): $path"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "$1" | awk '{print $1}'
  else
    die "sha256sum (or shasum) is required"
  fi
}

file_size() {
  wc -c < "$1" | tr -d '[:space:]'
}

valid_arch() {
  [[ "$1" == "x86_64" || "$1" == "aarch64" ]]
}

valid_version() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]
}

json_escape() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '%s' "$value"
}

json_string_field() {
  # $1 = file, $2 = key
  local file="$1" key="$2"
  grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" 2>/dev/null \
    | head -n 1 \
    | sed 's/^[^:]*:[[:space:]]*"//; s/"$//'
}

json_number_field() {
  local file="$1" key="$2"
  grep -o "\"${key}\"[[:space:]]*:[[:space:]]*[0-9][0-9]*" "$file" 2>/dev/null \
    | head -n 1 \
    | sed 's/^[^:]*:[[:space:]]*//'
}

extract_manifest_entry() {
  # Prints a flat JSON object for the requested architecture. The top-level
  # fields describe the primary architecture; extra entries live in the
  # optional "artifacts" array.
  local manifest="$1" arch="$2" out="$3"
  local top_arch
  top_arch="$(json_string_field "$manifest" arch)"
  if [[ "$top_arch" == "$arch" ]]; then
    grep -v '^[[:space:]]*"artifacts"[[:space:]]*:' "$manifest" > "$out"
    return 0
  fi
  awk -v arch="$arch" '
    /"artifacts"[[:space:]]*:/ { in_art = 1; next }
    in_art && /\{/ { block = ""; in_obj = 1 }
    in_obj {
      block = block $0 "\n"
      if (/\}/) {
        if (block ~ ("\"arch\"[[:space:]]*:[[:space:]]*\"" arch "\"")) {
          printf "%s", block
          exit
        }
        in_obj = 0
        block = ""
      }
    }
  ' "$manifest" > "$out"
  [[ -s "$out" ]]
}

write_manifest_object() {
  # $1 = indent, $2 = version, $3 = arch, $4 = file, $5 = size, $6 = sha256,
  # $7 = git_commit, $8 = created_utc
  local ind="$1"
  printf '%s{\n' "$ind"
  printf '%s  "schema": 1,\n' "$ind"
  printf '%s  "version": "%s",\n' "$ind" "$(json_escape "$2")"
  printf '%s  "arch": "%s",\n' "$ind" "$(json_escape "$3")"
  printf '%s  "file": "%s",\n' "$ind" "$(json_escape "$4")"
  printf '%s  "size": %s,\n' "$ind" "$5"
  printf '%s  "sha256": "%s",\n' "$ind" "$6"
  printf '%s  "git_commit": "%s",\n' "$ind" "$(json_escape "$7")"
  printf '%s  "created_utc": "%s"\n' "$ind" "$(json_escape "$8")"
  printf '%s}' "$ind"
}

write_manifest_entry() {
  local ind="$1" arch="$2" file="$3" size="$4" sha="$5"
  printf '%s{\n' "$ind"
  printf '%s  "arch": "%s",\n' "$ind" "$(json_escape "$arch")"
  printf '%s  "file": "%s",\n' "$ind" "$(json_escape "$file")"
  printf '%s  "size": %s,\n' "$ind" "$size"
  printf '%s  "sha256": "%s"\n' "$ind" "$sha"
  printf '%s}' "$ind"
}

cmd_keygen() {
  local out_dir="$1"
  [[ -n "$out_dir" ]] || die "keygen requires --out-dir DIR"
  mkdir -p -- "$out_dir"
  out_dir="$(cd -- "$out_dir" && pwd -P)"
  refuse_repo_secret "$out_dir/release-key.pem" "ephemeral test private key"
  local key="$out_dir/release-key.pem" pub="$out_dir/release-key.pub"
  (umask 077 && openssl genpkey -algorithm Ed25519 -out "$key") >/dev/null 2>&1 \
    || die "failed to generate an Ed25519 test key"
  chmod 600 -- "$key" 2>/dev/null || true
  openssl pkey -in "$key" -pubout -out "$pub" >/dev/null 2>&1 \
    || die "failed to derive the test public key"
  echo "ephemeral test private key: $key (mode 0600; outside the repository)"
  echo "ephemeral test public key:  $pub"
}

cmd_create() {
  local version="" arch="" file="" output="manifest.json" git_commit=""
  local created_utc="" private_key="${AXION_RELEASE_SIGNING_KEY:-}"
  local extra_specs=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version) version="${2:-}"; shift 2 ;;
      --arch) arch="${2:-}"; shift 2 ;;
      --file) file="${2:-}"; shift 2 ;;
      --extra-file) extra_specs+=("${2:-}"); shift 2 ;;
      --output) output="${2:-}"; shift 2 ;;
      --git-commit) git_commit="${2:-}"; shift 2 ;;
      --created-utc) created_utc="${2:-}"; shift 2 ;;
      --private-key) private_key="${2:-}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown create option: $1" ;;
    esac
  done

  version="${version#v}"
  valid_version "$version" || die "invalid or missing --version (expected X.Y.Z): $version"
  valid_arch "$arch" || die "invalid or missing --arch (expected x86_64 or aarch64): $arch"
  [[ -n "$file" && -f "$file" ]] || die "--file archive not found: $file"
  [[ -n "$private_key" ]] || die "set AXION_RELEASE_SIGNING_KEY or pass --private-key FILE (private keys are never read from the repository)"
  [[ -f "$private_key" ]] || die "release signing key not found: $private_key"
  refuse_repo_secret "$private_key" "release signing private key"
  if [[ -n "${AXION_RELEASE_SIGNING_KEY:-}" ]]; then
    refuse_repo_secret "$AXION_RELEASE_SIGNING_KEY" "release signing private key"
  fi
  command -v openssl >/dev/null 2>&1 || die "openssl is required for signing"

  if [[ -z "$git_commit" ]]; then
    git_commit="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || true)"
  fi
  [[ "$git_commit" =~ ^[0-9a-fA-F]{7,64}$ ]] || die "a valid --git-commit commit SHA is required"
  if [[ -z "$created_utc" ]]; then
    created_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  fi
  [[ "$created_utc" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] \
    || die "invalid --created-utc (expected YYYY-MM-DDTHH:MM:SSZ): $created_utc"

  local file_base size sha
  file_base="$(basename -- "$file")"
  size="$(file_size "$file")"
  sha="$(sha256_of "$file")"

  local extra_entries=() spec e_arch e_path e_base e_size e_sha
  for spec in "${extra_specs[@]}"; do
    [[ "$spec" == *=* ]] || die "invalid --extra-file (expected ARCH=PATH): $spec"
    e_arch="${spec%%=*}"
    e_path="${spec#*=}"
    valid_arch "$e_arch" || die "invalid --extra-file architecture: $e_arch"
    [[ "$e_arch" != "$arch" ]] || die "duplicate architecture in manifest: $e_arch"
    [[ -n "$e_path" && -f "$e_path" ]] || die "--extra-file archive not found: $e_path"
    e_base="$(basename -- "$e_path")"
    e_size="$(file_size "$e_path")"
    e_sha="$(sha256_of "$e_path")"
    extra_entries+=("$e_arch"$'\t'"$e_base"$'\t'"$e_size"$'\t'"$e_sha")
  done

  local out_dir tmp_manifest
  out_dir="$(dirname -- "$output")"
  mkdir -p -- "$out_dir"
  tmp_manifest="$(mktemp "${out_dir}/.manifest.XXXXXX")"
  trap 'rm -f -- "${tmp_manifest:-}"' EXIT

  {
    printf '{\n'
    printf '  "schema": 1,\n'
    printf '  "version": "%s",\n' "$(json_escape "$version")"
    printf '  "arch": "%s",\n' "$(json_escape "$arch")"
    printf '  "file": "%s",\n' "$(json_escape "$file_base")"
    printf '  "size": %s,\n' "$size"
    printf '  "sha256": "%s",\n' "$sha"
    printf '  "git_commit": "%s",\n' "$(json_escape "$git_commit")"
    printf '  "created_utc": "%s"' "$(json_escape "$created_utc")"
    if [[ "${#extra_entries[@]}" -gt 0 ]]; then
      printf ',\n  "artifacts": [\n'
      local i=0 entry IFS=$'\t' e_a e_f e_s e_h
      for entry in "${extra_entries[@]}"; do
        IFS=$'\t' read -r e_a e_f e_s e_h <<< "$entry"
        [[ "$i" -gt 0 ]] && printf ',\n'
        write_manifest_entry '    ' "$e_a" "$e_f" "$e_s" "$e_h"
        i=$((i + 1))
      done
      printf '\n  ]\n'
    else
      printf '\n'
    fi
    printf '}\n'
  } > "$tmp_manifest"

  # Basic JSON well-formedness check when a working python3 is available.
  if python3 -c 'import json' >/dev/null 2>&1; then
    python3 -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$tmp_manifest" \
      || die "generated manifest is not valid JSON"
  fi

  local sig_tmp
  sig_tmp="$(mktemp "${out_dir}/.manifest.sig.XXXXXX")"
  trap 'rm -f -- "${tmp_manifest:-}" "${sig_tmp:-}"' EXIT
  openssl pkeyutl -sign -inkey "$private_key" -rawin -in "$tmp_manifest" -out "$sig_tmp" >/dev/null 2>&1 \
    || die "openssl failed to sign manifest (is the key an Ed25519 private key PEM?)"

  mv -f -- "$tmp_manifest" "$output"
  mv -f -- "$sig_tmp" "${output}.sig"
  tmp_manifest=""
  sig_tmp=""
  echo "manifest:  $output"
  echo "signature: ${output}.sig"
  echo "archive:   $file_base ($arch, $size bytes, sha256 $sha)"
  echo "commit:    $git_commit"
}

cmd_verify() {
  local manifest="manifest.json" signature="" public_key="" archive=""
  local expect_version="" expect_arch=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --manifest) manifest="${2:-}"; shift 2 ;;
      --signature) signature="${2:-}"; shift 2 ;;
      --public-key) public_key="${2:-}"; shift 2 ;;
      --archive) archive="${2:-}"; shift 2 ;;
      --version) expect_version="${2:-}"; shift 2 ;;
      --arch) expect_arch="${2:-}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown verify option: $1" ;;
    esac
  done

  [[ -f "$manifest" ]] || die "manifest not found: $manifest"
  [[ -n "$signature" ]] || signature="${manifest}.sig"
  [[ -f "$signature" ]] || die "signature not found: $signature"
  [[ -n "$public_key" && -f "$public_key" ]] || die "--public-key FILE is required"
  command -v openssl >/dev/null 2>&1 || die "openssl is required for verification"

  if ! openssl pkeyutl -verify -pubin -inkey "$public_key" -rawin -in "$manifest" -sigfile "$signature" >/dev/null 2>&1; then
    die "manifest signature verification FAILED ($signature does not match $public_key)"
  fi

  local version arch file size sha git_commit created_utc
  version="$(json_string_field "$manifest" version)"
  arch="$(json_string_field "$manifest" arch)"
  file="$(json_string_field "$manifest" file)"
  size="$(json_number_field "$manifest" size)"
  sha="$(json_string_field "$manifest" sha256)"
  git_commit="$(json_string_field "$manifest" git_commit)"
  created_utc="$(json_string_field "$manifest" created_utc)"
  [[ -n "$version" && -n "$arch" && -n "$file" && -n "$size" && -n "$sha" && -n "$git_commit" && -n "$created_utc" ]] \
    || die "manifest is missing required fields (version, arch, file, size, sha256, git_commit, created_utc)"

  version="${version#v}"
  if [[ -n "$expect_version" ]]; then
    expect_version="${expect_version#v}"
    [[ "$version" == "$expect_version" ]] || die "manifest version mismatch: manifest says $version, expected $expect_version"
  fi
  if [[ -n "$expect_arch" ]]; then
    valid_arch "$expect_arch" || die "invalid expected arch: $expect_arch"
  fi

  if [[ -n "$archive" ]]; then
    [[ -f "$archive" ]] || die "archive not found: $archive"
    local entry_tmp actual_size actual_sha
    entry_tmp="$(mktemp)"
    trap 'rm -f -- "${entry_tmp:-}"' EXIT
    local wanted_arch="${expect_arch:-$arch}"
    extract_manifest_entry "$manifest" "$wanted_arch" "$entry_tmp" \
      || die "manifest has no artifact entry for architecture $wanted_arch"
    local e_arch e_file e_size e_sha
    e_arch="$(json_string_field "$entry_tmp" arch)"
    e_file="$(json_string_field "$entry_tmp" file)"
    e_size="$(json_number_field "$entry_tmp" size)"
    e_sha="$(json_string_field "$entry_tmp" sha256)"
    [[ "$e_arch" == "$wanted_arch" ]] || die "manifest architecture mismatch: manifest says $e_arch, expected $wanted_arch"
    [[ "$e_file" == "$(basename -- "$archive")" ]] || die "manifest filename mismatch: manifest says $e_file, archive is $(basename -- "$archive")"
    actual_size="$(file_size "$archive")"
    [[ "$actual_size" == "$e_size" ]] || die "archive size mismatch: manifest says $e_size, file is $actual_size bytes"
    actual_sha="$(sha256_of "$archive")"
    [[ "$actual_sha" == "${e_sha,,}" ]] || die "archive SHA-256 mismatch: manifest says $e_sha, file is $actual_sha"
    rm -f -- "$entry_tmp"
    entry_tmp=""
  else
    if [[ -n "$expect_arch" && "$arch" != "$expect_arch" ]]; then
      die "manifest architecture mismatch: manifest says $arch, expected $expect_arch"
    fi
  fi

  echo "manifest signature OK: $manifest"
  echo "  version:     $version"
  echo "  arch:        $arch"
  echo "  file:        $file"
  echo "  size:        $size"
  echo "  sha256:      $sha"
  echo "  git_commit:  $git_commit"
  echo "  created_utc: $created_utc"
}

main() {
  local mode=""
  case "${1:-}" in
    create) mode="create"; shift ;;
    verify) mode="verify"; shift ;;
    keygen) mode="keygen"; shift ;;
    --verify) mode="verify"; shift ;;
    --keygen) mode="keygen"; shift ;;
    -h|--help) usage; exit 0 ;;
    "") usage >&2; exit 2 ;;
  esac

  if [[ -z "$mode" ]]; then
    # Flag-oriented invocation: create is the default when --file is present,
    # --verify selects verification and --keygen-* selects test key generation.
    local arg
    for arg in "$@"; do
      case "$arg" in
        --verify) mode="verify" ;;
        --keygen) mode="keygen" ;;
        --file|--version) [[ -n "$mode" ]] || mode="create" ;;
      esac
    done
    [[ -n "$mode" ]] || mode="create"
  fi

  case "$mode" in
    create) cmd_create "$@" ;;
    verify) cmd_verify "$@" ;;
    keygen)
      local out_dir=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --out-dir) out_dir="${2:-}"; shift 2 ;;
          --out-dir=*) out_dir="${1#*=}"; shift ;;
          -h|--help) usage; exit 0 ;;
          *) die "unknown keygen option: $1" ;;
        esac
      done
      cmd_keygen "$out_dir"
      ;;
  esac
}

main "$@"
