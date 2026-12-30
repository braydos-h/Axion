#!/usr/bin/env bash
# shellcheck disable=SC2034
# Status/card and parser globals are intentionally tracked across functions.
# Axion 2.4 standalone installer.
#
# Run ./install.sh in the checkout, or create a portable installer with
# ./install.sh --bundle axion-install.sh and take just that file to the host.
# The default Quick Monitor setup is private on 127.0.0.1:8787, blocking off.
#
# This script never installs OS packages, never installs nftables/NFQUEUE
# rules, keeps the dashboard loopback-only by default, and never prints
# management tokens. Pass --opentunnel to explicitly expose the authenticated
# dashboard through an OpenTunnel HTTPS URL (opt-in only). See
# docs/DEPLOYMENT.md, docs/RELEASING.md and docs/UPGRADING.md.
set -euo pipefail
umask 077

INSTALLER_VERSION="2.4.3"
DEFAULT_RELEASE_VERSION="2.4.3"
DEFAULT_PREFIX="/usr/local"
REPO_URL="https://github.com/braydos-h/Axion"
RELEASES_BASE="${REPO_URL}/releases/download"
EMBEDDED_RELEASE_PUBKEY_B64="MCowBQYDK2VwAyEApfEO/+VU+jjFqehuqjVGwLmSkRwyIwrM22ILbS3fCUw="

# ---------------------------------------------------------------------------
# Defaults and state
# ---------------------------------------------------------------------------
PREFIX="${PREFIX:-$DEFAULT_PREFIX}"
DESTDIR="${DESTDIR:-}"
BINARY_FILE=""
ARCHIVE_FILE=""
MANIFEST_FILE=""
RELEASE_KEY_FILE=""
BUNDLE_OUT=""
# Set by create_bundle only in the generated, self-contained copy.
BUNDLE_VERSION=""
BUNDLE_BINARY_SHA=""
CONFIG_SRC=""
FORCE_CONFIG=0
USE_SYSTEMD=1
ENABLE_SERVICE=1
START_MODE="auto"
BUILD_MODE="auto"
OFFLINE=0
DRY_RUN=0
YES=0
NONINTERACTIVE=0
INTERACTIVE=0
PROFILE=""
PROFILE_EXPLICIT=0
INTERFACE_OPT=""
ACTION=""
PURGE=0
OPENTUNNEL_ENABLE=0
OPENTUNNEL_NAME=""
OPENTUNNEL_URL=""
OPENTUNNEL_VERSION="${OPENTUNNEL_VERSION:-}"
OPENTUNNEL_PROFILE="axion"
TARGET_VERSION="${AXION_VERSION:-${BUNDLE_VERSION:-$DEFAULT_RELEASE_VERSION}}"
TARGET_VERSION="${TARGET_VERSION#v}"
VERSION_PINNED=0
if [[ -n "${AXION_VERSION:-}" ]]; then
  VERSION_PINNED=1
fi

BOLD=""
DIM=""
ACCENT=""
GREEN=""
YELLOW=""
RED=""
RESET=""

TMP_DIR=""
TMP_PATHS=()
LOCK_HELD=0
LOCK_MODE=""
LOCK_DIR=""
SWAP_ACTIVE=0
ROLLBACK_DONE=0
BACKUP_TAKEN=0
BACKUP_DIR=""
BACKUP_ROOT=""
LATEST_GOOD_FILE=""

# Preflight / plan state
ARCH=""
UNAME_S=""
OS_NAME=""
GLIBC_VER=""
MEM_MB=""
INIT_SYSTEM=""
STATE_KIND=""
SELECTED_INTERFACE=""
SELECTED_INTERFACE_REASON=""
DEFAULT_IFS=()
IFACE_CANDIDATES=()
PLAN_PROFILE=""
PLAN_MODE=""
PLAN_INTERFACE=""
PLAN_BACKEND=""
PLAN_API_BIND=""
PLAN_SETUP_WIZARD="false"
PLAN_WG_ENABLED="false"
PLAN_CONFIG_HAS_TOKEN=0
PLAN_DRY_RUN="false"
TEMP_CONFIG_FILE=""
CONFIG_ACTION=""
CONFIG_WILL_INSTALL=0
CONFIG_GROUP="root"

# Resolved artifact state
RESOLVED_BINARY=""
RESOLVED_ARCHIVE=""
RESOLVED_SOURCE=""
RESOLVED_VERSION=""
RESOLVED_BINARY_SHA256=""
RESOLVED_ARTIFACT_SHA256=""
RESOLVED_SIZE=""
RESOLVED_DRY_PLAN=""
EXPECTED_VERSION=""
TARGET_ARCH=""
VERIFIED_RELEASE_INSTALLER=""
VERIFIED_RELEASE_ROOT=""
UPDATER_LIB_DIR=""
INSTALLED_UPDATER_INSTALLER=""
UPDATER_REQUEST_DIR=""
INSTALLED_UPDATER_REQUEST_DIR=""
UPDATER_STATE_DIR=""
INSTALLED_UPDATER_STATE_DIR=""
UPDATER_PATH_UNIT=""
UPDATER_SERVICE_UNIT=""
INSTALLED_UPDATER_THIS_RUN=0
OPENTUNNEL_INSTALLED_CLI_THIS_RUN=0

# Install / verification state
DO_START=0
ENFORCE_START_DECLINED=0
PREV_SERVICE_ACTIVE=0
PREV_ENABLED=0
ENABLED_THIS_RUN=0
UPDATER_ENABLED_THIS_RUN=0
PREV_UPDATER_ENABLED=0
SERVICE_STARTED_THIS_RUN=0
INSTALLED_BIN_THIS_RUN=0
INSTALLED_CONFIG_THIS_RUN=0
INSTALLED_UNIT_THIS_RUN=0
INSTALLED_MAN_THIS_RUN=0
INSTALLED_TOKEN_THIS_RUN=0
COMMITTED=0
UNIT_TEMPLATE_FILE=""
MAN_SOURCE_FILE=""

# Status card state
CARD_CONTEXT=""
CARD_VERSION=""
CARD_RUNNING_VERSION=""
CARD_CONFIGURED_MODE=""
CARD_EFFECTIVE_MODE=""
CARD_RESTART_PENDING=""
CARD_INTERFACE=""
CARD_BACKEND=""
CARD_READINESS=""
CARD_READY=""
CARD_LAST_PACKET=""
CARD_SCOPE=""
CARD_CONSOLE_URL=""
CARD_REMOTE_URL=""
CARD_NEXT_ACTION=""
CARD_TEST=""
CARD_BLOCKING=""
CARD_TOKEN_HINT=""
CARD_PROFILE=""
CARD_CONFIG_PATH=""
CARD_SSH_FORWARD=""
CARD_SSH_ALT=""
CARD_SERVICE=""

READY_FETCHED=0
READY_STATE=""
READY_READY=""
READY_EFFECTIVE_MODE=""
READY_CONFIGURED_MODE=""
READY_RESTART_PENDING=""
READY_VERSION=""
READY_INTERFACE=""
READY_BACKEND=""
READY_PACKETS=""
READY_LAST_PACKET_AGE=""
READY_CONSOLE_URL=""
READY_NEXT_ACTION=""
READY_WARNINGS=""
READY_SCOPE=""
TEST_TRAVERSED=""
TEST_PACKETS_DELTA=""
TEST_ERROR=""
TEST_SENT=""
TEST_NOTE=""

# ---------------------------------------------------------------------------
# Logging and small helpers
# ---------------------------------------------------------------------------
log() { printf '[axion] %s\n' "$*"; }
warn() { printf '[axion] warning: %s\n' "$*" >&2; }
die() { printf 'install.sh: error: %s\n' "$*" >&2; exit 1; }

# Optional machine-readable phase markers for the privileged WebUI updater.
# Only active when axion updater-helper passes an inherited progress fd.
progress_event() {
  local fd="${AXION_INSTALL_PROGRESS_FD:-}" phase="$1" detail="${2:-}" line
  [[ "$fd" =~ ^[0-9]+$ ]] || return 0
  (( 10#$fd >= 3 )) || return 0
  detail="${detail//$'\r'/ }"
  detail="${detail//$'\n'/ }"
  line="progress ${phase}"
  [[ -n "$detail" ]] && line+=" ${detail}"
  { printf '%s\n' "$line" >&"$fd"; } 2>/dev/null || true
}

section() {
  printf '\n%s%s%s\n' "$BOLD$ACCENT" "$*" "$RESET"
}

init_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    ACCENT=$'\033[36m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
  fi
}

cleanup_temp() {
  local path
  if [[ "${#TMP_PATHS[@]}" -gt 0 ]]; then
    for path in "${TMP_PATHS[@]}"; do
      if [[ -n "$path" ]]; then
        rm -f -- "$path" 2>/dev/null || true
      fi
    done
  fi
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR" 2>/dev/null || true
  fi
  if [[ "$LOCK_HELD" == 1 && "$LOCK_MODE" == "dir" && -n "$LOCK_DIR" ]]; then
    rmdir -- "$LOCK_DIR" 2>/dev/null || true
  fi
}

on_exit() {
  local rc=$?
  trap - EXIT
  set +e
  if [[ "$SWAP_ACTIVE" == 1 && "$COMMITTED" == 0 ]]; then
    emergency_rollback
  fi
  cleanup_temp
  exit "$rc"
}

on_signal() {
  local code="$1"
  trap - INT TERM HUP
  set +e
  if [[ "$SWAP_ACTIVE" == 1 && "$COMMITTED" == 0 ]]; then
    emergency_rollback
  fi
  cleanup_temp
  exit "$code"
}

init_temp_and_traps() {
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/axion-install.XXXXXX")" \
    || die "failed to create a private temporary directory"
  chmod 700 -- "$TMP_DIR" 2>/dev/null || true
  trap on_exit EXIT
  trap 'on_signal 130' INT
  trap 'on_signal 143' TERM
  trap 'on_signal 129' HUP
}

normalize_version() {
  local v="${1#v}"
  printf '%s' "$v"
}

valid_version() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]
}

valid_arch() {
  [[ "$1" == "x86_64" || "$1" == "aarch64" ]]
}

require_cmd() {
  local cmd="$1" hint="${2:-Install it with your system package manager (this script never installs packages).}"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    die "missing required command: $cmd. $hint"
  fi
}

print_version_info() {
  printf 'Axion installer %s (install.sh)\n' "$INSTALLER_VERSION"
  printf 'default target release: v%s\n' "${BUNDLE_VERSION:-$DEFAULT_RELEASE_VERSION}"
  printf 'release channel: %s/releases\n' "$REPO_URL"
  printf 'supported targets: linux-x86_64, linux-aarch64\n'
  printf 'usage: sudo bash ./%q [--yes] [--version VERSION] [--offline --binary FILE]\n' "${SCRIPT_PATH##*/}"
}

usage() {
  if [[ -n "$BUNDLE_VERSION" ]]; then
    printf 'Portable installer for Axion %s. Run bash ./%q to begin.\n\n' "$BUNDLE_VERSION" "${SCRIPT_PATH##*/}"
  fi
  cat <<'AXION_USAGE_EOF'
Axion 2.4 standalone installer (install.sh)

Install Axion and its built-in dashboard on Linux (x86_64 or aarch64).

  ./install.sh --dry-run             Preview the installation
  ./install.sh                       Install or manage Axion (prompts for sudo)
  sudo bash ./install.sh --status    Check the service and dashboard

To install on another Linux machine, run this in the checkout on Linux/WSL:

  ./install.sh --bundle axion-install.sh
  # Copy just axion-install.sh to the server, then run there:
  sudo bash ./axion-install.sh

The installer prefers bundled or local signed archives (beside the script
or in dist/). A source checkout can build with Cargo. A standalone script
without local assets downloads the pinned GitHub release when published.
All release archives require a signed manifest and matching SHA-256.
Obtain the installer itself from a trusted source.

Fresh install default: Quick Monitor. It picks a capture interface, writes a
real config with general.mode="monitor", dry_run=false, setup_wizard=false,
capture.backend="auto", promiscuous=true, include_outgoing=true and a private
loopback API on 127.0.0.1:8787 with a generated management token, installs a
minimal-capability systemd unit (CAP_NET_RAW only for monitor) and starts the
service after consent. Blocking is OFF: this script never installs nftables or
NFQUEUE rules and never opens the dashboard publicly unless --opentunnel is
explicitly passed. The token is written only to /etc/axion/axion.toml (0640
root:axion) and a root-only operator copy at /etc/axion/axion.token (0600); it
is never printed or placed in URLs.

Optional remote dashboard access (--opentunnel): installs the OpenTunnel CLI
(https://github.com/anomalyco/opentunnel) verified against its published
SHA256SUMS, runs it as the unprivileged axion user under
axion-opentunnel.service, adds the HTTPS tunnel hostname to
api.allowed_hosts and enables api.cookie_secure, then prints the https URL.
The dashboard still requires the management token. OpenTunnel route names are
random secrets by default; anyone with the URL can reach the login page, so
treat the URL as private and use --opentunnel-name only for a deliberately
readable (guessable) name. Requires systemd on the target host and a config
with api.token; not available with --destdir staging or --offline downloads
when no OpenTunnel binary is already installed/present locally.

Options:
  --profile monitor|api-only
                       monitor (default): Quick Monitor generated config.
                       api-only (alias: bootstrap): bootstrap config with
                       setup_wizard=true and capture.backend="none" so setup
                       can finish in the browser on 127.0.0.1:8787.
  --interface IFACE    Capture interface (validate against the host).
  --opentunnel         Enable remote HTTPS dashboard access through OpenTunnel
                       (https://github.com/anomalyco/opentunnel). Installs the
                       OpenTunnel CLI under /usr/local/lib/axion, provisions a
                       route to the loopback dashboard as the axion user,
                       updates api.allowed_hosts/api.cookie_secure, and runs
                       axion-opentunnel.service. Requires a live systemd host
                       and api.token; default remains loopback-only.
  --opentunnel-name NAME
                       Optional OpenTunnel route label (lowercase DNS label or
                       @ for the bare tunnel hostname). Passwords/guessing
                       resistance are weaker than the default random 16-char
                       route name. Requires --opentunnel.
  --bundle FILE        Create one portable installer, without installing.
                       Uses local signed releases or builds this checkout for
                       the current CPU with Rust 1.95+ and a C linker.
                       Use --build to force a fresh local build.
  --offline            No downloads. Use a bundle, local binary, signed
                       archive or a checkout with cached Cargo dependencies.
  --binary FILE        Install this local binary. Release manifest signature
                       verification does not apply to an explicit local binary;
                       ELF/architecture, --version and SHA-256 are still checked
                       and the hash is logged. Use with --offline to guarantee
                       no network access.
  --archive FILE       Install a local release archive. Requires a signed
                       manifest (--manifest or manifest.json beside the archive)
                       and a trusted key (embedded release key or --release-key).
  --manifest FILE      Manifest for local/offline archive verification.
  --release-key FILE   Ed25519 public key PEM overriding the embedded key.
  --version [VERSION]  With no argument, print installer version information and
                       exit without installing. With VERSION (for example
                       2.4.3), pin the target release version instead of the
                       default v2.4.3 (same as AXION_VERSION=VERSION).
  --destdir DIR        Stage files under DIR instead of /; skips root checks
                       (when DIR is used as staging), service user creation,
                       systemctl and runtime verification.
  --prefix DIR         Install bin/ and man/ under DIR (default: /usr/local).
  --config FILE        Install FILE as /etc/axion/axion.toml (existing config
                       is kept unless --force-config is also given).
  --force-config       Replace an existing /etc/axion/axion.toml (backed up).
  --build              Build from source with cargo (source checkout only).
  --no-build           Never build; use an existing or downloaded prebuilt
                       binary/archive.
  --no-systemd         Do not install or touch the systemd unit.
  --no-enable          Do not enable axion.service at boot.
  --start              Start/restart axion.service (explicit consent needed to
                       start a configuration with mode=enforce).
  --no-start           Do not start or restart axion.service.
  --update             Update/reinstall to the pinned release (keeps config).
  --repair             Repair installation, permissions, token copy and unit;
                       keeps existing config and reuses the installed binary
                       unless another source was requested.
  --rollback           Restore the latest known-good installer snapshot and
                       restart the service.
  --status             Show installed state, configured/effective mode,
                       restart-pending flag, backups and readiness card.
  --diagnostics        Print redacted environment/installation diagnostics.
  --uninstall          Remove binary, man page and unit; keeps config, state
                       and the axion user unless --purge is given.
  --purge              With --uninstall: remove config, state, installer
                       snapshots, token copy, user and group too. Requires
                       interactive confirmation or --yes; makes a root-only
                       backup archive first (including installer snapshots).
  --yes, -y            Noninteractive consent for the selected defaults (Quick
                       Monitor on a fresh install). No prompts.
  --non-interactive    Never prompt; same defaults as --yes but does not by
                       itself consent to starting an existing mode=enforce
                       config (pass --start or --yes for that).
  --dry-run            Preflight, validate local inputs and print the plan;
                       make no changes (no root needed).
  -h, --help           Show this help and exit.

Environment:
  AXION_VERSION        Pin target release version (default: 2.4.3).
  DESTDIR              Same as --destdir.
  PREFIX               Same as --prefix.
  NO_COLOR             Disable ANSI colors.
  OPENTUNNEL_VERSION   Pin the OpenTunnel CLI release downloaded with --opentunnel
                       (default: latest GitHub release).
  OPENTUNNEL_BIN       Optional local OpenTunnel CLI binary to use instead of
                       downloading (checked and installed under /usr/local/lib/axion).

Repeat runs detect existing or partial installs, show status and offer
update/repair/rollback/diagnostics/uninstall interactively; with --yes or a
non-TTY stdin they choose update (or repair for a partial install). Config and
state are preserved. Installer backups live under
/var/lib/axion-install-backups/<timestamp>/ and include the previous binary,
config, unit, man page and version; the latest known-good snapshot is retained
for --rollback and automatic rollback on failed upgrade health checks.
Systemd installs also include the root-only WebUI updater helper (axion-updater.path
and axion-updater.service) plus a protected installer copy, so an operator can
check for and install a newer signed stable release from Operate -> Updates.
Applying an update still verifies the Ed25519-signed release manifest before
any file changes; unsigned releases can only be installed manually from a
trusted local artifact.

Offline candidate test:
  sudo bash ./install.sh --offline --binary ./axion

Offline release archive with signed manifest:
  sudo bash ./install.sh --offline --archive ./axion-v2.4.3-linux-x86_64.tar.gz \
    --manifest ./manifest.json --release-key ./release-key.pub
AXION_USAGE_EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
set_action() {
  local act="$1"
  if [[ -n "$ACTION" && "$ACTION" != "$act" ]]; then
    die "conflicting actions: --$ACTION and --$act"
  fi
  ACTION="$act"
}

parse_args() {
  local args=() arg
  for arg in "$@"; do
    case "$arg" in
      --prefix=*|--binary=*|--archive=*|--manifest=*|--release-key=*|--interface=*|--profile=*|--destdir=*|--config=*|--bundle=*|--opentunnel-name=*)
        args+=("${arg%%=*}" "${arg#*=}")
        ;;
      --version=*)
        if [[ -z "${arg#*=}" ]]; then
          die "--version= requires a version value (omit = and argument for version info)"
        fi
        args+=("--version" "${arg#*=}")
        ;;
      *)
        args+=("$arg")
        ;;
    esac
  done
  if [[ "${#args[@]}" -gt 0 ]]; then
    set -- "${args[@]}"
  else
    set --
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --prefix)
        [[ $# -ge 2 && -n "$2" ]] || die "--prefix requires a directory"
        PREFIX="$2"; shift 2 ;;
      --destdir)
        [[ $# -ge 2 && -n "$2" ]] || die "--destdir requires a directory"
        DESTDIR="$2"; shift 2 ;;
      --binary)
        [[ $# -ge 2 && -n "$2" ]] || die "--binary requires a file"
        BINARY_FILE="$2"; shift 2 ;;
      --bundle)
        [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || die "--bundle requires an output filename"
        set_action bundle
        BUNDLE_OUT="$2"; shift 2 ;;
      --archive)
        [[ $# -ge 2 && -n "$2" ]] || die "--archive requires a file"
        ARCHIVE_FILE="$2"; shift 2 ;;
      --manifest)
        [[ $# -ge 2 && -n "$2" ]] || die "--manifest requires a file"
        MANIFEST_FILE="$2"; shift 2 ;;
      --release-key)
        [[ $# -ge 2 && -n "$2" ]] || die "--release-key requires a file"
        RELEASE_KEY_FILE="$2"; shift 2 ;;
      --config)
        [[ $# -ge 2 && -n "$2" ]] || die "--config requires a file"
        CONFIG_SRC="$2"; shift 2 ;;
      --interface)
        [[ $# -ge 2 && -n "$2" ]] || die "--interface requires an interface name"
        INTERFACE_OPT="$2"; shift 2 ;;
      --profile)
        [[ $# -ge 2 && -n "$2" ]] || die "--profile requires monitor or api-only"
        case "$2" in
          monitor|quick) PROFILE="monitor"; PROFILE_EXPLICIT=1 ;;
          api-only|bootstrap|setup|browser) PROFILE="api-only"; PROFILE_EXPLICIT=1 ;;
          *) die "unknown --profile value: $2 (expected monitor or api-only)" ;;
        esac
        shift 2 ;;
      --opentunnel) OPENTUNNEL_ENABLE=1; shift ;;
      --opentunnel-name)
        [[ $# -ge 2 && -n "$2" ]] || die "--opentunnel-name requires a route label"
        OPENTUNNEL_NAME="$2"; shift 2 ;;
      --version)
        if [[ $# -ge 2 && -z "$2" ]]; then
          die "--version requires a version value or no argument for version info"
        elif [[ $# -ge 2 && "$2" != -* ]]; then
          TARGET_VERSION="$(normalize_version "$2")"
          VERSION_PINNED=1
          shift 2
        else
          print_version_info
          exit 0
        fi ;;
      --offline) OFFLINE=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      --yes|-y) YES=1; shift ;;
      --non-interactive) NONINTERACTIVE=1; shift ;;
      --force-config) FORCE_CONFIG=1; shift ;;
      --build) BUILD_MODE="always"; shift ;;
      --no-build) BUILD_MODE="never"; shift ;;
      --no-systemd) USE_SYSTEMD=0; shift ;;
      --no-enable) ENABLE_SERVICE=0; shift ;;
      --start) START_MODE="always"; shift ;;
      --no-start) START_MODE="never"; shift ;;
      --update) set_action "update"; shift ;;
      --repair) set_action "repair"; shift ;;
      --rollback) set_action "rollback"; shift ;;
      --status) set_action "status"; shift ;;
      --diagnostics) set_action "diagnostics"; shift ;;
      --uninstall) set_action "uninstall"; shift ;;
      --purge) PURGE=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option: $1 (use --help)" ;;
    esac
  done

  if [[ "$PURGE" == 1 && "$ACTION" != "uninstall" ]]; then
    die "--purge requires --uninstall"
  fi
  if [[ -n "$OPENTUNNEL_NAME" && "$OPENTUNNEL_ENABLE" != 1 ]]; then
    die "--opentunnel-name requires --opentunnel"
  fi
  if [[ -n "$OPENTUNNEL_NAME" && "$OPENTUNNEL_NAME" != "@" && ! "$OPENTUNNEL_NAME" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    die "invalid --opentunnel-name: $OPENTUNNEL_NAME (use @ or a lowercase DNS label)"
  fi
  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    if [[ "$USE_SYSTEMD" != 1 ]]; then
      die "--opentunnel requires the systemd unit; do not combine it with --no-systemd"
    fi
    if [[ -n "$DESTDIR" && "$DRY_RUN" != 1 ]]; then
      die "--opentunnel must run on the target host; it cannot be staged with --destdir"
    fi
  fi
  if [[ -n "$BINARY_FILE" && -n "$ARCHIVE_FILE" ]]; then
    die "--binary and --archive cannot be combined"
  fi
  if [[ "$BUILD_MODE" == "always" && -n "$BINARY_FILE" ]]; then
    die "--build and --binary cannot be combined"
  fi
  if [[ "$BUILD_MODE" == "always" && -n "$ARCHIVE_FILE" ]]; then
    die "--build and --archive cannot be combined"
  fi
  if [[ "$ACTION" == bundle && -n "$BINARY_FILE$ARCHIVE_FILE$MANIFEST_FILE$CONFIG_SRC$DESTDIR" ]]; then
    die "--bundle uses signed archives beside install.sh or in dist/, or builds this source checkout. Run it separately from install options."
  fi
  if [[ "$ACTION" == bundle && ( -n "$PROFILE$INTERFACE_OPT$OPENTUNNEL_NAME" || "$OPENTUNNEL_ENABLE" == 1 || "$START_MODE" != auto || "$USE_SYSTEMD" != 1 || "$ENABLE_SERVICE" != 1 || "$FORCE_CONFIG" != 0 || "$PREFIX" != "$DEFAULT_PREFIX" ) ]]; then
    die "Pass setup choices such as --profile or --no-start when running the portable installer. --bundle packages Axion only."
  fi
  valid_version "$TARGET_VERSION" || die "invalid target version: $TARGET_VERSION (expected X.Y.Z)"
}

finalize_paths() {
  while [[ "$PREFIX" == */ && "$PREFIX" != "/" ]]; do PREFIX="${PREFIX%/}"; done
  [[ "$PREFIX" == /* ]] || die "--prefix must be an absolute path: $PREFIX"
  [[ "$PREFIX" == "/" ]] && PREFIX=""

  while [[ "$DESTDIR" == */ && "$DESTDIR" != "/" ]]; do DESTDIR="${DESTDIR%/}"; done
  [[ "$DESTDIR" == "/" ]] && DESTDIR=""

  BIN_DIR="${DESTDIR}${PREFIX}/bin"
  BIN_FILE="${BIN_DIR}/axion"
  INSTALLED_BIN="${PREFIX}/bin/axion"
  CONFIG_DIR="${DESTDIR}/etc/axion"
  CONFIG_FILE="${CONFIG_DIR}/axion.toml"
  TOKEN_FILE="${CONFIG_DIR}/axion.token"
  INSTALLED_CONFIG_FILE="/etc/axion/axion.toml"
  SYSTEMD_DIR="${DESTDIR}/etc/systemd/system"
  SERVICE_FILE="${SYSTEMD_DIR}/axion.service"
  MAN_DIR="${DESTDIR}${PREFIX}/share/man/man1"
  MAN_FILE="${MAN_DIR}/axion.1"
  STATE_DIR="${DESTDIR}/var/lib/axion"
  INSTALL_STATE="${STATE_DIR}/install-state.env"
  # Protected installer copy and the WebUI updater request/state directories.
  # The axion service group can only create request files and read status;
  # root alone writes state, the installer copy and the helper marker.
  UPDATER_LIB_DIR="${DESTDIR}${PREFIX}/lib/axion"
  UPDATER_INSTALLER_FILE="${UPDATER_LIB_DIR}/install.sh"
  INSTALLED_UPDATER_INSTALLER="${PREFIX}/lib/axion/install.sh"
  UPDATER_REQUEST_DIR="${DESTDIR}/var/lib/axion-updater/requests"
  INSTALLED_UPDATER_REQUEST_DIR="/var/lib/axion-updater/requests"
  UPDATER_STATE_DIR="${DESTDIR}/var/lib/axion-updater/state"
  INSTALLED_UPDATER_STATE_DIR="/var/lib/axion-updater/state"
  UPDATER_PATH_UNIT="${SYSTEMD_DIR}/axion-updater.path"
  UPDATER_SERVICE_UNIT="${SYSTEMD_DIR}/axion-updater.service"
  # Installer rollback snapshots must never live under the service-writable
  # state directory: the axion user owns /var/lib/axion and could otherwise
  # swap snapshots that root later restores and executes.
  BACKUP_ROOT="${DESTDIR}/var/lib/axion-install-backups"
  LATEST_GOOD_FILE="${BACKUP_ROOT}/latest-known-good"
  # OpenTunnel remote dashboard state and service (opt-in via --opentunnel).
  OPENTUNNEL_BIN_PATH="${DESTDIR}${PREFIX}/lib/axion/opentunnel"
  INSTALLED_OPENTUNNEL_BIN="${PREFIX}/lib/axion/opentunnel"
  OPENTUNNEL_STATE_ROOT="${DESTDIR}/var/lib/axion-opentunnel"
  INSTALLED_OPENTUNNEL_STATE_ROOT="/var/lib/axion-opentunnel"
  OPENTUNNEL_UNIT_FILE="${SYSTEMD_DIR}/axion-opentunnel.service"
  INSTALLED_OPENTUNNEL_UNIT="/etc/systemd/system/axion-opentunnel.service"

  if [[ "$YES" == 0 && "$NONINTERACTIVE" == 0 && -t 0 && -t 1 ]]; then
    INTERACTIVE=1
  else
    INTERACTIVE=0
  fi
  if [[ -n "$PROFILE" && "$PROFILE_EXPLICIT" == 0 ]]; then
    PROFILE_EXPLICIT=1
  fi
}

require_root() {
  if [[ -z "$DESTDIR" && "$DRY_RUN" != 1 && "$(id -u)" -ne 0 ]]; then
    die "must run as root: sudo bash ./install.sh (or stage with --destdir DIR)"
  fi
}

acquire_lock() {
  [[ "$LOCK_HELD" == 1 ]] && return 0
  if [[ -z "$DESTDIR" ]]; then
    LOCK_FILE="/run/lock/axion-install.lock"
    mkdir -p -- /run/lock 2>/dev/null || true
    if [[ ! -d /run/lock || ! -w /run/lock ]]; then
      die "cannot use /run/lock for the install lock; refusing predictable lock path"
    fi
  else
    local key
    key="$(printf '%s' "$DESTDIR" | cksum | awk '{print $1}')"
    LOCK_FILE="${TMPDIR:-/tmp}/axion-install-staged-${key}-$(id -u).lock"
  fi
  if [[ -L "$LOCK_FILE" ]]; then
    die "refusing symlinked install lock: $LOCK_FILE"
  fi
  if command -v flock >/dev/null 2>&1; then
    exec 9>>"$LOCK_FILE" || die "cannot open install lock: $LOCK_FILE"
    if ! flock -n 9; then
      die "another Axion installation is already running (lock: $LOCK_FILE)"
    fi
    LOCK_HELD=1
    LOCK_MODE="flock"
  else
    LOCK_DIR="${LOCK_FILE}.d"
    if ! mkdir -- "$LOCK_DIR" 2>/dev/null; then
      die "another Axion installation is already running (lock: $LOCK_DIR)"
    fi
    LOCK_HELD=1
    LOCK_MODE="dir"
  fi
}

# ---------------------------------------------------------------------------
# TOML/config helpers (never print config contents or tokens)
# ---------------------------------------------------------------------------
toml_get() {
  local file="$1" wanted_section="$2" wanted_key="$3"
  [[ -r "$file" ]] || return 0
  awk -v section="$wanted_section" -v key="$wanted_key" '
    BEGIN { in_sec = 0 }
    /^[[:space:]]*\[/ {
      line = $0
      sub(/^[[:space:]]*\[/, "", line)
      sub(/\].*$/, "", line)
      gsub(/[[:space:]]/, "", line)
      in_sec = (line == section)
      next
    }
    in_sec {
      line = $0
      sub(/#.*$/, "", line)
      if (line ~ ("^[[:space:]]*" key "[[:space:]]*=")) {
        sub(("^[[:space:]]*" key "[[:space:]]*=[[:space:]]*"), "", line)
        sub(/[[:space:]]+$/, "", line)
        sub(/^[[:space:]]+/, "", line)
        if (line ~ /^".*"$/) {
          sub(/^"/, "", line)
          sub(/"$/, "", line)
        }
        print line
        exit
      }
    }
  ' "$file"
}

config_has_token() {
  local file="$1"
  [[ -n "$(toml_get "$file" api token)" ]]
}

generate_token() {
  local token
  token="$(openssl rand -hex 32 2>/dev/null)" || die "failed to generate a management token with openssl"
  [[ "$token" =~ ^[0-9a-f]{64}$ ]] || die "openssl produced an unexpected token format"
  printf '%s' "$token"
}

read_installed_token() {
  local tok=""
  if [[ -r "$TOKEN_FILE" ]]; then
    tok="$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null || true)"
  fi
  if [[ -z "$tok" && -r "$CONFIG_FILE" ]]; then
    tok="$(toml_get "$CONFIG_FILE" api token)"
  fi
  printf '%s' "$tok"
}

read_installed_opentunnel_url() {
  local url=""
  if [[ -r "$INSTALL_STATE" ]]; then
    url="$(awk -F= '$1 == "OPENTUNNEL_URL" {sub(/^[^=]*=/, ""); print; exit}' "$INSTALL_STATE" 2>/dev/null || true)"
  fi
  if [[ "$url" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
    printf '%s' "$url"
  fi
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
version_ge() {
  # $1 >= $2 for dotted numeric versions (major.minor...)
  awk -v a="$1" -v b="$2" '
    BEGIN {
      na = split(a, av, "."); nb = split(b, bv, ".");
      for (i = 1; i <= 4; i++) {
        x = (i <= na ? av[i] + 0 : 0); y = (i <= nb ? bv[i] + 0 : 0);
        if (x > y) exit 0;
        if (x < y) exit 1;
      }
      exit 0;
    }'
}

detect_arch() {
  local m
  m="$(uname -m 2>/dev/null || echo unknown)"
  case "$m" in
    x86_64|amd64) echo "x86_64" ;;
    aarch64|arm64) echo "aarch64" ;;
    *) die "unsupported CPU architecture: $m (supported: x86_64, aarch64)" ;;
  esac
}

detect_os_name() {
  if [[ -r /etc/os-release ]]; then
    local name
    name="$(awk -F= '/^PRETTY_NAME=/{gsub(/^"|"$/, "", $2); print $2; exit}' /etc/os-release)"
    if [[ -n "$name" ]]; then
      printf '%s' "$name"
      return 0
    fi
  fi
  uname -s 2>/dev/null || echo Linux
}

detect_glibc() {
  local v=""
  if command -v getconf >/dev/null 2>&1; then
    v="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
  fi
  if [[ -z "$v" ]] && command -v ldd >/dev/null 2>&1; then
    v="$(ldd --version 2>/dev/null | head -n 1 | grep -oE '[0-9]+\.[0-9]+$' || true)"
  fi
  printf '%s' "$v"
}

mem_available_mb() {
  if [[ -r /proc/meminfo ]]; then
    awk '/^MemAvailable:/ {print int($2 / 1024); exit}' /proc/meminfo
  elif command -v free >/dev/null 2>&1; then
    free -m 2>/dev/null | awk '/^Mem:/ {print $7; exit}'
  fi
}

free_storage_mb() {
  local path="$1" dir
  dir="$path"
  while [[ -n "$dir" && ! -d "$dir" ]]; do
    dir="$(dirname -- "$dir")"
  done
  [[ -d "$dir" ]] || dir="/"
  df -Pk "$dir" 2>/dev/null | awk 'NR == 2 {print int($4 / 1024)}'
}

bytes_to_mib() {
  awk -v b="${1:-0}" 'BEGIN { if (b < 0) b = 0; printf "%.2f", b / 1048576 }'
}

file_size_bytes() {
  wc -c < "$1" | tr -d '[:space:]'
}

sha256_file() {
  require_cmd sha256sum
  sha256sum -- "$1" | awk '{print $1}'
}

preflight_environment() {
  UNAME_S="$(uname -s 2>/dev/null || echo unknown)"
  if [[ "$UNAME_S" != "Linux" ]]; then
    if [[ -n "$DESTDIR" ]]; then
      warn "non-Linux host ($UNAME_S): --destdir staging continues, but Axion only runs on Linux"
    else
      die "Axion requires Linux (detected $UNAME_S). Use --destdir DIR to stage files on another host."
    fi
  fi

  ARCH="$(detect_arch)"
  TARGET_ARCH="$ARCH"
  OS_NAME="$(detect_os_name)"
  if [[ "$UNAME_S" == "Linux" ]]; then
    GLIBC_VER="$(detect_glibc)"
    if [[ -z "$GLIBC_VER" ]]; then
      warn "could not detect glibc (musl or unknown libc); binary compatibility will be verified when executing --version"
    elif ! version_ge "$GLIBC_VER" "2.31"; then
      die "glibc $GLIBC_VER is too old; Axion 2.3 prebuilt binaries require glibc >= 2.31 (Ubuntu 20.04 or newer). Upgrade the OS or build from source with --build."
    fi
  fi

  MEM_MB="$(mem_available_mb || true)"
  if [[ -n "$MEM_MB" ]]; then
    if [[ "$MEM_MB" -lt 64 ]]; then
      die "insufficient free RAM: ${MEM_MB} MiB available, at least 64 MiB is required (128 MiB+ recommended)"
    elif [[ "$MEM_MB" -lt 128 ]]; then
      warn "low free RAM: ${MEM_MB} MiB available; Axion can run with a small flow budget but 128 MiB+ is recommended"
    fi
  fi

  local check_paths=() p free_mb
  if [[ -n "$DESTDIR" ]]; then
    check_paths=("$DESTDIR" "${DESTDIR}${PREFIX}" "${DESTDIR}/etc" "${DESTDIR}/var/lib")
  else
    check_paths=("${PREFIX:-/}/bin" "/etc" "/var/lib")
  fi
  local min_free=""
  for p in "${check_paths[@]}"; do
    free_mb="$(free_storage_mb "$p" || true)"
    [[ -n "$free_mb" ]] || continue
    if [[ -z "$min_free" || "$free_mb" -lt "$min_free" ]]; then min_free="$free_mb"; fi
  done
  if [[ -n "$min_free" ]]; then
    if [[ "$min_free" -lt 32 ]]; then
      die "insufficient free disk space: ${min_free} MiB available on the install filesystem, at least 32 MiB is required (the installer keeps a backup of the previous installation)"
    elif [[ "$min_free" -lt 128 ]]; then
      warn "low free disk space: ${min_free} MiB available; 128 MiB+ is recommended for binary, backups and state"
    fi
  fi

  if [[ -n "$DESTDIR" ]]; then
    INIT_SYSTEM="skipped (staged installation)"
  elif systemd_live; then
    INIT_SYSTEM="systemd (live)"
  elif [[ "$UNAME_S" == "Linux" ]] && command -v systemctl >/dev/null 2>&1; then
    INIT_SYSTEM="systemd installed but not running (container/chroot?)"
  else
    INIT_SYSTEM="none (systemd not found)"
  fi

  local missing=() cmd
  for cmd in awk sed install mktemp sha256sum openssl uname; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if [[ "${#missing[@]}" -gt 0 ]]; then
    die "missing required command(s): ${missing[*]}. Install them with your system package manager (this script never installs packages automatically)."
  fi
  if [[ -z "$DESTDIR" && "$UNAME_S" == "Linux" ]] && ! command -v ip >/dev/null 2>&1; then
    warn "iproute2 (ip) not found; interface detection will use /sys and /proc only"
  fi
  if [[ "$UNAME_S" == "Linux" ]] && ! command -v flock >/dev/null 2>&1; then
    warn "flock not found; using a directory-based install lock"
  fi
}

systemd_live() {
  [[ -z "$DESTDIR" && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Interface and port detection
# ---------------------------------------------------------------------------
default_route_interfaces() {
  local found=0 line dev
  if command -v ip >/dev/null 2>&1; then
    while IFS= read -r line; do
      dev="$(printf '%s\n' "$line" | awk '{for (i=1;i<=NF;i++) if ($i=="dev" && i<NF) {print $(i+1); exit}}')"
      [[ -n "$dev" && "$dev" != "lo" ]] && { printf '%s\n' "$dev"; found=1; }
    done < <(ip -4 route show default 2>/dev/null || true)
  fi
  if [[ "$found" == 0 && -r /proc/net/route ]]; then
    while IFS= read -r dev; do
      [[ -n "$dev" && "$dev" != "lo" ]] && { printf '%s\n' "$dev"; found=1; }
    done < <(awk 'NR > 1 && $2 == "00000000" {print $1}' /proc/net/route 2>/dev/null || true)
  fi
  if [[ "$found" == 0 ]] && command -v ip >/dev/null 2>&1; then
    while IFS= read -r line; do
      dev="$(printf '%s\n' "$line" | awk '{for (i=1;i<=NF;i++) if ($i=="dev" && i<NF) {print $(i+1); exit}}')"
      [[ -n "$dev" && "$dev" != "lo" ]] && printf '%s\n' "$dev"
    done < <(ip -6 route show default 2>/dev/null || true)
  fi
}

list_up_non_loopback_interfaces() {
  local name flags state
  if [[ -d /sys/class/net ]]; then
    for name in /sys/class/net/*; do
      name="$(basename -- "$name")"
      [[ "$name" == "lo" ]] && continue
      if [[ -r "/sys/class/net/$name/flags" ]]; then
        flags="$(cat "/sys/class/net/$name/flags" 2>/dev/null || echo 0)"
        (( (flags & 1) != 0 )) || continue
      else
        state="$(cat "/sys/class/net/$name/operstate" 2>/dev/null || echo unknown)"
        case "$state" in down|notpresent|lowerlayerdown) continue ;; esac
      fi
      printf '%s\n' "$name"
    done
  elif command -v ip >/dev/null 2>&1; then
    ip -o link show up 2>/dev/null | awk -F': ' '{name=$2; sub(/@.*/, "", name); if (name != "lo" && name != "") print name}' || true
  fi
}

interface_exists() {
  local name="$1"
  [[ -e "/sys/class/net/$name" ]] && return 0
  if command -v ip >/dev/null 2>&1 && ip link show dev "$name" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

interface_kind() {
  local name="$1" detail=""
  if [[ "$name" == lo ]]; then echo "loopback"; return; fi
  if command -v ip >/dev/null 2>&1; then
    detail="$(ip -d link show dev "$name" 2>/dev/null || true)"
    case "$detail" in
      *" wireguard "*) echo "wireguard tunnel"; return ;;
      *" bridge "*) echo "bridge"; return ;;
      *" vlan "*) echo "VLAN"; return ;;
      *" tun "*|*" tap "*) echo "tunnel"; return ;;
    esac
  fi
  [[ -d "/sys/class/net/$name/bridge" ]] && { echo "bridge"; return; }
  [[ -e "/sys/class/net/$name/tun_flags" ]] && { echo "tunnel"; return; }
  if [[ -e "/sys/class/net/$name/wireguard" || "$name" == wg* ]]; then
    echo "wireguard tunnel"
    return
  fi
  case "$name" in
    docker*|veth*|br-*) echo "container/bridge" ;;
    vlan*|*.20[0-9][0-9]) echo "VLAN-like" ;;
    *) echo "ethernet" ;;
  esac
}

validate_interface_name() {
  local name="$1"
  [[ "$name" =~ ^[A-Za-z0-9_.:@-]{1,15}$ ]] || die "invalid interface name: $name"
  if interface_exists "$name"; then
    return 0
  fi
  if [[ -n "$DESTDIR" ]]; then
    warn "staging: interface '$name' is not present on this host; accepting it for the staged config"
    return 0
  fi
  local avail=""
  if [[ "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then
    avail=" (available: ${IFACE_CANDIDATES[*]})"
  fi
  die "interface not found: $name$avail"
}

select_interface() {
  mapfile -t DEFAULT_IFS < <(default_route_interfaces | awk '!seen[$0]++')
  mapfile -t IFACE_CANDIDATES < <(list_up_non_loopback_interfaces | awk '!seen[$0]++')
  SELECTED_INTERFACE=""
  SELECTED_INTERFACE_REASON=""

  if [[ -n "$INTERFACE_OPT" ]]; then
    validate_interface_name "$INTERFACE_OPT"
    SELECTED_INTERFACE="$INTERFACE_OPT"
    SELECTED_INTERFACE_REASON="explicit --interface"
    return 0
  fi

  if [[ "${#DEFAULT_IFS[@]}" -gt 0 ]]; then
    SELECTED_INTERFACE="${DEFAULT_IFS[0]}"
    if [[ "${#DEFAULT_IFS[@]}" -gt 1 ]]; then
      SELECTED_INTERFACE_REASON="carries the primary default route (multiple default-route interfaces: ${DEFAULT_IFS[*]})"
    else
      SELECTED_INTERFACE_REASON="carries the default route"
    fi
    return 0
  fi

  if [[ "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then
    local candidate kind
    for candidate in "${IFACE_CANDIDATES[@]}"; do
      kind="$(interface_kind "$candidate")"
      case "$kind" in
        ethernet|VLAN*)
          SELECTED_INTERFACE="$candidate"
          SELECTED_INTERFACE_REASON="up, non-loopback interface (no default route found)"
          return 0 ;;
      esac
    done
    SELECTED_INTERFACE="${IFACE_CANDIDATES[0]}"
    SELECTED_INTERFACE_REASON="up, non-loopback interface (no default route found)"
    return 0
  fi
  return 0
}

port_in_use() {
  local port="$1" hex
  if command -v ss >/dev/null 2>&1; then
    if ss -ltnH >/dev/null 2>&1; then
      if ss -ltnH 2>/dev/null | awk -v p="$port" '{n=split($4,a,":"); if (a[n] == p) found=1} END {exit !found}'; then
        return 0
      fi
      return 1
    fi
  fi
  if [[ -r /proc/net/tcp || -r /proc/net/tcp6 ]]; then
    hex="$(printf '%04X' "$port")"
    local f
    for f in /proc/net/tcp /proc/net/tcp6; do
      [[ -r "$f" ]] || continue
      if awk -v h="$hex" 'NR > 1 && $4 == "0A" {n = split($2, a, ":"); if (toupper(a[n]) == h) {found = 1}} END {exit !found}' "$f"; then
        return 0
      fi
    done
  fi
  return 1
}

bind_host_part() {
  local bind="$1" host="${1%:*}"
  host="${host#[}"
  host="${host%]}"
  printf '%s' "$host"
}

bind_port_part() {
  printf '%s' "${1##*:}"
}

is_loopback_bind() {
  local bind="$1" host port
  host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  [[ "${#port}" -le 5 ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
  case "$host" in
    127.0.0.1|localhost|::1) return 0 ;;
    *) return 1 ;;
  esac
}

normalize_bind() {
  local bind="$1" host port
  host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  if [[ "$port" =~ ^[0-9]{1,5}$ ]]; then port=$((10#$port)); fi
  if [[ "$host" == "localhost" ]]; then host="127.0.0.1"; fi
  if [[ "$host" == "::1" ]]; then printf '[::1]:%s' "$port"; else printf '%s:%s' "$host" "$port"; fi
}

api_base_url() {
  local bind="$1" host port
  host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  case "$host" in
    0.0.0.0) host="127.0.0.1" ;;
    ::) host="::1" ;;
  esac
  if [[ "$host" == *:* ]]; then host="[$host]"; fi
  printf 'http://%s:%s' "$host" "$port"
}

console_url_for_bind() {
  local base
  base="$(api_base_url "$1")"
  printf '%s/' "$base"
}

choose_default_api_bind() {
  local port=8787 candidate=0 p existing_bind
  # When changing profiles, the current dashboard can hold the port until
  # systemd restarts it. Keep that URL only if it is private.
  if [[ "$STATE_KIND" == existing && "$FORCE_CONFIG" == 1 ]]; then
    existing_bind="$(toml_get "$CONFIG_FILE" api bind)"
    if is_loopback_bind "$existing_bind"; then
      if ! port_in_use "$(bind_port_part "$existing_bind")" || \
          { systemd_live && systemctl is-active --quiet axion.service; }; then
        PLAN_API_BIND="$existing_bind"
        return 0
      fi
    fi
  fi
  if ! port_in_use "$port"; then
    candidate="$port"
  else
    p=$((port + 1))
    while [[ "$p" -le $((port + 20)) ]]; do
      if ! port_in_use "$p"; then
        candidate="$p"
        break
      fi
      p=$((p + 1))
    done
    if [[ "$candidate" == 0 ]]; then
      die "API port $port is in use and no free loopback port was found in ${port}..$((port + 20))"
    fi
    log "loopback API port $port is already in use; selected 127.0.0.1:$candidate instead"
    if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
      warn "local port 8787 may also be busy on your workstation; when forwarding over SSH use another local port, e.g. -L 127.0.0.1:18787:127.0.0.1:$candidate"
    fi
  fi
  PLAN_API_BIND="127.0.0.1:$candidate"
}

# ---------------------------------------------------------------------------
# Installation classification
# ---------------------------------------------------------------------------
classify_installation() {
  local has_bin=0 has_config=0 has_unit=0 has_state=0
  [[ -e "$BIN_FILE" ]] && has_bin=1
  [[ -e "$CONFIG_FILE" ]] && has_config=1
  [[ -e "$SERVICE_FILE" ]] && has_unit=1
  [[ -e "$STATE_DIR" ]] && has_state=1

  if [[ "$has_bin" == 0 && "$has_config" == 0 && "$has_unit" == 0 && "$has_state" == 0 ]]; then
    STATE_KIND="fresh"
  elif [[ "$has_bin" == 1 && "$has_config" == 1 ]]; then
    STATE_KIND="existing"
    if systemd_live && systemctl list-unit-files axion.service >/dev/null 2>&1; then
      if systemctl is-failed --quiet axion.service 2>/dev/null; then
        STATE_KIND="partial"
      fi
    fi
  else
    STATE_KIND="partial"
  fi
}

describe_installation_state() {
  case "$STATE_KIND" in
    fresh) echo "fresh installation (no existing Axion files)" ;;
    existing)
      local v="unknown"
      if [[ -x "$BIN_FILE" ]]; then
        v="$("$BIN_FILE" --version 2>/dev/null | head -n 1 || echo unknown)"
      fi
      echo "existing installation ($v)" ;;
    partial) echo "partial/failed installation detected (some Axion files are missing or the service failed)" ;;
  esac
}

# ---------------------------------------------------------------------------
# Embedded fallback assets
# ---------------------------------------------------------------------------
emit_embedded_bootstrap() {
  cat <<'AXION_EMBEDDED_BOOTSTRAP_EOF'
# Axion first-boot configuration (installed by install.sh --profile api-only).
#
# This minimal file is installed so the service can start safely without
# capture privileges and the browser console can finish setup. Open
# http://127.0.0.1:8787/ (or SSH-forward that loopback port) and follow the
# wizard. The wizard writes the real capture, API, WireGuard and Pi-hole
# settings and turns setup_wizard off.
#
# Existing configurations are never replaced without --force-config.

[general]
mode = "monitor"
dry_run = false
log_level = "info"
setup_wizard = true

[capture]
# No packet capture until the browser wizard configures an interface/backend.
backend = "none"

[api]
enabled = true
bind = "127.0.0.1:8787"
AXION_EMBEDDED_BOOTSTRAP_EOF
}

emit_embedded_unit() {
  cat <<'AXION_EMBEDDED_UNIT_EOF'
[Unit]
Description=Axion DPI and traffic monitoring engine
Documentation=https://github.com/braydos-h/Axion
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Managed by Axion install.sh. Capabilities: CAP_NET_RAW only (passive monitor).
# Blocking is off: this unit does not install firewall rules or drop packets.
# For inline enforcement, install NFQUEUE rules explicitly and let install.sh
# regenerate this unit with the additional capability needed by mode=enforce
# or WireGuard. Do not add a mode override here: Axion reads general.mode from
# /etc/axion/axion.toml so a restart preserves the configured mode.
ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start
Restart=on-failure
RestartSec=2s
User=axion
Group=axion
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
# WireGuard NAT (when configured) toggles net.ipv4.ip_forward at runtime;
# install.sh sets this to false only for configurations with WireGuard enabled.
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
LimitNOFILE=65535
# Persistent state (audit log, policy backups, alert inbox and PCAP jobs) lives
# in an owner-only directory created and owned by systemd.
StateDirectory=axion
StateDirectoryMode=0700
Environment=AXION_STATE_DIR=/var/lib/axion
# Optional Pi-hole integration credential override. Prefer an EnvironmentFile=
# with mode 0600 for secrets rather than putting a password on the command line:
# Environment=AXION_PIHOLE_PASSWORD=use-an-application-password
# Console policy/config editing and first-boot setup write /etc/axion. Remove
# this line for read-only deployments where configuration is managed by your
# config-management tooling (the browser setup wizard then cannot save).
ReadWritePaths=/etc/axion

[Install]
WantedBy=multi-user.target
AXION_EMBEDDED_UNIT_EOF
}

emit_embedded_updater_path() {
  cat <<'AXION_UPDATER_PATH_EOF'
[Unit]
Description=Watch for Axion WebUI update requests
Documentation=https://github.com/braydos-h/Axion
After=local-fs.target

[Path]
PathExists=@AXION_REQUEST_FILE@
Unit=axion-updater.service

[Install]
WantedBy=multi-user.target
AXION_UPDATER_PATH_EOF
}

emit_embedded_updater_service() {
  cat <<'AXION_UPDATER_SERVICE_EOF'
[Unit]
Description=Axion verified update helper (WebUI request)
Documentation=https://github.com/braydos-h/Axion
After=network-online.target axion.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=@AXION_BIN@ updater-helper --request-dir @AXION_REQUEST_DIR@ --state-dir @AXION_STATE_DIR@ --installer @AXION_INSTALLER@
User=root
Group=root
UMask=0077
TimeoutStartSec=1200
KillMode=control-group
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
AXION_UPDATER_SERVICE_EOF
}

emit_embedded_man() {
  cat <<'AXION_EMBEDDED_MAN_EOF'
.TH AXION 1 "2026-12-30" "Axion 2.4.3" "User Commands"
.SH NAME
axion \- Rust-native deep packet inspection and network enforcement
.SH SYNOPSIS
.B axion
[\fB--config\fR \fIFILE\fR] [\fB-v\fR ...] \fICOMMAND\fR [\fIOPTIONS\fR]
.SH DESCRIPTION
.B axion
parses packets, tracks bidirectional flows, reassembles TCP streams, classifies
observable protocol metadata, records structured findings, evaluates policy
rules and, on Linux, can enforce verdicts inline through NFQUEUE. It can also
terminate an optional WireGuard ingress (kernel WireGuard) and inspect the
decrypted client traffic. An embedded operator console and HTTP API are served
on loopback by default. Encrypted payloads are not decrypted; only observable
metadata and decoded plaintext handshakes are classified.
.PP
The installer recommends \fBQuick Monitor\fR on a fresh host. It selects a
capture interface, generates a real passive monitor configuration with a
management token on \fB127.0.0.1:8787\fR, keeps blocking off, starts the
service and runs a bounded readiness check. The token is stored only in
\fB/etc/axion/axion.toml\fR (mode 0640, root:axion) and a root-only operator
copy at \fB/etc/axion/axion.token\fR (mode 0600). It is never printed or placed
in URLs. A browser setup path remains available through
\fBinstall.sh --profile api-only\fR, which installs the minimal bootstrap
configuration (\fBgeneral.setup_wizard = true\fR, \fBcapture.backend = "none"\fR).
.PP
The packaged systemd unit starts Axion with
\fBExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start\fR and
does not pass a mode override. The configured \fBgeneral.mode\fR is honored on
restart. Passive monitor units grant only \fBCAP_NET_RAW\fR;
\fBCAP_NET_ADMIN\fR is added only for configurations that need inline NFQUEUE
enforcement or WireGuard. Inline blocking is never armed automatically and the
installer never installs nftables/NFQUEUE rules.
.SH GLOBAL OPTIONS
.TP
.B --config \fIFILE\fR
Configuration file (defaults to \fB$AXION_CONFIG\fR, ./axion.toml or
/etc/axion/axion.toml).
.TP
.BR -v ", " -vv
Increase log verbosity (debug, trace).
.TP
.BR --version
Print the binary version and exit.
.SH COMMANDS
.TP
.B start
Start capture (passive or inline NFQUEUE), analysis and the management API.
Options: \fB--interface\fR, \fB--mode monitor|enforce\fR, \fB--dry-run\fR,
\fB--inline\fR, \fB--no-api\fR, \fB--state-dir DIR\fR. The configured
\fBgeneral.mode\fR is used when \fB--mode\fR is omitted.
.TP
.B status
Query a running Axion API. Options: \fB--api ADDR\fR, \fB--token TOKEN\fR,
\fB--json\fR.
.TP
.B readiness
Query strict machine-readable readiness from a running Axion API
(\fBGET /api/v1/readiness\fR). Options: \fB--api ADDR\fR, \fB--token TOKEN\fR,
\fB--json\fR, \fB--allow-waiting\fR. Exits non-zero until capture is observing
traffic, setup is complete, and no error/drop prevents readiness. A healthy
HTTP endpoint alone is not treated as ready.
.TP
.B rules list | reload | validate
List or hot-reload policy through the API, or validate/compile the config
without a daemon.
.TP
.B inspect --pcap \fIFILE\fR
Analyze a pcap/pcapng offline in monitor-only mode. Options: \fB--json\fR,
\fB--limit N\fR, \fB--jsonl\fR, \fB--serve\fR (loopback read-only console
workbench), \fB--bind ADDR\fR.
.TP
.B demo
Start an isolated, unprivileged Live Demo server on loopback (default). Options:
\fB--bind ADDR\fR, \fB--token TOKEN\fR, \fB--max-sessions N\fR.
.TP
.B config example | check
Print the documented example TOML or validate a config file.
.TP
.B doctor
Run environment/capability/interface/queue preflight checks. Option:
\fB--json\fR.
.SH ENVIRONMENT
.TP
.B AXION_CONFIG
Configuration path when \fB--config\fR is omitted.
.TP
.B AXION_API_TOKEN
Management token override; without a token the console/API are read-only.
Prefer this environment variable or the root-only config over \fB--token\fR so
the token is not exposed in local process arguments.
.TP
.B AXION_API_BIND
Override \fBapi.bind\fR.
.TP
.B AXION_INTERFACE
Default capture interface.
.TP
.B AXION_PIHOLE_PASSWORD
Optional Pi-hole password/application password override for
\fBintegrations.pihole\fR. Integration is disabled unless enabled in config.
.TP
.B AXION_STATE_DIR
Persistent state directory (audit, backups, alert state, PCAP jobs and the
owner-only WireGuard key/peer state).
.TP
.B RUST_LOG
Tracing filter override.
.SH FILES
.TP
.I /etc/axion/axion.toml
Default configuration path (mode 0640, root:axion when installed by install.sh).
.TP
.I /etc/axion/axion.token
Root-only operator copy of the generated management token (mode 0600), written
by install.sh for Quick Monitor and other token-bearing configurations. Read it
with \fBsudo cat /etc/axion/axion.token\fR.
.TP
.I /etc/systemd/system/axion.service
systemd unit generated by install.sh. Capabilities reflect the configured mode
and features: passive monitor grants only \fBCAP_NET_RAW\fR; inline enforcement
or WireGuard add \fBCAP_NET_ADMIN\fR.
.TP
.I /var/lib/axion
Runtime service state directory (audit.jsonl, config backups/,
alerts-state.json, wireguard.json).
.TP
.I /var/lib/axion-install-backups
Root-only (0700 root:root) installer snapshots, latest-known-good pointer and
pre-rollback backups. Kept outside the service-writable runtime state dir.
.SH MANAGEMENT API
The embedded console and API listen on \fBhttp://127.0.0.1:8787/\fR by default.
Important read-only endpoints:
.TP
.B GET /api/health
Public liveness/version response; proves the HTTP listener is up, not that
packets are observed.
.TP
.B GET /api/v1/readiness
Authenticated when a management token is configured. Reports version,
configured/effective mode, restart-pending, state (\fBsetup_pending\fR,
\fBwaiting_for_traffic\fR, \fBmonitoring\fR, \fBinline_dry_run\fR, \fBenforcing\fR,
\fBapi_only\fR, \fBdegraded\fR, \fBstopped\fR, \fBerror\fR), interface, backend,
last packet age, observed scope, console URL, SSH forwarding command, checks,
warnings and next action.
.TP
.B POST /api/v1/readiness/test
Run a bounded, harmless visibility probe (RFC 5737 documentation address or
loopback discard port) and report whether packets reached the engine. It does
not prove traffic outside the selected path is visible.
.SH SECURITY
The management API is loopback-only by default and plaintext; use SSH
tunneling or a TLS reverse proxy with \fBapi.allowed_hosts\fR and
\fBapi.cookie_secure\fR for remote access. For example:
.B ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 host
then open http://127.0.0.1:8787/. If local port 8787 is busy, pick another
local port such as 18787. NFQUEUE requires \fBCAP_NET_ADMIN\fR; passive capture
requires \fBCAP_NET_RAW\fR. WireGuard ingress requires \fBCAP_NET_ADMIN\fR
(plus \fBCAP_NET_RAW\fR to capture tunnel traffic) and stores private keys in
the owner-only state file \fBwireguard.json\fR; generated client configs contain
private keys and are only served with authenticated management access. See
the repository docs/SECURITY.md, docs/DEPLOYMENT.md, docs/INTEGRATIONS.md and
docs/WIREGUARD.md for the threat model, enforcement safety and integrations.
.SH EXIT STATUS
0 on success, non-zero on configuration, validation, capture, API or readiness
failure; \fBaxion readiness\fR exits 2 when the instance is not ready.
.SH EXAMPLES
.TP
Inspect a capture in a read-only local console:
.B axion inspect --pcap sample.pcap --serve
.TP
Run the isolated demo:
.B axion demo
.TP
Start with the mode configured in /etc/axion/axion.toml:
.B sudo axion --config /etc/axion/axion.toml start
.TP
Read the generated management token and open the console locally:
.B sudo cat /etc/axion/axion.token
.TP
Query readiness with the token from the root-only file:
.B sudo axion --config /etc/axion/axion.toml readiness
.SH SEE ALSO
.BR nft (8),
.BR systemd.unit (5)
.PP
Documentation: https://github.com/braydos-h/Axion
AXION_EMBEDDED_MAN_EOF
}

prepare_template_files() {
  local asset_root="$SCRIPT_DIR"
  if [[ -n "$VERIFIED_RELEASE_ROOT" && -d "$VERIFIED_RELEASE_ROOT/packaging" ]]; then
    asset_root="$VERIFIED_RELEASE_ROOT"
  fi
  if [[ -f "$asset_root/packaging/axion.service" ]]; then
    UNIT_TEMPLATE_FILE="$asset_root/packaging/axion.service"
  else
    UNIT_TEMPLATE_FILE="$TMP_DIR/embedded-axion.service"
    emit_embedded_unit > "$UNIT_TEMPLATE_FILE"
  fi
  if [[ -f "$asset_root/packaging/axion.1" ]]; then
    MAN_SOURCE_FILE="$asset_root/packaging/axion.1"
  else
    MAN_SOURCE_FILE="$TMP_DIR/embedded-axion.1"
    emit_embedded_man > "$MAN_SOURCE_FILE"
  fi
}

write_bootstrap_config() {
  local out="$1"
  if [[ -z "$BUNDLE_VERSION" && -f "$SCRIPT_DIR/config/axion.bootstrap.toml" ]]; then
    cp -- "$SCRIPT_DIR/config/axion.bootstrap.toml" "$out"
  else
    emit_embedded_bootstrap > "$out"
  fi
}

write_quick_config() {
  local out="$1" iface="$2" bind="$3" token="$4" port
  port="$(bind_port_part "$bind")"
  cat > "$out" <<AXION_QUICK_CONFIG_EOF
# Axion Quick Monitor configuration generated by install.sh.
# Blocking is OFF: passive capture only. No firewall or NFQUEUE rules are
# installed by the installer and the initial API is private on loopback.
[general]
mode = "monitor"
dry_run = false
log_level = "info"
setup_wizard = false

[capture]
backend = "auto"
interface = "$iface"
promiscuous = true
include_outgoing = true

[api]
enabled = true
bind = "$bind"
token = "$token"

[firewall]
fail_open = true
bypass_tcp_ports = [22, $port]
AXION_QUICK_CONFIG_EOF
}

# ---------------------------------------------------------------------------
# Artifact resolution and verification
# ---------------------------------------------------------------------------
write_embedded_pubkey() {
  local out="$1"
  cat > "$out" <<AXION_EMBEDDED_KEY_EOF
-----BEGIN PUBLIC KEY-----
${EMBEDDED_RELEASE_PUBKEY_B64}
-----END PUBLIC KEY-----
AXION_EMBEDDED_KEY_EOF
}

verify_manifest_signature() {
  local manifest="$1" sig="$2" key="$3"
  [[ -f "$manifest" ]] || die "manifest not found: $manifest"
  [[ -f "$sig" ]] || die "manifest signature not found: $sig"
  [[ -f "$key" ]] || die "release public key not found: $key"
  require_cmd openssl "Install openssl (3.x or newer) to verify the signed release manifest."
  if ! openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$manifest" -sigfile "$sig" >/dev/null 2>&1; then
    die "manifest signature verification FAILED: $sig does not match the trusted release key. Refusing to extract or install (no changes were made)."
  fi
  if [[ "$INTERACTIVE" == 0 ]]; then log "manifest signature verified ($(basename -- "$manifest"))"; fi
}

json_string_field() {
  local file="$1" key="$2" out=""
  out="$(LC_ALL=C grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" 2>/dev/null \
    | head -n 1 \
    | sed 's/^[^:]*:[[:space:]]*"//; s/"$//' || true)"
  printf '%s' "$out"
}

json_number_field() {
  local file="$1" key="$2" out=""
  out="$(LC_ALL=C grep -o "\"${key}\"[[:space:]]*:[[:space:]]*[0-9][0-9]*" "$file" 2>/dev/null \
    | head -n 1 \
    | sed 's/^[^:]*:[[:space:]]*//' || true)"
  printf '%s' "$out"
}

json_bool_field() {
  local file="$1" key="$2" out=""
  out="$(LC_ALL=C grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\(true\|false\)" "$file" 2>/dev/null \
    | head -n 1 \
    | sed 's/.*:[[:space:]]*//' || true)"
  printf '%s' "$out"
}

extract_manifest_entry() {
  local manifest="$1" arch="$2" out="$3" top_arch
  top_arch="$(json_string_field "$manifest" arch)"
  if [[ "$top_arch" == "$arch" ]]; then
    grep -v '^[[:space:]]*"artifacts"[[:space:]]*:' "$manifest" > "$out" || true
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

verify_checksums_file() {
  local sums="$1" archive="$2" base expected actual
  [[ -f "$sums" ]] || die "SHA256SUMS not found: $sums"
  base="$(basename -- "$archive")"
  expected="$(awk -v f="$base" '{name = $2; sub(/^\*/, "", name); sub(/^\.\//, "", name); if (name == f) {print tolower($1); exit}}' "$sums")"
  [[ -n "$expected" ]] || die "$base is not listed in SHA256SUMS; refusing to trust the archive"
  actual="$(sha256_file "$archive")"
  [[ "$actual" == "$expected" ]] || die "SHA-256 mismatch against SHA256SUMS for $base: expected $expected, got $actual"
}

verify_release_manifest_and_archive() {
  local manifest="$1" sig="$2" key="$3" archive="$4" checksums="$5" require_checksums="$6"
  progress_event verifying "Checking signed manifest and archive checksums"
  local entry_file="$TMP_DIR/manifest-entry.json"
  rm -f -- "$entry_file"

  verify_manifest_signature "$manifest" "$sig" "$key"

  local m_version m_git m_created
  m_version="$(normalize_version "$(json_string_field "$manifest" version)")"
  m_git="$(json_string_field "$manifest" git_commit)"
  m_created="$(json_string_field "$manifest" created_utc)"
  [[ -n "$m_version" ]] || die "manifest is missing version"
  [[ -n "$m_git" ]] || die "manifest is missing git_commit"
  [[ -n "$m_created" ]] || die "manifest is missing created_utc"
  [[ "$m_version" == "$TARGET_VERSION" ]] || die "manifest version mismatch: manifest says $m_version, expected $TARGET_VERSION (use --version $m_version to install that release)"
  [[ "$m_created" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] \
    || die "manifest created_utc has an unexpected format: $m_created"
  [[ "$m_git" =~ ^[0-9a-fA-F]{7,64}$ ]] || die "manifest git_commit has an unexpected format: $m_git"

  extract_manifest_entry "$manifest" "$ARCH" "$entry_file" \
    || die "manifest architecture mismatch: no artifact for architecture $ARCH (host) in $manifest"
  local e_arch e_file e_size e_sha
  e_arch="$(json_string_field "$entry_file" arch)"
  e_file="$(json_string_field "$entry_file" file)"
  e_size="$(json_number_field "$entry_file" size)"
  e_sha="$(json_string_field "$entry_file" sha256)"
  [[ -n "$e_arch" && -n "$e_file" && -n "$e_size" && -n "$e_sha" ]] \
    || die "manifest is missing arch/file/size/sha256 for $ARCH"
  [[ "$e_arch" == "$ARCH" ]] || die "manifest architecture mismatch: manifest says $e_arch, host is $ARCH"
  e_sha="${e_sha,,}"
  [[ "$e_sha" =~ ^[0-9a-f]{64}$ ]] || die "manifest sha256 is not a valid SHA-256 digest"
  [[ "$e_file" == "$(basename -- "$archive")" ]] \
    || die "manifest filename mismatch: manifest says $e_file, archive is $(basename -- "$archive")"

  local actual_size actual_sha
  actual_size="$(file_size_bytes "$archive")"
  [[ "$actual_size" == "$e_size" ]] \
    || die "archive size mismatch: manifest says $e_size bytes, $archive is $actual_size bytes"
  actual_sha="$(sha256_file "$archive")"
  [[ "$actual_sha" == "$e_sha" ]] \
    || die "archive SHA-256 mismatch: manifest says $e_sha, $archive is $actual_sha. Refusing to extract (download corrupted or manifest tampered)."

  if [[ -n "$checksums" && -f "$checksums" ]]; then
    verify_checksums_file "$checksums" "$archive"
  elif [[ "$require_checksums" == 1 ]]; then
    die "SHA256SUMS is required for release archive verification"
  fi
  if [[ "$INTERACTIVE" == 1 ]]; then
    log "Verified the signed Axion $m_version archive for $ARCH."
  else
    log "manifest checks passed: version $m_version, arch $ARCH, file $e_file, sha256 $actual_sha"
  fi
}

validate_archive_members() {
  local archive="$1" list="$TMP_DIR/archive-members.list" tv="$TMP_DIR/archive-members.tv"
  require_cmd tar "Install tar to extract release archives."
  tar -tzf "$archive" > "$list" 2>/dev/null || die "archive is not a readable tar.gz: $archive"
  [[ -s "$list" ]] || die "archive is empty or has no members: $archive"

  local member
  while IFS= read -r member; do
    [[ -n "$member" ]] || die "archive contains an empty member name"
    case "$member" in
      /*|..|../*|*/..|*/../*) die "unsafe archive member path (absolute or parent traversal): $member" ;;
      *\\*) die "unsafe archive member path (backslash): $member" ;;
      *$'\r'*|*$'\n'*) die "unsafe archive member path (control characters): $member" ;;
    esac
  done < "$list"

  tar -tvzf "$archive" > "$tv" 2>/dev/null || die "archive listing failed: $archive"
  awk 'substr($0, 1, 1) != "-" && substr($0, 1, 1) != "d" { bad = 1 } END { exit bad }' "$tv" \
    || die "archive contains symlinks, hardlinks, devices or other non-regular entries; refusing to extract"

  grep -qE '(^|/)axion$' "$list" || die "archive does not contain a top-level axion binary"
}

extract_release_archive() {
  local archive="$1" dest="$TMP_DIR/extract"
  rm -rf -- "$dest"
  mkdir -p -- "$dest"
  chmod 700 -- "$dest"
  validate_archive_members "$archive"
  tar --no-same-owner -p -xzf "$archive" -C "$dest" 2>/dev/null \
    || die "failed to extract archive safely: $archive"
  [[ -f "$dest/axion" && ! -L "$dest/axion" ]] || die "extracted archive is missing the regular axion binary"
  [[ -x "$dest/axion" ]] || die "axion binary in archive does not have an executable mode"
  # Trusted packaging templates from the signed archive keep systemd units and
  # the man page in sync with the release being installed, including when this
  # run was started by the protected updater helper copy.
  VERIFIED_RELEASE_ROOT="$dest"
  # The signed release archive carries the matching installer. Keep it as the
  # protected copy used by the WebUI updater helper after this run commits.
  if [[ -f "$dest/install.sh" && ! -L "$dest/install.sh" ]]; then
    if cp -- "$dest/install.sh" "$TMP_DIR/verified-release-install.sh"; then
      chmod 700 -- "$TMP_DIR/verified-release-install.sh" 2>/dev/null || true
    fi
    if [[ -f "$TMP_DIR/verified-release-install.sh" ]]; then
      VERIFIED_RELEASE_INSTALLER="$TMP_DIR/verified-release-install.sh"
    fi
  fi
  printf '%s' "$dest/axion"
}

binary_mode_from_source() {
  # Installed binaries are always 0755 root:root: never inherit setuid/setgid/
  # sticky or group/world write bits from a downloaded or mounted source file.
  : "$1"
  printf '755'
}

binary_expected_machine() {
  case "$ARCH" in
    x86_64) echo 62 ;;
    aarch64) echo 183 ;;
    *) die "unsupported architecture: $ARCH" ;;
  esac
}

verify_elf_binary() {
  local bin="$1" magic class endian b0 b1 machine expected_machine
  [[ -s "$bin" ]] || die "binary file is empty: $bin"
  magic="$(od -An -tx1 -N4 "$bin" | tr -d '[:space:]')"
  if [[ "$magic" != "7f454c46" ]]; then
    die "not an ELF binary: $bin"
  fi
  class="$(od -An -tu1 -j4 -N1 "$bin" | tr -d '[:space:]')"
  [[ "$class" == "2" ]] || die "not a 64-bit ELF binary: $bin"
  endian="$(od -An -tu1 -j5 -N1 "$bin" | tr -d '[:space:]')"
  [[ "$endian" == "1" ]] || die "unsupported ELF byte order (expected little-endian): $bin"
  b0="$(od -An -tu1 -j18 -N1 "$bin" | tr -d '[:space:]')"
  b1="$(od -An -tu1 -j19 -N1 "$bin" | tr -d '[:space:]')"
  machine=$(( b0 + b1 * 256 ))
  expected_machine="$(binary_expected_machine)"
  if [[ "$machine" != "$expected_machine" ]]; then
    local actual_name="unknown"
    [[ "$machine" == 62 ]] && actual_name="x86_64"
    [[ "$machine" == 183 ]] && actual_name="aarch64"
    die "binary architecture mismatch: ELF machine $machine ($actual_name), expected $expected_machine ($ARCH)"
  fi
}

verify_binary() {
  local bin="$1" expected="${2:-}" label="${3:-binary}"
  [[ -f "$bin" ]] || die "$label not found: $bin"
  [[ -x "$bin" ]] || die "$label is not executable: $bin"

  local sha
  sha="$(sha256_file "$bin")"
  log "$label SHA-256: $sha"

  if [[ -n "$DESTDIR" && "${AXION_INSTALLER_TEST_BINARY:-0}" == "1" ]]; then
    log "[test] staged mode: skipping ELF/architecture header check for test binary"
  else
    verify_elf_binary "$bin"
  fi

  local out rc first ver
  set +e
  out="$("$bin" --version 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    die "$bin could not run on this host (wrong architecture, missing glibc/libc, or corrupted file): $out"
  fi
  first="$(printf '%s\n' "$out" | head -n 1 | tr -d '\r')"
  if [[ ! "$first" =~ ^axion[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?)$ ]]; then
    die "$bin --version did not report an Axion version (got: $first)"
  fi
  ver="${BASH_REMATCH[1]}"
  if [[ -n "$expected" && "$ver" != "$expected" ]]; then
    die "binary version mismatch: $bin reports $ver, expected $expected"
  fi
  RESOLVED_BINARY_SHA256="$sha"
  VERIFIED_BINARY_VERSION="$ver"
}

validate_config_with_binary() {
  local bin="$1" cfg="$2" out rc
  [[ -f "$cfg" ]] || die "config file not found: $cfg"
  if [[ -z "$bin" || ! -x "$bin" ]]; then
    warn "no candidate binary available to validate config $cfg yet"
    return 0
  fi
  set +e
  out="$("$bin" --config "$cfg" config check 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    die "configuration validation failed with $bin: $out"
  fi
  if [[ "$cfg" != "$TMP_DIR/"* ]]; then log "config validated: $cfg"; fi
}

run_build() {
  if ! [[ -f "$SCRIPT_DIR/Cargo.toml" && -f "$SCRIPT_DIR/src/main.rs" ]]; then
    die "--build requires a source checkout (Cargo.toml and src/main.rs not found in $SCRIPT_DIR)"
  fi
  [[ -n "$(find_cargo_cmd)" ]] || die "Building requires Cargo (Rust 1.95+) and a C linker. You can also run a portable installer made on a build machine."
  log "building release binary from source (cargo build --release --locked)..."
  # Force the output location so a custom Cargo target-dir can't make us
  # pick up a stale binary. Respect an explicit CARGO_TARGET_DIR (e.g. WSL).
  local target_dir="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"
  if [[ "$target_dir" != /* ]]; then target_dir="$SCRIPT_DIR/$target_dir"; fi
  BUILT_BINARY="$target_dir/release/axion"
  local build_args=(build --release --locked --target-dir "$target_dir")
  if [[ "$OFFLINE" == 1 ]]; then build_args+=(--offline); fi
  if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] \
      && command -v sudo >/dev/null 2>&1 && id -u "$SUDO_USER" >/dev/null 2>&1; then
    log "building as $SUDO_USER to keep target/ owned by your user"
    (cd -- "$SCRIPT_DIR" && sudo -u "$SUDO_USER" -H bash -c \
      'export PATH="$HOME/.cargo/bin:$PATH"; exec cargo "$@"' bash "${build_args[@]}") \
      || die "cargo build failed (Rust 1.95+ and a C linker are required)"
  else
    (cd -- "$SCRIPT_DIR" && cargo "${build_args[@]}") \
      || die "cargo build failed (Rust 1.95+ and a C linker are required)"
  fi
}

is_source_checkout() {
  [[ -f "$SCRIPT_DIR/Cargo.toml" && -f "$SCRIPT_DIR/src/main.rs" ]]
}

cargo_package_version() {
  awk '/^\[package\]/{p=1; next} /^\[/{p=0} p && /^version[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*"/, "", v); sub(/".*$/, "", v); print v; exit}' "$SCRIPT_DIR/Cargo.toml" 2>/dev/null || true
}

find_cargo_cmd() {
  if [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] \
      && command -v sudo >/dev/null 2>&1 && id -u "$SUDO_USER" >/dev/null 2>&1; then
    sudo -u "$SUDO_USER" -H bash -c 'export PATH="$HOME/.cargo/bin:$PATH"; command -v cargo' 2>/dev/null || true
  else
    command -v cargo 2>/dev/null || true
  fi
}

sibling_prebuilt_binary() {
  if [[ -f "$SCRIPT_DIR/axion" && -x "$SCRIPT_DIR/axion" ]]; then
    printf '%s' "$SCRIPT_DIR/axion"
  fi
}

download_release_assets() {
  [[ "$OFFLINE" == 0 ]] || die "internal error: download attempted in --offline mode"
  require_cmd curl "Install curl or use --offline --binary FILE / --archive FILE."
  progress_event downloading "Fetching signed release assets"
  local version="$1" dl="$TMP_DIR/release"
  mkdir -p -- "$dl"
  local archive_name="axion-v${version}-linux-${ARCH}.tar.gz"
  local base="${RELEASES_BASE}/v${version}"
  local url rc
  for asset in "$archive_name" "manifest.json" "manifest.json.sig" "SHA256SUMS"; do
    url="${base}/${asset}"
    log "downloading ${url}" >&2
    set +e
    curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 600 -o "${dl}/${asset}" "$url"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
      die "Could not download $url. Check that v$version is published and reachable. For an unpublished version run ./install.sh --bundle axion-install.sh in a source checkout on Linux or WSL, then copy axion-install.sh to this host."
    fi
  done
  printf '%s' "$dl/$archive_name"
}

resolve_binary_only() {
  local bin="$1" expected="$2" label="$3" source_desc="$4"
  verify_binary "$bin" "$expected" "$label"
  RESOLVED_BINARY="$bin"
  RESOLVED_VERSION="$VERIFIED_BINARY_VERSION"
  RESOLVED_SOURCE="$source_desc"
}

resolve_local_archive() {
  local archive="$1" manifest="" sig="" key="" checksums="" require_sums=0 dl=""
  [[ -f "$archive" ]] || die "archive not found: $archive"
  require_cmd tar

  if [[ -n "$MANIFEST_FILE" ]]; then
    manifest="$MANIFEST_FILE"
    sig="${manifest}.sig"
    [[ -f "$sig" ]] || die "manifest signature not found: $sig"
  elif [[ -f "$(dirname -- "$archive")/manifest.json" ]]; then
    manifest="$(dirname -- "$archive")/manifest.json"
    sig="${manifest}.sig"
  elif [[ "$OFFLINE" == 1 ]]; then
    die "offline archive verification requires a signed manifest: pass --manifest FILE (with .sig) or place manifest.json and manifest.json.sig beside the archive (or use --offline --binary FILE)"
  elif [[ "$DRY_RUN" == 1 ]]; then
    RESOLVED_DRY_PLAN="download"
    RESOLVED_SOURCE="local archive $archive (signature and checksums still needed)"
    RESOLVED_VERSION="$TARGET_VERSION"
    log "dry-run: would download the signed manifest and checksums for v$TARGET_VERSION to verify $archive"
    return 0
  else
    # Local archive while online without a sibling manifest: fetch the release
    # manifest/signature/checksums for the pinned version and verify against it.
    require_cmd curl
    dl="$TMP_DIR/release-manifest"
    mkdir -p -- "$dl"
    local base="${RELEASES_BASE}/v${TARGET_VERSION}" asset rc
    for asset in manifest.json manifest.json.sig SHA256SUMS; do
      set +e
      curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 -o "${dl}/${asset}" "${base}/${asset}"
      rc=$?
      set -e
      [[ "$rc" -eq 0 ]] || die "could not download ${base}/${asset} to verify local archive (use --offline with --manifest/--release-key or --offline --binary FILE)"
    done
    manifest="$dl/manifest.json"
    sig="$dl/manifest.json.sig"
    require_sums=1
  fi
  [[ -f "$sig" ]] || die "manifest signature not found: $sig"

  if [[ -f "$(dirname -- "$manifest")/SHA256SUMS" && -z "$checksums" ]]; then
    checksums="$(dirname -- "$manifest")/SHA256SUMS"
  fi
  if [[ -n "$dl" && -f "$dl/SHA256SUMS" ]]; then
    checksums="$dl/SHA256SUMS"
    require_sums=1
  fi

  if [[ -n "$RELEASE_KEY_FILE" ]]; then
    key="$RELEASE_KEY_FILE"
  else
    key="$TMP_DIR/release-key.pub"
    write_embedded_pubkey "$key"
  fi

  verify_release_manifest_and_archive "$manifest" "$sig" "$key" "$archive" "$checksums" "$require_sums"
  RESOLVED_ARCHIVE="$archive"
  RESOLVED_ARTIFACT_SHA256="$(sha256_file "$archive")"
  RESOLVED_SIZE="$(file_size_bytes "$archive")"
  local extracted
  extracted="$(extract_release_archive "$archive")"
  verify_binary "$extracted" "$TARGET_VERSION" "extracted archive binary"
  RESOLVED_BINARY="$extracted"
  RESOLVED_VERSION="$VERIFIED_BINARY_VERSION"
  RESOLVED_SOURCE="release archive $(basename -- "$archive") (signed manifest verified; SHA-256 $RESOLVED_ARTIFACT_SHA256)"
}

resolve_download_release() {
  [[ "$OFFLINE" == 0 ]] || die "internal error: download requested in offline mode"
  local archive manifest sig sums key
  archive="$(download_release_assets "$TARGET_VERSION")"
  manifest="$TMP_DIR/release/manifest.json"
  sig="$TMP_DIR/release/manifest.json.sig"
  sums="$TMP_DIR/release/SHA256SUMS"
  if [[ -n "$MANIFEST_FILE" ]]; then
    manifest="$MANIFEST_FILE"
    sig="${manifest}.sig"
    [[ -f "$sig" ]] || die "manifest signature not found: $sig"
  fi
  if [[ -n "$RELEASE_KEY_FILE" ]]; then
    key="$RELEASE_KEY_FILE"
  else
    key="$TMP_DIR/release-key.pub"
    write_embedded_pubkey "$key"
  fi

  local expected_name="axion-v${TARGET_VERSION}-linux-${ARCH}.tar.gz"
  [[ "$(basename -- "$archive")" == "$expected_name" ]] || die "internal error: unexpected download filename"

  verify_release_manifest_and_archive "$manifest" "$sig" "$key" "$archive" "$sums" 1
  RESOLVED_ARCHIVE="$archive"
  RESOLVED_ARTIFACT_SHA256="$(sha256_file "$archive")"
  RESOLVED_SIZE="$(file_size_bytes "$archive")"
  local extracted
  extracted="$(extract_release_archive "$archive")"
  verify_binary "$extracted" "$TARGET_VERSION" "release archive binary"
  RESOLVED_BINARY="$extracted"
  RESOLVED_VERSION="$VERIFIED_BINARY_VERSION"
  RESOLVED_SOURCE="release v${TARGET_VERSION} archive ${expected_name} (signed manifest + SHA256SUMS verified)"
}

# Portable installers store base64 as comments after the script. Decode only
# the selected CPU's files, never source or unpack an unverified outer tar.
local_release_dir() {
  local dir arch
  for dir in "$SCRIPT_DIR/dist" "$SCRIPT_DIR"; do
    for arch in "$@"; do
      if [[ -f "$dir/axion-v$TARGET_VERSION-linux-$arch.tar.gz" ]]; then
        printf '%s' "$dir"
        return 0
      fi
    done
  done
}

create_bundle() {
  [[ -z "$BUNDLE_VERSION" ]] || die "Run --bundle from the original checkout."
  [[ ! -e "$BUNDLE_OUT" && ! -L "$BUNDLE_OUT" ]] || die "File already exists: $BUNDLE_OUT. Choose a new name."
  require_cmd base64
  local dir="" key="$RELEASE_KEY_FILE" asset output sha="" version="$TARGET_VERSION"
  local files=() arches=()
  if [[ "$BUILD_MODE" != always ]]; then
    dir="$(local_release_dir x86_64 aarch64)"
  fi
  if [[ -n "$dir" ]]; then
    if [[ -z "$key" ]]; then
      key="$TMP_DIR/release-key.pub"
      write_embedded_pubkey "$key"
    fi
    files=(manifest.json manifest.json.sig)
    [[ ! -f "$dir/SHA256SUMS" ]] || files+=(SHA256SUMS)
    for ARCH in x86_64 aarch64; do
      asset="axion-v$version-linux-$ARCH.tar.gz"
      [[ -f "$dir/$asset" ]] || continue
      verify_release_manifest_and_archive "$dir/manifest.json" "$dir/manifest.json.sig" \
        "$key" "$dir/$asset" "$dir/SHA256SUMS" 0
      validate_archive_members "$dir/$asset"
      files+=("$asset")
      arches+=("$ARCH")
    done
  else
    if [[ "$BUILD_MODE" == never || -n "$key" ]] || ! is_source_checkout; then
      die "No v$version release archive found beside install.sh or in dist/. Provide signed release files or run --bundle in a source checkout with Cargo."
    fi
    [[ "$(uname -s)" == Linux ]] || die "Build portable binaries on Linux or in WSL."
    ARCH="$(detect_arch)"
    arches=("$ARCH")
    version="$(cargo_package_version)"
    valid_version "$version" || die "Cannot read the Axion version from Cargo.toml."
    [[ "$VERSION_PINNED" == 0 || "$version" == "$TARGET_VERSION" ]] || die "Checkout v$version does not match requested v$TARGET_VERSION."
    log "Packaging a local build for Linux $ARCH only (no release signature)."
    if [[ "$DRY_RUN" != 1 ]]; then
      require_cmd gzip
      run_build
      verify_binary "$BUILT_BINARY" "$version" "local build"
      sha="$RESOLVED_BINARY_SHA256"
      dir="$TMP_DIR"
      files=("axion-$ARCH.gz")
      gzip -cn -- "$BUILT_BINARY" > "$dir/${files[0]}"
    fi
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    log "dry-run: would create $BUNDLE_OUT for Axion $version"
    return 0
  fi

  output="$(mktemp "$(dirname -- "$BUNDLE_OUT")/.axion-bundle.XXXXXX")" || die "Cannot write $BUNDLE_OUT"
  TMP_PATHS+=("$output")
  {
    sed -e "s/^BUNDLE_VERSION=\"\"$/BUNDLE_VERSION=\"$version\"/" \
        -e "s/^BUNDLE_BINARY_SHA=\"\"$/BUNDLE_BINARY_SHA=\"$sha\"/" "$SCRIPT_PATH"
    printf '\nexit 0\n'
    for asset in "${files[@]}"; do
      printf '# asset %s\n' "$asset"
      base64 < "$dir/$asset" | sed 's/^/# /'
      printf '# end\n'
    done
  } > "$output"
  chmod 755 -- "$output"
  ln -T -- "$output" "$BUNDLE_OUT" || die "Cannot create $BUNDLE_OUT. Choose a new filename on a writable filesystem."
  log "Portable installer ready: $BUNDLE_OUT ($(bytes_to_mib "$(file_size_bytes "$output")") MiB, Linux ${arches[*]})"
  if [[ -n "$RELEASE_KEY_FILE" ]]; then
    log "Use the same trusted public key on the server: sudo bash ./$(basename -- "$BUNDLE_OUT") --release-key PATH_TO_PUBLIC_KEY"
  else
    log "Copy only this file to the server and run: sudo bash ./$(basename -- "$BUNDLE_OUT")"
  fi
}

unpack_asset() {
  local name="$1"
  awk -v name="$name" '
    $0 == "# asset " name { found = 1; next }
    found && $0 == "# end" { done = 1; exit }
    found { print substr($0, 3) }
    END { if (!done) exit 1 }
  ' "$SCRIPT_PATH" | base64 -d > "$TMP_DIR/$name" || die "Missing or damaged bundle entry $name. Check the CPU architecture and copy the installer again."
}

resolve_bundle() {
  local name="axion-v$BUNDLE_VERSION-linux-$ARCH.tar.gz"
  require_cmd base64
  [[ -z "$MANIFEST_FILE" ]] || die "A portable installer uses its own manifest. Use --archive to specify another release."
  if [[ -n "$BUNDLE_BINARY_SHA" ]]; then
    [[ -z "$RELEASE_KEY_FILE" ]] || die "This bundle contains a local build without a release signature."
    require_cmd gzip
    unpack_asset "axion-$ARCH.gz"
    gzip -dc -- "$TMP_DIR/axion-$ARCH.gz" > "$TMP_DIR/axion" || die "Damaged local build in bundle."
    [[ "$(sha256_file "$TMP_DIR/axion")" == "$BUNDLE_BINARY_SHA" ]] || die "Bundled binary SHA-256 mismatch."
    chmod 700 "$TMP_DIR/axion"
    resolve_binary_only "$TMP_DIR/axion" "$BUNDLE_VERSION" "bundled build" "bundled local build (no release signature)"
  else
    unpack_asset manifest.json
    unpack_asset manifest.json.sig
    if grep -qxF '# asset SHA256SUMS' "$SCRIPT_PATH"; then unpack_asset SHA256SUMS; fi
    unpack_asset "$name"
    resolve_local_archive "$TMP_DIR/$name"
  fi
}

resolve_artifact() {
  RESOLVED_BINARY=""
  RESOLVED_ARCHIVE=""
  RESOLVED_SOURCE=""
  RESOLVED_VERSION=""
  RESOLVED_BINARY_SHA256=""
  RESOLVED_ARTIFACT_SHA256=""
  RESOLVED_SIZE=""
  RESOLVED_DRY_PLAN=""
  EXPECTED_VERSION=""
  VERIFIED_BINARY_VERSION=""

  if [[ -n "$BINARY_FILE" ]]; then
    [[ -f "$BINARY_FILE" ]] || die "--binary file not found: $BINARY_FILE"
    [[ -x "$BINARY_FILE" ]] || die "--binary file is not executable: $BINARY_FILE"
    local expected=""
    if [[ "$VERSION_PINNED" == 1 ]]; then expected="$TARGET_VERSION"; fi
    log "using explicit local binary $BINARY_FILE (release manifest signature does not apply to --binary; ELF/architecture, --version and SHA-256 are verified)"
    if [[ "$OFFLINE" != 1 ]]; then
      log "note: --binary is read locally; pass --offline as well to guarantee no network access"
    fi
    verify_binary "$BINARY_FILE" "$expected" "explicit binary"
    RESOLVED_BINARY="$BINARY_FILE"
    RESOLVED_VERSION="$VERIFIED_BINARY_VERSION"
    RESOLVED_SOURCE="explicit local binary $BINARY_FILE (SHA-256 $RESOLVED_BINARY_SHA256)"
    RESOLVED_SIZE="$(file_size_bytes "$BINARY_FILE")"
    return 0
  fi

  if [[ -n "$ARCHIVE_FILE" ]]; then
    resolve_local_archive "$ARCHIVE_FILE"
    return 0
  fi

  if [[ "$BUILD_MODE" != always ]]; then
    if [[ "$ACTION" == repair && -x "$BIN_FILE" && "$VERSION_PINNED" == 0 ]]; then
      resolve_binary_only "$BIN_FILE" "" "installed binary" "existing installed binary (repair)"
      return 0
    fi
    if [[ -n "$BUNDLE_VERSION" ]]; then
      [[ "$TARGET_VERSION" == "$BUNDLE_VERSION" ]] || die "This installer contains v$BUNDLE_VERSION. Use the standard install.sh for v$TARGET_VERSION."
      resolve_bundle
      return 0
    fi
    local release_dir
    release_dir="$(local_release_dir "$ARCH")"
    if [[ -n "$release_dir" ]]; then
      resolve_local_archive "$release_dir/axion-v$TARGET_VERSION-linux-$ARCH.tar.gz"
      return 0
    fi
  fi

  local build_wanted=0 cargo_cmd=""
  case "$BUILD_MODE" in
    always) build_wanted=1 ;;
    never) build_wanted=0 ;;
    auto)
      if is_source_checkout && [[ "$VERSION_PINNED" == 0 ]]; then
        cargo_cmd="$(find_cargo_cmd)"
        if [[ -n "$cargo_cmd" ]]; then build_wanted=1; fi
      fi
      ;;
  esac

  if [[ "$BUILD_MODE" == "always" && "$VERSION_PINNED" == 1 ]]; then
    local cver
    cver="$(cargo_package_version)"
    [[ -n "$cver" ]] || die "could not read package version from $SCRIPT_DIR/Cargo.toml"
    if [[ "$cver" != "$TARGET_VERSION" ]]; then
      die "--version $TARGET_VERSION conflicts with checkout Cargo.toml version $cver; use matching source or omit --build"
    fi
  fi

  if [[ "$build_wanted" == 1 ]]; then
    if ! is_source_checkout; then
      die "--build requires a source checkout (Cargo.toml and src/main.rs not found in $SCRIPT_DIR)"
    fi
    if [[ -z "$cargo_cmd" ]]; then cargo_cmd="$(find_cargo_cmd)"; fi
    if [[ -z "$cargo_cmd" ]]; then
      die "--build requires cargo (Rust 1.95+); install Rust or use --no-build / --binary / --archive"
    fi
    local cver expected
    cver="$(cargo_package_version)"
    expected="${cver:-}"
    if [[ "$VERSION_PINNED" == 1 ]]; then expected="$TARGET_VERSION"; fi
    if [[ "$DRY_RUN" == 1 ]]; then
      RESOLVED_DRY_PLAN="build"
      RESOLVED_SOURCE="source checkout (would build release binary with cargo)"
      RESOLVED_VERSION="${expected:-$TARGET_VERSION}"
      log "dry-run: would build with cargo build --release --locked"
      return 0
    fi
    run_build
    local built="$BUILT_BINARY"
    [[ -x "$built" ]] || die "cargo build finished but $built is missing"
    verify_binary "$built" "$expected" "built binary"
    RESOLVED_BINARY="$built"
    RESOLVED_VERSION="$VERIFIED_BINARY_VERSION"
    RESOLVED_SOURCE="built from source in $SCRIPT_DIR (SHA-256 $RESOLVED_BINARY_SHA256)"
    RESOLVED_SIZE="$(file_size_bytes "$built")"
    return 0
  fi

  # No build requested. Prefer existing local prebuilt artifacts.
  local local_bin="" expected_local=""
  if [[ "$VERSION_PINNED" == 1 ]]; then expected_local="$TARGET_VERSION"; fi

  if [[ -x "$SCRIPT_DIR/target/release/axion" ]] && { [[ "$BUILD_MODE" == never ]] || is_source_checkout; }; then
    local_bin="$SCRIPT_DIR/target/release/axion"
  else
    local_bin="$(sibling_prebuilt_binary)"
  fi

  if [[ -n "$local_bin" ]]; then
    resolve_binary_only "$local_bin" "$expected_local" "prebuilt binary" "local binary $local_bin (no release signature)"
    RESOLVED_SIZE="$(file_size_bytes "$local_bin")"
    return 0
  fi

  if [[ "$OFFLINE" == 1 ]]; then
    die "--offline: no local binary or archive available. Pass --binary FILE or --archive FILE (with signed manifest), or place a prebuilt axion binary beside install.sh."
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    RESOLVED_DRY_PLAN="download"
    RESOLVED_SOURCE="release v${TARGET_VERSION} archive axion-v${TARGET_VERSION}-linux-${ARCH}.tar.gz (would download and verify signed manifest)"
    RESOLVED_VERSION="$TARGET_VERSION"
    RESOLVED_SIZE=""
    log "dry-run: would download ${RELEASES_BASE}/v${TARGET_VERSION}/axion-v${TARGET_VERSION}-linux-${ARCH}.tar.gz"
    return 0
  fi

  resolve_download_release
}

# ---------------------------------------------------------------------------
# Plan/config generation and consent
# ---------------------------------------------------------------------------
parse_plan_from_config() {
  local file="$1"
  PLAN_MODE="$(toml_get "$file" general mode)"
  PLAN_MODE="${PLAN_MODE:-monitor}"
  PLAN_DRY_RUN="$(toml_get "$file" general dry_run)"
  PLAN_DRY_RUN="${PLAN_DRY_RUN:-false}"
  PLAN_SETUP_WIZARD="$(toml_get "$file" general setup_wizard)"
  PLAN_SETUP_WIZARD="${PLAN_SETUP_WIZARD:-false}"
  PLAN_INTERFACE="$(toml_get "$file" capture interface)"
  PLAN_BACKEND="$(toml_get "$file" capture backend)"
  PLAN_BACKEND="${PLAN_BACKEND:-auto}"
  PLAN_API_BIND="$(toml_get "$file" api bind)"
  PLAN_API_BIND="${PLAN_API_BIND:-127.0.0.1:8787}"
  PLAN_WG_ENABLED="$(toml_get "$file" wireguard enabled)"
  PLAN_WG_ENABLED="${PLAN_WG_ENABLED:-false}"
  if config_has_token "$file"; then
    PLAN_CONFIG_HAS_TOKEN=1
  else
    PLAN_CONFIG_HAS_TOKEN=0
  fi
}

build_config_plan() {
  local out="$TMP_DIR/axion.toml"
  rm -f -- "$out"
  CONFIG_WILL_INSTALL=0

  if [[ -e "$CONFIG_FILE" && "$FORCE_CONFIG" == 0 ]]; then
    CONFIG_ACTION="keep"
    TEMP_CONFIG_FILE="$CONFIG_FILE"
    PLAN_PROFILE="existing"
    parse_plan_from_config "$CONFIG_FILE"
    log "keeping existing config: $CONFIG_FILE (use --force-config to replace)"
    if [[ -n "$CONFIG_SRC" ]]; then
      warn "--config $CONFIG_SRC ignored because an existing config is kept; add --force-config to replace it"
    fi
    return 0
  fi

  CONFIG_WILL_INSTALL=1
  CONFIG_ACTION="install"
  local prof="${PROFILE:-monitor}"

  if [[ -n "$CONFIG_SRC" ]]; then
    [[ -f "$CONFIG_SRC" ]] || die "config file not found: $CONFIG_SRC"
    [[ -r "$CONFIG_SRC" ]] || die "config file is not readable: $CONFIG_SRC"
    cp -- "$CONFIG_SRC" "$out"
    PLAN_PROFILE="supplied"
  elif [[ "$prof" == "api-only" ]]; then
    write_bootstrap_config "$out"
    if [[ -n "$PLAN_API_BIND" && "$PLAN_API_BIND" != "127.0.0.1:8787" ]]; then
      local tmp_bind="$TMP_DIR/bootstrap-bind.toml"
      awk -v b="$PLAN_API_BIND" '
        BEGIN { in_api = 0 }
        /^[[:space:]]*\[/ { in_api = ($0 ~ /^[[:space:]]*\[api\][[:space:]]*$/) }
        in_api && /^[[:space:]]*bind[[:space:]]*=/ { print "bind = \"" b "\""; next }
        { print }
      ' "$out" > "$tmp_bind"
      mv -f -- "$tmp_bind" "$out"
    fi
    PLAN_PROFILE="api-only"
  else
    if [[ -z "$SELECTED_INTERFACE" ]]; then
      die "no usable capture interface selected; re-run with --profile api-only (browser setup) or --interface IFACE"
    fi
    if [[ -z "$PLAN_API_BIND" ]]; then
      choose_default_api_bind
    fi
    is_loopback_bind "$PLAN_API_BIND" \
      || die "initial API bind must be a loopback address (got $PLAN_API_BIND); the console must not be exposed publicly"
    local token
    token="$(generate_token)"
    write_quick_config "$out" "$SELECTED_INTERFACE" "$PLAN_API_BIND" "$token"
    unset token
    PLAN_PROFILE="monitor"
  fi

  chmod 600 -- "$out" 2>/dev/null || true
  TEMP_CONFIG_FILE="$out"
  parse_plan_from_config "$out"
  if [[ "$PLAN_PROFILE" == "supplied" ]]; then
    if [[ "$PLAN_BACKEND" == "none" && "$PLAN_SETUP_WIZARD" != "true" ]]; then
      warn "supplied config has capture.backend=none and setup_wizard=false (API-only; no traffic will be captured)"
    fi
  fi
}

handle_no_interface() {
  local effective_profile="${PROFILE:-monitor}"
  [[ -e "$CONFIG_FILE" && "$FORCE_CONFIG" == 0 ]] && return 0
  [[ -n "$CONFIG_SRC" ]] && return 0
  [[ "$effective_profile" == "api-only" ]] && return 0
  [[ -n "$SELECTED_INTERFACE" ]] && return 0

  if [[ "$INTERACTIVE" != 1 ]]; then
    die "no usable network interface found. Re-run with --profile api-only for explicit browser setup, or pass --interface IFACE. No changes were made."
  fi

  section "No usable network interface found"
  echo "  Axion needs an interface to observe traffic passively. Candidates were:"
  if [[ "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then
    local c
    for c in "${IFACE_CANDIDATES[@]}"; do
      printf '    - %s (%s)\n' "$c" "$(interface_kind "$c")"
    done
  else
    echo "    (none found; loopback-only hosts cannot monitor external traffic)"
  fi
  local reply
  while true; do
    prompt_read reply "Choose [A] API-only browser setup, enter an interface name, or [C]ancel [A]: " || reply=""
    case "${reply:-A}" in
      a|A|api-only)
        PROFILE="api-only"
        PROFILE_EXPLICIT=1
        log "using API-only browser setup (no capture until you finish setup in the browser)"
        return 0 ;;
      c|C|cancel)
        log "cancelled; no changes made"
        exit 0 ;;
      *)
        if [[ "$reply" =~ ^[A-Za-z0-9_.:@-]{1,15}$ ]] && interface_exists "$reply"; then
          SELECTED_INTERFACE="$reply"
          SELECTED_INTERFACE_REASON="entered during setup"
          return 0
        fi
        echo "  Interface '$reply' was not found. Enter an existing interface name, A for API-only, or C to cancel."
        ;;
    esac
  done
}

blocking_description() {
  local mode="$1" profile="$2"
  if [[ "$mode" == "enforce" ]]; then
    printf 'ON in configuration (mode=enforce) - existing/selected enforcement config is preserved; the installer never installs nftables/NFQUEUE rules and requires explicit consent to start/restart'
  elif [[ "$profile" == "api-only" ]]; then
    printf 'OFF - no capture yet; browser setup will configure the data path explicitly'
  else
    printf 'OFF - passive monitor only; no firewall/nftables/NFQUEUE rules are installed and no packets are dropped'
  fi
}

card_token_hint() {
  local profile="$1" has_token="$2"
  if [[ "$has_token" == 1 ]]; then
    printf 'sudo cat /etc/axion/axion.token  (keep this token private)'
  elif [[ "$profile" == "api-only" || "$profile" == "existing" ]]; then
    printf 'browser setup is enabled on loopback while setup_wizard=true; no management token yet'
  else
    printf 'no management token configured (console/API read-only)'
  fi
}

ssh_forward_lines() {
  local bind="$1" port host host_display address
  [[ -z "$DESTDIR" ]] || return 0
  host="$(hostname 2>/dev/null || echo your-server)"
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    read -r _ _ address _ <<< "$SSH_CONNECTION"
    if [[ "$address" =~ ^[[:xdigit:].:]+$ ]]; then
      host="${SUDO_USER:-$(id -un)}@$address"
    fi
  fi
  port="$(bind_port_part "$bind")"
  host_display="$(bind_host_part "$bind")"
  case "$host_display" in
    0.0.0.0|::|127.0.0.1|localhost) host_display="127.0.0.1" ;;
  esac
  if [[ "$host_display" == *:* ]]; then host_display="[$host_display]"; fi
  CARD_SSH_FORWARD="ssh -N -L 127.0.0.1:${port}:${host_display}:${port} ${host}"
  if [[ "$port" == "8787" ]]; then
    CARD_SSH_ALT="ssh -N -L 127.0.0.1:18787:${host_display}:8787 ${host}  # then open http://127.0.0.1:18787/"
  else
    CARD_SSH_ALT="ssh -N -L 127.0.0.1:${port}:${host_display}:${port} ${host}  # if local ${port} is busy pick another local port"
  fi
}

print_plan_summary() {
  local url token_hint footprint binary_mib=""
  url="$(console_url_for_bind "$PLAN_API_BIND")"
  token_hint="$(card_token_hint "$PLAN_PROFILE" "$PLAN_CONFIG_HAS_TOKEN")"
  if [[ -n "$RESOLVED_BINARY" && -f "$RESOLVED_BINARY" ]]; then
    binary_mib="$(bytes_to_mib "$(file_size_bytes "$RESOLVED_BINARY")")"
  fi
  if [[ -n "$RESOLVED_SIZE" && "$RESOLVED_SIZE" =~ ^[0-9]+$ ]]; then
    footprint="$(bytes_to_mib "$RESOLVED_SIZE") MiB artifact"
    [[ -n "$binary_mib" ]] && footprint="$footprint + ${binary_mib} MiB installed binary"
  elif [[ -n "$binary_mib" ]]; then
    footprint="${binary_mib} MiB installed binary"
  else
    footprint="about 10-40 MiB release archive + installed binary (resolved at install time)"
  fi
  ssh_forward_lines "$PLAN_API_BIND"

  if [[ "$INTERACTIVE" == 1 && "$DRY_RUN" == 0 && "$ACTION" == install && -z "$DESTDIR" && "$PLAN_PROFILE" != supplied ]]; then
    section "Install Axion $RESOLVED_VERSION"
    if [[ "$PLAN_PROFILE" == monitor ]]; then
      echo "  Quick Monitor watches $PLAN_INTERFACE ($SELECTED_INTERFACE_REASON)."
      echo "  Blocking is off. No firewall rules will change."
      echo "  The installer will create a private dashboard token."
    else
      echo "  Browser setup leaves capture off until you finish the wizard."
    fi
    echo
    if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
      echo "  Dashboard   $url (loopback bind; exposed via OpenTunnel HTTPS, token required)"
    else
      echo "  Dashboard   $url (private to this host)"
    fi
    echo "  Disk space  $footprint"
    if [[ "$USE_SYSTEMD" == 1 ]] && systemd_live; then
      local start="start now" boot="enable at boot"
      [[ "$START_MODE" != never ]] || start="leave stopped"
      [[ "$ENABLE_SERVICE" == 1 ]] || boot="leave boot settings unchanged"
      echo "  Service     $start, $boot"
    else
      echo "  Service     manual start (systemd unavailable or disabled)"
    fi
    return 0
  fi

  section "Plan"
  echo "  action:      ${ACTION:-install}"
  echo "  artifact:    ${RESOLVED_SOURCE:-$RESOLVED_DRY_PLAN}"
  if [[ -n "$RESOLVED_VERSION" ]]; then
    echo "  version:     $RESOLVED_VERSION"
  fi
  case "$PLAN_PROFILE" in
    monitor) echo "  profile:     Quick Monitor (generated passive monitor config)" ;;
    api-only) echo "  profile:     API-only browser setup (bootstrap config, setup_wizard=true)" ;;
    supplied) echo "  profile:     custom config from $CONFIG_SRC" ;;
    existing) echo "  profile:     existing configuration kept ($CONFIG_FILE)" ;;
    *) echo "  profile:     $PLAN_PROFILE" ;;
  esac
  if [[ -n "$PLAN_INTERFACE" ]]; then
    local reason="$SELECTED_INTERFACE_REASON"
    [[ "$PLAN_PROFILE" == "existing" ]] && reason="from existing config"
    [[ "$PLAN_PROFILE" == "supplied" ]] && reason="from supplied config"
    echo "  interface:   $PLAN_INTERFACE${reason:+ - $reason} ($(interface_kind "$PLAN_INTERFACE" 2>/dev/null || echo unknown))"
  else
    echo "  interface:   none ($PLAN_PROFILE)"
  fi
  echo "  mode:        $PLAN_MODE (configured); dry_run=$PLAN_DRY_RUN; setup_wizard=$PLAN_SETUP_WIZARD"
  echo "  blocking:    $(blocking_description "$PLAN_MODE" "$PLAN_PROFILE")"
  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    echo "  dashboard:   $url (loopback bind; remote HTTPS via OpenTunnel, token required)"
    if [[ -n "$OPENTUNNEL_NAME" ]]; then
      echo "  remote:      OpenTunnel route '$OPENTUNNEL_NAME' (explicit/readable name; use default random name if unsure)"
    else
      echo "  remote:      OpenTunnel random-secret route over HTTPS (URL printed after setup; treat it as private)"
    fi
  else
    echo "  dashboard:   $url (loopback only; never exposed publicly)"
  fi
  echo "  access:      $token_hint"
  if [[ -n "$DESTDIR" ]]; then
    echo "  staging:     $DESTDIR (no service will be started)"
  elif [[ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]]; then
    echo "  remote SSH:  $CARD_SSH_FORWARD"
    echo "               $CARD_SSH_ALT"
  else
    echo "  remote use:  $CARD_SSH_FORWARD"
    echo "               If you are on another machine, run that command there; if local 8787 is busy use local port 18787."
    echo "               $CARD_SSH_ALT"
  fi
  echo "  footprint:   $footprint; config/unit/man < 1 MiB; backups under /var/lib/axion-install-backups"
  echo "  config:      /etc/axion/axion.toml ($CONFIG_ACTION)"
  echo "  firewall:    no nftables/NFQUEUE rules installed; no OS packages installed"
}

prompt_read() {
  local __var="$1" __prompt="$2" __reply=""
  printf '%s' "$__prompt"
  if IFS= read -r __reply; then
    printf -v "$__var" '%s' "$__reply"
    return 0
  fi
  printf -v "$__var" ''
  return 1
}

confirm_default_yes() {
  local prompt="$1" reply=""
  prompt_read reply "$prompt" || return 1
  case "${reply:-y}" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

advanced_menu() {
  echo
  echo "Advanced setup"
  echo "  1) Quick Monitor  Watch one interface with blocking off"
  echo "  2) Browser setup  Set up capture later in the dashboard"
  local reply=""
  while true; do
    prompt_read reply "Profile [1] or C to cancel: " || reply="C"
    case "${reply:-1}" in
      1|monitor|quick) PROFILE="monitor"; break ;;
      2|api-only|browser|bootstrap) PROFILE="api-only"; break ;;
      c|C) log "cancelled"; exit 0 ;;
      *) echo "  Enter 1, 2 or C." ;;
    esac
  done
  PROFILE_EXPLICIT=1

  if [[ "$PROFILE" == "monitor" ]]; then
    if [[ "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then
      echo "  Available interfaces:"
      local i=1 c
      for c in "${IFACE_CANDIDATES[@]}"; do
        printf '    %d) %s (%s)\n' "$i" "$c" "$(interface_kind "$c")"
        i=$((i + 1))
      done
    fi
    local current="$SELECTED_INTERFACE"
    if [[ -z "$current" && "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then current="${IFACE_CANDIDATES[0]}"; fi
    while true; do
      prompt_read reply "Capture interface [${current:-none}]: " || exit 0
      reply="${reply:-$current}"
      if [[ -z "$reply" ]]; then
        echo "  An interface is required for monitor mode (or choose profile 2 for browser setup)."
        continue
      fi
      if [[ "$reply" =~ ^[0-9]+$ && "${#IFACE_CANDIDATES[@]}" -gt 0 && "$reply" -ge 1 && "$reply" -le "${#IFACE_CANDIDATES[@]}" ]]; then
        reply="${IFACE_CANDIDATES[$((reply - 1))]}"
      fi
      if [[ "$reply" =~ ^[A-Za-z0-9_.:@-]{1,15}$ ]] && interface_exists "$reply"; then
        if [[ "$reply" != "$SELECTED_INTERFACE" || -z "$SELECTED_INTERFACE_REASON" ]]; then
          SELECTED_INTERFACE="$reply"
          SELECTED_INTERFACE_REASON="explicit choice in Advanced setup"
        fi
        break
      fi
      echo "  Interface '$reply' not found on this host; enter a listed name or number."
    done
  fi

  local current_bind="${PLAN_API_BIND:-127.0.0.1:8787}"
  while true; do
    prompt_read reply "Private dashboard address [$current_bind]: " || exit 0
    if [[ "$reply" =~ ^[0-9]{1,5}$ ]]; then reply="127.0.0.1:$reply"; fi
    reply="${reply:-$current_bind}"
    reply="$(normalize_bind "$reply" 2>/dev/null || true)"
    if [[ -z "$reply" ]] || ! is_loopback_bind "$reply"; then
      echo "  API bind must be a loopback address host:port such as 127.0.0.1:8787."
      continue
    fi
    if port_in_use "$(bind_port_part "$reply")"; then
      echo "  Port $(bind_port_part "$reply") is already in use; choose another local port (for example 8788)."
      continue
    fi
    PLAN_API_BIND="$reply"
    break
  done

  if [[ "$OPENTUNNEL_ENABLE" == 0 ]]; then
    if confirm_default_no "  Enable remote HTTPS dashboard via OpenTunnel? [y/N]: "; then
      OPENTUNNEL_ENABLE=1
    fi
  fi
  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    while true; do
      prompt_read reply "OpenTunnel route name (blank for random secret, @ for bare host): " || reply=""
      reply="${reply:-$OPENTUNNEL_NAME}"
      if [[ -z "$reply" ]]; then
        OPENTUNNEL_NAME=""
        break
      fi
      if [[ "$reply" == "@" || "$reply" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
        OPENTUNNEL_NAME="$reply"
        break
      fi
      echo "  Use a lowercase DNS label (a-z, 0-9, -) or @, or leave blank for a random secret name."
    done
  fi
}

validate_plan_config() {
  if [[ -n "$TEMP_CONFIG_FILE" && -n "$RESOLVED_BINARY" && -x "$RESOLVED_BINARY" ]]; then
    validate_config_with_binary "$RESOLVED_BINARY" "$TEMP_CONFIG_FILE"
  fi
}

consent_and_finalize_plan() {
  if [[ "$DRY_RUN" == 1 ]]; then
    return 0
  fi
  if [[ "$INTERACTIVE" != 1 ]]; then
    if [[ "$STATE_KIND" == "fresh" && -z "$PROFILE" ]]; then
      PROFILE="monitor"
    fi
    return 0
  fi

  if [[ "$PLAN_PROFILE" == "existing" || "$PLAN_PROFILE" == supplied || "$ACTION" != "install" ]]; then
    print_plan_summary
    echo
    if ! confirm_default_yes "Proceed with ${ACTION}? [Y/n]: "; then
      log "cancelled; no changes made"
      exit 0
    fi
    validate_plan_config
    return 0
  fi

  if [[ "$PROFILE" == "api-only" && "$PROFILE_EXPLICIT" == 1 ]]; then
    print_plan_summary
    echo
    if ! confirm_default_yes "Install with this browser setup plan? [Y/n]: "; then
      log "cancelled; no changes made"
      exit 0
    fi
    validate_plan_config
    return 0
  fi

  local reply=""
  while true; do
    print_plan_summary
    echo
    echo "  ${BOLD}[Enter] Install Quick Monitor${RESET}    [A] Customize    [C] Cancel"
    if ! prompt_read reply "  Your choice: "; then reply="C"; fi
    case "${reply:-Q}" in
      q|Q|y|Y|yes|YES)
        PROFILE="monitor"
        return 0 ;;
      a|A|advanced|Advanced)
        advanced_menu
        build_config_plan
        validate_plan_config
        print_plan_summary
        echo
        if confirm_default_yes "Proceed with these settings? [Y/n]: "; then
          return 0
        fi
        log "cancelled; no changes made"
        exit 0 ;;
      c|C|n|N|cancel|Cancel)
        log "cancelled; no changes made"
        exit 0 ;;
      *)
        echo "  Press Enter to install or type A or C."
        ;;
    esac
  done
}

decide_start_policy() {
  DO_START=0
  ENFORCE_START_DECLINED=0
  local mode="$PLAN_MODE"
  if [[ "$USE_SYSTEMD" != 1 ]]; then
    return 0
  fi
  if [[ "$START_MODE" == "never" ]]; then
    return 0
  fi
  if [[ "$START_MODE" == "always" ]]; then
    DO_START=1
    return 0
  fi
  if [[ "$mode" == "enforce" ]]; then
    if [[ "$YES" == 1 ]]; then
      DO_START=1
      return 0
    fi
    if [[ "$INTERACTIVE" == 1 ]]; then
      warn "configuration has mode=enforce (inline blocking armed). The installer never installs nftables/NFQUEUE rules, but starting/restarting will let Axion enforce through existing queue rules."
      local reply=""
      if confirm_default_no "  Start/restart axion.service with enforcement enabled? [y/N]: "; then
        DO_START=1
      else
        DO_START=0
        ENFORCE_START_DECLINED=1
        warn "not starting/restarting axion.service; files were installed but the service was left unchanged (run with --start to apply later)"
      fi
      return 0
    fi
    DO_START=0
    ENFORCE_START_DECLINED=1
    warn "not starting/restarting axion.service: configuration has mode=enforce and neither --start nor --yes was given. Files were installed; run 'sudo systemctl restart axion' or 'sudo bash ./install.sh --update --start' to apply and re-arm enforcement."
    return 0
  fi

  case "$STATE_KIND" in
    fresh) DO_START=1 ;;
    *)
      if [[ "$ACTION" == "repair" ]]; then
        DO_START=1
      elif [[ "$ACTION" == "update" ]] && systemd_live && systemctl is-active --quiet axion.service 2>/dev/null; then
        DO_START=1
      else
        DO_START=0
      fi
      ;;
  esac
}

confirm_default_no() {
  local prompt="$1" reply=""
  prompt_read reply "$prompt" || return 1
  case "$reply" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Unit generation
# ---------------------------------------------------------------------------
generate_unit_file() {
  local out="$1" template="$2" caps tunables marker
  caps="CAP_NET_RAW"
  tunables="true"
  if [[ "$PLAN_MODE" == "enforce" || "$PLAN_WG_ENABLED" == "true" ]]; then
    caps="CAP_NET_RAW CAP_NET_ADMIN"
  fi
  if [[ "$PLAN_WG_ENABLED" == "true" ]]; then
    tunables="false"
  fi
  marker="# Managed by Axion install.sh: profile=${PLAN_PROFILE} mode=${PLAN_MODE} wireguard=${PLAN_WG_ENABLED} capabilities=${caps}"

  awk -v bin="$INSTALLED_BIN" -v cfg="$INSTALLED_CONFIG_FILE" -v caps="$caps" \
      -v marker="$marker" -v tun="$tunables" '
    BEGIN { marker_printed = 0 }
    /^# Managed by Axion install\.sh/ {
      if (!marker_printed) { print marker; marker_printed = 1 }
      next
    }
    /^ExecStart=/ {
      print "ExecStart=" bin " --config " cfg " start"
      next
    }
    /^AmbientCapabilities=/ { print "AmbientCapabilities=" caps; next }
    /^CapabilityBoundingSet=/ { print "CapabilityBoundingSet=" caps; next }
    /^ProtectKernelTunables=/ { print "ProtectKernelTunables=" tun; next }
    {
      print
      if ($0 == "Type=simple" && !marker_printed) {
        print marker
        marker_printed = 1
      }
    }
  ' "$template" > "$out" || die "failed to generate systemd unit from $template"

  grep -qF "ExecStart=${INSTALLED_BIN} --config ${INSTALLED_CONFIG_FILE} start" "$out" \
    || die "generated unit is missing the expected ExecStart line"
  grep -qF "AmbientCapabilities=${caps}" "$out" \
    || die "generated unit is missing the expected capabilities"
  grep -qF "CapabilityBoundingSet=${caps}" "$out" \
    || die "generated unit is missing the expected capability bounding set"
  grep -qF "User=axion" "$out" || die "generated unit is missing User=axion"
  grep -qF "ProtectSystem=strict" "$out" || die "generated unit is missing ProtectSystem=strict"
  grep -qF "$marker" "$out" || die "generated unit is missing the installer marker comment"
  if [[ "$caps" == "CAP_NET_RAW" ]] && grep -q 'CAP_NET_ADMIN' "$out"; then
    die "internal error: monitor unit unexpectedly grants CAP_NET_ADMIN"
  fi
  if grep -q -- '--mode monitor' "$out"; then
    die "internal error: generated unit forces --mode monitor"
  fi
  UNIT_CAPS="$caps"
}

validate_generated_unit() {
  local unit="$1"
  if [[ -z "$DESTDIR" ]] && command -v systemd-analyze >/dev/null 2>&1 && [[ -x "$INSTALLED_BIN" || -x "$BIN_FILE" ]]; then
    local out rc
    set +e
    out="$(systemd-analyze verify --man=no "$unit" 2>&1)"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
      die "generated systemd unit failed validation (systemd-analyze verify): $out"
    fi
    log "generated systemd unit verified"
  fi
}

generate_updater_units() {
  local unit_dir="$TMP_DIR/unit" path_src svc_src asset_root="$SCRIPT_DIR"
  mkdir -p -- "$unit_dir"
  if [[ -n "$VERIFIED_RELEASE_ROOT" && -d "$VERIFIED_RELEASE_ROOT/packaging" ]]; then
    asset_root="$VERIFIED_RELEASE_ROOT"
  fi
  if [[ -f "$asset_root/packaging/axion-updater.path" ]]; then
    path_src="$asset_root/packaging/axion-updater.path"
  else
    path_src="$unit_dir/axion-updater.path.in"
    emit_embedded_updater_path > "$path_src"
  fi
  if [[ -f "$asset_root/packaging/axion-updater.service" ]]; then
    svc_src="$asset_root/packaging/axion-updater.service"
  else
    svc_src="$unit_dir/axion-updater.service.in"
    emit_embedded_updater_service > "$svc_src"
  fi
  awk -v bin="$INSTALLED_BIN" -v req="$INSTALLED_UPDATER_REQUEST_DIR" \
      -v state="$INSTALLED_UPDATER_STATE_DIR" -v inst="$INSTALLED_UPDATER_INSTALLER" \
      -v reqfile="${INSTALLED_UPDATER_REQUEST_DIR}/request.json" '
    function rep(s, from, to,   out, i) {
      out = ""
      while ((i = index(s, from)) > 0) {
        out = out substr(s, 1, i - 1) to
        s = substr(s, i + length(from))
      }
      return out s
    }
    {
      line = rep($0, "@AXION_BIN@", bin)
      line = rep(line, "@AXION_REQUEST_DIR@", req)
      line = rep(line, "@AXION_REQUEST_FILE@", reqfile)
      line = rep(line, "@AXION_STATE_DIR@", state)
      line = rep(line, "@AXION_INSTALLER@", inst)
      print line
    }
  ' "$path_src" > "$unit_dir/axion-updater.path" || die "failed to render axion-updater.path"
  awk -v bin="$INSTALLED_BIN" -v req="$INSTALLED_UPDATER_REQUEST_DIR" \
      -v state="$INSTALLED_UPDATER_STATE_DIR" -v inst="$INSTALLED_UPDATER_INSTALLER" '
    function rep(s, from, to,   out, i) {
      out = ""
      while ((i = index(s, from)) > 0) {
        out = out substr(s, 1, i - 1) to
        s = substr(s, i + length(from))
      }
      return out s
    }
    {
      line = rep($0, "@AXION_BIN@", bin)
      line = rep(line, "@AXION_REQUEST_DIR@", req)
      line = rep(line, "@AXION_STATE_DIR@", state)
      line = rep(line, "@AXION_INSTALLER@", inst)
      print line
    }
  ' "$svc_src" > "$unit_dir/axion-updater.service" || die "failed to render axion-updater.service"
  grep -qF "PathExists=${INSTALLED_UPDATER_REQUEST_DIR}/request.json" "$unit_dir/axion-updater.path" \
    || die "generated axion-updater.path is missing the request watch path"
  grep -qF "Unit=axion-updater.service" "$unit_dir/axion-updater.path" \
    || die "generated axion-updater.path is missing its service unit"
  grep -qF "ExecStart=${INSTALLED_BIN} updater-helper --request-dir ${INSTALLED_UPDATER_REQUEST_DIR} --state-dir ${INSTALLED_UPDATER_STATE_DIR} --installer ${INSTALLED_UPDATER_INSTALLER}" "$unit_dir/axion-updater.service" \
    || die "generated axion-updater.service is missing the expected ExecStart line"
  grep -qF "User=root" "$unit_dir/axion-updater.service" \
    || die "generated axion-updater.service must run as root"
}

# ---------------------------------------------------------------------------
# Files, ownership and backups
# ---------------------------------------------------------------------------
group_exists() {
  getent group axion >/dev/null 2>&1 || grep -q '^axion:' /etc/group 2>/dev/null
}

ensure_service_user() {
  [[ -z "$DESTDIR" ]] || return 0
  if ! group_exists; then
    groupadd --system axion || die "failed to create system group axion"
    log "created system group axion"
  fi
  if ! id -u axion >/dev/null 2>&1; then
    local shell=/usr/sbin/nologin
    [[ -x "$shell" ]] || shell=/sbin/nologin
    [[ -x "$shell" ]] || shell=/bin/false
    useradd --system --gid axion --home-dir /var/lib/axion --no-create-home --shell "$shell" axion \
      || die "failed to create system user axion"
    log "created system user axion"
  fi
}

owner_arg() {
  local owner="$1"
  if [[ -z "$DESTDIR" && -n "$owner" ]]; then
    printf '%s' "$owner"
  fi
}

is_real_install() {
  [[ -z "$DESTDIR" ]]
}

ensure_dir() {
  local dir="$1" mode="$2" owner="${3:-}"
  [[ -L "$dir" ]] && die "refusing symlinked directory: $dir"
  if [[ ! -d "$dir" ]]; then
    mkdir -p -- "$dir" || die "failed to create directory $dir"
    chmod "$mode" -- "$dir" 2>/dev/null || true
    if [[ -n "$DESTDIR" ]]; then
      return 0
    fi
    if [[ -n "$owner" ]]; then
      chown "$owner" -- "$dir" || die "failed to set ownership on $dir"
    fi
  fi
}

dir_is_root_private() {
  local dir="$1" uid mode
  [[ -d "$dir" && ! -L "$dir" ]] || return 1
  uid="$(stat -c '%u' "$dir" 2>/dev/null || echo "")"
  mode="$(stat -c '%a' "$dir" 2>/dev/null || echo "")"
  [[ "$uid" == "0" && "$mode" =~ ^[0-7]+$ ]] || return 1
  (( (8#$mode & 8#022) == 0 ))
}

install_atomic() {
  local src="$1" dst="$2" mode="$3" owner="${4:-}" dir stage_dir tmp uid smode
  dir="$(dirname -- "$dst")"
  mkdir -p -- "$dir" || die "failed to create directory $dir"
  [[ -L "$dir" ]] && die "refusing symlinked destination directory: $dir"
  stage_dir="$dir"
  # /etc/axion and /var/lib/axion are intentionally writable by the service
  # group/user so the console can edit config atomically. Stage root-owned
  # files in the root-owned parent filesystem instead of creating predictable
  # temp names in a directory a compromised service account could race.
  if is_real_install && ! dir_is_root_private "$dir"; then
    case "$dir" in
      /etc/axion) stage_dir="/etc" ;;
      /var/lib/axion) stage_dir="/var/lib" ;;
      *) die "refusing to stage root file in writable directory: $dir" ;;
    esac
  fi
  [[ -d "$stage_dir" && ! -L "$stage_dir" ]] || die "invalid staging directory: $stage_dir"
  if is_real_install; then
    uid="$(stat -c '%u' "$stage_dir" 2>/dev/null || echo "")"
    smode="$(stat -c '%a' "$stage_dir" 2>/dev/null || echo "")"
    [[ "$uid" == "0" && "$smode" =~ ^[0-7]+$ ]] || die "staging directory is not root-owned: $stage_dir"
    (( (8#$smode & 8#022) == 0 )) || die "staging directory is group/world writable: $stage_dir"
  fi
  tmp="$(mktemp "${stage_dir}/.axion-tmp.XXXXXX")" || die "failed to create temporary file for $dst"
  TMP_PATHS+=("$tmp")
  cp -- "$src" "$tmp" || die "failed to stage $dst"
  chmod "$mode" -- "$tmp" 2>/dev/null || die "failed to set mode $mode on $dst"
  if [[ -z "$DESTDIR" && -n "$owner" ]]; then
    chown "$owner" -- "$tmp" || die "failed to set ownership $owner on $dst"
  fi
  mv -f -- "$tmp" "$dst" || die "failed to move $dst into place"
}

stat_mode_or() {
  local file="$1" fallback="$2" m
  m="$(stat -c '%a' "$file" 2>/dev/null || echo "$fallback")"
  [[ "$m" =~ ^[0-7]+$ ]] || m="$fallback"
  printf '%s' "$m"
}

pre_state_healthy() {
  local bin_ok=1 config_ok=1
  if [[ ! -x "$BIN_FILE" ]]; then bin_ok=0; fi
  if [[ "$bin_ok" == 1 ]]; then
    "$BIN_FILE" --version >/dev/null 2>&1 || bin_ok=0
  fi
  if [[ -f "$CONFIG_FILE" && "$bin_ok" == 1 ]]; then
    "$BIN_FILE" --config "$CONFIG_FILE" config check >/dev/null 2>&1 || config_ok=0
  fi
  if [[ "$bin_ok" != 1 || "$config_ok" != 1 ]]; then
    return 1
  fi
  if systemd_live && systemctl list-unit-files axion.service >/dev/null 2>&1; then
    if systemctl is-failed --quiet axion.service 2>/dev/null; then
      return 1
    fi
  fi
  return 0
}

verify_backup_root() {
  [[ -L "$BACKUP_ROOT" ]] && die "refusing symlinked backup directory: $BACKUP_ROOT"
  [[ -d "$BACKUP_ROOT" ]] || return 1
  if is_real_install; then
    local uid mode
    uid="$(stat -c '%u' "$BACKUP_ROOT" 2>/dev/null || echo "")"
    mode="$(stat -c '%a' "$BACKUP_ROOT" 2>/dev/null || echo "")"
    [[ "$uid" == "0" ]] || die "refusing backup directory not owned by root: $BACKUP_ROOT"
    [[ "$mode" =~ ^[0-7]+$ ]] || die "cannot verify permissions on backup directory: $BACKUP_ROOT"
    (( (8#$mode & 8#022) == 0 )) || die "refusing group/world-writable backup directory: $BACKUP_ROOT (mode $mode)"
  fi
  return 0
}

validate_snapshot_dir() {
  local dir="$1" base f
  [[ -n "$dir" && -d "$dir" && ! -L "$dir" ]] || return 1
  [[ "$(dirname -- "$dir")" == "$BACKUP_ROOT" ]] || return 1
  base="$(basename -- "$dir")"
  [[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || return 1
  if is_real_install; then
    [[ "$(stat -c '%u' "$dir" 2>/dev/null || echo "")" == "0" ]] || return 1
  fi
  for f in snapshot.meta axion axion.toml axion.token axion.service axion.1 install-state.env VERSION KNOWN_GOOD updater-install.sh axion-updater.path axion-updater.service updater-helper.json; do
    [[ -L "$dir/$f" ]] && return 1
  done
  [[ -f "$dir/snapshot.meta" ]] || return 1
  return 0
}

create_backup_snapshot() {
  local prefix="${1:-}" mark_known_good="${2:-1}"
  progress_event backing_up "Saving the current installation for rollback"
  local has_any=0
  [[ -e "$BIN_FILE" || -e "$CONFIG_FILE" || -e "$SERVICE_FILE" || -e "$MAN_FILE" || -e "$TOKEN_FILE" || -e "$INSTALL_STATE" ]] && has_any=1
  if [[ "$has_any" != 1 ]]; then
    BACKUP_TAKEN=0
    return 0
  fi

  local ts dir
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  dir="$BACKUP_ROOT/${prefix}${ts}"
  while [[ -e "$dir" || -L "$dir" ]]; do dir="${dir}-$$"; done
  [[ -L "$BACKUP_ROOT" ]] && die "refusing symlinked backup directory: $BACKUP_ROOT"
  if [[ ! -e "$BACKUP_ROOT" ]]; then
    mkdir -p -- "$BACKUP_ROOT" || die "failed to create backup directory $BACKUP_ROOT"
    chmod 700 -- "$BACKUP_ROOT" 2>/dev/null || die "failed to restrict backup directory $BACKUP_ROOT"
  fi
  verify_backup_root || die "backup path is not a directory: $BACKUP_ROOT"
  chmod 700 -- "$BACKUP_ROOT" 2>/dev/null || die "failed to restrict backup directory $BACKUP_ROOT"
  if is_real_install; then
    chown root:root -- "$BACKUP_ROOT" || die "failed to set root ownership on $BACKUP_ROOT"
  fi
  mkdir -m 700 -- "$dir" || die "failed to create snapshot directory $dir"
  chmod 700 -- "$dir" 2>/dev/null || true

  local meta="$dir/snapshot.meta"
  : > "$meta"
  if [[ -f "$BIN_FILE" ]]; then
    cp -p -- "$BIN_FILE" "$dir/axion" 2>/dev/null || cp -- "$BIN_FILE" "$dir/axion" || die "failed to back up binary"
    chmod 600 -- "$dir/axion" 2>/dev/null || true
    echo "binary=yes" >> "$meta"
  else
    echo "binary=no" >> "$meta"
  fi
  if [[ -f "$CONFIG_FILE" ]]; then
    cp -p -- "$CONFIG_FILE" "$dir/axion.toml" 2>/dev/null || cp -- "$CONFIG_FILE" "$dir/axion.toml" || die "failed to back up config"
    chmod 600 -- "$dir/axion.toml" 2>/dev/null || true
    echo "config=yes" >> "$meta"
  else
    echo "config=no" >> "$meta"
  fi
  if [[ -f "$TOKEN_FILE" ]]; then
    cp -p -- "$TOKEN_FILE" "$dir/axion.token" 2>/dev/null || cp -- "$TOKEN_FILE" "$dir/axion.token" || die "failed to back up token copy"
    chmod 600 -- "$dir/axion.token" 2>/dev/null || true
    echo "token=yes" >> "$meta"
  else
    echo "token=no" >> "$meta"
  fi
  if [[ -f "$SERVICE_FILE" ]]; then
    cp -- "$SERVICE_FILE" "$dir/axion.service" || die "failed to back up unit"
    chmod 600 -- "$dir/axion.service" 2>/dev/null || true
    echo "unit=yes" >> "$meta"
  else
    echo "unit=no" >> "$meta"
  fi
  if [[ -f "$MAN_FILE" ]]; then
    cp -- "$MAN_FILE" "$dir/axion.1" || die "failed to back up man page"
    chmod 600 -- "$dir/axion.1" 2>/dev/null || true
    echo "man=yes" >> "$meta"
  else
    echo "man=no" >> "$meta"
  fi
  if [[ -f "$INSTALL_STATE" ]]; then
    cp -- "$INSTALL_STATE" "$dir/install-state.env" || die "failed to back up install state"
    chmod 600 -- "$dir/install-state.env" 2>/dev/null || true
    echo "state=yes" >> "$meta"
  else
    echo "state=no" >> "$meta"
  fi
  if [[ -f "$UPDATER_INSTALLER_FILE" ]]; then
    cp -- "$UPDATER_INSTALLER_FILE" "$dir/updater-install.sh" || die "failed to back up updater installer copy"
    chmod 600 -- "$dir/updater-install.sh" 2>/dev/null || true
    echo "updater_script=yes" >> "$meta"
  else
    echo "updater_script=no" >> "$meta"
  fi
  if [[ -f "$UPDATER_PATH_UNIT" ]]; then
    cp -- "$UPDATER_PATH_UNIT" "$dir/axion-updater.path" || die "failed to back up axion-updater.path"
    chmod 600 -- "$dir/axion-updater.path" 2>/dev/null || true
    echo "updater_path=yes" >> "$meta"
  else
    echo "updater_path=no" >> "$meta"
  fi
  if [[ -f "$UPDATER_SERVICE_UNIT" ]]; then
    cp -- "$UPDATER_SERVICE_UNIT" "$dir/axion-updater.service" || die "failed to back up axion-updater.service"
    chmod 600 -- "$dir/axion-updater.service" 2>/dev/null || true
    echo "updater_service=yes" >> "$meta"
  else
    echo "updater_service=no" >> "$meta"
  fi
  if [[ -f "$UPDATER_STATE_DIR/helper.json" ]]; then
    cp -- "$UPDATER_STATE_DIR/helper.json" "$dir/updater-helper.json" || die "failed to back up updater helper marker"
    chmod 600 -- "$dir/updater-helper.json" 2>/dev/null || true
    echo "updater_marker=yes" >> "$meta"
  else
    echo "updater_marker=no" >> "$meta"
  fi

  local cur_version="unknown"
  if [[ -x "$BIN_FILE" ]]; then
    cur_version="$("$BIN_FILE" --version 2>/dev/null | head -n 1 || echo unknown)"
  fi
  printf '%s\n' "${cur_version#axion }" > "$dir/VERSION"
  chmod 600 -- "$dir/VERSION" 2>/dev/null || true

  if [[ "$mark_known_good" == 1 && "$prefix" == "" ]] && pre_state_healthy; then
    echo "known-good=$cur_version" > "$dir/KNOWN_GOOD"
    printf '%s\n' "$(basename -- "$dir")" > "$LATEST_GOOD_FILE"
    chmod 600 -- "$LATEST_GOOD_FILE" 2>/dev/null || true
  fi

  BACKUP_TAKEN=1
  BACKUP_DIR="$dir"
  log "backed up current installation to $dir"
}

meta_value() {
  local meta="$1" key="$2"
  awk -F= -v k="$key" '$1 == k {print $2; exit}' "$meta" 2>/dev/null || true
}

sync_token_copy() {
  local cfg="$1" token=""
  token="$(toml_get "$cfg" api token)"
  if [[ -n "$token" ]]; then
    local tmp="$TMP_DIR/axion.token"
    printf '%s\n' "$token" > "$tmp"
    chmod 600 -- "$tmp" 2>/dev/null || true
    install_atomic "$tmp" "$TOKEN_FILE" 0600 "root:root"
    INSTALLED_TOKEN_THIS_RUN=1
    log "wrote root-only operator token copy: $TOKEN_FILE (mode 0600; read with: sudo cat $TOKEN_FILE)"
  else
    if [[ -e "$TOKEN_FILE" ]]; then
      rm -f -- "$TOKEN_FILE"
      log "removed stale token copy (config has no api.token)"
    fi
  fi
  unset token
}

write_install_state() {
  local now prev_url="" saved_url=""
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ -z "${OPENTUNNEL_URL:-}" && -r "$INSTALL_STATE" ]]; then
    prev_url="$(awk -F= '$1 == "OPENTUNNEL_URL" {sub(/^[^=]*=/, ""); print; exit}' "$INSTALL_STATE" 2>/dev/null || true)"
  fi
  if [[ -n "${OPENTUNNEL_URL:-}" ]]; then
    saved_url="$OPENTUNNEL_URL"
  elif [[ "$prev_url" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
    saved_url="$prev_url"
  fi
  ensure_dir "$STATE_DIR" 0700 "axion:axion"
  local tmp="$TMP_DIR/install-state.env"
  {
    printf 'INSTALLED_VERSION=%s\n' "${RESOLVED_VERSION:-$PLAN_MODE}"
    printf 'INSTALLED_AT=%s\n' "$now"
    printf 'PROFILE=%s\n' "$PLAN_PROFILE"
    printf 'CONFIG_MODE=%s\n' "$PLAN_MODE"
    printf 'BINARY_SHA256=%s\n' "${RESOLVED_BINARY_SHA256:-}"
    printf 'ARTIFACT_SHA256=%s\n' "${RESOLVED_ARTIFACT_SHA256:-}"
    [[ -z "$saved_url" ]] || printf 'OPENTUNNEL_URL=%s\n' "$saved_url"
  } > "$tmp"
  chmod 640 -- "$tmp" 2>/dev/null || true
  if is_real_install; then
    install_atomic "$tmp" "$INSTALL_STATE" 0640 "root:axion"
  else
    install_atomic "$tmp" "$INSTALL_STATE" 0644 ""
  fi
}

restore_snapshot() {
  local dir="$1"
  local meta="$dir/snapshot.meta"
  if ! validate_snapshot_dir "$dir"; then
    warn "refusing invalid or untrusted backup snapshot: $dir"
    return 1
  fi
  local config_owner="root:axion"
  if ! group_exists || [[ -n "$DESTDIR" ]]; then config_owner=""; fi

  ensure_dir "$CONFIG_DIR" 0750 "$config_owner"
  ensure_dir "$BIN_DIR" 0755 "root:root"
  ensure_dir "$MAN_DIR" 0755 "root:root"
  if [[ "$USE_SYSTEMD" == 1 ]]; then ensure_dir "$SYSTEMD_DIR" 0755 "root:root"; fi

  if [[ "$(meta_value "$meta" binary)" == "yes" && -f "$dir/axion" ]]; then
    # Backups are stored mode 0600; restored binaries always need 0755.
    install_atomic "$dir/axion" "$BIN_FILE" 0755 "root:root"
  elif [[ "$(meta_value "$meta" binary)" == "no" && -e "$BIN_FILE" ]]; then
    rm -f -- "$BIN_FILE"
  fi
  if [[ "$(meta_value "$meta" config)" == "yes" && -f "$dir/axion.toml" ]]; then
    install_atomic "$dir/axion.toml" "$CONFIG_FILE" 0640 "$config_owner"
    if [[ -f "$dir/axion.token" ]]; then
      install_atomic "$dir/axion.token" "$TOKEN_FILE" 0600 "root:root"
    else
      local tok=""
      tok="$(toml_get "$CONFIG_FILE" api token)"
      if [[ -n "$tok" ]]; then
        local tmp="$TMP_DIR/restored.token"
        printf '%s\n' "$tok" > "$tmp"
        install_atomic "$tmp" "$TOKEN_FILE" 0600 "root:root"
      else
        rm -f -- "$TOKEN_FILE"
      fi
      unset tok
    fi
  elif [[ "$(meta_value "$meta" config)" == "no" ]]; then
    rm -f -- "$CONFIG_FILE" "$TOKEN_FILE"
  fi
  if [[ "$(meta_value "$meta" unit)" == "yes" && -f "$dir/axion.service" ]]; then
    install_atomic "$dir/axion.service" "$SERVICE_FILE" 0644 "root:root"
  elif [[ "$(meta_value "$meta" unit)" == "no" && -e "$SERVICE_FILE" ]]; then
    rm -f -- "$SERVICE_FILE"
  fi
  if [[ "$(meta_value "$meta" man)" == "yes" && -f "$dir/axion.1" ]]; then
    install_atomic "$dir/axion.1" "$MAN_FILE" 0644 "root:root"
  elif [[ "$(meta_value "$meta" man)" == "no" && -e "$MAN_FILE" ]]; then
    rm -f -- "$MAN_FILE"
  fi
  if [[ "$(meta_value "$meta" state)" == "yes" && -f "$dir/install-state.env" ]]; then
    if is_real_install; then
      install_atomic "$dir/install-state.env" "$INSTALL_STATE" 0640 "root:axion"
    else
      install_atomic "$dir/install-state.env" "$INSTALL_STATE" 0644 ""
    fi
  elif [[ "$(meta_value "$meta" state)" == "no" ]]; then
    rm -f -- "$INSTALL_STATE"
  fi

  # Restore WebUI updater support when the snapshot had it. Older snapshots
  # without these metadata keys are left untouched.
  if grep -q '^updater_script=' "$meta" 2>/dev/null; then
    if [[ "$(meta_value "$meta" updater_script)" == "yes" && -f "$dir/updater-install.sh" ]]; then
      ensure_dir "$UPDATER_LIB_DIR" 0755 "root:root"
      install_atomic "$dir/updater-install.sh" "$UPDATER_INSTALLER_FILE" 0755 "root:root"
    else
      rm -f -- "$UPDATER_INSTALLER_FILE"
    fi
  fi
  if grep -q '^updater_path=' "$meta" 2>/dev/null; then
    if [[ "$(meta_value "$meta" updater_path)" == "yes" && -f "$dir/axion-updater.path" ]]; then
      if [[ "$USE_SYSTEMD" == 1 ]]; then
        ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
        install_atomic "$dir/axion-updater.path" "$UPDATER_PATH_UNIT" 0644 "root:root"
      fi
    else
      rm -f -- "$UPDATER_PATH_UNIT"
    fi
  fi
  if grep -q '^updater_service=' "$meta" 2>/dev/null; then
    if [[ "$(meta_value "$meta" updater_service)" == "yes" && -f "$dir/axion-updater.service" ]]; then
      if [[ "$USE_SYSTEMD" == 1 ]]; then
        ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
        install_atomic "$dir/axion-updater.service" "$UPDATER_SERVICE_UNIT" 0644 "root:root"
      fi
    else
      rm -f -- "$UPDATER_SERVICE_UNIT"
    fi
  fi
  if grep -q '^updater_marker=' "$meta" 2>/dev/null; then
    if [[ "$(meta_value "$meta" updater_marker)" == "yes" && -f "$dir/updater-helper.json" ]]; then
      local updater_root="${DESTDIR}/var/lib/axion-updater"
      ensure_dir "$updater_root" 0755 "root:root"
      ensure_dir "$UPDATER_REQUEST_DIR" 0730 "root:axion"
      ensure_dir "$UPDATER_STATE_DIR" 0750 "root:axion"
      chmod 0755 -- "$updater_root" 2>/dev/null || true
      chmod 0730 -- "$UPDATER_REQUEST_DIR" 2>/dev/null || true
      chmod 0750 -- "$UPDATER_STATE_DIR" 2>/dev/null || true
      if [[ -z "$DESTDIR" ]] && group_exists; then
        chown root:root -- "$updater_root" 2>/dev/null || true
        chown root:axion -- "$UPDATER_REQUEST_DIR" 2>/dev/null || true
        chown root:axion -- "$UPDATER_STATE_DIR" 2>/dev/null || true
      fi
      install_atomic "$dir/updater-helper.json" "$UPDATER_STATE_DIR/helper.json" 0644 "root:root"
    else
      rm -f -- "$UPDATER_STATE_DIR/helper.json"
    fi
  fi
  return 0
}

remove_fresh_partial_install() {
  set +e
  if systemd_live; then
    systemctl disable --now axion.service >/dev/null 2>&1 || true
  fi
  [[ "$INSTALLED_BIN_THIS_RUN" == 1 ]] && rm -f -- "$BIN_FILE"
  [[ "$INSTALLED_MAN_THIS_RUN" == 1 ]] && rm -f -- "$MAN_FILE"
  [[ "$INSTALLED_UNIT_THIS_RUN" == 1 ]] && rm -f -- "$SERVICE_FILE"
  [[ "$INSTALLED_CONFIG_THIS_RUN" == 1 ]] && rm -f -- "$CONFIG_FILE"
  [[ "$INSTALLED_TOKEN_THIS_RUN" == 1 ]] && rm -f -- "$TOKEN_FILE"
  if [[ "$INSTALLED_UPDATER_THIS_RUN" == 1 ]]; then
    systemctl disable --now axion-updater.path >/dev/null 2>&1 || true
    rm -f -- "$UPDATER_PATH_UNIT" "$UPDATER_SERVICE_UNIT" "$UPDATER_INSTALLER_FILE"
    rm -rf -- "${DESTDIR}/var/lib/axion-updater" 2>/dev/null || true
  fi
  if [[ "${PREV_CONFIG_DIR_EXISTED:-1}" == 0 ]]; then
    rm -rf -- "$CONFIG_DIR" 2>/dev/null || true
  fi
  if [[ "${PREV_STATE_DIR_EXISTED:-1}" == 0 ]]; then
    rm -rf -- "$STATE_DIR" 2>/dev/null || true
  fi
  if [[ -z "$DESTDIR" ]]; then
    if [[ "${PREV_USER_EXISTED:-1}" == 0 ]] && id -u axion >/dev/null 2>&1; then
      userdel axion >/dev/null 2>&1 || true
    fi
    if [[ "${PREV_GROUP_EXISTED:-1}" == 0 ]] && group_exists; then
      groupdel axion >/dev/null 2>&1 || true
    fi
  fi
  if systemd_live; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  set -e
}

emergency_rollback() {
  if [[ "$ROLLBACK_DONE" == 1 ]]; then return 0; fi
  ROLLBACK_DONE=1
  SWAP_ACTIVE=0
  set +e
  progress_event rolling_back "Restoring the previous installation"
  warn "restoring previous installation state..."
  if [[ "$BACKUP_TAKEN" == 1 && -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
    if restore_snapshot "$BACKUP_DIR"; then
      if systemd_live; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        if [[ "$ENABLED_THIS_RUN" == 1 && "$PREV_ENABLED" == 0 ]]; then
          systemctl disable axion.service >/dev/null 2>&1 || true
        fi
        if [[ "$UPDATER_ENABLED_THIS_RUN" == 1 && "$PREV_UPDATER_ENABLED" == 0 ]]; then
          systemctl disable axion-updater.path >/dev/null 2>&1 || true
        fi
        if [[ -f "$UPDATER_PATH_UNIT" ]]; then
          systemctl restart axion-updater.path >/dev/null 2>&1 || true
        else
          systemctl stop axion-updater.path >/dev/null 2>&1 || true
          systemctl disable axion-updater.path >/dev/null 2>&1 || true
        fi
        if [[ "$PREV_SERVICE_ACTIVE" == 1 ]]; then
          systemctl restart axion.service >/dev/null 2>&1 || true
          local i
          for i in $(seq 1 10 2>/dev/null || true); do :; done
          local n=0
          while [[ "$n" -lt 10 ]]; do
            if systemctl is-active --quiet axion.service 2>/dev/null; then break; fi
            sleep 1
            n=$((n + 1))
          done
          if systemctl is-active --quiet axion.service 2>/dev/null; then
            warn "rolled back binary/unit/config and restarted the previous axion.service"
          else
            warn "rolled back files, but the previous axion.service did not become active; check: systemctl status axion; journalctl -u axion -n 50 --no-pager"
          fi
        else
          systemctl stop axion.service >/dev/null 2>&1 || true
          warn "rolled back binary/unit/config; the service was not running before this install, so it was left stopped"
        fi
      else
        warn "rolled back binary/unit/config to the previous snapshot"
      fi
      progress_event rolled_back "Previous installation restored"
    else
      warn "failed to restore backup $BACKUP_DIR completely; inspect it manually"
    fi
  else
    remove_fresh_partial_install
    warn "no previous installation existed; removed the partial new installation"
  fi
  set -e
}

# ---------------------------------------------------------------------------
# Runtime helpers (token stays on stdin, never in argv or output)
# ---------------------------------------------------------------------------
curl_api() {
  local method="$1" url="$2" token="$3" out="$4" code rc
  set +e
  if [[ -n "$token" ]]; then
    code="$(printf 'header = "X-Axion-Token: %s"\n' "$token" | \
      curl -sS --max-time 15 -X "$method" -o "$out" -w '%{http_code}' -K - "$url" 2>/dev/null)"
    rc=$?
  else
    code="$(curl -sS --max-time 15 -X "$method" -o "$out" -w '%{http_code}' "$url" 2>/dev/null)"
    rc=$?
  fi
  set -e
  if [[ "$rc" -ne 0 ]]; then
    printf '000'
  else
    printf '%s' "$code"
  fi
}

wait_service_active() {
  local timeout="${1:-20}" n=0
  while [[ "$n" -lt "$timeout" ]]; do
    if systemctl is-active --quiet axion.service 2>/dev/null; then
      return 0
    fi
    sleep 1
    n=$((n + 1))
  done
  return 1
}

wait_http_health() {
  local base="$1" timeout="${2:-20}" n=0 tmp="$TMP_DIR/health.json"
  while [[ "$n" -lt "$timeout" ]]; do
    if curl -fsS --max-time 2 "$base/api/health" -o "$tmp" 2>/dev/null \
        && grep -Eq '"status"[[:space:]]*:[[:space:]]*"ok"' "$tmp"; then
      return 0
    fi
    sleep 1
    n=$((n + 1))
  done
  return 1
}

run_as_service_user() {
  local cmd="$1"
  if ! id -u axion >/dev/null 2>&1; then
    return 0
  fi
  if command -v runuser >/dev/null 2>&1; then
    runuser -u axion -- sh -c "$cmd" >/dev/null 2>&1
    return $?
  fi
  if command -v su >/dev/null 2>&1; then
    su -s /bin/sh axion -c "$cmd" >/dev/null 2>&1
    return $?
  fi
  return 0
}

show_journal_hint() {
  if command -v journalctl >/dev/null 2>&1; then
    echo "[axion] recent service log:" >&2
    journalctl -u axion.service -n 20 --no-pager 2>/dev/null >&2 || true
  fi
  if command -v systemctl >/dev/null 2>&1; then
    echo "[axion] service status:" >&2
    systemctl status axion.service --no-pager -l 2>/dev/null >&2 || true
  fi
}

# ---------------------------------------------------------------------------
# Status card
# ---------------------------------------------------------------------------
fill_card_from_readiness_json() {
  local file="$1"
  READY_FETCHED=1
  READY_STATE="$(json_string_field "$file" state)"
  READY_READY="$(json_bool_field "$file" ready)"
  READY_EFFECTIVE_MODE="$(json_string_field "$file" effective_mode)"
  READY_CONFIGURED_MODE="$(json_string_field "$file" configured_mode)"
  READY_RESTART_PENDING="$(json_bool_field "$file" restart_pending)"
  READY_VERSION="$(json_string_field "$file" version)"
  READY_INTERFACE="$(json_string_field "$file" interface)"
  READY_BACKEND="$(json_string_field "$file" backend)"
  READY_PACKETS="$(json_number_field "$file" packets_total)"
  READY_LAST_PACKET_AGE="$(json_number_field "$file" last_packet_age_ms)"
  READY_CONSOLE_URL="$(json_string_field "$file" console_url)"
  READY_NEXT_ACTION="$(json_string_field "$file" next_action)"
  READY_SCOPE="$(json_string_field "$file" capture_source)"
  READY_WARNINGS="$(LC_ALL=C grep -o '"warnings"[[:space:]]*:[[:space:]]*\[[^]]*\]' "$file" 2>/dev/null | head -n 1 || true)"
}

readiness_human_state() {
  case "$1" in
    setup_pending) printf 'SETUP PENDING - first-boot setup has not been completed' ;;
    waiting_for_traffic) printf 'WAITING FOR TRAFFIC - observing path is active, but no packets have reached the engine yet' ;;
    monitoring) printf 'MONITORING - packets are reaching the engine; blocking is OFF' ;;
    inline_dry_run) printf 'INLINE DRY RUN - NFQUEUE attached; verdicts are evaluated but nothing is dropped' ;;
    enforcing) printf 'ENFORCING - inline blocking is active; verify kernel queue rules and keep the rescue path ready' ;;
    api_only) printf 'API-ONLY - no capture path is active' ;;
    degraded) printf 'DEGRADED - dropped samples or enforcement errors were recorded' ;;
    stopped) printf 'STOPPED - no capture/inline path is running' ;;
    error) printf 'ERROR - the data path reported an error' ;;
    *) printf '%s' "${1:-unknown}" ;;
  esac
}

populate_card_from_files() {
  local context="${1:-installed}"
  CARD_CONTEXT="$context"
  CARD_VERSION="unknown"
  CARD_RUNNING_VERSION=""
  if [[ -f "$INSTALL_STATE" ]]; then
    local v
    v="$(awk -F= '$1=="INSTALLED_VERSION"{print $2; exit}' "$INSTALL_STATE" 2>/dev/null || true)"
    [[ -n "$v" ]] && CARD_VERSION="$v"
  fi
  if [[ -x "$BIN_FILE" ]]; then
    local bv
    bv="$("$BIN_FILE" --version 2>/dev/null | head -n 1 | awk '{print $2}' || true)"
    [[ -n "$bv" ]] && CARD_VERSION="$bv"
  fi
  CARD_PROFILE="$PLAN_PROFILE"
  CARD_CONFIG_PATH="$CONFIG_FILE"
  CARD_CONFIGURED_MODE="$PLAN_MODE"
  CARD_EFFECTIVE_MODE="not running"
  CARD_RESTART_PENDING="unknown"
  CARD_INTERFACE="$PLAN_INTERFACE"
  CARD_BACKEND="$PLAN_BACKEND"
  CARD_READINESS="not verified"
  CARD_READY=""
  CARD_LAST_PACKET="never"
  CARD_SCOPE=""
  CARD_CONSOLE_URL="$(console_url_for_bind "$PLAN_API_BIND")"
  CARD_REMOTE_URL="$(read_installed_opentunnel_url)"
  CARD_NEXT_ACTION=""
  CARD_TEST=""
  CARD_BLOCKING="$(blocking_description "$PLAN_MODE" "$PLAN_PROFILE")"
  CARD_TOKEN_HINT="$(card_token_hint "$PLAN_PROFILE" "$PLAN_CONFIG_HAS_TOKEN")"
  CARD_SERVICE="not checked"
  CARD_SSH_FORWARD=""
  CARD_SSH_ALT=""
  ssh_forward_lines "$PLAN_API_BIND"

  if [[ "$context" == "staged" ]]; then
    CARD_READINESS="not verified (staged under $DESTDIR; systemd skipped)"
    CARD_NEXT_ACTION="Review staged files, then run this installer on the target Linux host (or remove --destdir)."
    CARD_RESTART_PENDING="n/a (staged)"
  elif [[ "$context" == "not-started" ]]; then
    CARD_READINESS="not verified (service was not started/restarted)"
    if [[ "$USE_SYSTEMD" == 1 ]] && systemd_live; then
      CARD_NEXT_ACTION="Start the service with sudo systemctl start axion, then open the dashboard."
    else
      CARD_NEXT_ACTION="Start manually with sudo $INSTALLED_BIN --config $INSTALLED_CONFIG_FILE start"
    fi
  elif [[ "$context" == "dry-run" ]]; then
    CARD_READINESS="not checked (dry run; no changes made)"
    CARD_RESTART_PENDING="n/a (dry run)"
    CARD_NEXT_ACTION="Re-run without --dry-run to install."
  fi
}

apply_readiness_to_card() {
  CARD_EFFECTIVE_MODE="${READY_EFFECTIVE_MODE:-unknown}"
  CARD_CONFIGURED_MODE="${READY_CONFIGURED_MODE:-$PLAN_MODE}"
  CARD_RESTART_PENDING="${READY_RESTART_PENDING:-no}"
  CARD_INTERFACE="${READY_INTERFACE:-$PLAN_INTERFACE}"
  CARD_BACKEND="${READY_BACKEND:-$PLAN_BACKEND}"
  CARD_READINESS="$(readiness_human_state "$READY_STATE")"
  CARD_READY="${READY_READY:-false}"
  CARD_LAST_PACKET="never"
  if [[ -n "$READY_LAST_PACKET_AGE" ]]; then
    CARD_LAST_PACKET="${READY_LAST_PACKET_AGE} ms ago (${READY_PACKETS:-0} packets total)"
  fi
  CARD_CONSOLE_URL="${READY_CONSOLE_URL:-$CARD_CONSOLE_URL}"
  CARD_NEXT_ACTION="${READY_NEXT_ACTION:-}"
  CARD_SCOPE="interface=${READY_INTERFACE:-$PLAN_INTERFACE}; capture_source=${READY_SCOPE:-?}; packets=${READY_PACKETS:-0}"
}

print_status_card() {
  local title="AXION ${CARD_VERSION}"
  if [[ -n "$CARD_RUNNING_VERSION" && "$CARD_RUNNING_VERSION" != "$CARD_VERSION" ]]; then
    title="$title (running v$CARD_RUNNING_VERSION)"
  fi
  echo
  echo "  ${ACCENT}${BOLD}${title}${RESET}"
  echo "  ------------------------------------------------------------"
  [[ -n "$CARD_PROFILE" ]] && echo "  Installation: $CARD_PROFILE${DESTDIR:+ (staged under $DESTDIR)}"
  [[ -n "$CARD_SERVICE" ]] && echo "  Service:      $CARD_SERVICE"
  echo "  Mode:         configured=$CARD_CONFIGURED_MODE effective=$CARD_EFFECTIVE_MODE restart_pending=$CARD_RESTART_PENDING"
  echo "  Blocking:     $CARD_BLOCKING"
  echo "  Interface:    ${CARD_INTERFACE:-none}"
  echo "  Backend:      $CARD_BACKEND"
  if [[ -n "$CARD_READY" ]]; then
    echo "  Readiness:    $CARD_READINESS (ready=$CARD_READY)"
  else
    echo "  Readiness:    $CARD_READINESS"
  fi
  echo "  Last packet:  $CARD_LAST_PACKET"
  if [[ -n "$CARD_SCOPE" ]]; then
    echo "  Observed:     $CARD_SCOPE"
  fi
  if [[ -n "$CARD_TEST" ]]; then
    echo "  Traffic test: $CARD_TEST"
  fi
  echo "  Config:       $CARD_CONFIG_PATH"
  if [[ -z "$DESTDIR" ]]; then
    echo
    echo "  Console URL:  $CARD_CONSOLE_URL"
    if [[ -n "$CARD_REMOTE_URL" ]]; then
      echo "  Remote URL:   $CARD_REMOTE_URL (OpenTunnel HTTPS; management token required)"
    fi
    echo "  Access:       $CARD_TOKEN_HINT"
    if [[ -n "$CARD_SSH_FORWARD" ]]; then
      echo "  SSH forward:  $CARD_SSH_FORWARD"
      echo "  If the local port is busy, use a different local port."
      echo "  $CARD_SSH_ALT"
    fi
  fi
  if [[ -n "$CARD_NEXT_ACTION" ]]; then
    echo "  Next action:  $CARD_NEXT_ACTION"
  fi
  echo
}

# ---------------------------------------------------------------------------
# Post-install verification (live systemd + API + readiness test)
# ---------------------------------------------------------------------------
fail_after_swap() {
  local reason="$1"
  printf 'install.sh: error: %s\n' "$reason" >&2
  echo "[axion] installation verification failed; rolling back..." >&2
  show_journal_hint
  emergency_rollback
  exit 1
}

run_post_install_verification() {
  progress_event verifying_service "Checking service health, readiness and running version"
  local base token code ready_json test_json
  base="$(api_base_url "$PLAN_API_BIND")"
  token="$(read_installed_token)"
  ready_json="$TMP_DIR/readiness.json"
  test_json="$TMP_DIR/readiness-test.json"

  if ! wait_service_active 20; then
    fail_after_swap "axion.service did not become active within 20s"
  fi
  log "service is active"

  validate_config_with_binary "$BIN_FILE" "$CONFIG_FILE"

  if ! run_as_service_user "test -r '$CONFIG_FILE'"; then
    fail_after_swap "service user axion cannot read $CONFIG_FILE (check ownership root:axion and mode 0640)"
  fi
  if ! run_as_service_user "test -x '$BIN_FILE'"; then
    fail_after_swap "service user axion cannot execute $BIN_FILE"
  fi
  if ! run_as_service_user "test -x '$CONFIG_DIR'"; then
    fail_after_swap "service user axion cannot traverse $CONFIG_DIR"
  fi
  if ! run_as_service_user "test -w '$STATE_DIR'"; then
    fail_after_swap "service user axion cannot write state directory $STATE_DIR (audit/state would fail)"
  fi
  log "service-context permissions verified (service user axion can read config, execute binary and write state)"

  if ! wait_http_health "$base" 20; then
    fail_after_swap "API health endpoint did not respond at $base/api/health"
  fi
  log "API health endpoint responded at $base/api/health"

  code="$(curl_api POST "$base/api/v1/readiness/test" "$token" "$test_json")"
  if [[ "$code" != "200" ]]; then
    fail_after_swap "controlled traffic test POST /api/v1/readiness/test failed (HTTP $code)"
  fi

  code="$(curl_api GET "$base/api/v1/readiness" "$token" "$ready_json")"
  if [[ "$code" != "200" ]]; then
    fail_after_swap "readiness query GET /api/v1/readiness failed (HTTP $code)"
  fi

  fill_card_from_readiness_json "$ready_json"
  local installed_ver="$RESOLVED_VERSION"
  if [[ -n "$READY_VERSION" && "$READY_VERSION" != "$installed_ver" ]]; then
    fail_after_swap "running Axion reports version $READY_VERSION but installed version is $installed_ver (restart did not apply the new binary)"
  fi
  case "$READY_STATE" in
    error|stopped|"")
      fail_after_swap "readiness state is '${READY_STATE:-missing}' after start" ;;
  esac
  if [[ "${READY_RESTART_PENDING:-false}" == "true" ]]; then
    fail_after_swap "restart_pending=true after restart (configured mode ${READY_CONFIGURED_MODE:-?} vs effective ${READY_EFFECTIVE_MODE:-?})"
  fi

  TEST_TRAVERSED="$(LC_ALL=C grep -o '"traversed"[[:space:]]*:[[:space:]]*\(true\|false\)' "$test_json" | head -n 1 | sed 's/.*:[[:space:]]*//')"
  TEST_PACKETS_DELTA="$(json_number_field "$test_json" packets_delta)"
  TEST_SENT="$(json_number_field "$test_json" datagrams_sent)"
  TEST_ERROR="$(json_string_field "$test_json" error)"
  TEST_NOTE="$(json_string_field "$test_json" note)"
  if [[ -n "$TEST_ERROR" ]]; then
    CARD_TEST="visibility probe not run: $TEST_ERROR"
  elif [[ "$TEST_TRAVERSED" == "true" ]]; then
    CARD_TEST="visibility probe traversed the selected path (${TEST_SENT:-?} datagrams sent, ${TEST_PACKETS_DELTA:-0} packets observed reaching the engine)"
  else
    CARD_TEST="visibility probe sent ${TEST_SENT:-?} datagrams, ${TEST_PACKETS_DELTA:-0} packets observed reaching the engine (see next action)"
  fi

  CARD_VERSION="$installed_ver"
  CARD_RUNNING_VERSION="$READY_VERSION"
  CARD_PROFILE="$PLAN_PROFILE"
  CARD_CONFIG_PATH="$CONFIG_FILE"
  CARD_BLOCKING="$(blocking_description "$PLAN_MODE" "$PLAN_PROFILE")"
  CARD_TOKEN_HINT="$(card_token_hint "$PLAN_PROFILE" "$PLAN_CONFIG_HAS_TOKEN")"
  PREREADY_NOTES=""
  apply_readiness_to_card
  ssh_forward_lines "$PLAN_API_BIND"
  if [[ "$PLAN_MODE" == "enforce" ]]; then
    CARD_BLOCKING="ON in configuration (mode=enforce); effective=$READY_EFFECTIVE_MODE; installer did not install nftables/NFQUEUE rules"
  fi
  if [[ -n "$TEST_NOTE" && "$TEST_TRAVERSED" == "true" ]]; then
    :
  fi
}

# ---------------------------------------------------------------------------
# Install execution
# ---------------------------------------------------------------------------
# Choose the installer copy used later by the root updater helper. A signed
# release archive carries the matching installer; local source builds use this
# script; a locally built portable bundle is reduced to its plain script body.
updater_installer_source() {
  if [[ -n "$VERIFIED_RELEASE_INSTALLER" && -f "$VERIFIED_RELEASE_INSTALLER" && ! -L "$VERIFIED_RELEASE_INSTALLER" ]]; then
    printf '%s' "$VERIFIED_RELEASE_INSTALLER"
    return 0
  fi
  if [[ -z "$BUNDLE_VERSION" ]]; then
    printf '%s' "$SCRIPT_PATH"
    return 0
  fi
  local plain="$TMP_DIR/updater-plain-install.sh"
  awk '
    /^# asset / { found = 1; exit }
    { lines[++n] = $0 }
    END {
      if (found && n > 0 && lines[n] == "exit 0") n--
      for (i = 1; i <= n; i++) {
        line = lines[i]
        if (line ~ /^BUNDLE_VERSION=/) line = "BUNDLE_VERSION=\"\""
        if (line ~ /^BUNDLE_BINARY_SHA=/) line = "BUNDLE_BINARY_SHA=\"\""
        print line
      }
    }
  ' "$SCRIPT_PATH" > "$plain" 2>/dev/null || true
  if [[ -s "$plain" ]] && grep -q '^main "\$@"' "$plain"; then
    printf '%s' "$plain"
  fi
}

install_updater_support() {
  [[ "$USE_SYSTEMD" == 1 ]] || return 0
  local src
  src="$(updater_installer_source)"
  if [[ -z "$src" || ! -f "$src" ]]; then
    die "could not prepare the protected installer copy for WebUI updates"
  fi

  ensure_dir "$UPDATER_LIB_DIR" 0755 "root:root"
  install_atomic "$src" "$UPDATER_INSTALLER_FILE" 0755 "root:root"
  log "installed protected updater installer copy: $UPDATER_INSTALLER_FILE"

  ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
  install_atomic "$TMP_DIR/unit/axion-updater.path" "$UPDATER_PATH_UNIT" 0644 "root:root"
  install_atomic "$TMP_DIR/unit/axion-updater.service" "$UPDATER_SERVICE_UNIT" 0644 "root:root"
  INSTALLED_UPDATER_THIS_RUN=1
  log "installed systemd updater units: axion-updater.path, axion-updater.service"

  local updater_root="${DESTDIR}/var/lib/axion-updater"
  ensure_dir "$updater_root" 0755 "root:root"
  ensure_dir "$UPDATER_REQUEST_DIR" 0730 "root:axion"
  ensure_dir "$UPDATER_STATE_DIR" 0750 "root:axion"
  chmod 0755 -- "$updater_root" 2>/dev/null || true
  chmod 0730 -- "$UPDATER_REQUEST_DIR" 2>/dev/null || true
  chmod 0750 -- "$UPDATER_STATE_DIR" 2>/dev/null || true
  if [[ -z "$DESTDIR" ]] && group_exists; then
    chown root:root -- "$updater_root" || die "failed to set ownership on $updater_root"
    chown root:axion -- "$UPDATER_REQUEST_DIR" || die "failed to set ownership on $UPDATER_REQUEST_DIR"
    chown root:axion -- "$UPDATER_STATE_DIR" || die "failed to set ownership on $UPDATER_STATE_DIR"
  fi

  local marker="$TMP_DIR/updater-helper.json"
  printf '{\n  "schema": 1,\n  "installed_version": "%s",\n  "managed": true\n}\n' \
    "${RESOLVED_VERSION:-$TARGET_VERSION}" > "$marker"
  chmod 0644 -- "$marker" 2>/dev/null || true
  install_atomic "$marker" "$UPDATER_STATE_DIR/helper.json" 0644 "root:root"
}

# ---------------------------------------------------------------------------
# Optional OpenTunnel remote dashboard access (https://github.com/anomalyco/opentunnel)
# ---------------------------------------------------------------------------
toml_patch_api_for_opentunnel() {
  local in="$1" out="$2" host="$3"
  awk -v host="$host" '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    function collect_strings(s,   n, i, c, val) {
      n = length(s); i = 1
      while (i <= n) {
        c = substr(s, i, 1)
        if (c != "\"") { i++; continue }
        i++
        val = ""
        while (i <= n) {
          c = substr(s, i, 1)
          if (c == "\\" && i < n) { val = val substr(s, i, 2); i += 2; continue }
          if (c == "\"") { i++; break }
          val = val c; i++
        }
        hosts[++host_n] = val
      }
    }
    function flush_hosts(   i, line, found) {
      if (hosts_done) return
      found = 0
      for (i = 1; i <= host_n; i++) {
        if (tolower(hosts[i]) == tolower(host)) found = 1
      }
      if (!found) hosts[++host_n] = host
      line = "allowed_hosts = ["
      for (i = 1; i <= host_n; i++) {
        if (i > 1) line = line ", "
        line = line "\"" hosts[i] "\""
      }
      line = line "]"
      print line
      hosts_done = 1
    }
    function close_api_section() {
      if (!hosts_done) flush_hosts()
      if (!cookie_done) { print "cookie_secure = true"; cookie_done = 1 }
      in_api = 0
    }
    BEGIN { in_api = 0; api_seen = 0; in_hosts = 0; host_n = 0; hosts_done = 0; cookie_done = 0 }
    {
      raw = $0
      line = trim($0)
      if (line ~ /^\[/) {
        if (in_api) close_api_section()
        if (line == "[api]") { in_api = 1; api_seen = 1 }
        print raw
        next
      }
      if (!in_api) { print raw; next }
      if (in_hosts) {
        collect_strings(line)
        if (index(line, "]") > 0) { in_hosts = 0; flush_hosts() }
        next
      }
      if (line ~ /^allowed_hosts[[:space:]]*=/) {
        val = line
        sub(/^allowed_hosts[[:space:]]*=[[:space:]]*/, "", val)
        collect_strings(val)
        if (index(val, "]") > 0) { flush_hosts() } else { in_hosts = 1 }
        next
      }
      if (line ~ /^cookie_secure[[:space:]]*=/) {
        next
      }
      print raw
    }
    END {
      if (in_api) {
        close_api_section()
      } else if (!api_seen) {
        if (NR > 0) print ""
        print "[api]"
        print "allowed_hosts = [\"" host "\"]"
        print "cookie_secure = true"
      }
    }
  ' "$in" > "$out"
}

render_opentunnel_unit() {
  local out="$1"
  cat > "$out" <<AXION_OPENTUNNEL_UNIT_EOF
[Unit]
Description=Axion dashboard OpenTunnel HTTPS tunnel
Documentation=https://github.com/anomalyco/opentunnel
After=network-online.target axion.service
Wants=network-online.target

[Service]
Type=simple
User=axion
Group=axion
UMask=0077
Environment=HOME=$INSTALLED_OPENTUNNEL_STATE_ROOT
Environment=XDG_CONFIG_HOME=$INSTALLED_OPENTUNNEL_STATE_ROOT/config
Environment=XDG_DATA_HOME=$INSTALLED_OPENTUNNEL_STATE_ROOT/data
Environment=XDG_STATE_HOME=$INSTALLED_OPENTUNNEL_STATE_ROOT/state
Environment=XDG_RUNTIME_DIR=/run/axion-opentunnel
ExecStart=$INSTALLED_OPENTUNNEL_BIN --profile $OPENTUNNEL_PROFILE serve
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
StateDirectory=axion-opentunnel
StateDirectoryMode=0700
RuntimeDirectory=axion-opentunnel
RuntimeDirectoryMode=0700

[Install]
WantedBy=multi-user.target
AXION_OPENTUNNEL_UNIT_EOF
}

install_opentunnel_cli() {
  local arch file base version dl expected actual
  if [[ -n "${OPENTUNNEL_BIN:-}" ]]; then
    [[ -f "$OPENTUNNEL_BIN" && -x "$OPENTUNNEL_BIN" ]] \
      || die "OPENTUNNEL_BIN is not an executable file: $OPENTUNNEL_BIN"
    "$OPENTUNNEL_BIN" --version >/dev/null 2>&1 \
      || die "OPENTUNNEL_BIN failed to run --version: $OPENTUNNEL_BIN"
    ensure_dir "${DESTDIR}${PREFIX}/lib/axion" 0755 "root:root"
    install_atomic "$OPENTUNNEL_BIN" "$OPENTUNNEL_BIN_PATH" 0755 "root:root"
    OPENTUNNEL_INSTALLED_CLI_THIS_RUN=1
    log "installed local OpenTunnel CLI: $OPENTUNNEL_BIN_PATH"
    return 0
  fi
  if [[ -x "$OPENTUNNEL_BIN_PATH" ]]; then
    "$OPENTUNNEL_BIN_PATH" --version >/dev/null 2>&1 \
      || die "existing OpenTunnel CLI at $OPENTUNNEL_BIN_PATH failed to run; remove it or set OPENTUNNEL_BIN"
    log "using installed OpenTunnel CLI: $OPENTUNNEL_BIN_PATH"
    return 0
  fi
  [[ "$OFFLINE" != 1 ]] \
    || die "--offline: OpenTunnel CLI is not installed at $OPENTUNNEL_BIN_PATH; pass OPENTUNNEL_BIN=/path/to/opentunnel or run without --offline"
  require_cmd curl
  require_cmd tar
  case "$ARCH" in
    x86_64) arch="x64" ;;
    aarch64) arch="arm64" ;;
    *) die "OpenTunnel CLI does not support architecture: $ARCH" ;;
  esac
  file="opentunnel-linux-$arch.tar.gz"
  if [[ -n "$OPENTUNNEL_VERSION" ]]; then
    version="${OPENTUNNEL_VERSION#v}"
    [[ "$version" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid OPENTUNNEL_VERSION: $OPENTUNNEL_VERSION"
    base="https://github.com/anomalyco/opentunnel/releases/download/v${version}"
  else
    base="https://github.com/anomalyco/opentunnel/releases/latest/download"
  fi
  dl="$TMP_DIR/opentunnel"
  rm -rf -- "$dl"
  mkdir -p -- "$dl"
  chmod 700 -- "$dl"
  log "downloading OpenTunnel CLI from $base"
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 180 \
    -o "$dl/$file" "$base/$file" \
    || die "failed to download OpenTunnel CLI: $base/$file"
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 60 \
    -o "$dl/SHA256SUMS" "$base/SHA256SUMS" \
    || die "failed to download OpenTunnel checksums: $base/SHA256SUMS"
  expected="$(awk -v f="$file" '{name=$2; sub(/^\*/, "", name); if (name == f) {print tolower($1); exit}}' "$dl/SHA256SUMS")"
  actual="$(sha256_file "$dl/$file")"
  [[ -n "$expected" ]] || die "OpenTunnel $file is not listed in SHA256SUMS; refusing to install"
  [[ "$actual" == "$expected" ]] \
    || die "OpenTunnel CLI SHA-256 mismatch: expected $expected, got $actual; refusing to install"
  tar -tzf "$dl/$file" > "$dl/members" 2>/dev/null \
    || die "OpenTunnel CLI archive is not a readable tar.gz: $file"
  if awk 'substr($0, 1, 1) == "/" || $0 ~ /(^|\/)\.\.(\/|$)/ { bad = 1 } END { exit bad ? 0 : 1 }' "$dl/members"; then
    die "OpenTunnel CLI archive contains an unsafe member path"
  fi
  tar --no-same-owner -xzf "$dl/$file" -C "$dl" opentunnel 2>/dev/null \
    || die "failed to extract opentunnel from $file"
  [[ -f "$dl/opentunnel" && ! -L "$dl/opentunnel" ]] \
    || die "OpenTunnel CLI archive did not contain a regular opentunnel binary"
  "$dl/opentunnel" --version >/dev/null 2>&1 \
    || die "downloaded OpenTunnel CLI failed to run on this host"
  ensure_dir "${DESTDIR}${PREFIX}/lib/axion" 0755 "root:root"
  install_atomic "$dl/opentunnel" "$OPENTUNNEL_BIN_PATH" 0755 "root:root"
  OPENTUNNEL_INSTALLED_CLI_THIS_RUN=1
  log "installed OpenTunnel CLI: $OPENTUNNEL_BIN_PATH (SHA-256 verified against SHA256SUMS)"
}

opentunnel_run_as_axion() {
  local runtime_dir="$1"
  shift
  command -v runuser >/dev/null 2>&1 \
    || die "runuser is required to run the OpenTunnel service as the axion user"
  runuser -u axion -- env \
    HOME="$INSTALLED_OPENTUNNEL_STATE_ROOT" \
    XDG_CONFIG_HOME="$INSTALLED_OPENTUNNEL_STATE_ROOT/config" \
    XDG_DATA_HOME="$INSTALLED_OPENTUNNEL_STATE_ROOT/data" \
    XDG_STATE_HOME="$INSTALLED_OPENTUNNEL_STATE_ROOT/state" \
    XDG_RUNTIME_DIR="$runtime_dir" \
    "$OPENTUNNEL_BIN_PATH" "$@"
}

opentunnel_provision_route() {
  local bind="$1" bind_host port target runtime args=() out rc url
  bind_host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  case "$bind_host" in
    localhost|0.0.0.0) bind_host="127.0.0.1" ;;
    ::) bind_host="::1" ;;
  esac
  target="${bind_host}:${port}"

  ensure_dir "$OPENTUNNEL_STATE_ROOT" 0700 "axion:axion"
  chmod 0700 -- "$OPENTUNNEL_STATE_ROOT" 2>/dev/null || true
  chown -R axion:axion -- "$OPENTUNNEL_STATE_ROOT" || die "failed to set ownership on $OPENTUNNEL_STATE_ROOT"
  runtime="$OPENTUNNEL_STATE_ROOT/provision-runtime"
  rm -rf -- "$runtime"
  mkdir -p -- "$runtime"
  chmod 700 -- "$runtime"
  chown axion:axion -- "$runtime"

  args=(--profile "$OPENTUNNEL_PROFILE" route add "$target")
  if [[ -n "$OPENTUNNEL_NAME" ]]; then
    args+=(--name "$OPENTUNNEL_NAME")
  fi
  log "provisioning OpenTunnel route for $target (certificate setup can take a few minutes)..."
  set +e
  out="$(opentunnel_run_as_axion "$runtime" "${args[@]}" 2>&1)"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]]; then
    opentunnel_run_as_axion "$runtime" --profile "$OPENTUNNEL_PROFILE" down >/dev/null 2>&1 || true
    rm -rf -- "$runtime"
    warn "OpenTunnel route setup failed: $out"
    return 1
  fi
  url="$(printf '%s\n' "$out" | grep -Eo 'https://[A-Za-z0-9.-]+' | tail -n 1 || true)"
  opentunnel_run_as_axion "$runtime" --profile "$OPENTUNNEL_PROFILE" down >/dev/null 2>&1 || true
  rm -rf -- "$runtime"
  if [[ ! "$url" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
    warn "OpenTunnel did not report an https:// route URL; got: $out"
    return 1
  fi
  OPENTUNNEL_URL="$url"
  OPENTUNNEL_HOST="${url#https://}"
  OPENTUNNEL_HOST="${OPENTUNNEL_HOST%%/*}"
  if [[ ! "$OPENTUNNEL_HOST" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
    warn "OpenTunnel returned an unexpected hostname: $OPENTUNNEL_HOST"
    return 1
  fi
  log "OpenTunnel route ready: $OPENTUNNEL_URL -> $target (profile $OPENTUNNEL_PROFILE)"
}

restore_opentunnel_config() {
  local backup="$1" was_active="$2"
  [[ -n "$backup" && -f "$backup" ]] || return 0
  install_atomic "$backup" "$CONFIG_FILE" 0640 "root:axion" || return 1
  log "restored previous Axion config after OpenTunnel setup failure"
  if [[ "$was_active" == 1 ]] && systemd_live; then
    systemctl restart axion.service >/dev/null 2>&1 || true
    wait_service_active 20 || true
  fi
  return 0
}

restore_opentunnel_unit() {
  local backup="$1" existed="$2" was_active="${3:-0}"
  if [[ "$existed" == 1 && -f "$backup" ]]; then
    install_atomic "$backup" "$OPENTUNNEL_UNIT_FILE" 0644 "root:root" || true
    if systemd_live; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      if [[ "$was_active" == 1 ]]; then
        systemctl restart axion-opentunnel.service >/dev/null 2>&1 || true
      fi
    fi
  else
    rm -f -- "$OPENTUNNEL_UNIT_FILE"
    if systemd_live; then
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
}

setup_opentunnel() {
  local bind="$PLAN_API_BIND" backup="$TMP_DIR/axion.toml.pre-opentunnel"
  local patched="$TMP_DIR/axion.toml.opentunnel" was_active=0 unit_installed=0
  local unit_backup="$TMP_DIR/axion-opentunnel.service.pre" unit_existed=0 unit_was_active=0
  local base token host code rc check_out
  if ! systemd_live; then
    warn "--opentunnel requires a live systemd host to run axion-opentunnel.service"
    return 1
  fi
  if [[ ! -f "$CONFIG_FILE" ]]; then
    warn "OpenTunnel setup requires an installed config: $CONFIG_FILE"
    return 1
  fi
  if ! config_has_token "$CONFIG_FILE"; then
    warn "OpenTunnel remote access requires api.token in $CONFIG_FILE; finish local setup/Quick Monitor first"
    return 1
  fi
  if ! id -u axion >/dev/null 2>&1; then
    warn "OpenTunnel setup requires the axion service user"
    return 1
  fi
  install_opentunnel_cli || return 1
  opentunnel_provision_route "$bind" || return 1
  host="$OPENTUNNEL_HOST"

  cp -- "$CONFIG_FILE" "$backup" || { warn "could not back up config before OpenTunnel patch"; return 1; }
  toml_patch_api_for_opentunnel "$CONFIG_FILE" "$patched" "$host" \
    || { warn "failed to prepare OpenTunnel config update"; return 1; }
  chmod 600 -- "$patched" 2>/dev/null || true
  if [[ -x "$BIN_FILE" ]]; then
    set +e
    check_out="$("$BIN_FILE" --config "$patched" config check 2>&1)"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
      warn "generated OpenTunnel config failed validation: $check_out"
      return 1
    fi
  fi
  if systemctl is-active --quiet axion.service 2>/dev/null; then was_active=1; fi
  install_atomic "$patched" "$CONFIG_FILE" 0640 "root:axion" \
    || { warn "failed to install OpenTunnel config update"; return 1; }

  if [[ "$was_active" == 1 || "$DO_START" == 1 ]]; then
    if systemctl restart axion.service >/dev/null 2>&1 && wait_service_active 20; then
      log "restarted axion.service to apply api.allowed_hosts and api.cookie_secure"
    else
      warn "axion.service did not restart cleanly after OpenTunnel config update"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
    base="$(api_base_url "$bind")"
    if command -v curl >/dev/null 2>&1; then
      if ! wait_http_health "$base" 20; then
        warn "Axion API health check failed after applying OpenTunnel config"
        restore_opentunnel_config "$backup" "$was_active"
        return 1
      fi
      token="$(read_installed_token)"
      check_out="$TMP_DIR/opentunnel-host-check.json"
      set +e
      code="$(printf 'header = "Host: %s"\nheader = "X-Axion-Token: %s"\n' "$host" "$token" \
        | curl -sS --max-time 15 -o "$check_out" -w '%{http_code}' -K - "$base/api/v1/readiness" 2>/dev/null)"
      set -e
      unset token
      if [[ "$code" != "200" ]]; then
        warn "Axion rejected the tunnel hostname $host against api.allowed_hosts (HTTP ${code:-000})"
        restore_opentunnel_config "$backup" "$was_active"
        return 1
      fi
      log "Axion accepts tunnel Host header $host (HTTP 200 from loopback)"
    fi
  else
    log "axion.service is not running; OpenTunnel config will apply on the next Axion start"
  fi

  render_opentunnel_unit "$TMP_DIR/axion-opentunnel.service"
  grep -qF "ExecStart=$INSTALLED_OPENTUNNEL_BIN --profile $OPENTUNNEL_PROFILE serve" "$TMP_DIR/axion-opentunnel.service" \
    || { warn "generated OpenTunnel unit is missing ExecStart"; restore_opentunnel_config "$backup" "$was_active"; return 1; }
  if [[ -f "$OPENTUNNEL_UNIT_FILE" ]]; then
    if cp -- "$OPENTUNNEL_UNIT_FILE" "$unit_backup"; then unit_existed=1; fi
    if systemctl is-active --quiet axion-opentunnel.service 2>/dev/null; then unit_was_active=1; fi
  fi
  ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
  install_atomic "$TMP_DIR/axion-opentunnel.service" "$OPENTUNNEL_UNIT_FILE" 0644 "root:root" \
    || { warn "failed to install $OPENTUNNEL_UNIT_FILE"; restore_opentunnel_config "$backup" "$was_active"; return 1; }
  unit_installed=1
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [[ "$ENABLE_SERVICE" == 1 ]]; then
    if ! systemctl enable axion-opentunnel.service >/dev/null 2>&1; then
      warn "could not enable axion-opentunnel.service at boot"
      restore_opentunnel_unit "$unit_backup" "$unit_existed" "$unit_was_active"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
  fi
  if [[ "$DO_START" == 1 ]]; then
    if ! systemctl restart axion-opentunnel.service >/dev/null 2>&1; then
      warn "could not start axion-opentunnel.service"
      systemctl disable --now axion-opentunnel.service >/dev/null 2>&1 || true
      restore_opentunnel_unit "$unit_backup" "$unit_existed" "$unit_was_active"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
    log "started axion-opentunnel.service"
  else
    log "installed axion-opentunnel.service (not started by request)"
  fi
  [[ "$unit_installed" == 1 ]] || true

  write_install_state
  log "OpenTunnel remote dashboard ready: $OPENTUNNEL_URL (management token still required)"
  echo
  echo "  ${GREEN}Remote dashboard:${RESET} $OPENTUNNEL_URL"
  echo "  Access token:     sudo cat $TOKEN_FILE  (keep both private; do not paste the token in the URL)"
  if [[ "$DO_START" != 1 ]]; then
    echo "  OpenTunnel starts with: sudo systemctl start axion-opentunnel"
  fi
  echo
  return 0
}

prepare_service_sources() {
  prepare_template_files
}

execute_install() {
  local config_owner="root:axion" config_dir_mode="0770"
  PREV_USER_EXISTED=0
  if id -u axion >/dev/null 2>&1; then PREV_USER_EXISTED=1; fi
  PREV_GROUP_EXISTED=0
  if group_exists; then PREV_GROUP_EXISTED=1; fi
  PREV_CONFIG_DIR_EXISTED=0
  if [[ -e "$CONFIG_DIR" ]]; then PREV_CONFIG_DIR_EXISTED=1; fi
  PREV_STATE_DIR_EXISTED=0
  if [[ -e "$STATE_DIR" ]]; then PREV_STATE_DIR_EXISTED=1; fi

  ensure_service_user
  if [[ -z "$DESTDIR" ]] && group_exists; then
    CONFIG_GROUP="axion"
    config_owner="root:axion"
    config_dir_mode="0770"
  else
    CONFIG_GROUP="root"
    config_owner=""
    config_dir_mode="0750"
  fi

  # Capture previous state before changing anything.
  PREV_SERVICE_ACTIVE=0
  PREV_ENABLED=0
  PREV_UPDATER_ENABLED=0
  if systemd_live; then
    if systemctl is-active --quiet axion.service 2>/dev/null; then PREV_SERVICE_ACTIVE=1; fi
    if systemctl is-enabled --quiet axion.service 2>/dev/null; then PREV_ENABLED=1; fi
    if systemctl is-enabled --quiet axion-updater.path 2>/dev/null; then PREV_UPDATER_ENABLED=1; fi
  fi

  create_backup_snapshot "" 1

  SWAP_ACTIVE=1
  ROLLBACK_DONE=0
  progress_event installing "Installing the verified Axion files"

  local bin_mode
  bin_mode="$(binary_mode_from_source "$RESOLVED_BINARY")"
  ensure_dir "$BIN_DIR" 0755 "root:root"
  install_atomic "$RESOLVED_BINARY" "$BIN_FILE" "$bin_mode" "root:root"
  INSTALLED_BIN_THIS_RUN=1
  log "installed binary: $BIN_FILE (mode $bin_mode, sha256 $RESOLVED_BINARY_SHA256)"

  if [[ "$CONFIG_WILL_INSTALL" == 1 ]]; then
    ensure_dir "$CONFIG_DIR" "$config_dir_mode" "$config_owner"
    install_atomic "$TEMP_CONFIG_FILE" "$CONFIG_FILE" 0640 "$config_owner"
    INSTALLED_CONFIG_THIS_RUN=1
    log "installed config: $CONFIG_FILE (mode 0640${config_owner:+, owner $config_owner})"
  else
    if [[ ! -d "$CONFIG_DIR" ]]; then
      ensure_dir "$CONFIG_DIR" "$config_dir_mode" "$config_owner"
    fi
    if is_real_install && group_exists; then
      if [[ "$(stat_mode_or "$CONFIG_FILE" 640)" != "640" || "$(stat -c '%U:%G' "$CONFIG_FILE" 2>/dev/null || true)" != "root:axion" ]]; then
        chown root:axion -- "$CONFIG_FILE" 2>/dev/null || true
        chmod 0640 -- "$CONFIG_FILE" 2>/dev/null || true
        log "normalized existing config ownership/mode to root:axion 0640 so the service can read it"
      fi
      if [[ "$PLAN_SETUP_WIZARD" == "true" ]]; then
        chmod 0770 -- "$CONFIG_DIR" 2>/dev/null || true
        chown root:axion -- "$CONFIG_DIR" 2>/dev/null || true
      fi
    fi
    log "keeping existing config content: $CONFIG_FILE"
  fi

  sync_token_copy "$CONFIG_FILE"

  ensure_dir "$MAN_DIR" 0755 "root:root"
  install_atomic "$MAN_SOURCE_FILE" "$MAN_FILE" 0644 "root:root"
  INSTALLED_MAN_THIS_RUN=1
  log "installed man page: $MAN_FILE"

  if [[ "$USE_SYSTEMD" == 1 ]]; then
    ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
    install_atomic "$TMP_DIR/unit/axion.service" "$SERVICE_FILE" 0644 "root:root"
    INSTALLED_UNIT_THIS_RUN=1
    log "installed systemd unit: $SERVICE_FILE ($UNIT_CAPS)"
  else
    log "skipped systemd unit (--no-systemd)"
  fi

  if [[ "$USE_SYSTEMD" == 1 ]]; then
    install_updater_support
  fi

  if [[ -z "$DESTDIR" ]]; then
    ensure_dir "$STATE_DIR" 0700 "axion:axion"
    if id -u axion >/dev/null 2>&1 && group_exists; then
      chmod 0700 -- "$STATE_DIR" 2>/dev/null || true
      chown axion:axion -- "$STATE_DIR" 2>/dev/null || true
    fi
  else
    ensure_dir "$STATE_DIR" 0700 ""
  fi

  if [[ "$USE_SYSTEMD" == 1 && -z "$DESTDIR" ]]; then
    if systemd_live; then
      systemctl daemon-reload || die "systemctl daemon-reload failed"
      if [[ "$ENABLE_SERVICE" == 1 ]]; then
        if systemctl enable axion.service >/dev/null 2>&1; then
          if [[ "$PREV_ENABLED" == 0 ]]; then ENABLED_THIS_RUN=1; fi
          log "enabled axion.service at boot"
        else
          fail_after_swap "could not enable axion.service at boot"
        fi
      else
        log "left boot enablement unchanged (--no-enable)"
      fi
      if [[ "$ENABLE_SERVICE" == 1 ]]; then
        if systemctl enable axion-updater.path >/dev/null 2>&1; then
          if [[ "$PREV_UPDATER_ENABLED" == 0 ]]; then UPDATER_ENABLED_THIS_RUN=1; fi
          log "enabled axion-updater.path at boot"
        else
          fail_after_swap "could not enable axion-updater.path at boot"
        fi
      fi
      if systemctl restart axion-updater.path >/dev/null 2>&1; then
        log "started the WebUI updater request watcher (axion-updater.path)"
      else
        fail_after_swap "could not start axion-updater.path; WebUI updates require the systemd path unit"
      fi
      if [[ "$DO_START" == 1 ]]; then
        log "starting/restarting axion.service..."
        progress_event restarting "Restarting axion.service"
        if systemctl restart axion.service >/dev/null 2>&1; then
          SERVICE_STARTED_THIS_RUN=1
        else
          warn "systemctl restart axion.service returned non-zero; verifying service state"
        fi
      else
        log "not starting axion.service (no-start policy / consent declined)"
      fi
    else
      log "systemd is not running on this host; unit installed but not enabled or started"
      warn "start manually when ready: sudo $INSTALLED_BIN --config $INSTALLED_CONFIG_FILE start"
    fi
  elif [[ "$USE_SYSTEMD" == 0 ]]; then
    if systemd_live && systemctl is-active --quiet axion.service 2>/dev/null; then
      warn "axion.service is still running the previous binary/unit; restart it manually to apply changes"
    fi
  else
    log "staged under $DESTDIR; skipped systemctl and service user creation"
  fi

  if [[ "$USE_SYSTEMD" == 1 && -z "$DESTDIR" ]] && systemd_live && [[ "$DO_START" == 1 ]]; then
    run_post_install_verification
  else
    if [[ "$ENFORCE_START_DECLINED" == 1 ]]; then
      populate_card_from_files "not-started"
    elif [[ -n "$DESTDIR" ]]; then
      populate_card_from_files "staged"
    elif [[ "$DO_START" != 1 ]]; then
      populate_card_from_files "not-started"
      CARD_SERVICE="installed, not started"
    else
      populate_card_from_files "installed"
      CARD_SERVICE="installed, systemd not live; not started"
      CARD_NEXT_ACTION="Start manually: sudo $INSTALLED_BIN --config $INSTALLED_CONFIG_FILE start"
    fi
  fi

  if systemd_live; then
    if systemctl is-active --quiet axion.service 2>/dev/null; then
      CARD_SERVICE="active (systemd)"
      CARD_RUNNING_VERSION="$("$BIN_FILE" --version 2>/dev/null | head -n 1 | awk '{print $2}' || true)"
    elif systemctl is-failed --quiet axion.service 2>/dev/null; then
      CARD_SERVICE="failed (systemd)"
    else
      [[ -n "$CARD_SERVICE" ]] || CARD_SERVICE="inactive (systemd)"
    fi
  fi

  write_install_state
  COMMITTED=1
  SWAP_ACTIVE=0
  log "installation complete${DESTDIR:+ (staged)}"

  if [[ "$ENFORCE_START_DECLINED" == 1 ]]; then
    echo "  ${YELLOW}Blocking configured: ENFORCE (mode=enforce)${RESET} - service start/restart was skipped for safety; run with --start or --yes when ready."
  fi
  print_status_card
  if [[ -z "$DESTDIR" && "$PLAN_SETUP_WIZARD" == "true" && "$USE_SYSTEMD" == 1 && "$DO_START" == 1 ]]; then
    echo "  Browser setup: open $CARD_CONSOLE_URL (or forward the port with the ssh command above) and complete the wizard."
    echo "                 Setup writes /etc/axion/axion.toml and will not expose the console publicly."
    echo
  fi
}

# ---------------------------------------------------------------------------
# Install / update / repair flow
# ---------------------------------------------------------------------------
print_preflight_summary() {
  section "Preflight"
  printf '  host:        %s %s' "$OS_NAME" "$ARCH"
  if [[ -n "$GLIBC_VER" ]]; then printf ' (glibc %s)' "$GLIBC_VER"; fi
  printf '\n'
  if [[ -n "$MEM_MB" ]]; then
    printf '  resources:   %s MiB free RAM' "$MEM_MB"
  else
    printf '  resources:   RAM unknown'
  fi
  printf '; %s\n' "$(describe_installation_state)"
  printf '  init:        %s\n' "$INIT_SYSTEM"
  if [[ -n "$SELECTED_INTERFACE" ]]; then
    printf '  interface:   %s (%s) - %s\n' "$SELECTED_INTERFACE" "$(interface_kind "$SELECTED_INTERFACE")" "$SELECTED_INTERFACE_REASON"
  else
    printf '  interface:   none found automatically\n'
  fi
  if [[ "${#IFACE_CANDIDATES[@]}" -gt 0 ]]; then
    local c kind list=""
    for c in "${IFACE_CANDIDATES[@]}"; do
      kind="$(interface_kind "$c")"
      if printf '%s\n' "${DEFAULT_IFS[@]}" | grep -qx "$c"; then
        list="${list}${list:+, }${c} (default route, ${kind})"
      else
        list="${list}${list:+, }${c} (${kind})"
      fi
    done
    printf '  candidates:  %s\n' "$list"
  fi
  if [[ "${#DEFAULT_IFS[@]}" -gt 1 ]]; then
    warn "multiple default-route interfaces detected: ${DEFAULT_IFS[*]}; selected ${DEFAULT_IFS[0]}"
  fi
  if [[ -z "$PLAN_API_BIND" ]]; then choose_default_api_bind; fi
  if port_in_use "$(bind_port_part "$PLAN_API_BIND")"; then
    if [[ "$STATE_KIND" == "existing" ]] && systemd_live && systemctl is-active --quiet axion.service 2>/dev/null; then
      printf '  API port:    %s (in use by the running axion.service, expected)\n' "$PLAN_API_BIND"
    else
      warn "API bind $PLAN_API_BIND is currently in use by another process; the service health check may fail and roll back"
    fi
  else
    printf '  API port:    %s is free (loopback only)\n' "$PLAN_API_BIND"
  fi
}

interactive_repeat_menu() {
  section "Existing installation detected"
  local planned_bind="$PLAN_API_BIND"
  if [[ -f "$CONFIG_FILE" ]]; then parse_plan_from_config "$CONFIG_FILE"; fi
  populate_card_from_files "installed"
  PLAN_API_BIND="$planned_bind"
  CARD_CONFIGURED_MODE="$PLAN_MODE"
  CARD_INTERFACE="$PLAN_INTERFACE"
  CARD_BACKEND="$PLAN_BACKEND"
  CARD_BLOCKING="$(blocking_description "$PLAN_MODE" "$PLAN_PROFILE")"
  CARD_NEXT_ACTION="Choose an action below."
  if systemd_live; then
    if systemctl is-active --quiet axion.service 2>/dev/null; then CARD_SERVICE="active (systemd)"; else CARD_SERVICE="inactive (systemd)"; fi
  elif [[ -n "$DESTDIR" ]]; then
    CARD_SERVICE="staged (systemd skipped)"
    CARD_READINESS="not verified (staged)"
  else
    CARD_SERVICE="not checked (systemd unavailable)"
  fi
  print_status_card

  echo "  What would you like to do?"
  if [[ "$STATE_KIND" == "partial" ]]; then
    echo "    1) Update / reinstall Axion to v$TARGET_VERSION (keep existing config)"
    echo "    2) Repair installation (recommended - fix files, permissions, token copy and unit)"
  else
    echo "    1) Update / reinstall Axion to v$TARGET_VERSION (keep existing config)"
    echo "    2) Repair installation (fix permissions, token copy and unit; keeps config and existing binary)"
  fi
  echo "    3) Roll back to latest known-good snapshot"
  echo "    4) Show diagnostics"
  echo "    5) Uninstall"
  echo "    6) Cancel"
  local default_choice="1"
  [[ "$STATE_KIND" == "partial" ]] && default_choice="2"
  local reply=""
  prompt_read reply "Select [${default_choice}]: " || reply="$default_choice"
  reply="${reply:-$default_choice}"
  case "$reply" in
    1|update|Update) ACTION="update" ;;
    2|repair|Repair) ACTION="repair" ;;
    3|rollback|Rollback)
      do_rollback
      exit $? ;;
    4|diagnostics|Diagnostics)
      do_diagnostics
      exit 0 ;;
    5|uninstall|Uninstall)
      do_uninstall
      exit $? ;;
    6|cancel|Cancel|c|C)
      log "cancelled; no changes made"
      exit 0 ;;
    *) warn "unrecognised choice '$reply'; cancelling"; exit 0 ;;
  esac
}

run_install_flow() {
  preflight_environment
  select_interface
  classify_installation
  prepare_template_files

  # Determine an early default API bind for planning; existing configs override later.
  if [[ -e "$CONFIG_FILE" && "$FORCE_CONFIG" == 0 ]]; then
    local existing_bind
    existing_bind="$(toml_get "$CONFIG_FILE" api bind)"
    PLAN_API_BIND="${existing_bind:-127.0.0.1:8787}"
  else
    choose_default_api_bind
  fi

  if [[ -z "$ACTION" ]]; then
    if [[ "$STATE_KIND" == "existing" || "$STATE_KIND" == "partial" ]]; then
      if [[ "$INTERACTIVE" == 1 ]]; then
        interactive_repeat_menu
      else
        if [[ "$STATE_KIND" == "partial" ]]; then
          ACTION="repair"
          log "partial installation detected; defaulting to repair (noninteractive)"
        else
          ACTION="update"
          log "existing installation detected; defaulting to update/reinstall (noninteractive)"
        fi
      fi
    else
      ACTION="install"
    fi
  fi

  print_preflight_summary

  handle_no_interface

  # Resolve and verify the artifact (downloads only when needed and allowed).
  resolve_artifact

  # Build the config plan (fresh/force generates; existing keeps).
  build_config_plan

  if [[ -n "$RESOLVED_BINARY" && -x "$RESOLVED_BINARY" ]]; then
    validate_plan_config
  fi

  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    if [[ "$PLAN_CONFIG_HAS_TOKEN" != 1 ]]; then
      die "--opentunnel requires a management token in the Axion config; --profile api-only has no token until browser setup is finished. Configure Quick Monitor or a token first."
    fi
    if [[ "$DRY_RUN" != 1 ]] && ! systemd_live; then
      die "--opentunnel requires a live systemd host to run the axion-opentunnel service"
    fi
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    # Set planned start summary only.
    decide_start_policy >/dev/null 2>&1 || true
    print_plan_summary
    echo "  dry-run:     no files, users, service state, tokens or firewall rules were changed."
    echo "  would start: $([[ "$DO_START" == 1 ]] && echo yes || echo no) (monitor configs start after consent; mode=enforce requires --start or --yes)"
    echo
    return 0
  fi

  consent_and_finalize_plan

  decide_start_policy
  if [[ "$DO_START" == 1 ]] && systemd_live; then
    require_cmd curl "Install curl so Axion can check the local service before completing setup."
  fi

  # Generate and validate the systemd unit before swapping files.
  local unit_out=""
  if [[ "$USE_SYSTEMD" == 1 ]]; then
    mkdir -p -- "$TMP_DIR/unit"
    unit_out="$TMP_DIR/unit/axion.service"
    generate_unit_file "$unit_out" "$UNIT_TEMPLATE_FILE"
    validate_generated_unit "$unit_out"
    generate_updater_units
  fi

  execute_install

  if [[ "$OPENTUNNEL_ENABLE" == 1 && "$DRY_RUN" != 1 ]]; then
    if ! setup_opentunnel; then
      warn "OpenTunnel remote dashboard setup failed; Axion is installed and remains available on loopback only."
      warn "Fix the issue above and re-run: sudo bash ./install.sh --update --opentunnel"
      exit 1
    fi
  fi
}

# ---------------------------------------------------------------------------
# --status
# ---------------------------------------------------------------------------
do_status() {
  init_colors
  if [[ ! -e "$BIN_FILE" && ! -e "$CONFIG_FILE" && ! -e "$SERVICE_FILE" && ! -e "$MAN_FILE" ]]; then
    echo "Axion is not installed at ${PREFIX:-/} (no binary, config, unit or man page found${DESTDIR:+ under $DESTDIR})."
    return 0
  fi
  if [[ -f "$CONFIG_FILE" ]]; then
    parse_plan_from_config "$CONFIG_FILE"
    if [[ "$PLAN_SETUP_WIZARD" == "true" || "$PLAN_BACKEND" == "none" ]]; then
      PLAN_PROFILE="api-only"
    else
      PLAN_PROFILE="existing"
    fi
  fi
  populate_card_from_files "$([[ -n "$DESTDIR" ]] && echo staged || echo installed)"
  local token="" code ready_json="$TMP_DIR/status-readiness.json"

  if systemd_live; then
    if systemctl is-active --quiet axion.service 2>/dev/null; then
      CARD_SERVICE="active (systemd)"
    elif systemctl is-failed --quiet axion.service 2>/dev/null; then
      CARD_SERVICE="failed (systemd)"
    else
      CARD_SERVICE="inactive (systemd)"
    fi
    local enabled_txt
    if systemctl is-enabled --quiet axion.service 2>/dev/null; then enabled_txt="enabled"; else enabled_txt="disabled"; fi
    CARD_SERVICE="$CARD_SERVICE, $enabled_txt at boot"
    if systemctl is-active --quiet axion.service 2>/dev/null && command -v curl >/dev/null 2>&1; then
      token="$(read_installed_token)"
      code="$(curl_api GET "$(api_base_url "$PLAN_API_BIND")/api/v1/readiness" "$token" "$ready_json")"
      if [[ "$code" == "200" ]]; then
        fill_card_from_readiness_json "$ready_json"
        apply_readiness_to_card
        CARD_PROFILE="$PLAN_PROFILE"
        CARD_CONFIG_PATH="$CONFIG_FILE"
        CARD_BLOCKING="$(blocking_description "$PLAN_MODE" "$PLAN_PROFILE")"
        [[ "$PLAN_MODE" == "enforce" ]] && CARD_BLOCKING="ON in configuration (mode=enforce); effective=$READY_EFFECTIVE_MODE; installer never installs nftables rules"
        CARD_TOKEN_HINT="$(card_token_hint "$PLAN_PROFILE" "$PLAN_CONFIG_HAS_TOKEN")"
        local state_label
        state_label="$(readiness_human_state "$READY_STATE")"
        CARD_READINESS="$state_label"
        if [[ -n "$READY_LAST_PACKET_AGE" ]]; then
          CARD_LAST_PACKET="${READY_LAST_PACKET_AGE} ms ago (${READY_PACKETS:-0} packets total)"
        fi
      else
        CARD_READINESS="API unreachable or token rejected (HTTP $code); run as root or check the service"
        CARD_EFFECTIVE_MODE="unknown"
        CARD_RESTART_PENDING="unknown"
        CARD_NEXT_ACTION="Inspect: sudo journalctl -u axion -n 50 --no-pager; check $CARD_CONSOLE_URL"
      fi
    fi
  elif [[ -n "$DESTDIR" ]]; then
    CARD_SERVICE="staged (systemd skipped)"
  else
    CARD_SERVICE="systemd not running"
  fi

  local good=""
  if [[ -r "$LATEST_GOOD_FILE" ]]; then
    local rel
    rel="$(head -n 1 "$LATEST_GOOD_FILE" 2>/dev/null || true)"
    if [[ -n "$rel" && -f "$BACKUP_ROOT/$rel/VERSION" ]]; then
      good="$(head -n 1 "$BACKUP_ROOT/$rel/VERSION" 2>/dev/null || true)"
    fi
  fi
  print_status_card
  if [[ -n "$good" ]]; then
    echo "  Rollback:     known-good snapshot available (v$good); restore with: sudo bash ./install.sh --rollback"
  else
    echo "  Rollback:     no known-good snapshot recorded yet"
  fi
  if [[ -d "$BACKUP_ROOT" ]]; then
    local count
    count="$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d ' ')"
    echo "  Backups:      $count snapshot(s) under $BACKUP_ROOT"
  fi
  echo "  Binary:       $BIN_FILE"
  echo "  Config:       $CONFIG_FILE"
  echo "  Unit:         $SERVICE_FILE"
  echo "  Man page:     $MAN_FILE"
  if [[ -f "$UPDATER_STATE_DIR/helper.json" && -f "$UPDATER_PATH_UNIT" ]]; then
    echo "  Updater:      WebUI updates enabled (axion-updater.path; helper marker present)"
  else
    echo "  Updater:      WebUI update helper not installed (run install.sh --repair)"
  fi
  echo "  State:        $STATE_DIR"
  echo
  return 0
}

# ---------------------------------------------------------------------------
# --diagnostics
# ---------------------------------------------------------------------------
do_diagnostics() {
  init_colors
  section "Axion diagnostics (redacted; tokens and config contents are not printed)"
  echo "  date:         $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "  kernel:       $(uname -srm 2>/dev/null || echo unknown)"
  echo "  arch:         $(detect_arch 2>/dev/null || echo unknown)"
  echo "  os:           $(detect_os_name)"
  local glibc
  if [[ "$(uname -s 2>/dev/null || echo unknown)" == "Linux" ]]; then
    glibc="$(detect_glibc || true)"
  else
    glibc=""
  fi
  echo "  glibc:        ${glibc:-unknown}"
  local mem
  mem="$(mem_available_mb || true)"
  echo "  free RAM:     ${mem:-unknown} MiB"
  echo "  free disk:    $(free_storage_mb "${DESTDIR}${PREFIX:-/}" 2>/dev/null || echo unknown) MiB"
  if systemd_live; then
    echo "  init:         systemd (live)"
  else
    echo "  init:         systemd not live / not found"
  fi
  local missing=() cmd
  for cmd in awk sed install mktemp sha256sum openssl tar curl ip systemctl flock runuser; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  echo "  optional/required tools missing: ${missing[*]:-none}"

  echo
  echo "  Interfaces:"
  mapfile -t DEFAULT_IFS < <(default_route_interfaces | awk '!seen[$0]++')
  mapfile -t IFACE_CANDIDATES < <(list_up_non_loopback_interfaces | awk '!seen[$0]++')
  if [[ "${#IFACE_CANDIDATES[@]}" -eq 0 ]]; then
    echo "    (none up/non-loopback)"
  else
    local c
    for c in "${IFACE_CANDIDATES[@]}"; do
      local marker=""
      printf '%s\n' "${DEFAULT_IFS[@]}" | grep -qx "$c" && marker=" [default route]"
      echo "    $c ($(interface_kind "$c"))$marker"
    done
  fi

  echo
  echo "  Installation files:"
  echo "    state: $(classify_installation >/dev/null 2>&1; echo "${STATE_KIND:-unknown}")"
  local f
  for f in "$BIN_FILE" "$CONFIG_FILE" "$TOKEN_FILE" "$SERVICE_FILE" "$MAN_FILE" "$INSTALL_STATE" "$UPDATER_INSTALLER_FILE" "$UPDATER_PATH_UNIT" "$UPDATER_SERVICE_UNIT" "$UPDATER_STATE_DIR/helper.json" "$OPENTUNNEL_UNIT_FILE" "$OPENTUNNEL_BIN_PATH"; do
    if [[ -e "$f" ]]; then
      echo "    $(stat -c '%a %U:%G %s bytes' "$f" 2>/dev/null || echo '?') $f"
    else
      echo "    missing $f"
    fi
  done
  if [[ -f "$CONFIG_FILE" ]]; then
    parse_plan_from_config "$CONFIG_FILE"
    local diag_remote diag_opentunnel="disabled"
    diag_remote="$(read_installed_opentunnel_url)"
    [[ -n "$diag_remote" ]] && diag_opentunnel="enabled"
    echo "    config summary: mode=$PLAN_MODE interface=${PLAN_INTERFACE:-none} backend=$PLAN_BACKEND bind=$PLAN_API_BIND setup_wizard=$PLAN_SETUP_WIZARD wireguard_enabled=$PLAN_WG_ENABLED token_configured=$PLAN_CONFIG_HAS_TOKEN opentunnel=$diag_opentunnel"
    if [[ -x "$BIN_FILE" ]]; then
      local out rc
      set +e
      out="$("$BIN_FILE" --config "$CONFIG_FILE" config check 2>&1)"
      rc=$?
      set -e
      if [[ "$rc" -eq 0 ]]; then echo "    config check: OK"; else echo "    config check: FAILED: $out"; fi
    fi
  fi
  if [[ -f "$SERVICE_FILE" ]]; then
    echo "    unit summary:"
    grep -E '^(# Managed by Axion install\.sh|ExecStart|User|Group|AmbientCapabilities|CapabilityBoundingSet|ProtectKernelTunables|ReadWritePaths|StateDirectory)=' "$SERVICE_FILE" 2>/dev/null | sed 's/^/      /' || true
  fi
  if [[ -x "$BIN_FILE" ]]; then
    echo "    installed binary: $("$BIN_FILE" --version 2>&1 | head -n 1 || echo 'failed to run')"
  fi
  if [[ -r "$LATEST_GOOD_FILE" ]]; then
    local rel
    rel="$(head -n 1 "$LATEST_GOOD_FILE" 2>/dev/null || true)"
    echo "    latest known-good backup: ${rel:-unknown} (version $(head -n 1 "$BACKUP_ROOT/$rel/VERSION" 2>/dev/null || echo unknown))"
  fi
  if [[ -d "$BACKUP_ROOT" ]]; then
    echo "    backups:"
    find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 10 | sed 's/^/      /' || true
  fi

  if systemd_live; then
    echo
    echo "  systemd:"
    echo "    active=$(systemctl is-active axion.service 2>/dev/null || true) enabled=$(systemctl is-enabled axion.service 2>/dev/null || true) failed=$(systemctl is-failed axion.service 2>/dev/null || true)"
    echo "    recent journal:"
    journalctl -u axion.service -n 15 --no-pager 2>/dev/null | sed 's/^/      /' || true
  fi

  if [[ -x "$BIN_FILE" && -f "$CONFIG_FILE" ]]; then
    echo
    echo "  Readiness (redacted JSON via installed binary; exits 2 until ready):"
    local rjson rrc
    set +e
    rjson="$("$BIN_FILE" --config "$CONFIG_FILE" readiness --json 2>&1)"
    rrc=$?
    set -e
    if [[ -n "$rjson" ]]; then
      printf '%s\n' "$rjson" | sed 's/^/    /' | head -n 80
    fi
    echo "    readiness exit code: $rrc"
    echo "  Doctor:"
    local djson drc
    set +e
    djson="$("$BIN_FILE" --config "$CONFIG_FILE" doctor --json 2>&1)"
    drc=$?
    set -e
    if [[ -n "$djson" ]]; then
      printf '%s\n' "$djson" | sed 's/^/    /' | head -n 60
    fi
    echo "    doctor exit code: $drc"
  fi
  echo
  echo "  Note: this report contains no management token or private keys. For a full redacted API"
  echo "  bundle while the service is running: curl with the token from /etc/axion/axion.token"
  echo "  against /api/v1/system/diagnostics."
  echo
  return 0
}

# ---------------------------------------------------------------------------
# --rollback
# ---------------------------------------------------------------------------
find_latest_known_good() {
  verify_backup_root || return 1
  local rel=""
  if [[ -r "$LATEST_GOOD_FILE" && ! -L "$LATEST_GOOD_FILE" ]]; then
    rel="$(head -n 1 "$LATEST_GOOD_FILE" 2>/dev/null | tr -d '\r\n' || true)"
    if [[ "$rel" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && "$rel" != "." && "$rel" != ".." ]] \
        && validate_snapshot_dir "$BACKUP_ROOT/$rel"; then
      printf '%s' "$BACKUP_ROOT/$rel"
      return 0
    fi
  fi
  local d
  while IFS= read -r d; do
    validate_snapshot_dir "$d" || continue
    if [[ -f "$d/KNOWN_GOOD" || -f "$d/axion" || -f "$d/axion.toml" ]]; then
      printf '%s' "$d"
      return 0
    fi
  done < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -r)
  return 1
}

do_rollback() {
  init_colors
  if [[ -z "$TMP_DIR" ]]; then init_temp_and_traps; fi
  if [[ "$DRY_RUN" != 1 ]]; then
    require_root
    acquire_lock
  fi
  local snapshot
  if ! snapshot="$(find_latest_known_good)"; then
    die "no known-good backup snapshot found under $BACKUP_ROOT; nothing to roll back to"
  fi
  local version="unknown"
  [[ -f "$snapshot/VERSION" ]] && version="$(head -n 1 "$snapshot/VERSION" 2>/dev/null || echo unknown)"
  log "latest known-good snapshot: $snapshot (version $version)"
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "dry-run: would restore binary, config, unit, man page and state from $snapshot and restart axion.service (no changes made)"
    return 0
  fi

  # Save the current (possibly broken) state without changing the known-good pointer.
  create_backup_snapshot "pre-rollback-" 0 || warn "could not snapshot current state before rollback"

  local prev_active=0
  if systemd_live && systemctl is-active --quiet axion.service 2>/dev/null; then prev_active=1; fi

  SWAP_ACTIVE=1
  ROLLBACK_DONE=0
  restore_snapshot "$snapshot" || fail_after_swap "failed to restore snapshot $snapshot"
  if [[ ! -x "$BIN_FILE" ]]; then
    fail_after_swap "restored snapshot has no executable binary at $BIN_FILE"
  fi
  local restored_out
  restored_out="$("$BIN_FILE" --version 2>&1 | head -n 1 || true)"
  log "restored binary: $restored_out"
  if [[ -f "$CONFIG_FILE" && -x "$BIN_FILE" ]]; then
    validate_config_with_binary "$BIN_FILE" "$CONFIG_FILE"
  fi

  if systemd_live; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [[ -f "$UPDATER_PATH_UNIT" ]]; then
      systemctl restart axion-updater.path >/dev/null 2>&1 || warn "could not restart axion-updater.path after rollback"
    else
      systemctl disable --now axion-updater.path >/dev/null 2>&1 || true
    fi
    if [[ -f "$SERVICE_FILE" ]]; then
      if systemctl restart axion.service >/dev/null 2>&1; then
        if wait_service_active 20; then
          log "axion.service restarted with the rolled-back installation"
        else
          COMMITTED=1
          SWAP_ACTIVE=0
          warn "files restored, but axion.service did not become active within 20s"
          show_journal_hint
          populate_card_from_files "installed"
          parse_plan_from_config "$CONFIG_FILE"
          populate_card_from_files "installed"
          print_status_card
          exit 1
        fi
      else
        COMMITTED=1
        SWAP_ACTIVE=0
        warn "files restored, but systemctl restart axion.service failed"
        show_journal_hint
        exit 1
      fi
    fi
  fi

  COMMITTED=1
  SWAP_ACTIVE=0
  populate_card_from_files "$([[ -n "$DESTDIR" ]] && echo staged || echo installed)"
  if [[ -f "$CONFIG_FILE" ]]; then
    parse_plan_from_config "$CONFIG_FILE"
    populate_card_from_files "$([[ -n "$DESTDIR" ]] && echo staged || echo installed)"
  fi
  if [[ "$PLAN_MODE" == "enforce" ]]; then
    warn "restored configuration has mode=enforce (inline blocking configured); the installer never installs nftables/NFQUEUE rules"
  fi
  if [[ -n "$DESTDIR" ]]; then
    CARD_SERVICE="staged rollback complete (systemd skipped)"
  elif systemd_live; then
    if systemctl is-active --quiet axion.service 2>/dev/null; then
      CARD_SERVICE="active (systemd)"
      if command -v curl >/dev/null 2>&1; then
        local rb_token rb_code rb_json="$TMP_DIR/rollback-readiness.json"
        rb_token="$(read_installed_token)"
        rb_code="$(curl_api GET "$(api_base_url "$PLAN_API_BIND")/api/v1/readiness" "$rb_token" "$rb_json")"
        if [[ "$rb_code" == "200" ]]; then
          fill_card_from_readiness_json "$rb_json"
          apply_readiness_to_card
          CARD_PROFILE="existing"
          CARD_CONFIG_PATH="$CONFIG_FILE"
          CARD_BLOCKING="$(blocking_description "$PLAN_MODE" "$CARD_PROFILE")"
          CARD_READINESS="$(readiness_human_state "$READY_STATE")"
          if [[ -n "$READY_LAST_PACKET_AGE" ]]; then
            CARD_LAST_PACKET="${READY_LAST_PACKET_AGE} ms ago (${READY_PACKETS:-0} packets total)"
          fi
        else
          CARD_READINESS="rolled back, readiness query unavailable (HTTP $rb_code)"
        fi
      fi
    else
      CARD_SERVICE="inactive (systemd)"
    fi
  fi
  CARD_NEXT_ACTION="Rolled back to v$version from $(basename -- "$snapshot"). Verify the console/readiness before changing policy."
  print_status_card
  return 0
}

# ---------------------------------------------------------------------------
# --uninstall
# ---------------------------------------------------------------------------
do_uninstall() {
  init_colors
  if [[ -z "$TMP_DIR" ]]; then init_temp_and_traps; fi
  if [[ "$DRY_RUN" != 1 ]]; then
    require_root
    acquire_lock
  fi

  if [[ "$PURGE" == 1 && "$DRY_RUN" != 1 ]]; then
    if [[ "$YES" != 1 ]]; then
      if [[ "$INTERACTIVE" != 1 ]]; then
        die "refusing --purge in noninteractive mode without --yes (config, state and user would be permanently removed)"
      fi
      echo "  --purge permanently removes:"
      echo "    $CONFIG_DIR (config and root-only token copy)"
      echo "    $STATE_DIR (audit, config backups, WireGuard keys, PCAP jobs)"
      echo "    $BACKUP_ROOT (root-only installer snapshots and purge/rollback backups)"
      if [[ -z "$DESTDIR" ]]; then echo "    axion system user and group"; fi
      local reply=""
      prompt_read reply "Type 'purge' to confirm: " || reply=""
      if [[ "$reply" != "purge" ]]; then
        log "purge not confirmed; nothing was removed"
        return 0
      fi
    fi
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    echo "dry-run: would stop/disable axion.service and axion-updater.path, remove $BIN_FILE, $MAN_FILE, $SERVICE_FILE, updater units, protected installer copy and /var/lib/axion-updater"
    if [[ "$PURGE" == 1 ]]; then
      echo "dry-run: would also remove $CONFIG_DIR, $STATE_DIR, $BACKUP_ROOT${DESTDIR:+ (staged; no user removal)}${DESTDIR:- and the axion user/group}"
    else
      echo "dry-run: would keep $CONFIG_FILE, $TOKEN_FILE, $STATE_DIR and the axion user/group"
    fi
    return 0
  fi

  if systemd_live; then
    if systemctl is-active --quiet axion-updater.path 2>/dev/null || systemctl is-enabled --quiet axion-updater.path 2>/dev/null; then
      systemctl disable --now axion-updater.path >/dev/null 2>&1 || true
      log "stopped and disabled axion-updater.path"
    fi
    if systemctl is-active --quiet axion-opentunnel.service 2>/dev/null || systemctl is-enabled --quiet axion-opentunnel.service 2>/dev/null; then
      systemctl disable --now axion-opentunnel.service >/dev/null 2>&1 || true
      log "stopped and disabled axion-opentunnel.service"
    fi
    if systemctl is-active --quiet axion.service 2>/dev/null || systemctl is-enabled --quiet axion.service 2>/dev/null; then
      systemctl disable --now axion.service >/dev/null 2>&1 || true
      log "stopped and disabled axion.service"
    fi
  fi

  local purge_backup=""
  if [[ "$PURGE" == 1 && -z "$DESTDIR" ]]; then
    local ts
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    purge_backup="/root/axion-purge-backup-${ts}.tar.gz"
    local paths=()
    [[ -d /etc/axion ]] && paths+=("etc/axion")
    [[ -d /var/lib/axion ]] && paths+=("var/lib/axion")
    [[ -d /var/lib/axion-install-backups ]] && paths+=("var/lib/axion-install-backups")
    [[ -d /var/lib/axion-updater ]] && paths+=("var/lib/axion-updater")
    [[ -d /var/lib/axion-opentunnel ]] && paths+=("var/lib/axion-opentunnel")
    [[ -f /etc/systemd/system/axion.service ]] && paths+=("etc/systemd/system/axion.service")
    [[ -f /etc/systemd/system/axion-updater.path ]] && paths+=("etc/systemd/system/axion-updater.path")
    [[ -f /etc/systemd/system/axion-updater.service ]] && paths+=("etc/systemd/system/axion-updater.service")
    [[ -f /etc/systemd/system/axion-opentunnel.service ]] && paths+=("etc/systemd/system/axion-opentunnel.service")
    if [[ "${#paths[@]}" -gt 0 ]]; then
      if ! (umask 077 && tar -czf "$purge_backup" -C / "${paths[@]}") 2>/dev/null; then
        die "could not create purge backup archive $purge_backup; refusing to purge without a backup (free space or set a writable /root, then retry)"
      fi
      chmod 600 -- "$purge_backup" 2>/dev/null || true
      if [[ -f "$purge_backup" ]]; then
        log "purge backup (contains secrets, root-only 0600): $purge_backup"
      fi
    fi
  fi

  rm -f -- "$BIN_FILE" "$MAN_FILE" "$SERVICE_FILE" "$UPDATER_PATH_UNIT" "$UPDATER_SERVICE_UNIT" "$UPDATER_INSTALLER_FILE" "$OPENTUNNEL_UNIT_FILE" "$OPENTUNNEL_BIN_PATH"
  rm -rf -- "${DESTDIR}/var/lib/axion-updater" 2>/dev/null || true
  rmdir -- "$UPDATER_LIB_DIR" 2>/dev/null || true
  log "removed (if present): $BIN_FILE, $MAN_FILE, $SERVICE_FILE, updater helper support and OpenTunnel service/binary"

  if [[ "$PURGE" == 1 ]]; then
    rm -rf -- "$CONFIG_DIR" "$STATE_DIR" "$BACKUP_ROOT" "${DESTDIR}/var/lib/axion-updater" "$OPENTUNNEL_STATE_ROOT"
    log "removed config/state/installer backups: $CONFIG_DIR, $STATE_DIR, $BACKUP_ROOT, $OPENTUNNEL_STATE_ROOT"
    if [[ -z "$DESTDIR" ]]; then
      if id -u axion >/dev/null 2>&1; then
        userdel axion >/dev/null 2>&1 || warn "could not remove user axion (remove manually if desired)"
        log "removed system user axion (if it had no remaining processes/files)"
      fi
      if group_exists; then
        groupdel axion >/dev/null 2>&1 || warn "could not remove group axion"
      fi
    fi
  else
    if [[ -n "$DESTDIR" ]]; then
      log "kept staged config ($CONFIG_FILE), token copy ($TOKEN_FILE) and state ($STATE_DIR); pass --purge to remove them"
    else
      log "kept config ($CONFIG_FILE), root-only token copy ($TOKEN_FILE), state ($STATE_DIR) and the axion system user/group"
      echo "[axion] to remove everything later: sudo bash ./install.sh --uninstall --purge --yes"
    fi
  fi

  if systemd_live; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f -- "$LOCK_FILE" 2>/dev/null || true
  return 0
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
SCRIPT_PATH="${BASH_SOURCE[0]}"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd -P)"

main() {
  parse_args "$@"
  init_colors
  finalize_paths
  if [[ "$EUID" != 0 && "$INTERACTIVE" == 1 && "$DRY_RUN" == 0 && -z "$DESTDIR" ]]; then
    case "$ACTION" in
      status|diagnostics|bundle) ;;
      *)
        require_cmd sudo "Run the installer as root or use --dry-run for a preview."
        log "Axion needs administrator access to manage the system service. You can review the plan before installation."
        local defaults=(--prefix "${PREFIX:-/}")
        if [[ "$VERSION_PINNED" == 1 ]]; then defaults+=(--version "$TARGET_VERSION"); fi
        exec sudo -- bash "$SCRIPT_PATH" "${defaults[@]}" "$@" ;;
    esac
  fi
  init_temp_and_traps

  case "$ACTION" in
    bundle)
      create_bundle
      return 0 ;;
    status)
      do_status
      return 0 ;;
    diagnostics)
      do_diagnostics
      return 0 ;;
  esac

  require_root
  if [[ "$DRY_RUN" != 1 ]]; then
    acquire_lock
  fi

  case "$ACTION" in
    uninstall)
      do_uninstall
      return 0 ;;
    rollback)
      do_rollback
      return 0 ;;
  esac

  run_install_flow
}

main "$@"
