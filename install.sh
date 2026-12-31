#!/usr/bin/env bash
# Axion detection-only standalone installer.
#
# Installs a passive, detection-only Axion service on Linux (x86_64/aarch64).
# The default profile is Quick Monitor: loopback console on 127.0.0.1:8787,
# passive capture on the selected interface, no blocking or firewall changes.
# Optional --opentunnel exposes the loopback console through an OpenTunnel
# HTTPS route (https://github.com/anomalyco/opentunnel).
#
# Usage:
#   sudo ./install.sh [options]
#   sudo ./install.sh --binary ./axion --interface eth0 --yes
#   sudo ./install.sh --status | --check | --repair | --uninstall [--purge]
set -euo pipefail
umask 077

INSTALLER_VERSION="2.5.1"
DEFAULT_PORT="8787"
DEFAULT_PREFIX="/usr/local"
DEFAULT_CONFIG="/etc/axion/axion.toml"
DEFAULT_TOKEN_FILE="/etc/axion/axion.token"
BACKUP_ROOT="/var/lib/axion-install-backups"

PREFIX="${PREFIX:-$DEFAULT_PREFIX}"
DESTDIR="${DESTDIR:-}"
CONFIG_PATH="$DEFAULT_CONFIG"
TOKEN_PATH="$DEFAULT_TOKEN_FILE"
ACTION="install"
ACTION_SET=0
BINARY_FILE=""
ARCHIVE_FILE=""
INTERFACE_OPT=""
API_PORT="$DEFAULT_PORT"
PORT_FLAG=0
LOG_LEVEL="info"
PROMISCUOUS=1
INCLUDE_OUTGOING=1
FORCE_CONFIG=0
YES=0
DRY_RUN=0
OFFLINE=0
USE_SYSTEMD=1
ENABLE_SERVICE=1
START_SERVICE=1
PURGE=0
QUIET=0
NO_COLOR_FLAG=0
OPENTUNNEL_ENABLE=0
OPENTUNNEL_NAME=""
OPENTUNNEL_URL=""
OPENTUNNEL_HOST=""
OPENTUNNEL_VERSION="${OPENTUNNEL_VERSION:-}"
OPENTUNNEL_BIN="${OPENTUNNEL_BIN:-}"
OPENTUNNEL_PROFILE="axion"

BOLD=""
DIM=""
CYAN=""
GREEN=""
YELLOW=""
RED=""
RESET=""

TMP_DIR=""
INTERACTIVE=0

usage() {
  cat <<'EOF'
Axion detection-only installer (passive capture, no blocking).

Install options:
  --binary FILE        Install this prebuilt axion binary.
  --archive FILE       Install axion from a local .tar.gz release archive.
  --interface IFACE    Capture interface (default: auto-detect default route).
  --port PORT          Loopback console/API port (default: 8787).
  --log-level LEVEL    trace | debug | info | warn | error (default: info).
  --no-promiscuous     Do not enable promiscuous capture mode.
  --no-outgoing        Do not capture outgoing packets.
  --config FILE        Configuration path (default: /etc/axion/axion.toml).
  --prefix DIR         Install prefix (default: /usr/local).
  --destdir DIR        Stage files under DIR instead of the live root.
  --force-config       Replace an existing configuration (a backup is kept).
  --offline            Never access the network (local artifacts only).

Remote access (optional, opt-in):
  --opentunnel         Expose the loopback console through an OpenTunnel HTTPS
                       route (https://github.com/anomalyco/opentunnel).
                       Installs the OpenTunnel CLI under /usr/local/lib/axion,
                       runs it as the unprivileged axion user under
                       axion-opentunnel.service, adds the HTTPS hostname to
                       api.allowed_hosts and enables api.cookie_secure. The
                       dashboard still requires the management token.
  --opentunnel-name NAME
                       Optional route label (lowercase DNS label or @ for the
                       bare tunnel hostname). Default is an unguessable random
                       16-character name. Requires --opentunnel.
  --opentunnel-version VERSION
                       Pin the OpenTunnel CLI release (default: latest).
  --opentunnel-bin FILE
                       Use a local OpenTunnel CLI binary instead of downloading.

Service and behavior:
  --no-systemd         Do not install or manage a systemd unit.
  --no-enable          Do not enable the systemd service at boot.
  --no-start           Do not start the service after installation.
  --yes, --non-interactive
                       Accept defaults without prompting.
  --dry-run            Print the plan without changing files.
  --quiet              Reduce installer decoration and progress output.
  --no-color           Disable ANSI colors (also honors NO_COLOR).
  --check              Run a read-only preflight environment check.
  --status             Show installation, service and OpenTunnel status.
  --repair             Repair ownership, permissions, token copy and units.
  --uninstall          Remove binary, unit and man page; keep config/state.
  --purge              With --uninstall, also remove config/state/service user
                       after a root-only backup under /root.
  --version            Print installer version.
  -h, --help           Show this help.

Environment:
  PREFIX, NO_COLOR, OPENTUNNEL_VERSION, OPENTUNNEL_BIN

Axion is detection-only: this installer never installs nftables/NFQUEUE rules,
never grants CAP_NET_ADMIN and never configures WireGuard or Pi-hole.
EOF
}

setup_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" && "$NO_COLOR_FLAG" == 0 && "${TERM:-dumb}" != "dumb" ]]; then
    BOLD=$'\033[1m'
    DIM=$'\033[2m'
    CYAN=$'\033[36m'
    GREEN=$'\033[32m'
    YELLOW=$'\033[33m'
    RED=$'\033[31m'
    RESET=$'\033[0m'
  else
    BOLD=""
    DIM=""
    CYAN=""
    GREEN=""
    YELLOW=""
    RED=""
    RESET=""
  fi
}

show_banner() {
  [[ "$QUIET" == 1 ]] && return 0
  printf '\n%s%s' "$CYAN" "$BOLD"
  cat <<'EOF'
     _    __  __ ___ ___  _   _
    / \   \ \/ /|_ _/ _ \| \ | |
   / _ \   \  /  | || | | |  \| |
  / ___ \  /  \  | || |_| | |\  |
 /_/   \_\/_/\_\|___\___/|_| \_|
EOF
  printf '%s\n' "$RESET"
  printf '  %sDetection-only DPI engine%s  %s|  installer v%s%s\n\n' \
    "$BOLD" "$RESET" "$DIM" "$INSTALLER_VERSION" "$RESET"
}

log() {
  [[ "$QUIET" == 1 ]] && return 0
  printf '%s==>%s %s\n' "$CYAN$BOLD" "$RESET" "$*"
}

ok() {
  [[ "$QUIET" == 1 ]] && return 0
  printf '  %s[ok]%s %s\n' "$GREEN" "$RESET" "$*"
}

warn() { printf '%swarning:%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die() { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

set_action() {
  local next="$1"
  if [[ "$ACTION_SET" == 1 && "$ACTION" != "$next" ]]; then
    die "multiple actions requested (already '$ACTION', got '$next')"
  fi
  ACTION="$next"
  ACTION_SET=1
}

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }
have_cmd() { command -v "$1" >/dev/null 2>&1; }

run_or_echo() {
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# Normalize --option=value forms before the main parser.
if [[ $# -gt 0 ]]; then
  parsed_args=()
  for arg in "$@"; do
    case "$arg" in
      --binary=*|--archive=*|--interface=*|--config=*|--prefix=*|--destdir=*|--port=*|--log-level=*|--opentunnel-name=*|--opentunnel-version=*|--opentunnel-bin=*)
        parsed_args+=("${arg%%=*}" "${arg#*=}")
        ;;
      *)
        parsed_args+=("$arg")
        ;;
    esac
  done
  set -- "${parsed_args[@]}"
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) [[ $# -ge 2 ]] || die "--binary requires a file"; BINARY_FILE="$2"; shift 2 ;;
    --archive) [[ $# -ge 2 ]] || die "--archive requires a file"; ARCHIVE_FILE="$2"; shift 2 ;;
    --interface) [[ $# -ge 2 ]] || die "--interface requires an interface"; INTERFACE_OPT="$2"; shift 2 ;;
    --config) [[ $# -ge 2 ]] || die "--config requires a path"; CONFIG_PATH="$2"; shift 2 ;;
    --prefix) [[ $# -ge 2 ]] || die "--prefix requires a directory"; PREFIX="$2"; shift 2 ;;
    --destdir) [[ $# -ge 2 ]] || die "--destdir requires a directory"; DESTDIR="$2"; shift 2 ;;
    --port) [[ $# -ge 2 ]] || die "--port requires a number"; API_PORT="$2"; PORT_FLAG=1; shift 2 ;;
    --log-level) [[ $# -ge 2 ]] || die "--log-level requires a level"; LOG_LEVEL="$2"; shift 2 ;;
    --no-promiscuous) PROMISCUOUS=0; shift ;;
    --no-outgoing) INCLUDE_OUTGOING=0; shift ;;
    --opentunnel) OPENTUNNEL_ENABLE=1; shift ;;
    --opentunnel-name)
      [[ $# -ge 2 && -n "$2" ]] || die "--opentunnel-name requires a route label"
      OPENTUNNEL_NAME="$2"; shift 2
      ;;
    --opentunnel-version)
      [[ $# -ge 2 && -n "$2" ]] || die "--opentunnel-version requires a version"
      OPENTUNNEL_VERSION="$2"; shift 2
      ;;
    --opentunnel-bin)
      [[ $# -ge 2 && -n "$2" ]] || die "--opentunnel-bin requires a file"
      OPENTUNNEL_BIN="$2"; shift 2
      ;;
    --force-config) FORCE_CONFIG=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --yes|-y) YES=1; shift ;;
    --non-interactive) YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-systemd) USE_SYSTEMD=0; shift ;;
    --no-enable) ENABLE_SERVICE=0; shift ;;
    --no-start) START_SERVICE=0; shift ;;
    --quiet) QUIET=1; shift ;;
    --no-color) NO_COLOR_FLAG=1; shift ;;
    --status) set_action status; shift ;;
    --check) set_action check; shift ;;
    --repair) set_action repair; shift ;;
    --uninstall) set_action uninstall; shift ;;
    --purge) PURGE=1; shift ;;
    --version) set_action version; shift ;;
    -h|--help) set_action help; shift ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

setup_colors

case "$ACTION" in
  version) printf '%s\n' "$INSTALLER_VERSION"; exit 0 ;;
  help) show_banner; usage; exit 0 ;;
esac

if [[ "$PURGE" == 1 && "$ACTION" != "uninstall" ]]; then
  die "--purge requires --uninstall"
fi

port_is_valid() {
  local p="$1"
  [[ "$p" =~ ^[0-9]{1,5}$ ]] || return 1
  (( 10#$p >= 1 && 10#$p <= 65535 ))
}

port_is_valid "$API_PORT" || die "invalid --port: $API_PORT (expected 1-65535)"
API_PORT=$((10#$API_PORT))

case "${LOG_LEVEL,,}" in
  trace|debug|info|warn|error) LOG_LEVEL="${LOG_LEVEL,,}" ;;
  *) die "invalid --log-level: $LOG_LEVEL (use trace, debug, info, warn or error)" ;;
esac

if [[ -n "$OPENTUNNEL_NAME" && "$OPENTUNNEL_ENABLE" != 1 ]]; then
  die "--opentunnel-name requires --opentunnel"
fi
if [[ -n "$OPENTUNNEL_NAME" && "$OPENTUNNEL_NAME" != "@" && ! "$OPENTUNNEL_NAME" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
  die "invalid --opentunnel-name: $OPENTUNNEL_NAME (use @ or a lowercase DNS label)"
fi
if [[ -n "$OPENTUNNEL_VERSION" ]]; then
  OPENTUNNEL_VERSION="${OPENTUNNEL_VERSION#v}"
  [[ "$OPENTUNNEL_VERSION" =~ ^[A-Za-z0-9._-]+$ ]] \
    || die "invalid --opentunnel-version: $OPENTUNNEL_VERSION"
fi
if [[ -n "$OPENTUNNEL_BIN" && ( ! -f "$OPENTUNNEL_BIN" || ! -x "$OPENTUNNEL_BIN" ) ]]; then
  die "OpenTunnel binary is not an executable file: $OPENTUNNEL_BIN"
fi
if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
  if [[ "$USE_SYSTEMD" != 1 ]]; then
    die "--opentunnel requires the systemd unit; do not combine it with --no-systemd"
  fi
  if [[ -n "$DESTDIR" && "$DRY_RUN" != 1 ]]; then
    die "--opentunnel must run on the target host; it cannot be staged with --destdir"
  fi
fi

if [[ -t 0 && -t 1 && "$YES" == 0 && "$DRY_RUN" == 0 && "$QUIET" == 0 ]]; then
  INTERACTIVE=1
else
  INTERACTIVE=0
fi
if [[ -n "$DESTDIR" ]]; then
  DESTDIR="${DESTDIR%/}"
fi

detect_arch() {
  case "$(uname -m 2>/dev/null || echo unknown)" in
    x86_64|amd64) printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *) uname -m 2>/dev/null || printf 'unknown' ;;
  esac
}
ARCH="$(detect_arch)"

SERVICE_NAME="axion.service"
OPENTUNNEL_SERVICE="axion-opentunnel.service"
SYSTEMD_DIR="/etc/systemd/system"
BIN_DIR="$PREFIX/bin"
MAN_DIR="$PREFIX/share/man/man1"
UNIT_PATH="$SYSTEMD_DIR/$SERVICE_NAME"
LIVE_BIN_DIR="${DESTDIR}${BIN_DIR}"
LIVE_MAN_DIR="${DESTDIR}${MAN_DIR}"
LIVE_SYSTEMD_DIR="${DESTDIR}${SYSTEMD_DIR}"
LIVE_BIN="${LIVE_BIN_DIR}/axion"
LIVE_CONFIG="${DESTDIR}${CONFIG_PATH}"
LIVE_TOKEN="${DESTDIR}${TOKEN_PATH}"
LIVE_UNIT="${DESTDIR}${UNIT_PATH}"
LIVE_MAN="${LIVE_MAN_DIR}/axion.1"
LIVE_BACKUP_ROOT="${DESTDIR}${BACKUP_ROOT}"
INSTALL_STATE="${LIVE_BACKUP_ROOT}/install-state.env"
OPENTUNNEL_BIN_PATH="${DESTDIR}${PREFIX}/lib/axion/opentunnel"
INSTALLED_OPENTUNNEL_BIN="${PREFIX}/lib/axion/opentunnel"
OPENTUNNEL_STATE_ROOT="${DESTDIR}/var/lib/axion-opentunnel"
INSTALLED_OPENTUNNEL_STATE_ROOT="/var/lib/axion-opentunnel"
OPENTUNNEL_UNIT_FILE="${LIVE_SYSTEMD_DIR}/axion-opentunnel.service"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/axion-install.XXXXXX")"
cleanup() {
  [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]] && rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

systemd_available() {
  [[ "$USE_SYSTEMD" == 1 && -z "$DESTDIR" ]] || return 1
  have_cmd systemctl || return 1
  [[ -d /run/systemd/system ]]
}

write_atomic() {
  local target="$1" mode="$2" owner="$3" group="$4" tmp
  mkdir -p -- "$(dirname -- "$target")"
  tmp="$(mktemp "${target}.tmp.XXXXXX")"
  cat > "$tmp"
  chmod "$mode" "$tmp"
  if [[ -z "$DESTDIR" && "$(id -u)" == 0 ]]; then
    chown "$owner:$group" "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$target"
}

ensure_dir() {
  local dir="$1" mode="$2" owner="${3:-root:root}"
  if [[ -L "$dir" ]]; then
    die "refusing symlinked directory: $dir"
  fi
  if [[ ! -d "$dir" ]]; then
    mkdir -p -- "$dir" || die "failed to create directory $dir"
    chmod "$mode" -- "$dir" 2>/dev/null || true
    if [[ -z "$DESTDIR" && "$(id -u)" == 0 ]]; then
      chown "$owner" -- "$dir" 2>/dev/null || true
    fi
  fi
}

sha256_file() {
  need_cmd sha256sum
  sha256sum -- "$1" | awk '{print $1}'
}

file_exists_nonempty() { [[ -s "$1" ]]; }

detect_interface() {
  local iface=""
  if have_cmd ip; then
    iface="$(ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
  fi
  if [[ -z "$iface" && -r /proc/net/route ]]; then
    iface="$(awk 'NR > 1 && $2 == "00000000" {print $1; exit}' /proc/net/route 2>/dev/null || true)"
  fi
  if [[ -z "$iface" && -d /sys/class/net ]]; then
    for candidate in /sys/class/net/*; do
      local name
      name="$(basename "$candidate")"
      [[ "$name" == "lo" ]] && continue
      if [[ -e "$candidate/device" ]]; then iface="$name"; break; fi
    done
  fi
  if [[ -z "$iface" && -d /sys/class/net ]]; then
    for candidate in /sys/class/net/*; do
      local name
      name="$(basename "$candidate")"
      [[ "$name" == "lo" ]] && continue
      iface="$name"; break
    done
  fi
  printf '%s' "${iface:-eth0}"
}

list_interfaces() {
  local candidate name
  if [[ -d /sys/class/net ]]; then
    for candidate in /sys/class/net/*; do
      name="$(basename "$candidate")"
      [[ "$name" == "lo" ]] && continue
      printf '%s\n' "$name"
    done
  fi
}

interface_exists() {
  [[ -n "$DESTDIR" || -d "/sys/class/net/$1" ]]
}

generate_token() {
  if have_cmd openssl; then
    openssl rand -hex 32
  elif [[ -r /dev/urandom ]]; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  else
    die "cannot generate a secure token: install openssl or provide /dev/urandom"
  fi
}

config_get_api_value() {
  local file="$1" key="$2"
  [[ -r "$file" ]] || return 0
  awk -v key="$key" '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    /^[[:space:]]*\[/ {
      line = trim($0)
      in_api = (line == "[api]")
      next
    }
    in_api {
      line = trim($0)
      if (line ~ ("^" key "[[:space:]]*=")) {
        sub(("^" key "[[:space:]]*=[[:space:]]*"), "", line)
        sub(/[[:space:]]*#.*$/, "", line)
        if (substr(line, 1, 1) == "\"") {
          line = substr(line, 2)
          sub(/".*$/, "", line)
        }
        print line
        exit
      }
    }
  ' "$file"
}

config_has_token() {
  local file="$1"
  [[ -n "$(config_get_api_value "$file" token)" ]] || file_exists_nonempty "$LIVE_TOKEN"
}

read_installed_token() {
  local tok=""
  if [[ -r "$LIVE_TOKEN" ]]; then
    tok="$(tr -d '\r\n' < "$LIVE_TOKEN" 2>/dev/null || true)"
  fi
  if [[ -z "$tok" && -r "$LIVE_CONFIG" ]]; then
    tok="$(config_get_api_value "$LIVE_CONFIG" token)"
  fi
  printf '%s' "$tok"
}

configured_api_bind() {
  local bind=""
  if [[ -r "$LIVE_CONFIG" ]]; then
    bind="$(config_get_api_value "$LIVE_CONFIG" bind)"
  fi
  printf '%s' "${bind:-127.0.0.1:$API_PORT}"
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

api_base_url() {
  local bind="$1" host port
  host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  case "$host" in
    localhost|0.0.0.0) host="127.0.0.1" ;;
    ::) host="::1" ;;
  esac
  if [[ "$host" == *:* ]]; then host="[$host]"; fi
  printf 'http://%s:%s' "$host" "$port"
}

console_url_for_bind() {
  local bind="$1" host port
  host="$(bind_host_part "$bind")"
  port="$(bind_port_part "$bind")"
  case "$host" in
    localhost|0.0.0.0) host="127.0.0.1" ;;
    ::) host="[::1]" ;;
    *:*) host="[$host]" ;;
  esac
  printf 'http://%s:%s/' "$host" "$port"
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

write_install_state() {
  local prev_url="" saved_url="${OPENTUNNEL_URL:-}"
  if [[ -z "$saved_url" && -r "$INSTALL_STATE" ]]; then
    prev_url="$(awk -F= '$1 == "OPENTUNNEL_URL" {sub(/^[^=]*=/, ""); print; exit}' "$INSTALL_STATE" 2>/dev/null || true)"
  fi
  if [[ -z "$saved_url" && "$prev_url" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
    saved_url="$prev_url"
  fi
  ensure_dir "$LIVE_BACKUP_ROOT" 0700 "root:root"
  {
    printf 'INSTALLER_VERSION=%s\n' "$INSTALLER_VERSION"
    [[ -z "$saved_url" ]] || printf 'OPENTUNNEL_URL=%s\n' "$saved_url"
  } | write_atomic "$INSTALL_STATE" 0600 root root
}

render_quick_monitor_config() {
  local iface="$1" token="$2" promiscuous outgoing
  promiscuous="false"
  outgoing="false"
  [[ "$PROMISCUOUS" == 1 ]] && promiscuous="true"
  [[ "$INCLUDE_OUTGOING" == 1 ]] && outgoing="true"
  cat <<EOF
# Axion configuration generated by install.sh (Quick Monitor, detection-only).
# Unknown keys are rejected. See config/axion.example.toml for the full schema.

[general]
log_level = "$LOG_LEVEL"

[capture]
backend = "auto"
interface = "$iface"
promiscuous = $promiscuous
include_outgoing = $outgoing

[api]
enabled = true
bind = "127.0.0.1:$API_PORT"
token = "$token"
EOF
}

render_unit() {
  local exec_bin="$1" config_file="$2" config_dir
  config_dir="$(dirname "$config_file")"
  cat <<EOF
[Unit]
Description=Axion detection-only DPI engine
Documentation=https://github.com/braydos-h/Axion
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# Passive capture only. No firewall/NFQUEUE integration and no CAP_NET_ADMIN.
ExecStart=$exec_bin --config $config_file start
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
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
LimitNOFILE=65535
StateDirectory=axion
StateDirectoryMode=0700
Environment=AXION_STATE_DIR=/var/lib/axion
ReadWritePaths=$config_dir

[Install]
WantedBy=multi-user.target
EOF
}

render_opentunnel_unit() {
  local out="$1"
  cat > "$out" <<AXION_OPENTUNNEL_UNIT_EOF
[Unit]
Description=Axion dashboard OpenTunnel HTTPS route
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

ensure_service_user() {
  if [[ -n "$DESTDIR" ]]; then return; fi
  if ! getent group axion >/dev/null 2>&1; then
    run_or_echo groupadd --system axion
  fi
  if ! id axion >/dev/null 2>&1; then
    run_or_echo useradd --system --gid axion --home-dir /var/lib/axion --no-create-home --shell /usr/sbin/nologin axion
  fi
}

resolve_source_binary() {
  if [[ -n "$BINARY_FILE" ]]; then
    [[ -f "$BINARY_FILE" ]] || die "binary not found: $BINARY_FILE"
    [[ -x "$BINARY_FILE" ]] || die "binary is not executable: $BINARY_FILE"
    printf '%s' "$BINARY_FILE"
    return
  fi
  if [[ -n "$ARCHIVE_FILE" ]]; then
    [[ -f "$ARCHIVE_FILE" ]] || die "archive not found: $ARCHIVE_FILE"
    need_cmd tar
    local tmp
    tmp="$(mktemp -d "$TMP_DIR/archive.XXXXXX")"
    tar -xzf "$ARCHIVE_FILE" -C "$tmp"
    local found
    found="$(find "$tmp" -type f -name axion -perm -u+x | head -n1 || true)"
    [[ -n "$found" ]] || die "archive does not contain an executable axion binary"
    printf '%s' "$found"
    return
  fi
  local local_bin="$REPO_DIR/target/release/axion"
  if [[ -x "$local_bin" ]]; then
    printf '%s' "$local_bin"
    return
  fi
  if [[ "$OFFLINE" == 1 ]]; then
    die "no binary available offline: pass --binary or --archive"
  fi
  need_cmd cargo
  log "building release binary from source (cargo build --release --locked)" >&2
  (cd "$REPO_DIR" && cargo build --release --locked >&2)
  [[ -x "$local_bin" ]] || die "build did not produce $local_bin"
  printf '%s' "$local_bin"
}

take_backup() {
  local ts dir
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  dir="$LIVE_BACKUP_ROOT/$ts"
  run_or_echo mkdir -p "$dir"
  chmod 700 "$dir" 2>/dev/null || true
  if [[ -f "$LIVE_BIN" ]]; then run_or_echo cp -a "$LIVE_BIN" "$dir/axion"; fi
  if [[ -f "$LIVE_CONFIG" ]]; then run_or_echo cp -a "$LIVE_CONFIG" "$dir/axion.toml"; fi
  if [[ -f "$LIVE_UNIT" ]]; then run_or_echo cp -a "$LIVE_UNIT" "$dir/axion.service"; fi
  if [[ -f "$LIVE_MAN" ]]; then run_or_echo cp -a "$LIVE_MAN" "$dir/axion.1"; fi
  if [[ -f "$OPENTUNNEL_UNIT_FILE" ]]; then run_or_echo cp -a "$OPENTUNNEL_UNIT_FILE" "$dir/axion-opentunnel.service"; fi
  printf '%s' "$dir"
}

show_plan_summary() {
  local source_desc="$1" iface="$2" service_desc="$3"
  printf '\n%s%sInstall plan%s\n' "$CYAN" "$BOLD" "$RESET"
  printf '  %-12s %s\n' "source:" "$source_desc"
  printf '  %-12s %s\n' "binary:" "$LIVE_BIN"
  printf '  %-12s %s\n' "config:" "$LIVE_CONFIG"
  printf '  %-12s %s\n' "interface:" "$iface"
  printf '  %-12s %s\n' "console:" "http://127.0.0.1:$API_PORT/"
  printf '  %-12s %s\n' "service:" "$service_desc"
  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    if [[ -n "$OPENTUNNEL_NAME" ]]; then
      printf '  %-12s OpenTunnel HTTPS (route %s; token required)\n' "remote:" "$OPENTUNNEL_NAME"
    else
      printf '  %-12s OpenTunnel HTTPS (random secret route; token required)\n' "remote:"
    fi
  else
    printf '  %-12s loopback only (no public exposure)\n' "remote:"
  fi
  printf '\n'
}

show_summary_card() {
  local console_url="$1" token_hint="$2" remote_url="${3:-}"
  [[ "$QUIET" == 1 ]] && return 0
  printf '\n%s%s+--------------------------------------------------------------+%s\n' "$GREEN" "$BOLD" "$RESET"
  printf '%s%s|  AXION IS READY  -  detection-only passive DPI                |%s\n' "$GREEN" "$BOLD" "$RESET"
  printf '%s%s+--------------------------------------------------------------+%s\n' "$GREEN" "$BOLD" "$RESET"
  printf '  %sConsole:%s   %s\n' "$BOLD" "$RESET" "$console_url"
  printf '  %sToken:%s     %s\n' "$BOLD" "$RESET" "$token_hint"
  printf '  %sSSH: %s      ssh -N -L 127.0.0.1:%s:127.0.0.1:%s <host>\n' \
    "$BOLD" "$RESET" "$API_PORT" "$API_PORT"
  if [[ -n "$remote_url" ]]; then
    printf '  %sRemote:%s    %s %s(OpenTunnel HTTPS; token still required)%s\n' \
      "$BOLD" "$RESET" "$remote_url" "$DIM" "$RESET"
  fi
  printf '  %sMode:%s      detection-only passive capture (never blocks)\n' "$BOLD" "$RESET"
  printf '  %sStatus:%s    %s --status\n\n' "$BOLD" "$RESET" "$0"
}

do_check() {
  show_banner
  local uname_s uname_r iface interfaces state
  uname_s="$(uname -s 2>/dev/null || echo unknown)"
  uname_r="$(uname -r 2>/dev/null || echo unknown)"
  iface="${INTERFACE_OPT:-$(detect_interface)}"
  interfaces="$(list_interfaces)"
  interfaces="${interfaces//$'\n'/ }"
  printf '%s%sPreflight check%s\n' "$CYAN" "$BOLD" "$RESET"
  if [[ "$uname_s" == "Linux" ]]; then
    ok "OS: Linux $uname_r"
  else
    warn "OS: $uname_s (Axion runs on Linux; --destdir staging is still possible)"
  fi
  ok "Architecture: $ARCH"
  if [[ "$(id -u)" == 0 ]]; then
    ok "Privileges: root"
  else
    warn "Privileges: non-root (install needs sudo; --destdir staging does not)"
  fi
  if systemd_available; then
    ok "systemd: live"
  elif [[ "$USE_SYSTEMD" == 0 ]]; then
    warn "systemd: disabled by --no-systemd"
  else
    warn "systemd: unavailable (service will be managed manually)"
  fi
  for cmd in openssl curl tar sha256sum ip flock runuser; do
    if have_cmd "$cmd"; then ok "command: $cmd"; else warn "command: $cmd (optional or required for some options)"; fi
  done
  ok "Detected interfaces: ${interfaces:-none}"
  if interface_exists "$iface" || [[ -n "$DESTDIR" ]]; then
    ok "Capture interface: $iface"
  else
    warn "Capture interface: $iface (not found on this host)"
  fi
  if have_cmd ss; then
    if ss -H -ltn "sport = :$API_PORT" 2>/dev/null | grep -q .; then
      warn "Console port: $API_PORT is already in use"
    else
      ok "Console port: $API_PORT is available"
    fi
  else
    ok "Console port: $API_PORT (installer will bind 127.0.0.1:$API_PORT)"
  fi
  if [[ -x "$OPENTUNNEL_BIN_PATH" ]]; then
    ok "OpenTunnel CLI: installed at $OPENTUNNEL_BIN_PATH"
  elif [[ -n "$OPENTUNNEL_BIN" ]]; then
    ok "OpenTunnel CLI: local binary $OPENTUNNEL_BIN"
  else
    ok "OpenTunnel CLI: not installed (optional --opentunnel downloads it)"
  fi
  printf '\n'
}

do_status() {
  show_banner
  local version="not installed" state="not installed" configured_interface="none"
  local token_state="not configured" profile="unknown" configured_bind=""
  local opentunnel_state="not installed" opentunnel_url="" opentunnel_service="not installed"
  if [[ -x "$LIVE_BIN" ]]; then version="$("$LIVE_BIN" --version 2>/dev/null || echo unknown)"; fi
  if [[ -f "$LIVE_CONFIG" ]]; then
    configured_interface="$(awk -F= '/^[[:space:]]*interface[[:space:]]*=/{gsub(/["[:space:]]/,"",$2); print $2; exit}' "$LIVE_CONFIG" || true)"
    [[ -n "$configured_interface" ]] || configured_interface="none"
    if config_has_token "$LIVE_CONFIG"; then token_state="configured"; fi
    configured_bind="$(config_get_api_value "$LIVE_CONFIG" bind)"
    [[ -n "$configured_bind" ]] || configured_bind="127.0.0.1:$API_PORT"
    profile="quick-monitor"
  fi
  if systemd_available; then
    state="$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
    [[ -n "$state" ]] || state="inactive"
  elif [[ -n "$DESTDIR" ]]; then
    state="staged (systemd not managed under --destdir)"
  elif [[ "$USE_SYSTEMD" == 0 ]]; then
    state="manual (systemd disabled)"
  elif ! have_cmd systemctl || [[ ! -d /run/systemd/system ]]; then
    state="manual (systemd unavailable)"
  fi
  opentunnel_url="$(read_installed_opentunnel_url)"
  if [[ -x "$OPENTUNNEL_BIN_PATH" || -f "$OPENTUNNEL_UNIT_FILE" ]]; then
    opentunnel_state="installed"
    if systemd_available; then
      opentunnel_service="$(systemctl is-active "$OPENTUNNEL_SERVICE" 2>/dev/null || true)"
      [[ -n "$opentunnel_service" ]] || opentunnel_service="inactive"
    fi
  fi
  printf '%s%sAxion installer %s%s\n' "$BOLD" "$CYAN" "$INSTALLER_VERSION" "$RESET"
  printf '  %-12s %s (%s)\n' "binary:" "$LIVE_BIN" "$version"
  printf '  %-12s %s (%s)\n' "config:" "$LIVE_CONFIG" "$( [[ -f "$LIVE_CONFIG" ]] && echo present || echo absent )"
  printf '  %-12s %s (%s)\n' "token:" "$LIVE_TOKEN" "$token_state"
  printf '  %-12s %s\n' "profile:" "$profile"
  printf '  %-12s %s\n' "interface:" "$configured_interface"
  printf '  %-12s %s\n' "console:" "$( [[ -n "$configured_bind" ]] && console_url_for_bind "$configured_bind" || echo unavailable )"
  printf '  %-12s %s (%s)\n' "unit:" "$LIVE_UNIT" "$( [[ -f "$LIVE_UNIT" ]] && echo present || echo absent )"
  printf '  %-12s %s\n' "service:" "$state"
  printf '  %-12s %s\n' "opentunnel:" "$opentunnel_state"
  if [[ -n "$opentunnel_url" ]]; then
    printf '  %-12s %s (service: %s)\n' "remote:" "$opentunnel_url" "$opentunnel_service"
  fi
  printf '  %-12s %s\n' "mode:" "detection-only passive capture (never blocks)"
  printf '  %-12s %s\n' "backups:" "$LIVE_BACKUP_ROOT"
}

install_opentunnel_cli() {
  local arch file base version dl expected actual
  if [[ -n "$OPENTUNNEL_BIN" ]]; then
    [[ -f "$OPENTUNNEL_BIN" && -x "$OPENTUNNEL_BIN" ]] \
      || die "OpenTunnel binary is not an executable file: $OPENTUNNEL_BIN"
    "$OPENTUNNEL_BIN" --version >/dev/null 2>&1 \
      || die "OpenTunnel binary failed to run --version: $OPENTUNNEL_BIN"
    ensure_dir "${DESTDIR}${PREFIX}/lib/axion" 0755 "root:root"
    run_or_echo install -m 0755 "$OPENTUNNEL_BIN" "$OPENTUNNEL_BIN_PATH"
    log "installed local OpenTunnel CLI: $OPENTUNNEL_BIN_PATH"
    return 0
  fi
  if [[ -x "$OPENTUNNEL_BIN_PATH" ]]; then
    "$OPENTUNNEL_BIN_PATH" --version >/dev/null 2>&1 \
      || die "existing OpenTunnel CLI at $OPENTUNNEL_BIN_PATH failed to run; remove it or set --opentunnel-bin"
    log "using installed OpenTunnel CLI: $OPENTUNNEL_BIN_PATH"
    return 0
  fi
  if [[ "$OFFLINE" == 1 ]]; then
    die "--offline: OpenTunnel CLI is not installed at $OPENTUNNEL_BIN_PATH; pass --opentunnel-bin FILE"
  fi
  need_cmd curl
  need_cmd tar
  need_cmd sha256sum
  case "$ARCH" in
    x86_64) arch="x64" ;;
    aarch64) arch="arm64" ;;
    *) die "OpenTunnel CLI does not support architecture: $ARCH" ;;
  esac
  file="opentunnel-linux-$arch.tar.gz"
  if [[ -n "$OPENTUNNEL_VERSION" ]]; then
    base="https://github.com/anomalyco/opentunnel/releases/download/v${OPENTUNNEL_VERSION}"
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
  run_or_echo install -m 0755 "$dl/opentunnel" "$OPENTUNNEL_BIN_PATH"
  log "installed OpenTunnel CLI: $OPENTUNNEL_BIN_PATH (SHA-256 verified)"
}

opentunnel_run_as_axion() {
  local runtime_dir="$1"
  shift
  need_cmd runuser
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
  if [[ -z "$DESTDIR" ]]; then
    chown -R axion:axion -- "$OPENTUNNEL_STATE_ROOT" || die "failed to set ownership on $OPENTUNNEL_STATE_ROOT"
  fi
  runtime="$OPENTUNNEL_STATE_ROOT/provision-runtime"
  rm -rf -- "$runtime"
  mkdir -p -- "$runtime"
  chmod 700 -- "$runtime"
  if [[ -z "$DESTDIR" ]]; then chown axion:axion -- "$runtime"; fi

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

wait_service_active() {
  local timeout="${1:-20}" n=0
  while [[ "$n" -lt "$timeout" ]]; do
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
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

restore_opentunnel_config() {
  local backup="$1" was_active="$2"
  [[ -n "$backup" && -f "$backup" ]] || return 0
  write_atomic "$LIVE_CONFIG" 0640 root axion < "$backup" || return 1
  log "restored previous Axion config after OpenTunnel setup failure"
  if [[ "$was_active" == 1 ]] && systemd_available; then
    systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || true
    wait_service_active 20 || true
  fi
  return 0
}

restore_opentunnel_unit() {
  local backup="$1" existed="$2" was_active="${3:-0}"
  if [[ "$existed" == 1 && -f "$backup" ]]; then
    write_atomic "$OPENTUNNEL_UNIT_FILE" 0644 root root < "$backup" || true
    if systemd_available; then
      systemctl daemon-reload >/dev/null 2>&1 || true
      if [[ "$was_active" == 1 ]]; then
        systemctl restart "$OPENTUNNEL_SERVICE" >/dev/null 2>&1 || true
      fi
    fi
  else
    rm -f -- "$OPENTUNNEL_UNIT_FILE"
    if systemd_available; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  fi
}

setup_opentunnel() {
  local bind="$1" backup="$TMP_DIR/axion.toml.pre-opentunnel"
  local patched="$TMP_DIR/axion.toml.opentunnel" was_active=0
  local unit_backup="$TMP_DIR/axion-opentunnel.service.pre" unit_existed=0 unit_was_active=0
  local unit_tmp="$TMP_DIR/axion-opentunnel.service" base token host code rc check_out
  if ! systemd_available; then
    warn "--opentunnel requires a live systemd host to run $OPENTUNNEL_SERVICE"
    return 1
  fi
  if [[ ! -f "$LIVE_CONFIG" ]]; then
    warn "OpenTunnel setup requires an installed config: $LIVE_CONFIG"
    return 1
  fi
  if ! config_has_token "$LIVE_CONFIG"; then
    warn "OpenTunnel remote access requires api.token in $LIVE_CONFIG; configure it first"
    return 1
  fi
  if ! id -u axion >/dev/null 2>&1; then
    warn "OpenTunnel setup requires the axion service user"
    return 1
  fi
  install_opentunnel_cli || return 1
  opentunnel_provision_route "$bind" || return 1
  host="$OPENTUNNEL_HOST"

  cp -- "$LIVE_CONFIG" "$backup" || { warn "could not back up config before OpenTunnel patch"; return 1; }
  toml_patch_api_for_opentunnel "$LIVE_CONFIG" "$patched" "$host" \
    || { warn "failed to prepare OpenTunnel config update"; return 1; }
  chmod 600 -- "$patched" 2>/dev/null || true
  if [[ -x "$LIVE_BIN" ]]; then
    set +e
    check_out="$("$LIVE_BIN" --config "$patched" config check 2>&1)"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 ]]; then
      warn "generated OpenTunnel config failed validation: $check_out"
      return 1
    fi
  fi
  if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then was_active=1; fi
  write_atomic "$LIVE_CONFIG" 0640 root axion < "$patched" \
    || { warn "failed to install OpenTunnel config update"; return 1; }

  if [[ "$was_active" == 1 || "$START_SERVICE" == 1 ]]; then
    if systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 && wait_service_active 20; then
      log "restarted $SERVICE_NAME to apply OpenTunnel allowed host and secure cookie settings"
    else
      warn "$SERVICE_NAME did not restart cleanly after OpenTunnel config update"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
    base="$(api_base_url "$bind")"
    if have_cmd curl; then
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
        warn "Axion rejected tunnel hostname $host against api.allowed_hosts (HTTP ${code:-000})"
        restore_opentunnel_config "$backup" "$was_active"
        return 1
      fi
      log "Axion accepts tunnel Host header $host (HTTP 200 from loopback)"
    fi
  else
    log "$SERVICE_NAME is not running; OpenTunnel config will apply on the next start"
  fi

  render_opentunnel_unit "$unit_tmp"
  grep -qF "ExecStart=$INSTALLED_OPENTUNNEL_BIN --profile $OPENTUNNEL_PROFILE serve" "$unit_tmp" \
    || { warn "generated OpenTunnel unit is missing ExecStart"; restore_opentunnel_config "$backup" "$was_active"; return 1; }
  if [[ -f "$OPENTUNNEL_UNIT_FILE" ]]; then
    if cp -- "$OPENTUNNEL_UNIT_FILE" "$unit_backup"; then unit_existed=1; fi
    if systemctl is-active --quiet "$OPENTUNNEL_SERVICE" 2>/dev/null; then unit_was_active=1; fi
  fi
  ensure_dir "$SYSTEMD_DIR" 0755 "root:root"
  write_atomic "$OPENTUNNEL_UNIT_FILE" 0644 root root < "$unit_tmp" \
    || { warn "failed to install $OPENTUNNEL_UNIT_FILE"; restore_opentunnel_config "$backup" "$was_active"; return 1; }
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [[ "$ENABLE_SERVICE" == 1 ]]; then
    if ! systemctl enable "$OPENTUNNEL_SERVICE" >/dev/null 2>&1; then
      warn "could not enable $OPENTUNNEL_SERVICE at boot"
      restore_opentunnel_unit "$unit_backup" "$unit_existed" "$unit_was_active"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
  fi
  if [[ "$START_SERVICE" == 1 ]]; then
    if ! systemctl restart "$OPENTUNNEL_SERVICE" >/dev/null 2>&1; then
      warn "could not start $OPENTUNNEL_SERVICE"
      systemctl disable --now "$OPENTUNNEL_SERVICE" >/dev/null 2>&1 || true
      restore_opentunnel_unit "$unit_backup" "$unit_existed" "$unit_was_active"
      restore_opentunnel_config "$backup" "$was_active"
      return 1
    fi
    log "started $OPENTUNNEL_SERVICE"
  else
    log "installed $OPENTUNNEL_SERVICE (not started by request)"
  fi
  write_install_state
  log "OpenTunnel remote console ready: $OPENTUNNEL_URL (management token still required)"
  return 0
}

do_install() {
  [[ -z "$DESTDIR" && "$(id -u)" != 0 && "$DRY_RUN" != 1 ]] \
    && die "install requires root (try sudo, or use --destdir DIR to stage files)"

  local iface="$INTERFACE_OPT"
  if [[ -z "$iface" ]]; then iface="$(detect_interface)"; fi

  if [[ "$INTERACTIVE" == 1 ]]; then
    local iface_list reply
    iface_list="$(list_interfaces)"
    iface_list="${iface_list//$'\n'/ }"
    printf '%s%sInteractive setup%s\n' "$CYAN" "$BOLD" "$RESET"
    printf '  Detected capture interfaces: %s\n' "${iface_list:-none}"
    while true; do
      read -r -p "  Capture interface [$iface]: " reply || true
      reply="${reply:-$iface}"
      if [[ "$reply" =~ ^[A-Za-z0-9_.:-]+$ ]] && interface_exists "$reply"; then iface="$reply"; break; fi
      printf '  Interface not found or invalid. Choose one of: %s\n' "${iface_list:-none}"
    done
    if [[ "$PORT_FLAG" == 0 ]]; then
      while true; do
        read -r -p "  Console port [$API_PORT]: " reply || true
        reply="${reply:-$API_PORT}"
        if port_is_valid "$reply"; then API_PORT=$((10#$reply)); break; fi
        printf '  Enter a port between 1 and 65535.\n'
      done
    fi
    if [[ "$OPENTUNNEL_ENABLE" != 1 && "$USE_SYSTEMD" == 1 ]] && systemd_available; then
      read -r -p "  Enable secure remote console with OpenTunnel? [y/N]: " reply || true
      case "${reply:-N}" in [yY]*) OPENTUNNEL_ENABLE=1 ;; esac
    fi
    if [[ "$OPENTUNNEL_ENABLE" == 1 && -z "$OPENTUNNEL_NAME" ]]; then
      while true; do
        read -r -p "  OpenTunnel route name (blank = random secret, @ = bare host): " reply || true
        if [[ -z "${reply:-}" ]]; then break; fi
        if [[ "$reply" == "@" || "$reply" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
          OPENTUNNEL_NAME="$reply"
          break
        fi
        printf '  Use a lowercase DNS label (a-z, 0-9, -), @, or leave blank for a random name.\n'
      done
    fi
  fi

  [[ "$iface" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "invalid interface name: $iface"
  interface_exists "$iface" || die "capture interface '$iface' does not exist on this host"
  if [[ "$OPENTUNNEL_ENABLE" == 1 && "$DRY_RUN" != 1 ]] && ! systemd_available; then
    die "--opentunnel requires a live systemd host; enable systemd or omit --opentunnel"
  fi

  local source_bin
  source_bin="$(resolve_source_binary)"
  local display_source="$source_bin"
  if [[ "$source_bin" == *axion && -f "$source_bin" && -n "$ARCHIVE_FILE" ]]; then display_source="$ARCHIVE_FILE"; fi
  local service_desc="manual"
  if systemd_available; then service_desc="systemd (enabled/started)"; fi
  if [[ "$USE_SYSTEMD" == 0 ]]; then service_desc="manual (--no-systemd)"; fi

  if [[ "$INTERACTIVE" == 1 ]]; then
    show_plan_summary "$display_source" "$iface" "$service_desc"
    local reply
    read -r -p "  Proceed with installation? [Y/n]: " reply || true
    case "${reply:-Y}" in [nN]*) die "installation cancelled" ;; esac
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    log "dry-run install plan"
    show_plan_summary "$display_source" "$iface" "$service_desc"
    ok "dry-run complete; no files were changed"
    return
  fi

  local backup_dir
  backup_dir="$(take_backup)"
  log "previous installation snapshot (if any): $backup_dir"

  ensure_service_user
  run_or_echo install -d -m 0755 "$LIVE_BIN_DIR" "$LIVE_MAN_DIR" "$LIVE_SYSTEMD_DIR"
  run_or_echo install -m 0755 "$source_bin" "$LIVE_BIN"

  if [[ -f "$REPO_DIR/packaging/axion.1" ]]; then
    run_or_echo install -m 0644 "$REPO_DIR/packaging/axion.1" "$LIVE_MAN"
  fi

  if [[ ! -d "$DESTDIR/etc/axion" ]]; then
    run_or_echo install -d -m 0750 "$DESTDIR/etc/axion"
    if [[ -z "$DESTDIR" ]]; then run_or_echo chown root:axion "$DESTDIR/etc/axion" 2>/dev/null || true; fi
  fi

  local wrote_config=0
  if [[ -f "$LIVE_CONFIG" && "$FORCE_CONFIG" == 0 ]]; then
    log "keeping existing configuration: $LIVE_CONFIG (use --force-config to replace)"
  else
    local token
    token="$(generate_token)"
    render_quick_monitor_config "$iface" "$token" | write_atomic "$LIVE_CONFIG" 0640 root axion
    printf '%s\n' "$token" | write_atomic "$LIVE_TOKEN" 0600 root root
    if [[ -z "$DESTDIR" ]]; then chown root:axion "$LIVE_CONFIG" 2>/dev/null || true; fi
    if [[ -z "$DESTDIR" ]]; then chown root:root "$LIVE_TOKEN" 2>/dev/null || true; fi
    unset token
    log "wrote $LIVE_CONFIG (interface $iface, loopback console 127.0.0.1:$API_PORT)"
    log "management token stored in $LIVE_TOKEN (root-only)"
    wrote_config=1
  fi

  if [[ "$USE_SYSTEMD" == 1 ]]; then
    render_unit "$PREFIX/bin/axion" "$CONFIG_PATH" | write_atomic "$LIVE_UNIT" 0644 root root
    if systemd_available; then
      run_or_echo systemctl daemon-reload
      if [[ "$ENABLE_SERVICE" == 1 ]]; then run_or_echo systemctl enable "$SERVICE_NAME" >/dev/null; fi
      if [[ "$START_SERVICE" == 1 ]]; then run_or_echo systemctl restart "$SERVICE_NAME"; fi
    fi
  fi

  local active_bind="127.0.0.1:$API_PORT"
  if [[ "$wrote_config" == 1 ]]; then
    active_bind="127.0.0.1:$API_PORT"
  else
    active_bind="$(configured_api_bind)"
  fi

  if [[ "$OPENTUNNEL_ENABLE" == 1 ]]; then
    if ! setup_opentunnel "$active_bind"; then
      warn "OpenTunnel remote console setup failed; Axion is installed and remains available on loopback only."
      warn "Fix the issue above and re-run: sudo $0 --opentunnel"
      exit 1
    fi
  fi

  write_install_state
  log "Axion installed (detection-only)."
  show_summary_card "$(console_url_for_bind "$active_bind")" \
    "sudo cat $TOKEN_PATH" "${OPENTUNNEL_URL:-}"
}

do_repair() {
  show_banner
  [[ -z "$DESTDIR" && "$(id -u)" != 0 && "$DRY_RUN" != 1 ]] \
    && die "repair requires root (or use --destdir DIR for staging)"
  [[ -f "$LIVE_CONFIG" ]] || die "no configuration found at $LIVE_CONFIG; run install first"
  [[ -f "$LIVE_BIN" ]] || die "no binary found at $LIVE_BIN; run install first"
  ensure_service_user
  run_or_echo chmod 0750 "$DESTDIR/etc/axion"
  if [[ -z "$DESTDIR" ]]; then run_or_echo chown root:axion "$DESTDIR/etc/axion" 2>/dev/null || true; fi
  run_or_echo chmod 0640 "$LIVE_CONFIG"
  if [[ -z "$DESTDIR" ]]; then run_or_echo chown root:axion "$LIVE_CONFIG" 2>/dev/null || true; fi
  if config_has_token "$LIVE_CONFIG"; then
    local token
    token="$(config_get_api_value "$LIVE_CONFIG" token)"
    if [[ -n "$token" ]]; then
      printf '%s\n' "$token" | write_atomic "$LIVE_TOKEN" 0600 root root
      if [[ -z "$DESTDIR" ]]; then chown root:root "$LIVE_TOKEN" 2>/dev/null || true; fi
      log "restored root-only token copy at $LIVE_TOKEN"
    fi
    unset token
  fi
  if [[ "$USE_SYSTEMD" == 1 ]]; then
    render_unit "$PREFIX/bin/axion" "$CONFIG_PATH" | write_atomic "$LIVE_UNIT" 0644 root root
    if [[ -f "$OPENTUNNEL_UNIT_FILE" || -x "$OPENTUNNEL_BIN_PATH" ]]; then
      if [[ -x "$OPENTUNNEL_BIN_PATH" ]]; then run_or_echo chmod 0755 "$OPENTUNNEL_BIN_PATH"; fi
      if [[ -d "$OPENTUNNEL_STATE_ROOT" && -z "$DESTDIR" ]] && id -u axion >/dev/null 2>&1; then
        run_or_echo chown -R axion:axion "$OPENTUNNEL_STATE_ROOT" 2>/dev/null || true
      fi
      if [[ -f "$OPENTUNNEL_UNIT_FILE" ]]; then
        local ot_unit="$TMP_DIR/axion-opentunnel.service.repair"
        render_opentunnel_unit "$ot_unit"
        write_atomic "$OPENTUNNEL_UNIT_FILE" 0644 root root < "$ot_unit"
      fi
    fi
    if systemd_available; then
      run_or_echo systemctl daemon-reload
      if [[ "$ENABLE_SERVICE" == 1 ]]; then run_or_echo systemctl enable "$SERVICE_NAME" >/dev/null || true; fi
      if [[ "$START_SERVICE" == 1 ]]; then run_or_echo systemctl restart "$SERVICE_NAME"; fi
      if [[ -f "$OPENTUNNEL_UNIT_FILE" ]]; then
        if [[ "$ENABLE_SERVICE" == 1 ]]; then run_or_echo systemctl enable "$OPENTUNNEL_SERVICE" >/dev/null || true; fi
        if [[ "$START_SERVICE" == 1 ]]; then run_or_echo systemctl restart "$OPENTUNNEL_SERVICE"; fi
      fi
    fi
  fi
  log "Axion installation repaired."
}

do_uninstall() {
  show_banner
  [[ -z "$DESTDIR" && "$(id -u)" != 0 && "$DRY_RUN" != 1 ]] \
    && die "uninstall requires root (or use --destdir DIR for staging)"
  if systemd_available; then
    run_or_echo systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    run_or_echo systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    run_or_echo systemctl stop "$OPENTUNNEL_SERVICE" 2>/dev/null || true
    run_or_echo systemctl disable "$OPENTUNNEL_SERVICE" 2>/dev/null || true
  fi
  run_or_echo rm -f "$LIVE_BIN" "$LIVE_UNIT" "$LIVE_MAN" "$OPENTUNNEL_UNIT_FILE" "$OPENTUNNEL_BIN_PATH"
  if systemd_available; then run_or_echo systemctl daemon-reload; fi

  if [[ "$PURGE" == 1 ]]; then
    if [[ "$YES" != 1 ]]; then
      if [[ "$INTERACTIVE" == 1 && "$DRY_RUN" != 1 ]]; then
        local reply
        read -r -p "Purge Axion configuration, state, OpenTunnel identity and service user? [y/N] " reply || true
        case "${reply:-N}" in [yY]*) ;; *) PURGE=0 ;; esac
      else
        die "--purge requires --yes in non-interactive mode"
      fi
    fi
  fi
  if [[ "$PURGE" == 1 ]]; then
    local backup_archive
    backup_archive="/root/axion-purge-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
    if [[ -z "$DESTDIR" && "$DRY_RUN" == 0 ]]; then
      local paths=()
      [[ -e /etc/axion ]] && paths+=(/etc/axion)
      [[ -e /var/lib/axion ]] && paths+=(/var/lib/axion)
      [[ -e /var/lib/axion-opentunnel ]] && paths+=(/var/lib/axion-opentunnel)
      if [[ ${#paths[@]} -gt 0 ]]; then
        tar -czf "$backup_archive" "${paths[@]}" || die "could not create purge backup; refusing to purge"
        chmod 600 "$backup_archive"
        log "purge backup written to $backup_archive"
      fi
    fi
    run_or_echo rm -rf "$DESTDIR/etc/axion" "$DESTDIR/var/lib/axion" "$DESTDIR/var/lib/axion-opentunnel"
    run_or_echo rm -f "$INSTALL_STATE"
    if [[ -z "$DESTDIR" && "$DRY_RUN" == 0 ]]; then
      if id axion >/dev/null 2>&1; then userdel axion 2>/dev/null || true; fi
      if getent group axion >/dev/null 2>&1; then groupdel axion 2>/dev/null || true; fi
    fi
    log "Axion configuration, state, OpenTunnel identity and service user removed."
  else
    log "Axion removed; configuration, state (including OpenTunnel identity) and backups were kept."
  fi
}

case "$ACTION" in
  install) do_install ;;
  check) do_check ;;
  status) do_status ;;
  repair) do_repair ;;
  uninstall) do_uninstall ;;
  *) die "unknown action: $ACTION" ;;
esac
