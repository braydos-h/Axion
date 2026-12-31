#!/usr/bin/env bash
# Axion detection-only standalone installer.
#
# Installs a passive, detection-only Axion service on Linux (x86_64/aarch64).
# The default profile is Quick Monitor: loopback console on 127.0.0.1:8787,
# passive capture on the selected interface, no blocking or firewall changes.
#
# Usage:
#   sudo ./install.sh [options]
#   sudo ./install.sh --binary ./axion --interface eth0 --yes
#   sudo ./install.sh --status | --repair | --uninstall [--purge] [--yes]
set -euo pipefail
umask 077

INSTALLER_VERSION="2.5.0"
DEFAULT_PREFIX="/usr/local"
DEFAULT_CONFIG="/etc/axion/axion.toml"
DEFAULT_TOKEN_FILE="/etc/axion/axion.token"
BACKUP_ROOT="/var/lib/axion-install-backups"

PREFIX="${PREFIX:-$DEFAULT_PREFIX}"
DESTDIR="${DESTDIR:-}"
CONFIG_PATH="$DEFAULT_CONFIG"
TOKEN_PATH="$DEFAULT_TOKEN_FILE"
ACTION="install"
BINARY_FILE=""
ARCHIVE_FILE=""
INTERFACE_OPT=""
PROFILE="quick-monitor"
FORCE_CONFIG=0
YES=0
DRY_RUN=0
OFFLINE=0
USE_SYSTEMD=1
ENABLE_SERVICE=1
START_SERVICE=1
PURGE=0

log() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Axion detection-only installer (passive capture, no blocking).

Install options:
  --binary FILE        Install this prebuilt axion binary.
  --archive FILE       Install axion from a local .tar.gz release archive.
  --interface IFACE    Capture interface (default: auto-detect default route).
  --profile NAME       quick-monitor (default) or api-only (bootstrap wizard).
  --config FILE        Configuration path (default: /etc/axion/axion.toml).
  --prefix DIR         Install prefix (default: /usr/local).
  --destdir DIR        Stage files under DIR instead of the live root.
  --force-config       Replace an existing configuration (a backup is kept).
  --offline            Never access the network (local artifacts only).
  --no-systemd         Do not install or manage a systemd unit.
  --no-enable          Do not enable the systemd service.
  --no-start           Do not start the service.
  --yes, --non-interactive
                       Accept defaults without prompting.
  --dry-run            Print the plan without changing files.
  --status             Show installation and service status.
  --repair             Repair ownership, permissions, token copy and unit.
  --uninstall          Remove binary, unit and man page; keep config/state.
  --purge              With --uninstall, also remove config/state/user after a
                       root-only backup under /root.
  --version            Print installer version.
  -h, --help           Show this help.

Axion is detection-only: this installer never installs nftables/NFQUEUE rules,
never grants CAP_NET_ADMIN and never configures WireGuard or Pi-hole.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) [[ $# -ge 2 ]] || die "--binary requires a file"; BINARY_FILE="$2"; shift 2 ;;
    --archive) [[ $# -ge 2 ]] || die "--archive requires a file"; ARCHIVE_FILE="$2"; shift 2 ;;
    --interface) [[ $# -ge 2 ]] || die "--interface requires an interface"; INTERFACE_OPT="$2"; shift 2 ;;
    --profile) [[ $# -ge 2 ]] || die "--profile requires a name"; PROFILE="$2"; shift 2 ;;
    --config) [[ $# -ge 2 ]] || die "--config requires a path"; CONFIG_PATH="$2"; shift 2 ;;
    --prefix) [[ $# -ge 2 ]] || die "--prefix requires a directory"; PREFIX="$2"; shift 2 ;;
    --destdir) [[ $# -ge 2 ]] || die "--destdir requires a directory"; DESTDIR="$2"; shift 2 ;;
    --force-config) FORCE_CONFIG=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --yes|-y) YES=1; shift ;;
    --non-interactive) YES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-systemd) USE_SYSTEMD=0; shift ;;
    --no-enable) ENABLE_SERVICE=0; shift ;;
    --no-start) START_SERVICE=0; shift ;;
    --status) ACTION="status"; shift ;;
    --repair) ACTION="repair"; shift ;;
    --uninstall) ACTION="uninstall"; shift ;;
    --purge) PURGE=1; shift ;;
    --version) printf '%s\n' "$INSTALLER_VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

if [[ -t 0 && -t 1 && "$YES" == 0 ]]; then INTERACTIVE=1; else INTERACTIVE=0; fi
if [[ -n "$DESTDIR" ]]; then
  DESTDIR="${DESTDIR%/}"
fi

case "$PROFILE" in
  quick-monitor|api-only|bootstrap) ;;
  *) die "unknown profile '$PROFILE' (expected quick-monitor or api-only)" ;;
esac
[[ "$PROFILE" == "bootstrap" ]] && PROFILE="api-only"

SERVICE_NAME="axion.service"
SYSTEMD_DIR="/etc/systemd/system"
BIN_DIR="$PREFIX/bin"
MAN_DIR="$PREFIX/share/man/man1"
UNIT_PATH="$SYSTEMD_DIR/$SERVICE_NAME"
MAN_PATH="$MAN_DIR/axion.1"
LIVE_BIN_DIR="${DESTDIR}${BIN_DIR}"
LIVE_MAN_DIR="${DESTDIR}${MAN_DIR}"
LIVE_SYSTEMD_DIR="${DESTDIR}${SYSTEMD_DIR}"
LIVE_BIN="${LIVE_BIN_DIR}/axion"
LIVE_CONFIG="${DESTDIR}${CONFIG_PATH}"
LIVE_TOKEN="${DESTDIR}${TOKEN_PATH}"
LIVE_UNIT="${DESTDIR}${UNIT_PATH}"
LIVE_MAN="${DESTDIR}${MAN_PATH}"
LIVE_BACKUP_ROOT="${DESTDIR}${BACKUP_ROOT}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

need_cmd() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

run_or_echo() {
  if [[ "$DRY_RUN" == 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

systemd_available() {
  [[ "$USE_SYSTEMD" == 1 && -z "$DESTDIR" ]] || return 1
  command -v systemctl >/dev/null 2>&1 || return 1
  [[ -d /run/systemd/system ]]
}

write_atomic() {
  local target="$1" mode="$2" owner="$3" group="$4" tmp
  tmp="$(mktemp "${target}.tmp.XXXXXX")"
  cat > "$tmp"
  chmod "$mode" "$tmp"
  if [[ -z "$DESTDIR" && "$(id -u)" == 0 ]]; then
    chown "$owner:$group" "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$target"
}

detect_interface() {
  local iface=""
  if command -v ip >/dev/null 2>&1; then
    iface="$(ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
  fi
  if [[ -z "$iface" && -d /sys/class/net ]]; then
    for candidate in /sys/class/net/*; do
      local name; name="$(basename "$candidate")"
      [[ "$name" == "lo" ]] && continue
      if [[ -e "$candidate/device" ]]; then iface="$name"; break; fi
    done
  fi
  if [[ -z "$iface" ]]; then
    for candidate in /sys/class/net/*; do
      local name; name="$(basename "$candidate")"
      [[ "$name" == "lo" ]] && continue
      iface="$name"; break
    done
  fi
  printf '%s' "${iface:-eth0}"
}

interface_exists() {
  [[ -n "$DESTDIR" || -d "/sys/class/net/$1" ]]
}

generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif [[ -r /dev/urandom ]]; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
  else
    die "cannot generate a secure token: install openssl or provide /dev/urandom"
  fi
}

render_quick_monitor_config() {
  local iface="$1" token="$2"
  cat <<EOF
# Axion configuration generated by install.sh (Quick Monitor, detection-only).
# Unknown keys are rejected. See config/axion.example.toml for the full schema.

[general]
log_level = "info"
setup_wizard = false

[capture]
backend = "auto"
interface = "$iface"
promiscuous = true
include_outgoing = true

[api]
enabled = true
bind = "127.0.0.1:8787"
token = "$token"
EOF
}

render_bootstrap_config() {
  cat <<'EOF'
# Axion bootstrap configuration (api-only). Complete setup in the browser
# console on 127.0.0.1:8787; Axion stays passive and detection-only.

[general]
log_level = "info"
setup_wizard = true

[capture]
backend = "none"

[api]
enabled = true
bind = "127.0.0.1:8787"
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
    local tmp; tmp="$(mktemp -d)"
    tar -xzf "$ARCHIVE_FILE" -C "$tmp"
    local found; found="$(find "$tmp" -type f -name axion -perm -u+x | head -n1 || true)"
    [[ -n "$found" ]] || die "archive does not contain an executable axion binary"
    chmod 700 "$tmp" 2>/dev/null || true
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
  printf '%s' "$dir"
}

do_status() {
  local version="not installed" state="not installed"
  if [[ -x "$LIVE_BIN" ]]; then version="$("$LIVE_BIN" --version 2>/dev/null || echo unknown)"; fi
  if systemd_available; then
    state="$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
    [[ -n "$state" ]] || state="inactive"
  elif [[ -n "$DESTDIR" ]]; then
    state="staged (systemd not managed under --destdir)"
  elif [[ "$USE_SYSTEMD" == 0 ]]; then
    state="manual (systemd disabled)"
  elif ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    state="manual (systemd unavailable)"
  fi
  local configured_interface="none" token_state="not configured" profile="unknown"
  if [[ -f "$LIVE_CONFIG" ]]; then
    configured_interface="$(awk -F= '/^[[:space:]]*interface[[:space:]]*=/{gsub(/["[:space:]]/,"",$2); print $2; exit}' "$LIVE_CONFIG" || true)"
    [[ -n "$configured_interface" ]] || configured_interface="none"
    if grep -Eq '^[[:space:]]*token[[:space:]]*=[[:space:]]*"[^"]+' "$LIVE_CONFIG"; then token_state="configured"; fi
    if grep -Eq '^[[:space:]]*setup_wizard[[:space:]]*=[[:space:]]*true' "$LIVE_CONFIG"; then profile="api-only/bootstrap"; else profile="quick-monitor"; fi
  fi
  printf 'Axion installer %s\n' "$INSTALLER_VERSION"
  printf '  binary:    %s (%s)\n' "$LIVE_BIN" "$version"
  printf '  config:    %s (%s)\n' "$LIVE_CONFIG" "$( [[ -f "$LIVE_CONFIG" ]] && echo present || echo absent )"
  printf '  token:     %s (%s)\n' "$LIVE_TOKEN" "$token_state"
  printf '  profile:   %s\n' "$profile"
  printf '  interface: %s\n' "$configured_interface"
  printf '  unit:      %s (%s)\n' "$LIVE_UNIT" "$( [[ -f "$LIVE_UNIT" ]] && echo present || echo absent )"
  printf '  service:   %s\n' "$state"
  printf '  mode:      detection-only passive capture (never blocks)\n'
  printf '  backups:   %s\n' "$LIVE_BACKUP_ROOT"
}

do_install() {
  [[ -z "$DESTDIR" ]] && [[ "$(id -u)" != 0 ]] && [[ "$DRY_RUN" == 0 ]] && die "install requires root (or use --destdir for staging)"

  local iface="$INTERFACE_OPT"
  if [[ -z "$iface" ]]; then iface="$(detect_interface)"; fi
  interface_exists "$iface" || die "capture interface '$iface' does not exist on this host"
  local source_bin; source_bin="$(resolve_source_binary)"
  local display_source="$source_bin"
  if [[ "$source_bin" == *axion && -f "$source_bin" && -n "$ARCHIVE_FILE" ]]; then display_source="$ARCHIVE_FILE"; fi

  if [[ "$INTERACTIVE" == 1 && "$YES" == 0 && "$DRY_RUN" == 0 ]]; then
    printf 'Install Axion (detection-only, passive capture) on interface %s at %s? [Y/n] ' "$iface" "$LIVE_BIN"
    read -r reply || true
    case "${reply:-Y}" in [nN]*) die "installation cancelled" ;; esac
  fi

  if [[ "$DRY_RUN" == 1 ]]; then
    log "dry-run install plan"
    printf '  source:     %s\n  binary:     %s\n  config:     %s\n  interface:  %s\n  profile:    %s\n  service:    %s\n' \
      "$display_source" "$LIVE_BIN" "$LIVE_CONFIG" "$iface" "$PROFILE" "$(systemd_available && echo enabled || echo manual)"
    return
  fi

  local backup_dir; backup_dir="$(take_backup)"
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
    if [[ "$PROFILE" == "api-only" ]]; then
      render_bootstrap_config | write_atomic "$LIVE_CONFIG" 0640 root axion
      if [[ -z "$DESTDIR" ]]; then chown root:axion "$LIVE_CONFIG" 2>/dev/null || true; fi
      log "wrote bootstrap configuration (HTTP console on 127.0.0.1:8787; complete setup in the browser)"
    else
      local token; token="$(generate_token)"
      render_quick_monitor_config "$iface" "$token" | write_atomic "$LIVE_CONFIG" 0640 root axion
      printf '%s\n' "$token" | write_atomic "$LIVE_TOKEN" 0600 root root
      if [[ -z "$DESTDIR" ]]; then chown root:axion "$LIVE_CONFIG" 2>/dev/null || true; fi
      if [[ -z "$DESTDIR" ]]; then chown root:root "$LIVE_TOKEN" 2>/dev/null || true; fi
      log "wrote $LIVE_CONFIG (interface $iface, loopback console 127.0.0.1:8787)"
      log "management token stored in $LIVE_TOKEN (root-only); read with: sudo cat $LIVE_TOKEN"
    fi
    wrote_config=1
  fi
  if [[ "$PROFILE" == "api-only" ]]; then
    rm -f "$LIVE_TOKEN" 2>/dev/null || true
  fi

  if [[ "$USE_SYSTEMD" == 1 ]]; then
    render_unit "$PREFIX/bin/axion" "$CONFIG_PATH" | write_atomic "$LIVE_UNIT" 0644 root root
    if systemd_available; then
      run_or_echo systemctl daemon-reload
      if [[ "$ENABLE_SERVICE" == 1 ]]; then run_or_echo systemctl enable "$SERVICE_NAME" >/dev/null; fi
      if [[ "$START_SERVICE" == 1 ]]; then run_or_echo systemctl restart "$SERVICE_NAME"; fi
    fi
  fi

  log "Axion installed (detection-only)."
  if [[ -f "$LIVE_TOKEN" ]]; then
    log "console: http://127.0.0.1:8787/  (SSH forward: ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>)"
    log "read the management token with: sudo cat $TOKEN_PATH"
  fi
  if [[ "$wrote_config" == 1 && "$PROFILE" == "quick-monitor" ]]; then
    log "status: $0 --status"
  fi
}

do_repair() {
  [[ -z "$DESTDIR" ]] && [[ "$(id -u)" != 0 ]] && [[ "$DRY_RUN" == 0 ]] && die "repair requires root (or use --destdir for staging)"
  [[ -f "$LIVE_CONFIG" ]] || die "no configuration found at $LIVE_CONFIG; run install first"
  [[ -f "$LIVE_BIN" ]] || die "no binary found at $LIVE_BIN; run install first"
  ensure_service_user
  run_or_echo chmod 0750 "$DESTDIR/etc/axion"
  if [[ -z "$DESTDIR" ]]; then run_or_echo chown root:axion "$DESTDIR/etc/axion" 2>/dev/null || true; fi
  run_or_echo chmod 0640 "$LIVE_CONFIG"
  if [[ -z "$DESTDIR" ]]; then run_or_echo chown root:axion "$LIVE_CONFIG" 2>/dev/null || true; fi
  if grep -Eq '^[[:space:]]*token[[:space:]]*=[[:space:]]*"[^"]+' "$LIVE_CONFIG"; then
    local token; token="$(awk -F'"' '/^[[:space:]]*token[[:space:]]*=/{print $2; exit}' "$LIVE_CONFIG")"
    printf '%s\n' "$token" | write_atomic "$LIVE_TOKEN" 0600 root root
    if [[ -z "$DESTDIR" ]]; then chown root:root "$LIVE_TOKEN" 2>/dev/null || true; fi
    log "restored root-only token copy at $LIVE_TOKEN"
  fi
  if [[ "$USE_SYSTEMD" == 1 ]]; then
    render_unit "$PREFIX/bin/axion" "$CONFIG_PATH" | write_atomic "$LIVE_UNIT" 0644 root root
    if systemd_available; then
      run_or_echo systemctl daemon-reload
      if [[ "$ENABLE_SERVICE" == 1 ]]; then run_or_echo systemctl enable "$SERVICE_NAME" >/dev/null || true; fi
      if [[ "$START_SERVICE" == 1 ]]; then run_or_echo systemctl restart "$SERVICE_NAME"; fi
    fi
  fi
  log "Axion installation repaired."
}

do_uninstall() {
  [[ -z "$DESTDIR" ]] && [[ "$(id -u)" != 0 ]] && [[ "$DRY_RUN" == 0 ]] && die "uninstall requires root (or use --destdir for staging)"
  if systemd_available; then
    run_or_echo systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    run_or_echo systemctl disable "$SERVICE_NAME" 2>/dev/null || true
  fi
  run_or_echo rm -f "$LIVE_BIN" "$LIVE_UNIT" "$LIVE_MAN"
  if systemd_available; then run_or_echo systemctl daemon-reload; fi

  if [[ "$PURGE" == 1 ]]; then
    if [[ "$INTERACTIVE" == 1 && "$YES" == 0 && "$DRY_RUN" == 0 ]]; then
      read -r -p "Purge Axion configuration, state and service user? [y/N] " reply || true
      case "${reply:-N}" in [yY]*) ;; *) PURGE=0 ;; esac
    fi
  fi
  if [[ "$PURGE" == 1 ]]; then
    local backup_archive
    backup_archive="/root/axion-purge-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
    local created_backup=0
    if [[ -z "$DESTDIR" && "$DRY_RUN" == 0 ]]; then
      local paths=()
      [[ -e /etc/axion ]] && paths+=(/etc/axion)
      [[ -e /var/lib/axion ]] && paths+=(/var/lib/axion)
      if [[ ${#paths[@]} -gt 0 ]]; then
        tar -czf "$backup_archive" "${paths[@]}" || die "could not create purge backup; refusing to purge"
        chmod 600 "$backup_archive"
        created_backup=1
        log "purge backup written to $backup_archive"
      fi
    fi
    run_or_echo rm -rf "$DESTDIR/etc/axion" "$DESTDIR/var/lib/axion"
    if [[ -z "$DESTDIR" && "$DRY_RUN" == 0 ]]; then
      if id axion >/dev/null 2>&1; then userdel axion 2>/dev/null || true; fi
      if getent group axion >/dev/null 2>&1; then groupdel axion 2>/dev/null || true; fi
    fi
    [[ "$created_backup" == 1 ]] || true
    log "Axion configuration, state and service user removed."
  else
    log "Axion removed; configuration, state and backups were kept."
  fi
}

case "$ACTION" in
  status) do_status ;;
  install) do_install ;;
  repair) do_repair ;;
  uninstall) do_uninstall ;;
  *) die "unknown action: $ACTION" ;;
esac
