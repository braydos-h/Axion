#!/usr/bin/env bash
# Axion installer.
#
# Builds Axion from a source checkout (or uses the prebuilt binary in an
# extracted release archive) and installs the binary, default configuration,
# man page and systemd service.
#
# Usage:
#   sudo ./install.sh [options]
#
# Options:
#   --prefix DIR     Install bin/ and man/ under DIR (default: /usr/local)
#   --binary FILE    Install this prebuilt axion binary instead of building
#   --build          Always build from source (cargo build --release --locked)
#   --no-build       Never build; install an existing binary
#   --config FILE    Install FILE as /etc/axion/axion.toml
#   --force-config   Replace an existing /etc/axion/axion.toml (with backup)
#   --no-systemd     Do not install the systemd unit or touch the service
#   --no-enable      Do not enable axion.service at boot
#   --start          Start axion.service now (restarts it if already active)
#   --no-start       Do not start or restart axion.service
#   --destdir DIR    Stage files under DIR instead of / (skips user/systemctl)
#   --uninstall      Remove the installed binary, man page and systemd unit
#   -h, --help       Show this help
#
# Environment:
#   DESTDIR          Stage files under this directory instead of /, skipping
#                    service user creation and systemctl (same as --destdir)
#   PREFIX           Default installation prefix (same as --prefix)
#
# The installer keeps an existing /etc/axion/axion.toml unless --force-config
# is given, and never installs nftables/NFQUEUE rules; those are optional and
# change host firewall behaviour. See docs/DEPLOYMENT.md and install-nfqueue.sh.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

PREFIX="${PREFIX:-/usr/local}"
DESTDIR="${DESTDIR:-}"
BINARY=""
BUILD_MODE="auto"      # auto | always | never
CONFIG_SRC=""
FORCE_CONFIG=0
USE_SYSTEMD=1
ENABLE_SERVICE=1
START_MODE="auto"      # auto | always | never
UNINSTALL=0
SERVICE_FAILED=0
SERVICE_INSTALLED=0
MAN_INSTALLED=0

TMP_PATHS=()

die() {
  echo "install.sh: $*" >&2
  exit 1
}

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

cleanup() {
  if [[ "${#TMP_PATHS[@]}" -gt 0 ]]; then
    local path
    for path in "${TMP_PATHS[@]}"; do
      if [[ -n "$path" ]]; then
        rm -f -- "$path" 2>/dev/null || true
      fi
    done
  fi
}
trap cleanup EXIT

# Install via a temporary file + rename: atomic, and safe to overwrite a
# running binary (avoids ETXTBSY from writing a mapped executable in place).
install_file() {
  local src="$1" dst="$2" mode="$3" owner="${4:-}"
  local dir tmp
  dir="$(dirname -- "$dst")"
  mkdir -p -- "$dir"
  tmp="${dst}.tmp.$$"
  TMP_PATHS+=("$tmp")
  rm -f -- "$tmp"
  install -m "$mode" -- "$src" "$tmp" || die "failed to install $dst"
  if [[ -n "$owner" ]]; then
    chown "$owner" -- "$tmp" || die "failed to set ownership on $dst"
  fi
  mv -f -- "$tmp" "$dst" || die "failed to move $dst into place"
}

systemd_live() {
  [[ -z "$DESTDIR" && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

require_root() {
  if [[ -z "$DESTDIR" && "$(id -u)" -ne 0 ]]; then
    die "must run as root (use sudo ./install.sh, or stage with --destdir DIR)"
  fi
}

group_exists() {
  getent group axion >/dev/null 2>&1 || grep -q '^axion:' /etc/group 2>/dev/null
}

ensure_service_user() {
  [[ -z "$DESTDIR" ]] || return 0
  if ! group_exists; then
    groupadd --system axion
    echo "[axion] created system group axion"
  fi
  if ! id -u axion >/dev/null 2>&1; then
    local shell=/usr/sbin/nologin
    [[ -x "$shell" ]] || shell=/sbin/nologin
    [[ -x "$shell" ]] || shell=/bin/false
    useradd --system --gid axion --home-dir /var/lib/axion --no-create-home --shell "$shell" axion
    echo "[axion] created system user axion"
  fi
}

# When invoked via sudo from a source checkout, build as the invoking user so
# target/ stays user-owned and rustup/cargo installed in that user's home is
# found (root usually has neither).
is_sudo_build() {
  [[ "$(id -u)" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]] \
    && command -v sudo >/dev/null 2>&1 \
    && id -u "$SUDO_USER" >/dev/null 2>&1
}

find_cargo() {
  if is_sudo_build; then
    sudo -u "$SUDO_USER" -H bash -lc 'export PATH="$HOME/.cargo/bin:$PATH"; command -v cargo' 2>/dev/null
  else
    command -v cargo 2>/dev/null
  fi
}

run_build() {
  echo "[axion] building release binary (cargo build --release --locked)..."
  if is_sudo_build; then
    echo "[axion] building as $SUDO_USER to keep target/ owned by your user"
    (cd -- "$SCRIPT_DIR" && sudo -u "$SUDO_USER" -H bash -lc \
      'export PATH="$HOME/.cargo/bin:$PATH"; cargo build --release --locked') \
      || die "cargo build failed (Rust 1.95+ and a C linker are required)"
  else
    (cd -- "$SCRIPT_DIR" && cargo build --release --locked) \
      || die "cargo build failed (Rust 1.95+ and a C linker are required)"
  fi
}

# --- parse options ---
args=()
for arg in "$@"; do
  case "$arg" in
    --prefix=*|--binary=*|--config=*|--destdir=*)
      args+=("${arg%%=*}" "${arg#*=}")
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
    --binary)
      [[ $# -ge 2 && -n "$2" ]] || die "--binary requires a file"
      BINARY="$2"; shift 2 ;;
    --build) BUILD_MODE="always"; shift ;;
    --no-build) BUILD_MODE="never"; shift ;;
    --config)
      [[ $# -ge 2 && -n "$2" ]] || die "--config requires a file"
      CONFIG_SRC="$2"; shift 2 ;;
    --force-config) FORCE_CONFIG=1; shift ;;
    --no-systemd) USE_SYSTEMD=0; shift ;;
    --no-enable) ENABLE_SERVICE=0; shift ;;
    --start) START_MODE="always"; shift ;;
    --no-start) START_MODE="never"; shift ;;
    --destdir)
      [[ $# -ge 2 && -n "$2" ]] || die "--destdir requires a directory"
      DESTDIR="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1 (use --help)" ;;
  esac
done

while [[ "$PREFIX" == */ && "$PREFIX" != "/" ]]; do PREFIX="${PREFIX%/}"; done
[[ "$PREFIX" == /* ]] || die "--prefix must be an absolute path: $PREFIX"
[[ "$PREFIX" == "/" ]] && PREFIX=""

while [[ "$DESTDIR" == */ && "$DESTDIR" != "/" ]]; do DESTDIR="${DESTDIR%/}"; done
[[ "$DESTDIR" == "/" ]] && DESTDIR=""

BIN_DIR="${DESTDIR}${PREFIX}/bin"
CONFIG_DIR="${DESTDIR}/etc/axion"
CONFIG_FILE="${CONFIG_DIR}/axion.toml"
SYSTEMD_DIR="${DESTDIR}/etc/systemd/system"
SERVICE_FILE="${SYSTEMD_DIR}/axion.service"
MAN_DIR="${DESTDIR}${PREFIX}/share/man/man1"
MAN_FILE="${MAN_DIR}/axion.1"

# Paths as seen on the target system (no DESTDIR), used in the unit/summary.
INSTALLED_BIN="${PREFIX}/bin/axion"

CONFIG_SRC="${CONFIG_SRC:-$SCRIPT_DIR/config/axion.example.toml}"
UNIT_SRC="$SCRIPT_DIR/packaging/axion.service"
MAN_SRC="$SCRIPT_DIR/packaging/axion.1"

if [[ "$UNINSTALL" -eq 1 ]]; then
  require_root
  if systemd_live; then
    systemctl disable --now axion.service >/dev/null 2>&1 || true
  fi
  rm -f -- "$BIN_DIR/axion" "$MAN_FILE" "$SERVICE_FILE"
  if systemd_live; then
    systemctl daemon-reload || true
  fi
  echo "[axion] removed (if present):"
  echo "  $BIN_DIR/axion"
  echo "  $MAN_FILE"
  echo "  $SERVICE_FILE"
  if [[ -z "$DESTDIR" ]]; then
    echo "[axion] kept config ($CONFIG_FILE), state (/var/lib/axion) and the axion system"
    echo "        user/group; remove them manually if no longer needed."
  else
    echo "[axion] kept config ($CONFIG_FILE); remove it manually if no longer needed."
  fi
  exit 0
fi

require_root

# Fail early (before a potentially long build) if required source files are
# missing for the requested install.
if [[ ! -e "$CONFIG_FILE" || "$FORCE_CONFIG" -eq 1 ]]; then
  [[ -f "$CONFIG_SRC" ]] || die "config template not found: $CONFIG_SRC (pass --config FILE)"
fi
if [[ "$USE_SYSTEMD" -eq 1 && ! -f "$UNIT_SRC" ]]; then
  die "systemd unit not found: $UNIT_SRC (pass --no-systemd to skip)"
fi

# --- resolve the binary (build from source, use a release archive, or --binary) ---
if [[ -n "$BINARY" ]]; then
  [[ -f "$BINARY" ]] || die "--binary file not found: $BINARY"
  [[ -x "$BINARY" ]] || die "--binary file is not executable: $BINARY"
elif [[ "$BUILD_MODE" != "always" && -x "$SCRIPT_DIR/axion" && ! -f "$SCRIPT_DIR/Cargo.toml" ]]; then
  # Extracted release archive: prebuilt binary sits beside this script.
  BINARY="$SCRIPT_DIR/axion"
else
  HAS_CARGO=0
  if [[ -f "$SCRIPT_DIR/Cargo.toml" ]] && find_cargo >/dev/null 2>&1; then
    HAS_CARGO=1
  fi
  if [[ "$BUILD_MODE" == "always" ]]; then
    [[ "$HAS_CARGO" -eq 1 ]] || die "cargo not found; install Rust 1.95+ or pass --binary FILE"
    run_build
    BINARY="$SCRIPT_DIR/target/release/axion"
  elif [[ "$BUILD_MODE" == "auto" && "$HAS_CARGO" -eq 1 ]]; then
    run_build
    BINARY="$SCRIPT_DIR/target/release/axion"
  elif [[ "$BUILD_MODE" == "never" ]]; then
    BINARY="$SCRIPT_DIR/target/release/axion"
  elif [[ -x "$SCRIPT_DIR/target/release/axion" ]]; then
    echo "[axion] cargo not found; using existing $SCRIPT_DIR/target/release/axion" >&2
    BINARY="$SCRIPT_DIR/target/release/axion"
  elif [[ -x "$SCRIPT_DIR/axion" ]]; then
    BINARY="$SCRIPT_DIR/axion"
  else
    die "cargo not found and no prebuilt axion binary in $SCRIPT_DIR (install Rust 1.95+ or pass --binary FILE)"
  fi
fi

[[ -f "$BINARY" && -x "$BINARY" ]] || die "no executable axion binary at $BINARY (pass --binary FILE, or omit --no-build)"
if ! "$BINARY" --version >/dev/null 2>&1; then
  die "$BINARY could not run on this host (wrong architecture or corrupted file?)"
fi
AXION_VERSION="$("$BINARY" --version)"
echo "[axion] $AXION_VERSION"

# --- install ---
if [[ "$USE_SYSTEMD" -eq 1 ]]; then
  ensure_service_user
fi

CONFIG_GROUP="root"
if [[ -z "$DESTDIR" ]] && group_exists; then
  CONFIG_GROUP="axion"
fi
CONFIG_OWNER=""
if [[ -z "$DESTDIR" ]]; then
  CONFIG_OWNER="root:${CONFIG_GROUP}"
fi

install_config() {
  if [[ ! -d "$CONFIG_DIR" ]]; then
    mkdir -p -- "$CONFIG_DIR"
    chmod 0750 -- "$CONFIG_DIR"
    if [[ -z "$DESTDIR" ]]; then
      chown "root:${CONFIG_GROUP}" -- "$CONFIG_DIR"
    fi
  fi
  if [[ -e "$CONFIG_FILE" && "$FORCE_CONFIG" -eq 0 ]]; then
    echo "[axion] keeping existing config: $CONFIG_FILE (use --force-config to replace)"
    return 0
  fi
  [[ -f "$CONFIG_SRC" ]] || die "config template not found: $CONFIG_SRC (pass --config FILE)"
  if [[ -e "$CONFIG_FILE" ]]; then
    local backup
    backup="${CONFIG_FILE}.bak.$(date +%Y%m%d-%H%M%S)"
    [[ -e "$backup" ]] && backup="${backup}.$$"
    cp -p -- "$CONFIG_FILE" "$backup" || die "failed to back up $CONFIG_FILE"
    echo "[axion] backed up existing config to $backup"
  fi
  install_file "$CONFIG_SRC" "$CONFIG_FILE" 0640 "$CONFIG_OWNER"
  echo "[axion] installed config: $CONFIG_FILE"
}

install_file "$BINARY" "$BIN_DIR/axion" 0755
echo "[axion] installed binary: $BIN_DIR/axion"

install_config

if [[ -f "$MAN_SRC" ]]; then
  install_file "$MAN_SRC" "$MAN_FILE" 0644
  MAN_INSTALLED=1
  echo "[axion] installed man page: $MAN_FILE"
else
  echo "[axion] warning: $MAN_SRC not found; skipping man page" >&2
fi

install_service() {
  SERVICE_INSTALLED=1
  local unit_src="$UNIT_SRC" unit_tmp=""
  # The packaged unit runs /usr/local/bin/axion; point ExecStart at the custom
  # prefix when --prefix was used.
  if [[ "$INSTALLED_BIN" != "/usr/local/bin/axion" ]]; then
    unit_tmp="$(mktemp "${TMPDIR:-/tmp}/axion-unit.XXXXXX")"
    TMP_PATHS+=("$unit_tmp")
    awk -v bin="$INSTALLED_BIN" '
      /^ExecStart=/ {
        rest = $0
        sub(/^ExecStart=[^ ]+/, "", rest)
        print "ExecStart=" bin rest
        next
      }
      { print }
    ' "$UNIT_SRC" > "$unit_tmp"
    if ! grep -qF -- "ExecStart=${INSTALLED_BIN}" "$unit_tmp"; then
      die "failed to rewrite ExecStart in $UNIT_SRC"
    fi
    unit_src="$unit_tmp"
  fi
  install_file "$unit_src" "$SERVICE_FILE" 0644
  echo "[axion] installed systemd unit: $SERVICE_FILE"
  if [[ -n "$DESTDIR" ]]; then
    echo "[axion] staged under $DESTDIR; skipped systemctl"
    return 0
  fi
  if ! systemd_live; then
    echo "[axion] systemd is not running; unit installed but not enabled or started" >&2
    return 0
  fi
  systemctl daemon-reload
  if [[ "$ENABLE_SERVICE" -eq 1 ]]; then
    if systemctl enable axion.service >/dev/null; then
      echo "[axion] enabled axion.service at boot"
    else
      echo "[axion] warning: could not enable axion.service at boot" >&2
    fi
  fi
  local do_start=0
  case "$START_MODE" in
    always) do_start=1 ;;
    auto) if systemctl is-active --quiet axion.service; then do_start=1; fi ;;
    never) do_start=0 ;;
  esac
  if [[ "$do_start" -eq 1 ]]; then
    if systemctl restart axion.service; then
      echo "[axion] axion.service started"
    else
      echo "[axion] ERROR: axion.service failed to start. Check [capture] interface in" >&2
      echo "[axion]        $CONFIG_FILE, then run:" >&2
      echo "[axion]        systemctl status axion; journalctl -u axion -n 50 --no-pager" >&2
      SERVICE_FAILED=1
    fi
  elif [[ "$START_MODE" == "never" ]] && systemctl is-active --quiet axion.service; then
    echo "[axion] note: axion.service is running; restart it to use the new binary" >&2
  elif [[ "$START_MODE" == "auto" ]]; then
    if [[ "$ENABLE_SERVICE" -eq 1 ]]; then
      echo "[axion] axion.service is installed and enabled at boot, not started"
    else
      echo "[axion] axion.service is installed (not enabled and not started)"
    fi
  fi
}

if [[ "$USE_SYSTEMD" -eq 1 ]]; then
  install_service
else
  echo "[axion] skipped systemd unit (--no-systemd)"
fi

echo
echo "[axion] $AXION_VERSION installed"
echo "  binary:  $BIN_DIR/axion"
echo "  config:  $CONFIG_FILE"
if [[ "$SERVICE_INSTALLED" -eq 1 ]]; then
  echo "  service: $SERVICE_FILE"
fi
if [[ "$MAN_INSTALLED" -eq 1 ]]; then
  echo "  man:     $MAN_FILE"
fi

if [[ -n "$DESTDIR" ]]; then
  echo "[axion] staged under $DESTDIR (service user creation and systemctl skipped)"
else
  echo
  if [[ "$USE_SYSTEMD" -eq 1 && -d /run/systemd/system ]]; then
    echo "Next steps:"
    echo "  1. Edit $CONFIG_FILE: set [capture] interface and an optional [api] token."
    echo "     Without api.token the console at http://127.0.0.1:8787/ is read-only."
    echo "  2. Start or restart the service:"
    echo "       sudo systemctl restart axion"
    echo "       sudo systemctl status axion"
    echo "  3. Run preflight checks:"
    echo "       sudo $BIN_DIR/axion doctor"
    if [[ -x "$SCRIPT_DIR/scripts/install-nfqueue.sh" ]]; then
      echo "  Optional inline NFQUEUE enforcement (changes firewall rules; see docs/DEPLOYMENT.md):"
      echo "       sudo $SCRIPT_DIR/scripts/install-nfqueue.sh fail-open 0"
    fi
  else
    echo "Next steps:"
    echo "  1. Edit $CONFIG_FILE: set [capture] interface and an optional [api] token."
    echo "     Without api.token the console at http://127.0.0.1:8787/ is read-only."
    echo "  2. Start in monitor mode (requires root or CAP_NET_RAW):"
    echo "       sudo $BIN_DIR/axion --config $CONFIG_FILE start --mode monitor"
    echo "  3. Run preflight checks:"
    echo "       sudo $BIN_DIR/axion --config $CONFIG_FILE doctor"
  fi
fi

if [[ "$SERVICE_FAILED" -eq 1 ]]; then
  exit 1
fi
