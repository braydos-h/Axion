#!/usr/bin/env bash
# Axion-owned nftables NFQUEUE policy helper.
#
# Design goals:
#   - only ever owns one named table (default: inet axion_dpi);
#   - refuses to overwrite or delete an unrelated/operator-modified table;
#   - preview + validated atomic apply with an exact snapshot rollback;
#   - fail-open by default (nft `bypass` flag + NFQA_CFG_F_FAIL_OPEN);
#   - queues both directions of forwarded TCP/UDP (all ports by default),
#     including reply packets, unless restricted explicitly;
#   - protects management ports (SSH, API/dashboard and any extra ports) in
#     both directions, plus loopback;
#   - optional host-local input/output hooks are explicit opt-in;
#   - optional timed arming (`--arm-timeout SECONDS`) automatically rolls back
#     unless confirmed from a verified management session.
#
# Usage:
#   sudo ./scripts/install-nfqueue.sh --preview
#   sudo ./scripts/install-nfqueue.sh --apply [--mode fail-open|fail-closed]
#        [--queue NUM] [--table NAME] [--ports all|80,443,...]
#        [--management-ports 22,8787,...] [--interfaces eth0,eth1]
#        [--hook forward|all] [--arm-timeout SECONDS]
#   sudo ./scripts/install-nfqueue.sh --confirm TOKEN
#   sudo ./scripts/install-nfqueue.sh --status
#   sudo ./scripts/install-nfqueue.sh --rollback [SNAPSHOT]
#   sudo ./scripts/install-nfqueue.sh --remove
# Legacy compatibility: no action + [fail-open|fail-closed] [queue-num] applies.
#
# Environment:
#   AXION_NFQUEUE_PORTS       comma-separated ports or "all" (default: all)
#   AXION_STATE_DIR           root-only state root (default /var/lib/axion-nft;
#                             must be root-owned, non-symlink, not group/world writable)
#   AXION_MANAGEMENT_PORTS    extra management TCP ports (SSH API ports default 22,8787)
#   AXION_NFQUEUE_INTERFACES  optional comma-separated interface names
set -euo pipefail
umask 077

TABLE="axion_dpi"
QUEUE="0"
MODE="fail-open"
PORTS="${AXION_NFQUEUE_PORTS:-all}"
MGMT_PORTS="22,8787"
INTERFACES="${AXION_NFQUEUE_INTERFACES:-}"
HOOK="forward"
ACTION=""
ARM_TIMEOUT="0"
CONFIRM_TOKEN=""
ROLLBACK_SNAPSHOT=""
FORCE=0
STATE_DIR="${AXION_STATE_DIR:-/var/lib/axion-nft}"
OWNER_DIR="$STATE_DIR/nft"
LOCK_FILE="$STATE_DIR/nft-helper.lock"
OWNER_FILE=""
SNAPSHOT_DIR=""

die() { echo "install-nfqueue.sh: $*" >&2; exit 1; }
note() { echo "[axion-nft] $*"; }

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

parse_ports() {
  local value="$1" field="$2"
  [[ "$value" =~ ^(all|[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*)$ ]] \
    || die "$field must be 'all' or a comma-separated numeric port list (ranges allowed)"
}

parse_interfaces() {
  local value="$1"
  if [[ -z "$value" ]]; then
    return 0
  fi
  IFS=',' read -r -a _ifaces <<<"$value"
  local iface
  for iface in "${_ifaces[@]}"; do
    [[ "$iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || die "invalid interface name: $iface"
  done
}

# --- legacy argument parsing compatibility -------------------------------
ARGS=()
for arg in "$@"; do
  case "$arg" in
    --preview|--dry-run) ACTION="preview" ;;
    --apply) ACTION="apply" ;;
    --remove|--disarm) ACTION="remove" ;;
    --rollback) ACTION="rollback" ;;
    --status) ACTION="status" ;;
    --confirm) ACTION="confirm" ;;
    --confirm=*) ACTION="confirm"; CONFIRM_TOKEN="${arg#*=}" ;;
    --force) FORCE=1 ;;
    --apply=*)
      # tolerate --apply without value only; reject other forms
      die "unexpected option: $arg"
      ;;
    *)
      if [[ "$arg" == --rollback=* ]]; then
        ACTION="rollback"; ROLLBACK_SNAPSHOT="${arg#*=}"
      else
        ARGS+=("$arg")
      fi
      ;;
  esac
done
set -- "${ARGS[@]}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    fail-open|fail-closed) MODE="$1"; shift ;;
    --mode)
      [[ $# -ge 2 ]] || die "--mode requires fail-open or fail-closed"
      MODE="$2"; shift 2 ;;
    --queue)
      [[ $# -ge 2 ]] || die "--queue requires a number"
      QUEUE="$2"; shift 2 ;;
    --table)
      [[ $# -ge 2 ]] || die "--table requires a name"
      TABLE="$2"; shift 2 ;;
    --ports)
      [[ $# -ge 2 ]] || die "--ports requires a value"
      PORTS="$2"; shift 2 ;;
    --management-ports)
      [[ $# -ge 2 ]] || die "--management-ports requires a value"
      MGMT_PORTS="$2"; shift 2 ;;
    --interfaces)
      [[ $# -ge 2 ]] || die "--interfaces requires a value"
      INTERFACES="$2"; shift 2 ;;
    --hook)
      [[ $# -ge 2 ]] || die "--hook requires forward or all"
      HOOK="$2"; shift 2 ;;
    --arm-timeout)
      [[ $# -ge 2 ]] || die "--arm-timeout requires seconds"
      ARM_TIMEOUT="$2"; shift 2 ;;
    --confirm)
      [[ $# -ge 2 ]] || die "--confirm requires a token"
      CONFIRM_TOKEN="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --rollback)
      if [[ $# -ge 2 && "$2" != --* ]]; then
        ROLLBACK_SNAPSHOT="$2"; shift 2
      else
        shift
      fi ;;
    -h|--help) usage; exit 0 ;;
    ''|*[!0-9]*) die "unknown argument: $1 (use --help)" ;;
    *)
      # Legacy positional queue number.
      QUEUE="$1"; shift ;;
  esac
done

if [[ -z "$ACTION" ]]; then
  ACTION="apply"
fi

if ! [[ "$QUEUE" =~ ^[0-9]+$ ]] || (( QUEUE < 0 || QUEUE > 65535 )); then
  die "invalid queue number: $QUEUE"
fi
[[ "$TABLE" =~ ^[A-Za-z_][A-Za-z0-9_]{0,30}$ ]] || die "invalid table name: $TABLE"
[[ "$TABLE" == axion* ]] || die "table name must start with 'axion' (Axion-owned namespace)"
[[ "$MODE" == "fail-open" || "$MODE" == "fail-closed" ]] || die "mode must be fail-open or fail-closed"
[[ "$HOOK" == "forward" || "$HOOK" == "all" ]] || die "hook must be forward or all"
[[ "$ARM_TIMEOUT" =~ ^[0-9]+$ ]] || die "--arm-timeout must be seconds"
parse_ports "$PORTS" "--ports/AXION_NFQUEUE_PORTS"
parse_ports "$MGMT_PORTS" "--management-ports"
parse_interfaces "$INTERFACES"

OWNER_FILE="$OWNER_DIR/$TABLE.owner"
SNAPSHOT_DIR="$OWNER_DIR/$TABLE.snapshots"

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "must run as root (use sudo)"
  fi
}

require_nft() {
  command -v nft >/dev/null 2>&1 || die "nft is required (install nftables)"
}

verify_root_private_dir() {
  local dir="$1"
  [[ -L "$dir" ]] && die "refusing symlinked state directory: $dir"
  [[ -d "$dir" ]] || die "state path is not a directory: $dir"
  local uid mode
  uid="$(stat -c '%u' "$dir")"
  mode="$(stat -c '%a' "$dir")"
  [[ "$uid" == "0" ]] || die "refusing state directory not owned by root: $dir (uid $uid)"
  [[ "$mode" =~ ^[0-7]+$ ]] || die "cannot verify permissions on state directory: $dir"
  (( (8#$mode & 8#022) == 0 )) || die "refusing group/world-writable state directory: $dir (mode $mode)"
}

ensure_state() {
  local dir
  for dir in "$STATE_DIR" "$OWNER_DIR" "$SNAPSHOT_DIR"; do
    [[ -L "$dir" ]] && die "refusing symlinked state directory: $dir"
    if [[ -e "$dir" ]]; then
      verify_root_private_dir "$dir"
    else
      mkdir -m 700 -- "$dir" || die "failed to create state directory: $dir"
    fi
    chmod 700 -- "$dir" || die "failed to restrict state directory: $dir"
    if [[ "$(id -u)" == "0" ]]; then
      chown root:root -- "$dir" || die "failed to own state directory: $dir"
    fi
  done
}

lock_state() {
  ensure_state
  [[ -L "$LOCK_FILE" ]] && die "refusing symlinked lock file: $LOCK_FILE"
  exec 9>"$LOCK_FILE" || die "cannot open lock file: $LOCK_FILE"
  chmod 600 "$LOCK_FILE" 2>/dev/null || true
  [[ -L "$LOCK_FILE" ]] && die "refusing symlinked lock file: $LOCK_FILE"
  if command -v flock >/dev/null 2>&1; then
    flock -w 15 9 || die "another axion nftables operation is already running"
  fi
}

table_exists() {
  nft list table inet "$TABLE" >/dev/null 2>&1
}

table_hash() {
  # Counter packet/byte values change with live traffic; normalize them so
  # ownership conflict detection and rollback compare structure, not counters.
  nft list table inet "$TABLE" \
    | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter packets N bytes N/g' \
    | sha256sum | awk '{print $1}'
}

owner_value() {
  local key="$1"
  [[ -f "$OWNER_FILE" && ! -L "$OWNER_FILE" ]] || return 0
  sed -n "s/^${key}=//p" "$OWNER_FILE" | awk 'NR == 1 { print; exit }'
}

write_owner() {
  local hash="$1" token="${2:-}" watchdog="${3:-}" armed_until="${4:-}"
  local tmp
  tmp="$(mktemp "$OWNER_DIR/owner.XXXXXX")"
  chmod 600 "$tmp"
  {
    echo "table=$TABLE"
    echo "hash=$hash"
    echo "queue=$QUEUE"
    echo "mode=$MODE"
    echo "hook=$HOOK"
    echo "ports=$PORTS"
    echo "management_ports=$MGMT_PORTS"
    echo "interfaces=$INTERFACES"
    echo "updated_epoch=$(date +%s)"
    [[ -n "$token" ]] && echo "token=$token"
    [[ -n "$watchdog" ]] && echo "watchdog_pid=$watchdog"
    [[ -n "$armed_until" ]] && echo "armed_until=$armed_until"
  } >"$tmp"
  mv -f "$tmp" "$OWNER_FILE"
}

require_owned_or_absent() {
  if ! table_exists; then
    return 0
  fi
  if [[ ! -f "$OWNER_FILE" || -L "$OWNER_FILE" ]]; then
    die "table inet $TABLE exists but is not recorded as Axion-owned; refusing to modify it (inspect with: nft list table inet $TABLE)"
  fi
  local expected actual
  expected="$(owner_value hash)"
  actual="$(table_hash)"
  if [[ -z "$expected" || "$expected" != "$actual" ]]; then
    die "table inet $TABLE was modified after Axion created it (or its owner record is invalid); refusing to overwrite. Inspect and reconcile manually or restore a snapshot with --rollback."
  fi
}

port_set() {
  local ports="$1"
  if [[ "$ports" == "all" ]]; then
    return 1
  fi
  echo "{ ${ports//,/ , } }"
}

build_queue_rules() {
  local indent="$1"
  local direction="$2" # "" | "iif" | "oif"
  local bypass=""
  if [[ "$MODE" == "fail-open" ]]; then
    bypass=" bypass"
  fi
  local match_prefix=""
  if [[ -n "$INTERFACES" ]]; then
    if [[ "$direction" == "iif" ]]; then
      match_prefix="iifname { "
      match_prefix+="${INTERFACES//,/ , }"
      match_prefix+=" } "
    elif [[ "$direction" == "oif" ]]; then
      match_prefix="oifname { "
      match_prefix+="${INTERFACES//,/ , }"
      match_prefix+=" } "
    else
      # For input/output chains use the only natural direction.
      return 0
    fi
  elif [[ -n "$direction" ]]; then
    return 0
  fi
  if [[ "$PORTS" == "all" ]]; then
    printf '%smeta l4proto { tcp, udp } %scounter queue num %s%s comment "axion: dpi queue"\n' \
      "$indent" "$match_prefix" "$QUEUE" "$bypass"
  else
    local set
    set="$(port_set "$PORTS")"
    printf '%stcp dport %s %scounter queue num %s%s comment "axion: dpi queue tcp dst"\n' "$indent" "$set" "$match_prefix" "$QUEUE" "$bypass"
    printf '%stcp sport %s %scounter queue num %s%s comment "axion: dpi queue tcp src"\n' "$indent" "$set" "$match_prefix" "$QUEUE" "$bypass"
    printf '%sudp dport %s %scounter queue num %s%s comment "axion: dpi queue udp dst"\n' "$indent" "$set" "$match_prefix" "$QUEUE" "$bypass"
    printf '%sudp sport %s %scounter queue num %s%s comment "axion: dpi queue udp src"\n' "$indent" "$set" "$match_prefix" "$QUEUE" "$bypass"
  fi
}

build_chain() {
  local chain="$1" hook="$2" indent="$3"
  local mgmt_set
  mgmt_set="{ ${MGMT_PORTS//,/ , } }"
  echo "  chain $chain {"
  echo "    type filter hook $hook priority filter; policy accept;"
  case "$hook" in
    forward)
      echo "    iifname \"lo\" accept comment \"axion: loopback bypass\""
      echo "    oifname \"lo\" accept comment \"axion: loopback bypass\""
      ;;
    input)
      echo "    iifname \"lo\" accept comment \"axion: loopback bypass\""
      ;;
    output)
      echo "    oifname \"lo\" accept comment \"axion: loopback bypass\""
      ;;
  esac
  # Only destination management ports are exempt. Matching client source
  # ports would let any peer choose an ephemeral source port (22/8787) and
  # bypass the queue entirely.
  echo "    tcp dport $mgmt_set accept comment \"axion: management bypass\""
  if [[ "$hook" == "forward" ]]; then
    if [[ -n "$INTERFACES" ]]; then
      build_queue_rules "    " "iif"
      build_queue_rules "    " "oif"
    else
      build_queue_rules "    " ""
    fi
  else
    build_queue_rules "    " ""
  fi
  echo "  }"
}

render_ruleset() {
  local target="$1"
  local with_delete="$2"
  {
    if [[ "$with_delete" == "yes" ]]; then
      echo "delete table inet $TABLE"
    fi
    echo "table inet $TABLE {"
    echo "  # axion-owned:$TABLE:v2 queue=$QUEUE mode=$MODE hook=$HOOK"
    build_chain forward forward "  "
    if [[ "$HOOK" == "all" ]]; then
      build_chain input input "  "
      build_chain output output "  "
    fi
    echo "}"
  } >"$target"
  chmod 600 "$target"
}

snapshot_current() {
  ensure_state
  local stamp path
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  path="$SNAPSHOT_DIR/${stamp}-$$.nft"
  if table_exists; then
    nft list table inet "$TABLE" >"$path"
  else
    printf '# absent\n' >"$path"
  fi
  chmod 600 "$path"
  # Retain a bounded number of exact snapshots.
  find "$SNAPSHOT_DIR" -maxdepth 1 -type f -name '*.nft' -printf '%T@ %p\n' 2>/dev/null \
    | sort -nr | awk 'NR > 20 {print $2}' | while read -r old; do rm -f -- "$old"; done
  echo "$path"
}

latest_snapshot() {
  # Avoid `head` here: with `set -o pipefail`, closing the pipe early makes
  # `sort`/SIGPIPE fail the pipeline and hides the snapshot path.
  find "$SNAPSHOT_DIR" -maxdepth 1 -type f -name '*.nft' -printf '%T@ %p\n' 2>/dev/null \
    | sort -nr | awk 'NR == 1 { print $2 }'
}

stop_watchdog() {
  local pid
  pid="$(owner_value watchdog_pid)"
  if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]]; then
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  fi
}

rollback_snapshot_locked() {
  local snapshot="$1"
  [[ -n "$snapshot" && -f "$snapshot" && ! -L "$snapshot" ]] || die "snapshot not found or is a symlink: ${snapshot:-<latest>}"
  local tmp
  tmp="$(mktemp "$OWNER_DIR/rollback.XXXXXX")"
  chmod 600 "$tmp"
  if head -n 1 "$snapshot" | grep -q '^# absent'; then
    if table_exists; then
      {
        echo "delete table inet $TABLE"
      } >"$tmp"
    else
      : >"$tmp"
    fi
  else
    {
      if table_exists; then
        echo "delete table inet $TABLE"
      fi
      cat "$snapshot"
    } >"$tmp"
  fi
  if [[ -s "$tmp" ]]; then
    nft -c -f "$tmp" || die "rollback candidate failed nft validation; nothing changed"
    nft -f "$tmp" || die "nft rollback failed; inspect: nft list table inet $TABLE"
  fi
  rm -f -- "$tmp"
  stop_watchdog
  if table_exists; then
    local hash
    hash="$(table_hash)"
    local old_queue old_mode old_hook old_ports old_mgmt old_ifaces
    old_queue="$(owner_value queue)"; old_mode="$(owner_value mode)"; old_hook="$(owner_value hook)"
    old_ports="$(owner_value ports)"; old_mgmt="$(owner_value management_ports)"; old_ifaces="$(owner_value interfaces)"
    local tmp_owner
    tmp_owner="$(mktemp "$OWNER_DIR/owner.XXXXXX")"
    chmod 600 "$tmp_owner"
    {
      echo "table=$TABLE"
      echo "hash=$hash"
      echo "queue=${old_queue:-0}"
      echo "mode=${old_mode:-fail-open}"
      echo "hook=${old_hook:-forward}"
      echo "ports=${old_ports:-all}"
      echo "management_ports=${old_mgmt:-22,8787}"
      echo "interfaces=${old_ifaces:-}"
      echo "restored_epoch=$(date +%s)"
    } >"$tmp_owner"
    mv -f "$tmp_owner" "$OWNER_FILE"
  else
    rm -f -- "$OWNER_FILE"
  fi
}

do_preview() {
  require_nft
  local tmp
  tmp="$(mktemp)"
  trap 'rm -f -- "$tmp"' RETURN
  local with_delete="no"
  if table_exists; then
    with_delete="yes"
  fi
  render_ruleset "$tmp" "$with_delete"
  if [[ -t 1 ]]; then
    note "Preview only — no nftables changes have been made."
  fi
  echo "# table inet $TABLE (queue $QUEUE, $MODE, hook $HOOK, ports $PORTS, management ports $MGMT_PORTS)"
  cat "$tmp"
  if table_exists; then
    if [[ ! -f "$OWNER_FILE" ]]; then
      echo "# WARNING: table inet $TABLE already exists and is NOT recorded as Axion-owned; --apply will refuse." >&2
    elif [[ "$(owner_value hash)" != "$(table_hash)" ]]; then
      echo "# WARNING: table inet $TABLE differs from the Axion-owned snapshot; --apply will refuse." >&2
    else
      echo "# Existing table is Axion-owned; apply will snapshot and atomically replace it."
    fi
  fi
  if nft -c -f "$tmp" >/dev/null 2>&1; then
    echo "# nft validation: OK" >&2
  else
    echo "# nft validation: unavailable or failed (run --apply as root to validate against the kernel)" >&2
  fi
}

do_apply() {
  require_root
  require_nft
  lock_state
  require_owned_or_absent
  local snapshot tmp token="" armed_until=""
  snapshot="$(snapshot_current)"
  tmp="$(mktemp "$OWNER_DIR/apply.XXXXXX")"
  chmod 600 "$tmp"
  local with_delete="no"
  if table_exists; then
    with_delete="yes"
  fi
  render_ruleset "$tmp" "$with_delete"
  if ! nft -c -f "$tmp"; then
    rm -f -- "$tmp"
    die "nft validation failed; no changes applied"
  fi
  modprobe nfnetlink_queue 2>/dev/null || true
  nft -f "$tmp" || { rm -f -- "$tmp"; die "atomic nft apply failed; previous table preserved"; }
  rm -f -- "$tmp"
  local hash
  hash="$(table_hash)"
  local watchdog=""
  if (( ARM_TIMEOUT > 0 )); then
    token="$( (command -v openssl >/dev/null 2>&1 && openssl rand -hex 12) || cat /proc/sys/kernel/random/uuid | tr -d '-')"
    armed_until=$(( $(date +%s) + ARM_TIMEOUT ))
    local self
    self="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
    # Detached watchdog independent of this SSH session: if the token is not
    # confirmed before the deadline, restore the exact previous table.
    # shellcheck disable=SC2016 # expanded by the detached watchdog shell
    setsid bash -c '
      sleep "$1"
      owner="$2"; token="$3"; snapshot="$4"; script="$5"
      if [[ -f "$owner" ]] && grep -qx "token=$token" "$owner"; then
        "$script" --rollback "$snapshot" --force >/dev/null 2>&1 || true
      fi
    ' _ "$ARM_TIMEOUT" "$OWNER_FILE" "$token" "$snapshot" "$self" >/dev/null 2>&1 </dev/null &
    watchdog=$!
  fi
  write_owner "$hash" "$token" "$watchdog" "$armed_until"
  note "applied table inet $TABLE (queue $QUEUE, $MODE, hook $HOOK, ports $PORTS, management ports $MGMT_PORTS)"
  note "snapshot: $snapshot"
  note "verify: nft list table inet $TABLE"
  note "queue stats: cat /proc/net/netfilter/nfnetlink_queue"
  note "rollback: sudo $0 --rollback $snapshot"
  if (( ARM_TIMEOUT > 0 )); then
    note "ARMED with automatic rollback in ${ARM_TIMEOUT}s unless confirmed from a working management session."
    note "confirm: sudo $0 --confirm $token"
  fi
}

do_confirm() {
  require_root
  lock_state
  [[ -n "$CONFIRM_TOKEN" ]] || die "--confirm requires a token"
  local token watchdog
  token="$(owner_value token)"
  watchdog="$(owner_value watchdog_pid)"
  [[ -n "$token" && "$token" == "$CONFIRM_TOKEN" ]] || die "confirmation token does not match an armed transition (it may have rolled back or already been confirmed)"
  stop_watchdog
  local hash
  hash="$(owner_value hash)"
  local tmp
  tmp="$(mktemp "$OWNER_DIR/owner.XXXXXX")"; chmod 600 "$tmp"
  grep -v -E '^(token|watchdog_pid|armed_until)=' "$OWNER_FILE" >"$tmp" || true
  echo "confirmed_epoch=$(date +%s)" >>"$tmp"
  mv -f "$tmp" "$OWNER_FILE"
  note "armed transition confirmed; automatic rollback cancelled (watchdog ${watchdog:-none})"
  [[ -n "$hash" ]] && note "table inet $TABLE remains Axion-owned"
}

do_rollback() {
  require_root
  require_nft
  lock_state
  if [[ "$FORCE" -ne 1 ]] && table_exists; then
    require_owned_or_absent
  fi
  local snapshot="$ROLLBACK_SNAPSHOT"
  if [[ -z "$snapshot" ]]; then
    snapshot="$(latest_snapshot)"
  fi
  [[ -n "$snapshot" ]] || die "no snapshot available to roll back to"
  rollback_snapshot_locked "$snapshot"
  note "rolled back to exact snapshot: $snapshot"
  if table_exists; then
    note "table inet $TABLE restored"
  else
    note "table inet $TABLE removed (snapshot recorded no previous table)"
  fi
}

do_remove() {
  require_root
  require_nft
  lock_state
  if ! table_exists; then
    rm -f -- "$OWNER_FILE"
    note "table inet $TABLE is not present (nothing to remove)"
    return 0
  fi
  require_owned_or_absent
  stop_watchdog
  snapshot_current >/dev/null
  local tmp
  tmp="$(mktemp "$OWNER_DIR/remove.XXXXXX")"; chmod 600 "$tmp"
  echo "delete table inet $TABLE" >"$tmp"
  nft -c -f "$tmp" || { rm -f -- "$tmp"; die "nft validation failed; table preserved"; }
  nft -f "$tmp" || { rm -f -- "$tmp"; die "failed to remove table inet $TABLE"; }
  rm -f -- "$tmp" "$OWNER_FILE"
  note "removed Axion-owned table inet $TABLE (exact snapshot retained in $SNAPSHOT_DIR)"
}

do_status() {
  require_nft
  echo "table: inet $TABLE"
  if ! table_exists; then
    echo "state: absent"
  else
    echo "state: present"
    if [[ -f "$OWNER_FILE" && ! -L "$OWNER_FILE" ]]; then
      echo "owner: Axion-owned (recorded hash matches: $([[ -n "$(owner_value hash)" && "$(owner_value hash)" == "$(table_hash)" ]] && echo yes || echo no))"
      # Never print confirmation/watchdog tokens from the owner record.
      local key value
      for key in table queue mode hook ports management_ports interfaces updated_epoch confirmed_epoch restored_epoch armed_until watchdog_pid; do
        value="$(owner_value "$key")"
        [[ -n "$value" ]] && echo "  ${key}=${value}"
      done
      if [[ -n "$(owner_value token)" ]]; then
        echo "  confirmation_token=configured (not displayed)"
      fi
    else
      echo "owner: NOT Axion-owned (no owner record in $OWNER_DIR)"
    fi
    echo "--- table ---"
    nft list table inet "$TABLE"
  fi
  echo "--- kernel queue ---"
  if [[ -r /proc/net/netfilter/nfnetlink_queue ]]; then
    awk -v q="$QUEUE" '$1 == q {print; found=1} END {if (!found) print "queue " q " not bound in kernel"}' \
      /proc/net/netfilter/nfnetlink_queue
  else
    echo "/proc/net/netfilter/nfnetlink_queue not readable"
  fi
  echo "--- recent snapshots ---"
  find "$SNAPSHOT_DIR" -maxdepth 1 -type f -name '*.nft' -printf '%T@ %p\n' 2>/dev/null \
    | sort -nr | awk 'NR <= 10 { print $2 }' || true
}

case "$ACTION" in
  preview) do_preview ;;
  apply) do_apply ;;
  confirm) do_confirm ;;
  rollback) do_rollback ;;
  remove) do_remove ;;
  status) do_status ;;
  *) die "internal error: unknown action $ACTION" ;;
esac
