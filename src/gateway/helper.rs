//! Narrowly-scoped privileged gateway helper.
//!
//! The helper runs as root (or with CAP_NET_ADMIN) and is the only component
//! allowed to mutate nftables, forwarding sysctls or its own root-only state.
//! It accepts validated typed operations over a Unix socket (or the local
//! `--emergency-recover`/`--restore-last-good` CLI), never arbitrary shell
//! commands, raw nft rules or caller-selected privileged paths.
//!
//! Transaction protocol (docs/GATEWAY.md):
//!   preview/diff → lock + revision check → compile → `nft -c -f` validate →
//!   durable snapshot + pending journal → arm independent detached watchdog →
//!   apply one nftables batch (+ managed sysctls) → verify → explicit confirm
//!   with a fresh single-use token bound to the revision, or automatic/manual
//!   rollback to the snapshot.
//!
//! State directory layout (root-only, 0700):
//!   lock                    non-blocking exclusive transaction lock
//!   pending.json            armed transaction journal (token HASH only)
//!   last_good.json          latest confirmed managed state
//!   meta.json               monotonic revision, rollback/error history
//!   managed/effective.json  active managed gateway spec
//!   managed/pending.json    pending managed gateway spec
//!   snapshots/              archived rollback snapshots
//!   run/watchdog-<rev>.pid  detached watchdog pid record
//!   journal.log             bounded audit journal (no secrets/tokens)

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Config, FirewallConfig, GatewayConfig};
use crate::util::{atomic_write_private, now_ms, random_hex};

use super::compiler::{
    compile, diff_specs, normalized_table_hash, parse_nft_counters, ConntrackImpact,
    GatewayPreview, GatewaySpec, RuleMeta,
};
use super::interfaces::{discover_live_state, LiveState};

pub const HELPER_SCHEMA: u32 = 1;
pub const DEFAULT_GATEWAY_HELPER_STATE_DIR: &str = "/var/lib/axion-gateway";
pub const DEFAULT_GATEWAY_HELPER_SOCKET: &str = "/run/axion-gateway/control.sock";
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const WATCHDOG_POLL_MS: u64 = 200;

#[derive(Debug, Clone)]
pub struct HelperPaths {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from(DEFAULT_GATEWAY_HELPER_STATE_DIR),
            socket_path: PathBuf::from(DEFAULT_GATEWAY_HELPER_SOCKET),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewaySysctlValue {
    pub path: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewaySnapshotRecord {
    pub schema: u32,
    /// Owned table captured before the transition.
    pub table: String,
    pub table_existed: bool,
    /// Exact `nft list table` output (empty when table_existed is false).
    pub table_listing: String,
    pub table_hash: String,
    pub sysctls: Vec<GatewaySysctlValue>,
    /// Last confirmed spec active before this transition, if any.
    pub previous_spec: Option<GatewaySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecord {
    pub schema: u32,
    pub revision: u64,
    pub base_revision: u64,
    pub spec: GatewaySpec,
    pub target_table: String,
    pub expected_hash: String,
    pub snapshot: GatewaySnapshotRecord,
    pub compiled_script: String,
    pub armed_until_ms: u64,
    pub created_ms: u64,
    /// SHA-256 hex of the single-use confirmation token. The raw token is
    /// returned once over the local socket and never persisted or logged.
    pub token_hash: String,
    pub watchdog_pid: Option<u32>,
    pub actor: Option<String>,
    pub boot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastGoodRecord {
    pub schema: u32,
    pub revision: u64,
    pub spec: GatewaySpec,
    pub active_table: String,
    pub active_hash: String,
    pub active_script: String,
    pub active_listing: String,
    pub confirmed_ms: u64,
    pub applied_ms: u64,
    /// Pre-transaction snapshot (used for manual rollback after confirmation).
    pub snapshot_before: Option<GatewaySnapshotRecord>,
    /// Previous confirmed record (one-step manual undo history).
    pub previous: Option<Box<LastGoodRecord>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RollbackEvent {
    pub ts_ms: u64,
    pub revision: Option<u64>,
    pub reason: String,
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMeta {
    pub schema: u32,
    /// Monotonic confirmed/active transaction revision.
    pub revision: u64,
    #[serde(default)]
    pub last_rollback: Option<RollbackEvent>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub last_apply_ms: Option<u64>,
    #[serde(default)]
    pub last_confirm_ms: Option<u64>,
}

impl Default for StateMeta {
    fn default() -> Self {
        Self {
            schema: HELPER_SCHEMA,
            revision: 0,
            last_rollback: None,
            last_error: None,
            last_apply_ms: None,
            last_confirm_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingStatus {
    pub revision: u64,
    pub base_revision: u64,
    pub armed_until_ms: u64,
    pub remaining_ms: u64,
    pub created_ms: u64,
    pub watchdog_pid: Option<u32>,
    pub watchdog_alive: bool,
    pub target_table: String,
    pub expected_hash: String,
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastGoodSummary {
    pub revision: u64,
    pub configured_revision: u64,
    pub table: String,
    pub active_hash: String,
    pub confirmed_ms: u64,
    pub applied_ms: u64,
    pub has_previous: bool,
    pub spec_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewayHelperStatus {
    pub schema: u32,
    pub active_revision: u64,
    pub active: bool,
    pub pending: Option<PendingStatus>,
    pub last_good: Option<LastGoodSummary>,
    /// Last confirmed spec that is effective (None before first confirmation).
    pub effective_spec: Option<GatewaySpec>,
    /// Pending unconfirmed spec awaiting confirmation, when present.
    pub pending_spec: Option<GatewaySpec>,
    pub table: String,
    pub table_exists: bool,
    pub live_hash: Option<String>,
    pub drift: bool,
    pub drill_reason: Option<String>,
    pub foreign_table_present: bool,
    pub rollback_available: bool,
    pub sysctls: Vec<GatewaySysctlValue>,
    pub last_rollback: Option<RollbackEvent>,
    pub last_error: Option<String>,
    pub boot_id: String,
    pub ready: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartupOutcome {
    pub recovered_pending: bool,
    pub reapplied_last_good: bool,
    pub config_matches_last_good: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CounterEntry {
    pub id: String,
    pub packets: u64,
    pub bytes: u64,
    pub chain: Option<String>,
    pub action: Option<String>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub family: String,
    pub protocol: String,
    pub state: String,
    pub timeout_seconds: Option<u64>,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub reply_src: Option<String>,
    pub reply_dst: Option<String>,
    pub reply_src_port: Option<u16>,
    pub reply_dst_port: Option<u16>,
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
    pub reply_packets: Option<u64>,
    pub reply_bytes: Option<u64>,
    pub mark: Option<String>,
    pub zone: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum HelperRequest {
    Status,
    Preview {
        spec: GatewaySpec,
        #[serde(default)]
        base_revision: Option<u64>,
    },
    Apply {
        spec: GatewaySpec,
        base_revision: u64,
        #[serde(default)]
        timeout_seconds: Option<u32>,
        #[serde(default)]
        actor: Option<String>,
    },
    Confirm {
        revision: u64,
        token: String,
        management_connection_verified: bool,
        #[serde(default)]
        actor: Option<String>,
    },
    Rollback {
        #[serde(default)]
        actor: Option<String>,
    },
    RestoreLastGood {
        #[serde(default)]
        actor: Option<String>,
    },
    Startup {
        spec: GatewaySpec,
    },
    Counters,
    Connections {
        #[serde(default)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HelperResponse {
    pub ok: bool,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<GatewayHelperStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<GatewayPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<Vec<CounterEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<Vec<ConntrackEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conntrack_impact: Option<ConntrackImpact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<StartupOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_pending: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl HelperResponse {
    fn ok(operation: &str) -> Self {
        Self {
            ok: true,
            operation: operation.to_string(),
            ..Default::default()
        }
    }

    fn error(operation: &str, code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            operation: operation.to_string(),
            code: Some(code.to_string()),
            error: Some(message.into()),
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// State directory and file helpers
// ---------------------------------------------------------------------------

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not dereference pointers.
    unsafe { libc::geteuid() }
}

fn verify_root_private_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("state path is unavailable: {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("state path is not a real directory: {}", dir.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        bail!(
            "state directory has unsafe group/world-writable permissions ({mode:o}): {}",
            dir.display()
        );
    }
    if euid() == 0 {
        let uid = std::os::unix::fs::MetadataExt::uid(&meta);
        if uid != 0 {
            bail!(
                "state directory is not owned by root (uid {uid}): {}",
                dir.display()
            );
        }
    }
    Ok(())
}

pub fn ensure_state_dir(state_dir: &Path) -> Result<()> {
    if state_dir.exists() || fs::symlink_metadata(state_dir).is_ok() {
        verify_root_private_dir(state_dir)?;
    } else {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("create helper state directory {}", state_dir.display()))?;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    }
    for sub in ["snapshots", "run", "managed"] {
        let path = state_dir.join(sub);
        if fs::symlink_metadata(&path).is_ok() {
            verify_root_private_dir(&path)?;
        } else {
            fs::create_dir(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(file) = File::open(dir) {
        let _ = file.sync_all();
    }
}

fn write_secure_json<T: Serialize>(path: impl AsRef<Path>, value: &T) -> Result<()> {
    let path = path.as_ref();
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut with_newline = bytes;
    with_newline.push(b'\n');
    atomic_write_private(path, &with_newline)
        .with_context(|| format!("write {}", path.display()))?;
    if let Some(parent) = path.parent() {
        fsync_dir(parent);
    }
    Ok(())
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.len() > MAX_REQUEST_BYTES {
                bail!("state file is unexpectedly large: {}", path.display());
            }
            let value = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse state file {}", path.display()))?;
            Ok(Some(value))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

fn remove_file_if_exists(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove {}", path.display())),
    }
}

fn pending_path(state: &Path) -> PathBuf {
    state.join("pending.json")
}
fn last_good_path(state: &Path) -> PathBuf {
    state.join("last_good.json")
}
fn meta_path(state: &Path) -> PathBuf {
    state.join("meta.json")
}
fn lock_path(state: &Path) -> PathBuf {
    state.join("lock")
}
fn managed_effective_path(state: &Path) -> PathBuf {
    state.join("managed").join("effective.json")
}
fn managed_pending_path(state: &Path) -> PathBuf {
    state.join("managed").join("pending.json")
}
fn journal_path(state: &Path) -> PathBuf {
    state.join("journal.log")
}
fn watchdog_pid_path(state: &Path, revision: u64) -> PathBuf {
    state.join("run").join(format!("watchdog-{revision}.pid"))
}

fn load_meta(state: &Path) -> Result<StateMeta> {
    Ok(load_json::<StateMeta>(&meta_path(state))?.unwrap_or_default())
}

fn save_meta(state: &Path, meta: &StateMeta) -> Result<()> {
    write_secure_json(meta_path(state), meta)
}

fn load_pending(state: &Path) -> Result<Option<PendingRecord>> {
    load_json(&pending_path(state))
}

fn load_last_good(state: &Path) -> Result<Option<LastGoodRecord>> {
    load_json(&last_good_path(state))
}

fn append_journal(state: &Path, event: &serde_json::Value) {
    let path = journal_path(state);
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > MAX_JOURNAL_BYTES {
            let _ = fs::rename(&path, state.join("journal.log.1"));
        }
    }
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
    {
        if let Ok(line) = serde_json::to_string(event) {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

// ---------------------------------------------------------------------------
// File lock (shared with external FLOCK users for concurrency tests)
// ---------------------------------------------------------------------------

struct StateLock {
    file: File,
}

impl StateLock {
    fn try_acquire(state: &Path) -> Result<Self> {
        let path = lock_path(state);
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked helper lock file");
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("open lock {}", path.display()))?;
        // SAFETY: file descriptor is owned and valid; flock has no pointer args.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                bail!("another gateway transaction is already in progress");
            }
            return Err(err).with_context(|| "acquire gateway helper lock");
        }
        Ok(Self { file })
    }

    fn acquire_wait(state: &Path, timeout: Duration) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        loop {
            match Self::try_acquire(state) {
                Ok(lock) => return Ok(lock),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(err);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        // SAFETY: file descriptor is valid for the lifetime of self.file.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

// ---------------------------------------------------------------------------
// nftables and sysctl interaction (only validated compiler output is sent)
// ---------------------------------------------------------------------------

fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_nft_stdin(args: &[&str], input: &str) -> Result<std::process::Output> {
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| "spawn nft")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    Ok(output)
}

fn nft_validate(script: &str) -> Result<(), String> {
    let output = run_nft_stdin(&["-c", "-f", "-"], script)
        .map_err(|err| format!("could not execute nft validation: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "nft -c -f validation failed: {}",
            stderr.chars().take(2000).collect::<String>()
        ))
    }
}

fn nft_apply_batch(script: &str) -> Result<(), String> {
    let output = run_nft_stdin(&["-f", "-"], script)
        .map_err(|err| format!("could not execute nft batch: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!(
            "nft batch failed: {}",
            stderr.chars().take(2000).collect::<String>()
        ))
    }
}

fn nft_list_table(table: &str) -> Result<Option<String>> {
    let output = Command::new("nft")
        .args(["list", "table", "inet", table])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| "execute nft list table")?;
    if output.status.success() {
        Ok(Some(String::from_utf8_lossy(&output.stdout).to_string()))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory")
            || stderr.contains("No such file or directory")
            || stderr.contains("does not exist")
        {
            Ok(None)
        } else {
            Err(anyhow::anyhow!(
                "nft list table inet {table} failed: {}",
                stderr.chars().take(1000).collect::<String>()
            ))
        }
    }
}

fn nft_json_table(table: &str) -> Result<String> {
    let output = Command::new("nft")
        .args(["-j", "list", "table", "inet", table])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| "execute nft -j list table")?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
            Ok(String::new())
        } else {
            bail!(
                "nft -j list table inet {table} failed: {}",
                stderr.chars().take(1000).collect::<String>()
            );
        }
    }
}

fn read_sysctl(path: &str) -> String {
    fs::read_to_string(path)
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

fn write_sysctl(path: &str, value: &str) -> Result<(), String> {
    fs::write(path, format!("{value}\n")).map_err(|err| format!("write {path}={value}: {err}"))
}

const SYSCTL_IPV4_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const SYSCTL_IPV6_FORWARD: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

fn capture_sysctls() -> Vec<GatewaySysctlValue> {
    vec![
        GatewaySysctlValue {
            path: SYSCTL_IPV4_FORWARD.to_string(),
            value: read_sysctl(SYSCTL_IPV4_FORWARD),
        },
        GatewaySysctlValue {
            path: SYSCTL_IPV6_FORWARD.to_string(),
            value: read_sysctl(SYSCTL_IPV6_FORWARD),
        },
    ]
}

fn apply_managed_sysctls(spec: &GatewaySpec) -> Result<(), String> {
    if !spec.gateway.manage_forwarding {
        return Ok(());
    }
    let v4 = if spec.gateway.forward_ipv4 { "1" } else { "0" };
    let v6 = if spec.gateway.forward_ipv6 { "1" } else { "0" };
    write_sysctl(SYSCTL_IPV4_FORWARD, v4)?;
    write_sysctl(SYSCTL_IPV6_FORWARD, v6)?;
    Ok(())
}

fn restore_sysctls(values: &[GatewaySysctlValue]) -> Result<(), String> {
    let mut errors = Vec::new();
    for item in values {
        if item.value.is_empty() {
            continue;
        }
        if let Err(err) = write_sysctl(&item.path, &item.value) {
            errors.push(err);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Restore a snapshot's owned table (never touches unrelated tables) and
/// optionally sysctls. Returns Ok even if no nft command was needed.
fn restore_snapshot(
    snapshot: &GatewaySnapshotRecord,
    target_table_to_remove: Option<&str>,
    restore_managed_sysctls: bool,
) -> Result<(), String> {
    let mut commands = String::new();
    let mut to_delete: Vec<String> = Vec::new();
    if let Some(target) = target_table_to_remove {
        if !target.is_empty() && target != snapshot.table {
            to_delete.push(target.to_string());
        } else if !target.is_empty() {
            // Same table: it will be deleted below if present.
            to_delete.push(target.to_string());
        }
    }
    if snapshot.table_existed {
        // Delete current table (either target or snapshot table) before
        // restoring the snapshot's exact owned listing.
        let current = nft_list_table(&snapshot.table).map_err(|e| e.to_string())?;
        if current.is_some() && !to_delete.contains(&snapshot.table) {
            to_delete.push(snapshot.table.clone());
        }
        if to_delete.is_empty() && current.is_some() {
            to_delete.push(snapshot.table.clone());
        }
        for table in &to_delete {
            if nft_list_table(table).map_err(|e| e.to_string())?.is_some() {
                commands.push_str(&format!("delete table inet {table}\n"));
            }
        }
        if !snapshot.table_listing.trim().is_empty() {
            commands.push_str(&snapshot.table_listing);
            if !snapshot.table_listing.ends_with('\n') {
                commands.push('\n');
            }
        }
    } else {
        for table in &to_delete {
            if !table.is_empty() && nft_list_table(table).map_err(|e| e.to_string())?.is_some() {
                commands.push_str(&format!("delete table inet {table}\n"));
            }
        }
    }
    if !commands.is_empty() {
        nft_apply_batch(&commands)?;
    }
    if snapshot.table_existed && !snapshot.table_listing.trim().is_empty() {
        let live = nft_list_table(&snapshot.table)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "restored table is missing after rollback".to_string())?;
        let live_hash = normalized_table_hash(&live);
        if live_hash != snapshot.table_hash {
            return Err(format!(
                "rollback verification failed: restored table hash {live_hash} did not match snapshot {}",
                snapshot.table_hash
            ));
        }
    } else if !snapshot.table.is_empty() {
        let live = nft_list_table(&snapshot.table).map_err(|e| e.to_string())?;
        if live.is_some() {
            return Err("rollback verification failed: table should be absent".to_string());
        }
    }
    if restore_managed_sysctls {
        restore_sysctls(&snapshot.sysctls)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Preview/apply/confirm/rollback/startup
// ---------------------------------------------------------------------------

fn capture_snapshot(
    table: &str,
    previous_spec: Option<GatewaySpec>,
) -> Result<GatewaySnapshotRecord> {
    let listing = nft_list_table(table)?.unwrap_or_default();
    let table_existed = !listing.trim().is_empty();
    let table_hash = if table_existed {
        normalized_table_hash(&listing)
    } else {
        String::new()
    };
    Ok(GatewaySnapshotRecord {
        schema: HELPER_SCHEMA,
        table: table.to_string(),
        table_existed,
        table_listing: listing,
        table_hash,
        sysctls: capture_sysctls(),
        previous_spec,
    })
}

fn compare_constant_time(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn semantic_spec_hash(spec: &GatewaySpec) -> String {
    #[derive(Serialize)]
    struct Semantic<'a> {
        gateway: &'a GatewayConfig,
        firewall: &'a FirewallConfig,
        wireguard_interface: &'a Option<String>,
    }
    let value = Semantic {
        gateway: &spec.gateway,
        firewall: &spec.firewall,
        wireguard_interface: &spec.wireguard_interface,
    };
    let bytes = serde_json::to_vec(&value).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn spec_semantically_equal(a: &GatewaySpec, b: &GatewaySpec) -> bool {
    a.gateway == b.gateway
        && a.firewall == b.firewall
        && a.wireguard_interface == b.wireguard_interface
}

fn live_state_for(spec: &GatewaySpec) -> LiveState {
    discover_live_state(spec.wireguard_interface.as_deref())
}

fn status_internal(state: &Path, meta: &StateMeta) -> Result<GatewayHelperStatus> {
    let pending = load_pending(state)?;
    let last_good = load_last_good(state)?;
    let boot_id = read_boot_id();
    let table = pending
        .as_ref()
        .map(|p| p.target_table.clone())
        .or_else(|| last_good.as_ref().map(|g| g.active_table.clone()))
        .unwrap_or_else(|| "axion_gateway".to_string());
    let live_listing = if nft_available() {
        nft_list_table(&table).unwrap_or(None)
    } else {
        None
    };
    let table_exists = live_listing.is_some();
    let live_hash = live_listing.as_deref().map(normalized_table_hash);
    let expected = pending
        .as_ref()
        .map(|p| p.expected_hash.clone())
        .or_else(|| last_good.as_ref().map(|g| g.active_hash.clone()));
    let mut drift = false;
    let mut drill_reason = None;
    if let Some(expected) = &expected {
        if expected.is_empty() {
            if table_exists {
                drift = true;
                drill_reason = Some("owned table unexpectedly present".to_string());
            }
        } else if !table_exists {
            drift = true;
            drill_reason = Some(
                "owned table missing (externally deleted or reboot before reapply)".to_string(),
            );
        } else if live_hash.as_deref() != Some(expected.as_str()) {
            drift = true;
            drill_reason = Some("owned table differs from the last applied structure".to_string());
        }
    }
    let foreign_table_present =
        last_good.is_none() && pending.is_none() && table == "axion_gateway" && table_exists;
    let pending_status = pending.as_ref().map(|p| {
        let now = now_ms();
        let alive = p
            .watchdog_pid
            .map(|pid| {
                // SAFETY: kill(pid, 0) only checks process existence.
                unsafe { libc::kill(pid as i32, 0) == 0 }
            })
            .unwrap_or(false);
        PendingStatus {
            revision: p.revision,
            base_revision: p.base_revision,
            armed_until_ms: p.armed_until_ms,
            remaining_ms: p.armed_until_ms.saturating_sub(now),
            created_ms: p.created_ms,
            watchdog_pid: p.watchdog_pid,
            watchdog_alive: alive,
            target_table: p.target_table.clone(),
            expected_hash: p.expected_hash.clone(),
            actor: p.actor.clone(),
        }
    });
    let last_good_summary = last_good.as_ref().map(|g| LastGoodSummary {
        revision: g.revision,
        configured_revision: g.spec.revision,
        table: g.active_table.clone(),
        active_hash: g.active_hash.clone(),
        confirmed_ms: g.confirmed_ms,
        applied_ms: g.applied_ms,
        has_previous: g.previous.is_some(),
        spec_hash: semantic_spec_hash(&g.spec),
    });
    let active = last_good.is_some() && pending.is_none() && !drift && table_exists;
    let ready = active;
    Ok(GatewayHelperStatus {
        schema: HELPER_SCHEMA,
        active_revision: meta.revision,
        active,
        pending: pending_status,
        last_good: last_good_summary,
        effective_spec: last_good.as_ref().map(|g| g.spec.clone()),
        pending_spec: pending.as_ref().map(|p| p.spec.clone()),
        table,
        table_exists,
        live_hash,
        drift,
        drill_reason,
        foreign_table_present,
        rollback_available: last_good.is_some() || pending.is_some(),
        sysctls: capture_sysctls(),
        last_rollback: meta.last_rollback.clone(),
        last_error: meta.last_error.clone(),
        boot_id,
        ready,
    })
}

#[allow(clippy::result_large_err)]
fn require_nft() -> std::result::Result<(), HelperResponse> {
    if nft_available() {
        Ok(())
    } else {
        Err(HelperResponse::error(
            "helper",
            "nft_unavailable",
            "nftables (`nft`) is not installed or not executable",
        ))
    }
}

fn compute_conntrack_impact(spec: &GatewaySpec, live: &LiveState) -> Option<ConntrackImpact> {
    let entries = read_conntrack(4096).ok()?;
    let tracked = entries.len();
    let established = entries
        .iter()
        .filter(|e| {
            matches!(
                e.state.as_str(),
                "ESTABLISHED" | "ASSURED" | "TIME_WAIT" | "CLOSE_WAIT"
            )
        })
        .count();
    let established_rule_changes: Vec<String> = spec
        .gateway
        .rules
        .iter()
        .filter(|r| {
            r.enabled && (r.states.is_empty() || r.states.iter().any(|s| s == "established"))
        })
        .map(|r| format!("{}: {}", r.id, r.action))
        .collect();
    let _ = live;
    Some(ConntrackImpact {
        tracked_connections: tracked,
        established_or_assigned: established,
        explicit_established_rule_changes: established_rule_changes,
        note: "Conntrack state is never flushed. Existing accepted connections remain translated/tracked; new flows use the new gateway policy. Explicit rules matching established/related (or any state) can affect existing flows on their next packet; default and zone policy changes apply to new flows only.".to_string(),
    })
}

fn preview_with_paths(
    paths: &HelperPaths,
    spec: &GatewaySpec,
    base_revision: Option<u64>,
) -> HelperResponse {
    let state = &paths.state_dir;
    let mut resp = if let Err(resp) = require_nft() {
        resp
    } else {
        let live = live_state_for(spec);
        let compiled = compile(spec, &live);
        let mut preview = compiled.preview;
        preview.conntrack_impact = compute_conntrack_impact(spec, &live);
        let table_exists = nft_list_table(&compiled.table).ok().flatten().is_some();
        let validation_script = if table_exists {
            compiled.replacement_script.clone()
        } else {
            compiled.script.clone()
        };
        if let Err(err) = nft_validate(&validation_script) {
            preview.blockers.push(format!("nft validation: {err}"));
        }
        let mut r = HelperResponse::ok("preview");
        r.preview = Some(preview);
        r
    };
    if resp.ok {
        if let Ok(Some(last_good)) = load_last_good(state) {
            resp.diff = Some(diff_specs(&last_good.spec, spec));
        } else {
            resp.diff = Some(vec![format!(
                "initial gateway apply: {} rule(s), {} zone policy/policies, NAT {}",
                spec.gateway.rules.len(),
                spec.gateway.zone_policies.len(),
                if spec.gateway.nat.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            )]);
        }
        if let Ok(meta) = load_meta(state) {
            resp.revision = base_revision.or(Some(meta.revision));
        }
        if let Ok(status) = status_internal(state, &load_meta(state).unwrap_or_default()) {
            resp.status = Some(status);
        }
    } else {
        resp.operation = "preview".to_string();
    }
    resp
}

fn validate_apply_request(spec: &GatewaySpec, base_revision: u64) -> Option<HelperResponse> {
    if !spec.gateway.enabled {
        return Some(HelperResponse::error(
            "apply",
            "gateway_disabled",
            "gateway.enabled is false; enable the gateway in configuration before applying",
        ));
    }
    if spec.revision == 0 {
        // Revision is advisory config revision; allow 0 for direct CLI/test
        // specs, helper revision tracking is independent.
    }
    if base_revision > u64::MAX - 1 {
        return Some(HelperResponse::error(
            "apply",
            "invalid_revision",
            "base revision overflow",
        ));
    }
    None
}

fn spawn_watchdog(paths: &HelperPaths, revision: u64) -> Result<u32> {
    let exe = std::env::current_exe().context("resolve helper executable for watchdog")?;
    let pid_path = watchdog_pid_path(&paths.state_dir, revision);
    let _ = fs::remove_file(&pid_path);
    let mut command = Command::new(exe);
    command
        .arg("gateway-helper")
        .arg("--state-dir")
        .arg(&paths.state_dir)
        .arg("--watchdog")
        .arg("--watchdog-revision")
        .arg(revision.to_string())
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: pre_exec runs in the child after fork/exec setup; setsid is
    // async-signal-safe and has no pointer arguments.
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .context("spawn detached rollback watchdog")?;
    let pid = child.id();
    // Reap in the background if this helper stays alive; if the helper exits,
    // the detached watchdog continues independently in its own session.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&pid_path) {
            if text.trim().parse::<u32>().ok() == Some(pid) {
                return Ok(pid);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Check whether it is at least alive; ready file is required so rollback
    // is armed before any disruptive change.
    // SAFETY: kill(pid, 0) only checks existence.
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        bail!("detached rollback watchdog did not become ready in time");
    }
    bail!("detached rollback watchdog exited before arming")
}

fn stop_watchdog_marker(state: &Path, revision: u64) {
    let _ = fs::remove_file(watchdog_pid_path(state, revision));
}

fn apply_inner(
    paths: &HelperPaths,
    spec: &GatewaySpec,
    base_revision: u64,
    timeout_seconds: Option<u32>,
    actor: Option<String>,
) -> HelperResponse {
    let state = &paths.state_dir;
    if let Err(resp) = require_nft() {
        return resp;
    }
    if let Some(resp) = validate_apply_request(spec, base_revision) {
        return resp;
    }
    let _lock = match StateLock::try_acquire(state) {
        Ok(lock) => lock,
        Err(err) => {
            return HelperResponse::error("apply", "busy", format!("{err:#}"));
        }
    };
    let mut meta = match load_meta(state) {
        Ok(meta) => meta,
        Err(err) => {
            return HelperResponse::error("apply", "state_corrupt", format!("{err:#}"));
        }
    };
    if let Ok(Some(pending)) = load_pending(state) {
        return HelperResponse::error(
            "apply",
            "pending_exists",
            format!(
                "an unconfirmed transaction for revision {} is pending; confirm or roll back it first",
                pending.revision
            ),
        );
    }
    if base_revision != meta.revision {
        return HelperResponse::error(
            "apply",
            "stale_revision",
            format!(
                "stale base revision {base_revision}; current helper revision is {}; refresh status/preview and retry",
                meta.revision
            ),
        );
    }
    let last_good = match load_last_good(state) {
        Ok(value) => value,
        Err(err) => {
            return HelperResponse::error("apply", "state_corrupt", format!("{err:#}"));
        }
    };
    let live = live_state_for(spec);
    let compiled = compile(spec, &live);
    if !compiled.preview.blockers.is_empty() {
        let mut resp = HelperResponse::error(
            "apply",
            "validation_failed",
            compiled.preview.blockers.join("; "),
        );
        resp.preview = Some(compiled.preview);
        return resp;
    }

    // Foreign / externally modified owned table refusal.
    let candidate_table = compiled.table.clone();
    if last_good.is_none() {
        match nft_list_table(&candidate_table) {
            Ok(Some(_)) => {
                return HelperResponse::error(
                    "apply",
                    "foreign_table",
                    format!(
                        "table inet {candidate_table} exists but is not owned by Axion gateway state; refusing to overwrite or delete a foreign/externally created table"
                    ),
                );
            }
            Ok(None) => {}
            Err(err) => {
                return HelperResponse::error("apply", "nft_error", format!("{err:#}"));
            }
        }
    } else if let Some(good) = &last_good {
        // Candidate table must either match last_good's owned table or not exist.
        match nft_list_table(&candidate_table) {
            Ok(Some(listing)) => {
                if candidate_table != good.active_table {
                    return HelperResponse::error(
                        "apply",
                        "foreign_table",
                        format!(
                            "candidate table inet {candidate_table} exists but is not the currently owned table inet {}",
                            good.active_table
                        ),
                    );
                }
                let hash = normalized_table_hash(&listing);
                if hash != good.active_hash {
                    return HelperResponse::error(
                        "apply",
                        "drift_detected",
                        format!(
                            "owned table inet {candidate_table} was externally modified (live hash {hash}, expected {}); refusing stale overwrite; restore last-known-good first",
                            good.active_hash
                        ),
                    );
                }
            }
            Ok(None) => {
                return HelperResponse::error(
                    "apply",
                    "drift_detected",
                    format!(
                        "owned table inet {} is missing; restore last-known-good or run startup recovery before applying a new revision",
                        good.active_table
                    ),
                );
            }
            Err(err) => {
                return HelperResponse::error("apply", "nft_error", format!("{err:#}"));
            }
        }
    }

    // Validate explicitly with `nft -c -f` before creating durable state.
    let validation_script = if nft_list_table(&candidate_table).ok().flatten().is_some() {
        compiled.replacement_script.clone()
    } else {
        compiled.script.clone()
    };
    if let Err(err) = nft_validate(&validation_script) {
        let mut resp = HelperResponse::error("apply", "nft_validation_failed", err);
        resp.preview = Some(compiled.preview);
        return resp;
    }

    // Durable snapshot of the owned pre-transition state (or absence).
    let previous_spec = last_good.as_ref().map(|g| g.spec.clone());
    let snapshot_table = if let Some(good) = &last_good {
        if good.active_table == candidate_table {
            candidate_table.clone()
        } else {
            // Old owned table to be replaced in the same batch.
            match nft_list_table(&good.active_table) {
                Ok(Some(_)) => good.active_table.clone(),
                Ok(None) => good.active_table.clone(),
                Err(err) => {
                    return HelperResponse::error("apply", "nft_error", format!("{err:#}"));
                }
            }
        }
    } else {
        candidate_table.clone()
    };
    let snapshot = match capture_snapshot(&snapshot_table, previous_spec) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            return HelperResponse::error("apply", "snapshot_failed", format!("{err:#}"));
        }
    };

    let timeout = timeout_seconds
        .unwrap_or(spec.gateway.confirm_timeout_seconds)
        .clamp(10, 900);
    let revision = meta.revision.saturating_add(1);
    let token = random_hex(32);
    let now = now_ms();
    let armed_until_ms = now.saturating_add(timeout as u64 * 1000);
    let pending = PendingRecord {
        schema: HELPER_SCHEMA,
        revision,
        base_revision,
        spec: spec.clone(),
        target_table: candidate_table.clone(),
        expected_hash: String::new(),
        snapshot: snapshot.clone(),
        compiled_script: compiled.script.clone(),
        armed_until_ms,
        created_ms: now,
        token_hash: token_hash(&token),
        watchdog_pid: None,
        actor: actor.clone(),
        boot_id: read_boot_id(),
    };
    if let Err(err) = write_secure_json(pending_path(state), &pending) {
        return HelperResponse::error("apply", "journal_failed", format!("{err:#}"));
    }
    if let Err(err) = write_secure_json(
        state
            .join("snapshots")
            .join(format!("pre-rev-{revision}.json")),
        &snapshot,
    ) {
        let _ = remove_file_if_exists(pending_path(state));
        return HelperResponse::error("apply", "journal_failed", format!("{err:#}"));
    }
    if let Err(err) = write_secure_json(managed_pending_path(state), &pending.spec) {
        let _ = remove_file_if_exists(pending_path(state));
        return HelperResponse::error("apply", "journal_failed", format!("{err:#}"));
    }

    // Arm independent detached watchdog before any disruptive change.
    let watchdog_pid = match spawn_watchdog(paths, revision) {
        Ok(pid) => pid,
        Err(err) => {
            let _ = remove_file_if_exists(pending_path(state));
            let _ = remove_file_if_exists(managed_pending_path(state));
            return HelperResponse::error("apply", "watchdog_failed", format!("{err:#}"));
        }
    };
    let mut pending = pending;
    pending.watchdog_pid = Some(watchdog_pid);
    if let Err(err) = write_secure_json(pending_path(state), &pending) {
        let _ = remove_file_if_exists(pending_path(state));
        return HelperResponse::error("apply", "journal_failed", format!("{err:#}"));
    }

    let rollback_on_failure = |reason: String, state: &Path| -> (String, Option<String>) {
        let mut rollback_err = None;
        if let Err(err) = restore_snapshot(
            &snapshot,
            Some(&candidate_table),
            spec.gateway.manage_forwarding,
        ) {
            rollback_err = Some(err);
        }
        let _ = remove_file_if_exists(pending_path(state));
        let _ = remove_file_if_exists(managed_pending_path(state));
        stop_watchdog_marker(state, revision);
        let mut meta = load_meta(state).unwrap_or_default();
        meta.last_error = Some(match &rollback_err {
            Some(err) => format!("{reason}; rollback error: {err}"),
            None => reason.clone(),
        });
        let _ = save_meta(state, &meta);
        append_journal(
            state,
            &serde_json::json!({
                "ts_ms": now_ms(),
                "operation": "apply",
                "revision": revision,
                "result": "rolled_back",
                "reason": reason,
                "actor": actor,
                "rollback_error": rollback_err,
            }),
        );
        (reason, rollback_err)
    };

    // Managed sysctls first (journal has previous values); then one nft batch.
    if let Err(err) = apply_managed_sysctls(spec) {
        let (reason, rollback_err) =
            rollback_on_failure(format!("managed sysctl apply failed: {err}"), state);
        let message = match rollback_err {
            Some(rb) => format!("{reason}; rollback error: {rb}"),
            None => reason,
        };
        return HelperResponse::error("apply", "apply_failed", message);
    }

    let mut batch = String::new();
    if let Some(good) = &last_good {
        if good.active_table != candidate_table
            && nft_list_table(&good.active_table).ok().flatten().is_some()
        {
            batch.push_str(&format!("delete table inet {}\n", good.active_table));
        }
    }
    if nft_list_table(&candidate_table).ok().flatten().is_some() {
        batch.push_str(&format!("delete table inet {candidate_table}\n"));
    }
    batch.push_str(&compiled.script);
    if let Err(err) = nft_apply_batch(&batch) {
        let (reason, rollback_err) =
            rollback_on_failure(format!("nft batch apply failed: {err}"), state);
        let message = match rollback_err {
            Some(rb) => format!("{reason}; rollback error: {rb}"),
            None => reason,
        };
        return HelperResponse::error("apply", "apply_failed", message);
    }

    // Verify the applied structure contains every compiled chain and rule
    // marker, then store its normalized structural hash for drift detection.
    let listing = match nft_list_table(&candidate_table) {
        Ok(Some(listing)) => listing,
        Ok(None) => {
            let _ = rollback_on_failure(
                "applied table is missing during verification".to_string(),
                state,
            );
            return HelperResponse::error(
                "apply",
                "verify_failed",
                "applied table is missing during verification",
            );
        }
        Err(err) => {
            let _ = rollback_on_failure(format!("verification list failed: {err:#}"), state);
            return HelperResponse::error("apply", "verify_failed", format!("{err:#}"));
        }
    };
    let mut missing = Vec::new();
    for chain in &compiled.preview.chains {
        if !listing.contains(&format!("chain {}", chain.name)) {
            missing.push(format!("chain {}", chain.name));
        }
    }
    for rule in &compiled.preview.rules {
        let marker = format!("axion:{}", rule.id);
        if !listing.contains(&marker) && !rule.id.contains(':') {
            // Rule ids in comments are sanitized; compare with the same
            // sanitization used by the compiler.
            let sanitized: String = rule
                .id
                .chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') {
                        ch
                    } else {
                        '_'
                    }
                })
                .take(96)
                .collect();
            if !listing.contains(&format!("axion:{sanitized}")) {
                missing.push(format!("rule {}", rule.id));
            }
        } else if !listing.contains(&marker) {
            missing.push(format!("rule {}", rule.id));
        }
    }
    if !missing.is_empty() {
        let reason = format!(
            "verification failed: applied table is missing {}",
            missing.join(", ")
        );
        let _ = rollback_on_failure(reason.clone(), state);
        return HelperResponse::error("apply", "verify_failed", reason);
    }
    let expected_hash = normalized_table_hash(&listing);
    pending.expected_hash = expected_hash.clone();
    if let Err(err) = write_secure_json(pending_path(state), &pending) {
        let (reason, _) = rollback_on_failure(
            format!("could not persist expected structural hash: {err:#}"),
            state,
        );
        return HelperResponse::error("apply", "journal_failed", reason);
    }
    meta.last_apply_ms = Some(now_ms());
    meta.last_error = None;
    let _ = save_meta(state, &meta);
    append_journal(
        state,
        &serde_json::json!({
            "ts_ms": now_ms(),
            "operation": "apply",
            "revision": revision,
            "base_revision": base_revision,
            "result": "applied_pending_confirmation",
            "armed_until_ms": armed_until_ms,
            "actor": actor,
            "table": candidate_table,
            "expected_hash": expected_hash,
        }),
    );

    let mut preview = compiled.preview;
    preview.conntrack_impact = compute_conntrack_impact(spec, &live);
    let mut resp = HelperResponse::ok("apply");
    resp.preview = Some(preview);
    resp.diff = Some(match &last_good {
        Some(good) => diff_specs(&good.spec, spec),
        None => vec!["initial gateway apply".to_string()],
    });
    resp.token = Some(token);
    resp.revision = Some(revision);
    resp.expires_at_ms = Some(armed_until_ms);
    resp.status = status_internal(state, &meta).ok();
    resp.message = Some(format!(
        "gateway applied as revision {revision}; confirm before {} ms or automatic rollback will restore the snapshot",
        armed_until_ms
    ));
    resp
}

fn confirm_inner(
    paths: &HelperPaths,
    revision: u64,
    token: &str,
    management_connection_verified: bool,
    actor: Option<String>,
) -> HelperResponse {
    let state = &paths.state_dir;
    if !management_connection_verified {
        return HelperResponse::error(
            "confirm",
            "management_check_required",
            "a fresh management connection must be verified before confirming",
        );
    }
    let _lock = match StateLock::try_acquire(state) {
        Ok(lock) => lock,
        Err(err) => return HelperResponse::error("confirm", "busy", format!("{err:#}")),
    };
    let pending = match load_pending(state) {
        Ok(Some(pending)) => pending,
        Ok(None) => {
            return HelperResponse::error(
                "confirm",
                "no_pending",
                "there is no pending gateway transaction to confirm",
            );
        }
        Err(err) => {
            return HelperResponse::error("confirm", "state_corrupt", format!("{err:#}"));
        }
    };
    if pending.revision != revision {
        return HelperResponse::error(
            "confirm",
            "stale_confirmation",
            format!(
                "confirmation is bound to revision {revision}, but pending revision is {}",
                pending.revision
            ),
        );
    }
    if now_ms() > pending.armed_until_ms {
        return HelperResponse::error(
            "confirm",
            "expired",
            "the confirmation window has expired; the watchdog will restore the snapshot",
        );
    }
    let expected = pending.token_hash.as_bytes();
    let provided = token_hash(token);
    if !compare_constant_time(expected, provided.as_bytes()) {
        return HelperResponse::error(
            "confirm",
            "invalid_token",
            "confirmation token is invalid, expired or already used",
        );
    }
    let live = nft_list_table(&pending.target_table).ok().flatten();
    let Some(listing) = live else {
        return HelperResponse::error(
            "confirm",
            "drift_detected",
            "the applied table disappeared before confirmation; refusing confirmation",
        );
    };
    if normalized_table_hash(&listing) != pending.expected_hash {
        return HelperResponse::error(
            "confirm",
            "drift_detected",
            "the applied table was modified externally before confirmation; refusing confirmation",
        );
    }
    let mut meta = load_meta(state).unwrap_or_default();
    let previous = load_last_good(state).ok().flatten();
    let previous_record = previous.as_ref().map(|good| {
        let mut record = good.clone();
        record.previous = None;
        Box::new(record)
    });
    // The snapshot before this transition is the exact rollback target.
    let last_good = LastGoodRecord {
        schema: HELPER_SCHEMA,
        revision: pending.revision,
        spec: pending.spec.clone(),
        active_table: pending.target_table.clone(),
        active_hash: pending.expected_hash.clone(),
        active_script: pending.compiled_script.clone(),
        active_listing: listing,
        confirmed_ms: now_ms(),
        applied_ms: pending.created_ms,
        snapshot_before: Some(pending.snapshot.clone()),
        previous: previous_record,
    };
    if let Err(err) = write_secure_json(last_good_path(state), &last_good) {
        return HelperResponse::error("confirm", "state_write_failed", format!("{err:#}"));
    }
    if let Err(err) = write_secure_json(managed_effective_path(state), &pending.spec) {
        return HelperResponse::error("confirm", "state_write_failed", format!("{err:#}"));
    }
    if let Err(err) = remove_file_if_exists(pending_path(state)) {
        return HelperResponse::error("confirm", "state_write_failed", format!("{err:#}"));
    }
    let _ = remove_file_if_exists(managed_pending_path(state));
    meta.revision = pending.revision;
    meta.last_confirm_ms = Some(now_ms());
    meta.last_error = None;
    if let Err(err) = save_meta(state, &meta) {
        return HelperResponse::error("confirm", "state_write_failed", format!("{err:#}"));
    }
    stop_watchdog_marker(state, pending.revision);
    append_journal(
        state,
        &serde_json::json!({
            "ts_ms": now_ms(),
            "operation": "confirm",
            "revision": pending.revision,
            "result": "confirmed",
            "actor": actor,
            "table": pending.target_table,
        }),
    );
    let mut resp = HelperResponse::ok("confirm");
    resp.revision = Some(pending.revision);
    resp.status = status_internal(state, &meta).ok();
    resp.message = Some(format!(
        "gateway revision {} confirmed as last-known-good",
        pending.revision
    ));
    resp
}

fn rollback_to_last_good_or_snapshot(
    paths: &HelperPaths,
    reason: &str,
    actor: Option<String>,
    restore_last_good_only: bool,
) -> HelperResponse {
    let state = &paths.state_dir;
    if let Err(resp) = require_nft() {
        return resp;
    }
    let _lock = match StateLock::try_acquire(state) {
        Ok(lock) => lock,
        Err(err) => {
            return HelperResponse::error("rollback", "busy", format!("{err:#}"));
        }
    };
    let mut meta = match load_meta(state) {
        Ok(meta) => meta,
        Err(err) => return HelperResponse::error("rollback", "state_corrupt", format!("{err:#}")),
    };
    let pending = match load_pending(state) {
        Ok(value) => value,
        Err(err) => return HelperResponse::error("rollback", "state_corrupt", format!("{err:#}")),
    };
    let last_good = match load_last_good(state) {
        Ok(value) => value,
        Err(err) => return HelperResponse::error("rollback", "state_corrupt", format!("{err:#}")),
    };
    let mut result_revision = meta.revision;
    let mut did_restore = false;
    let mut messages: Vec<String> = Vec::new();
    let mut restore_error: Option<String> = None;

    if let Some(pending) = pending {
        let target = pending.target_table.clone();
        let manage_sysctls = pending.spec.gateway.manage_forwarding;
        if let Err(err) = restore_snapshot(&pending.snapshot, Some(&target), manage_sysctls) {
            restore_error = Some(err);
        } else {
            did_restore = true;
            messages.push(format!(
                "rolled back pending revision {} to pre-apply snapshot",
                pending.revision
            ));
            let _ = remove_file_if_exists(pending_path(state));
            let _ = remove_file_if_exists(managed_pending_path(state));
            stop_watchdog_marker(state, pending.revision);
        }
    } else if let Some(good) = &last_good {
        if restore_last_good_only {
            // Repair drift / restore latest confirmed state.
            let snapshot = GatewaySnapshotRecord {
                schema: HELPER_SCHEMA,
                table: good.active_table.clone(),
                table_existed: true,
                table_listing: good.active_listing.clone(),
                table_hash: good.active_hash.clone(),
                sysctls: capture_sysctls(),
                previous_spec: Some(good.spec.clone()),
            };
            // Apply stored active script as a single replacement batch.
            let listing_now = nft_list_table(&good.active_table).ok().flatten();
            if listing_now.as_deref().map(normalized_table_hash).as_deref()
                == Some(good.active_hash.as_str())
            {
                did_restore = true;
                messages.push("latest last-known-good table already matches".to_string());
            } else {
                let mut batch = String::new();
                if listing_now.is_some() {
                    batch.push_str(&format!("delete table inet {}\n", good.active_table));
                }
                batch.push_str(&good.active_script);
                if let Err(err) = nft_apply_batch(&batch) {
                    restore_error = Some(err);
                } else {
                    let live = nft_list_table(&good.active_table)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    if normalized_table_hash(&live) == good.active_hash {
                        did_restore = true;
                        messages.push("restored latest last-known-good table".to_string());
                    } else {
                        restore_error =
                            Some("last-known-good restore verification hash mismatch".to_string());
                    }
                }
            }
            if restore_error.is_none() && good.spec.gateway.manage_forwarding {
                if let Err(err) = apply_managed_sysctls(&good.spec) {
                    restore_error = Some(err);
                }
            }
            let _ = snapshot;
        } else if let Some(prev) = &good.previous {
            // Manual rollback undoes the last confirmed transition.
            let mut batch = String::new();
            let current = nft_list_table(&good.active_table).ok().flatten();
            if current.is_some() {
                batch.push_str(&format!("delete table inet {}\n", good.active_table));
            }
            if prev.active_table != good.active_table {
                if nft_list_table(&prev.active_table).ok().flatten().is_some() {
                    batch.push_str(&format!("delete table inet {}\n", prev.active_table));
                }
                batch.push_str(&prev.active_script);
            } else {
                batch.push_str(&prev.active_script);
            }
            if let Err(err) = nft_apply_batch(&batch) {
                restore_error = Some(err);
            } else {
                let live = nft_list_table(&prev.active_table)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if normalized_table_hash(&live) != prev.active_hash {
                    restore_error = Some("rollback verification hash mismatch".to_string());
                } else if good.spec.gateway.manage_forwarding {
                    if let Some(snapshot) = &good.snapshot_before {
                        if let Err(err) = restore_sysctls(&snapshot.sysctls) {
                            restore_error = Some(err);
                        }
                    }
                }
                if restore_error.is_none() {
                    did_restore = true;
                    let new_revision = meta.revision.saturating_add(1);
                    let mut restored = (**prev).clone();
                    restored.revision = new_revision;
                    restored.confirmed_ms = now_ms();
                    restored.previous = None;
                    if let Err(err) = write_secure_json(last_good_path(state), &restored) {
                        restore_error = Some(format!("persist restored last_good: {err:#}"));
                    } else {
                        let _ = write_secure_json(managed_effective_path(state), &restored.spec);
                        meta.revision = new_revision;
                        result_revision = new_revision;
                        messages.push(format!(
                            "rolled back confirmed revision {} to previous confirmed revision (new revision {new_revision})",
                            good.revision
                        ));
                    }
                }
            }
        } else {
            // No previous confirmed record: repair/restore latest last-good.
            let listing_now = nft_list_table(&good.active_table).ok().flatten();
            if listing_now.as_deref().map(normalized_table_hash).as_deref()
                == Some(good.active_hash.as_str())
            {
                did_restore = true;
                messages.push("last-known-good table already active".to_string());
            } else {
                let mut batch = String::new();
                if listing_now.is_some() {
                    batch.push_str(&format!("delete table inet {}\n", good.active_table));
                }
                batch.push_str(&good.active_script);
                if let Err(err) = nft_apply_batch(&batch) {
                    restore_error = Some(err);
                } else {
                    let live = nft_list_table(&good.active_table)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    if normalized_table_hash(&live) == good.active_hash {
                        did_restore = true;
                        messages.push("restored last-known-good table".to_string());
                    } else {
                        restore_error =
                            Some("last-known-good restore verification mismatch".to_string());
                    }
                }
            }
            if restore_error.is_none() && good.spec.gateway.manage_forwarding {
                if let Err(err) = apply_managed_sysctls(&good.spec) {
                    restore_error = Some(err);
                }
            }
        }
    } else {
        if !restore_last_good_only {
            return HelperResponse::error(
                "rollback",
                "nothing_to_rollback",
                "no pending transaction or last-known-good snapshot exists",
            );
        }
        return HelperResponse::error(
            "rollback",
            "no_last_good",
            "no last-known-good snapshot exists; nothing to restore",
        );
    }

    if let Some(err) = restore_error {
        meta.last_error = Some(format!("rollback failed: {err}"));
        let _ = save_meta(state, &meta);
        append_journal(
            state,
            &serde_json::json!({
                "ts_ms": now_ms(),
                "operation": if restore_last_good_only { "restore_last_good" } else { "rollback" },
                "result": "failed",
                "reason": reason,
                "error": err,
                "actor": actor,
            }),
        );
        let mut resp = HelperResponse::error(
            if restore_last_good_only {
                "restore_last_good"
            } else {
                "rollback"
            },
            "restore_failed",
            format!("gateway rollback failed: {err}"),
        );
        resp.status = status_internal(state, &meta).ok();
        return resp;
    }

    let event = RollbackEvent {
        ts_ms: now_ms(),
        revision: Some(result_revision),
        reason: reason.to_string(),
        actor: actor.clone(),
    };
    meta.last_rollback = Some(event);
    meta.last_error = None;
    let _ = save_meta(state, &meta);
    append_journal(
        state,
        &serde_json::json!({
            "ts_ms": now_ms(),
            "operation": if restore_last_good_only { "restore_last_good" } else { "rollback" },
            "revision": result_revision,
            "result": if did_restore { "restored" } else { "noop" },
            "reason": reason,
            "actor": actor,
        }),
    );
    let mut resp = HelperResponse::ok(if restore_last_good_only {
        "restore_last_good"
    } else {
        "rollback"
    });
    resp.revision = Some(result_revision);
    resp.status = status_internal(state, &meta).ok();
    resp.message = Some(messages.join("; "));
    resp
}

fn startup_inner(paths: &HelperPaths, spec: &GatewaySpec) -> HelperResponse {
    let state = &paths.state_dir;
    if let Err(resp) = require_nft() {
        return resp;
    }
    let _lock = match StateLock::try_acquire(state) {
        Ok(lock) => lock,
        Err(err) => return HelperResponse::error("startup", "busy", format!("{err:#}")),
    };
    let mut meta = match load_meta(state) {
        Ok(meta) => meta,
        Err(err) => return HelperResponse::error("startup", "state_corrupt", format!("{err:#}")),
    };
    let mut recovered_pending = false;
    if let Ok(Some(pending)) = load_pending(state) {
        let target = pending.target_table.clone();
        if let Err(err) = restore_snapshot(
            &pending.snapshot,
            Some(&target),
            pending.spec.gateway.manage_forwarding,
        ) {
            meta.last_error = Some(format!("startup pending recovery failed: {err}"));
            let _ = save_meta(state, &meta);
            return HelperResponse::error(
                "startup",
                "recovery_failed",
                format!("interrupted pending transaction could not be rolled back: {err}"),
            );
        }
        let _ = remove_file_if_exists(pending_path(state));
        let _ = remove_file_if_exists(managed_pending_path(state));
        stop_watchdog_marker(state, pending.revision);
        recovered_pending = true;
        meta.last_rollback = Some(RollbackEvent {
            ts_ms: now_ms(),
            revision: Some(meta.revision),
            reason: "startup_recovered_interrupted_pending".to_string(),
            actor: Some("startup".to_string()),
        });
        let _ = save_meta(state, &meta);
        append_journal(
            state,
            &serde_json::json!({
                "ts_ms": now_ms(),
                "operation": "startup_recover",
                "revision": pending.revision,
                "result": "rolled_back",
                "reason": "interrupted pending transaction recovered before enabling gateway services",
            }),
        );
    }
    let last_good = match load_last_good(state) {
        Ok(value) => value,
        Err(err) => return HelperResponse::error("startup", "state_corrupt", format!("{err:#}")),
    };
    let Some(good) = last_good else {
        let mut resp = HelperResponse::ok("startup");
        resp.recovered_pending = Some(recovered_pending);
        resp.startup = Some(StartupOutcome {
            recovered_pending,
            reapplied_last_good: false,
            config_matches_last_good: false,
            message: "no confirmed last-known-good gateway state exists".to_string(),
        });
        resp.status = status_internal(state, &meta).ok();
        return resp;
    };
    let matches = spec_semantically_equal(spec, &good.spec);
    if !matches {
        let mut resp = HelperResponse::ok("startup");
        resp.recovered_pending = Some(recovered_pending);
        resp.startup = Some(StartupOutcome {
            recovered_pending,
            reapplied_last_good: false,
            config_matches_last_good: false,
            message: "configured gateway spec differs from the confirmed last-known-good state; explicit preview+apply+confirm is required"
                .to_string(),
        });
        resp.status = status_internal(state, &meta).ok();
        return resp;
    }
    // Same desired config as confirmed last-good: ensure table is active.
    match nft_list_table(&good.active_table) {
        Ok(Some(listing)) => {
            let hash = normalized_table_hash(&listing);
            if hash == good.active_hash {
                let mut resp = HelperResponse::ok("startup");
                resp.recovered_pending = Some(recovered_pending);
                resp.startup = Some(StartupOutcome {
                    recovered_pending,
                    reapplied_last_good: false,
                    config_matches_last_good: true,
                    message: "confirmed gateway state already active".to_string(),
                });
                resp.status = status_internal(state, &meta).ok();
                return resp;
            }
            let mut resp = HelperResponse::ok("startup");
            resp.recovered_pending = Some(recovered_pending);
            resp.startup = Some(StartupOutcome {
                recovered_pending,
                reapplied_last_good: false,
                config_matches_last_good: true,
                message: "owned gateway table differs from last-known-good; drift reported, not overwritten".to_string(),
            });
            resp.status = status_internal(state, &meta).ok();
            resp
        }
        Ok(None) => {
            // Reapply confirmed last-known-good after reboot/service restart.
            let batch = good.active_script.clone();
            if let Err(err) = nft_validate(&batch) {
                let mut resp = HelperResponse::error("startup", "reapply_failed", err);
                resp.recovered_pending = Some(recovered_pending);
                return resp;
            }
            if good.spec.gateway.manage_forwarding {
                if let Err(err) = apply_managed_sysctls(&good.spec) {
                    let mut resp = HelperResponse::error("startup", "reapply_failed", err);
                    resp.recovered_pending = Some(recovered_pending);
                    return resp;
                }
            }
            if let Err(err) = nft_apply_batch(&batch) {
                let mut resp = HelperResponse::error("startup", "reapply_failed", err);
                resp.recovered_pending = Some(recovered_pending);
                return resp;
            }
            let live = nft_list_table(&good.active_table)
                .ok()
                .flatten()
                .unwrap_or_default();
            if normalized_table_hash(&live) != good.active_hash {
                let _ = nft_apply_batch(&format!("delete table inet {}\n", good.active_table));
                let mut resp = HelperResponse::error(
                    "startup",
                    "reapply_failed",
                    "reapplied last-known-good table failed structural verification",
                );
                resp.recovered_pending = Some(recovered_pending);
                return resp;
            }
            let _ = write_secure_json(managed_effective_path(state), &good.spec);
            append_journal(
                state,
                &serde_json::json!({
                    "ts_ms": now_ms(),
                    "operation": "startup",
                    "revision": good.revision,
                    "result": "reapplied_last_good",
                    "table": good.active_table,
                }),
            );
            let mut resp = HelperResponse::ok("startup");
            resp.recovered_pending = Some(recovered_pending);
            resp.startup = Some(StartupOutcome {
                recovered_pending,
                reapplied_last_good: true,
                config_matches_last_good: true,
                message: "confirmed last-known-good gateway state reapplied after restart"
                    .to_string(),
            });
            resp.status = status_internal(state, &meta).ok();
            resp
        }
        Err(err) => {
            let mut resp = HelperResponse::error("startup", "nft_error", format!("{err:#}"));
            resp.recovered_pending = Some(recovered_pending);
            resp
        }
    }
}

fn counters_inner(paths: &HelperPaths) -> HelperResponse {
    if let Err(resp) = require_nft() {
        return resp;
    }
    let state = &paths.state_dir;
    let pending = load_pending(state).ok().flatten();
    let last_good = load_last_good(state).ok().flatten();
    let table = pending
        .as_ref()
        .map(|p| p.target_table.clone())
        .or_else(|| last_good.as_ref().map(|g| g.active_table.clone()))
        .unwrap_or_else(|| "axion_gateway".to_string());
    let metadata: BTreeMap<String, RuleMeta> = last_good
        .as_ref()
        .map(|g| {
            compile(&g.spec, &live_state_for(&g.spec))
                .preview
                .rules
                .into_iter()
                .map(|r| (r.id.clone(), r))
                .collect()
        })
        .unwrap_or_default();
    match nft_json_table(&table) {
        Ok(json) if json.trim().is_empty() => {
            let mut resp = HelperResponse::ok("counters");
            resp.counters = Some(Vec::new());
            resp
        }
        Ok(json) => {
            let parsed = parse_nft_counters(&json);
            let counters: Vec<CounterEntry> = parsed
                .into_iter()
                .map(|(id, (packets, bytes))| {
                    let meta = metadata.get(&id);
                    CounterEntry {
                        id: id.clone(),
                        packets,
                        bytes,
                        chain: meta.map(|m| m.chain.clone()),
                        action: meta.map(|m| m.action.clone()),
                        summary: meta.map(|m| m.summary.clone()),
                    }
                })
                .collect();
            let mut resp = HelperResponse::ok("counters");
            resp.counters = Some(counters);
            resp
        }
        Err(err) => {
            let mut resp = HelperResponse::ok("counters");
            resp.counters = Some(Vec::new());
            resp.error = Some(format!("counter read failed: {err:#}"));
            resp
        }
    }
}

pub fn read_conntrack(limit: usize) -> Result<Vec<ConntrackEntry>> {
    let limit = limit.clamp(1, 4096);
    for path in ["/proc/net/nf_conntrack", "/proc/net/ip_conntrack"] {
        if Path::new(path).exists() {
            let file = File::open(path).with_context(|| format!("open {path}"))?;
            let reader = BufReader::new(file);
            let mut out = Vec::new();
            for line in reader.lines().map_while(std::result::Result::ok) {
                if out.len() >= limit {
                    break;
                }
                if let Some(entry) = parse_conntrack_line(&line) {
                    out.push(entry);
                }
            }
            return Ok(out);
        }
    }
    // Modern kernels may be built without CONFIG_NF_CONNTRACK_PROCFS. Use a
    // bounded read-only ctnetlink dump so the live view works there too.
    read_conntrack_netlink(limit)
}

const NETLINK_NETFILTER: libc::c_int = 12;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const CTNETLINK_GET: u16 = (1 << 8) | 1;
const IPS_SEEN_REPLY: u32 = 1 << 1;

#[repr(C)]
struct SockaddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

struct FdGuard(libc::c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this guard and open.
        unsafe {
            libc::close(self.0);
        }
    }
}

struct NlAttrs<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> NlAttrs<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, off: 0 }
    }
}

impl<'a> Iterator for NlAttrs<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.off + 4 > self.data.len() {
            return None;
        }
        let len = u16::from_ne_bytes([self.data[self.off], self.data[self.off + 1]]) as usize;
        let typ = u16::from_ne_bytes([self.data[self.off + 2], self.data[self.off + 3]]);
        if len < 4 || self.off + len > self.data.len() {
            self.off = self.data.len();
            return None;
        }
        let payload = &self.data[self.off + 4..self.off + len];
        let padded = (len + 3) & !3;
        self.off = if self.off.saturating_add(padded) > self.data.len() {
            self.data.len()
        } else {
            self.off + padded
        };
        Some((typ & 0x3fff, payload))
    }
}

fn be_u16(bytes: &[u8]) -> Option<u16> {
    (bytes.len() >= 2).then(|| u16::from_be_bytes([bytes[0], bytes[1]]))
}
fn be_u32(bytes: &[u8]) -> Option<u32> {
    (bytes.len() >= 4).then(|| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
fn be_u64(bytes: &[u8]) -> Option<u64> {
    (bytes.len() >= 8).then(|| {
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    })
}

fn ct_ip_string(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(bytes);
            Some(std::net::Ipv6Addr::from(raw).to_string())
        }
        _ => None,
    }
}

fn ct_protocol_name(proto: u8) -> String {
    match proto {
        1 => "icmp".to_string(),
        2 => "igmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        47 => "gre".to_string(),
        50 => "esp".to_string(),
        51 => "ah".to_string(),
        58 => "icmpv6".to_string(),
        132 => "sctp".to_string(),
        136 => "udplite".to_string(),
        other => other.to_string(),
    }
}

fn ct_tcp_state_name(state: u8) -> &'static str {
    match state {
        1 => "SYN_SENT",
        2 => "SYN_RECV",
        3 => "ESTABLISHED",
        4 => "FIN_WAIT",
        5 => "CLOSE_WAIT",
        6 => "LAST_ACK",
        7 => "TIME_WAIT",
        8 => "CLOSE",
        9 => "SYN_SENT2",
        10 => "RETRANS",
        11 => "UNACK",
        _ => "NONE",
    }
}

struct CtTuple {
    src: String,
    dst: String,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: u8,
}

fn parse_ct_tuple(data: &[u8]) -> Option<CtTuple> {
    let mut src: Option<String> = None;
    let mut dst: Option<String> = None;
    let mut src_port = None;
    let mut dst_port = None;
    let mut protocol = 0u8;
    for (typ, payload) in NlAttrs::new(data) {
        match typ {
            1 => {
                for (ip_typ, ip_payload) in NlAttrs::new(payload) {
                    match ip_typ {
                        1 if src.is_none() => src = ct_ip_string(ip_payload),
                        2 if dst.is_none() => dst = ct_ip_string(ip_payload),
                        3 if src.is_none() => src = ct_ip_string(ip_payload),
                        4 if dst.is_none() => dst = ct_ip_string(ip_payload),
                        _ => {}
                    }
                }
            }
            2 => {
                for (proto_typ, proto_payload) in NlAttrs::new(payload) {
                    match proto_typ {
                        1 => {
                            if let Some(value) = proto_payload.first() {
                                protocol = *value;
                            }
                        }
                        2 => src_port = be_u16(proto_payload),
                        3 => dst_port = be_u16(proto_payload),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(CtTuple {
        src: src?,
        dst: dst?,
        src_port,
        dst_port,
        protocol,
    })
}

fn parse_ct_protoinfo_tcp_state(data: &[u8]) -> Option<u8> {
    for (typ, payload) in NlAttrs::new(data) {
        if typ == 1 {
            for (tcp_typ, tcp_payload) in NlAttrs::new(payload) {
                if tcp_typ == 1 {
                    return tcp_payload.first().copied();
                }
            }
        }
    }
    None
}

fn parse_ct_counters(data: &[u8]) -> (Option<u64>, Option<u64>) {
    let mut packets = None;
    let mut bytes = None;
    for (typ, payload) in NlAttrs::new(data) {
        match typ {
            1 => packets = be_u64(payload),
            2 => bytes = be_u64(payload),
            _ => {}
        }
    }
    (packets, bytes)
}

fn parse_conntrack_nlmsg(body: &[u8]) -> Option<ConntrackEntry> {
    if body.len() < 4 {
        return None;
    }
    let family = match body[0] {
        2 => "ipv4".to_string(),
        10 => "ipv6".to_string(),
        _ => return None,
    };
    let mut orig = None;
    let mut reply = None;
    let mut status = 0u32;
    let mut timeout_seconds = None;
    let mut mark = None;
    let mut zone = None;
    let mut tcp_state = None;
    let mut packets = None;
    let mut bytes = None;
    let mut reply_packets = None;
    let mut reply_bytes = None;
    for (typ, payload) in NlAttrs::new(&body[4..]) {
        match typ {
            1 => orig = parse_ct_tuple(payload),
            2 => reply = parse_ct_tuple(payload),
            3 => status = be_u32(payload).unwrap_or(0),
            4 => tcp_state = parse_ct_protoinfo_tcp_state(payload),
            7 => timeout_seconds = be_u32(payload).map(u64::from),
            8 => mark = be_u32(payload),
            9 => {
                let (p, b) = parse_ct_counters(payload);
                packets = p;
                bytes = b;
            }
            10 => {
                let (p, b) = parse_ct_counters(payload);
                reply_packets = p;
                reply_bytes = b;
            }
            18 => zone = be_u16(payload).map(u32::from),
            _ => {}
        }
    }
    let orig = orig?;
    let reply_tuple = reply;
    let protocol_num = if orig.protocol != 0 {
        orig.protocol
    } else {
        reply_tuple.as_ref().map(|t| t.protocol).unwrap_or(0)
    };
    let state = if let Some(value) = tcp_state {
        ct_tcp_state_name(value).to_string()
    } else if protocol_num == 6 {
        if status & IPS_SEEN_REPLY != 0 {
            "ESTABLISHED".to_string()
        } else {
            "SYN_SENT".to_string()
        }
    } else if status & IPS_SEEN_REPLY != 0 {
        "REPLIED".to_string()
    } else {
        "[UNREPLIED]".to_string()
    };
    let protocol = ct_protocol_name(protocol_num);
    Some(ConntrackEntry {
        family,
        protocol,
        state,
        timeout_seconds,
        src: orig.src,
        dst: orig.dst,
        src_port: orig.src_port,
        dst_port: orig.dst_port,
        reply_src: reply_tuple.as_ref().map(|t| t.src.clone()),
        reply_dst: reply_tuple.as_ref().map(|t| t.dst.clone()),
        reply_src_port: reply_tuple.as_ref().and_then(|t| t.src_port),
        reply_dst_port: reply_tuple.as_ref().and_then(|t| t.dst_port),
        packets,
        bytes,
        reply_packets,
        reply_bytes,
        mark: mark.map(|value| value.to_string()),
        zone,
    })
}

fn recv_conntrack_dump(fd: libc::c_int, limit: usize) -> Result<Vec<ConntrackEntry>> {
    let mut entries = Vec::new();
    let mut buf = vec![0u8; 65_536];
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut messages = 0usize;
    loop {
        // SAFETY: pollfd points to one valid pollfd for one descriptor.
        let ready = unsafe { libc::poll(&mut pollfd, 1, 2_000) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll conntrack netlink socket");
        }
        if ready == 0 {
            bail!("timed out waiting for conntrack netlink dump");
        }
        // SAFETY: buffer and length are valid for the duration of recv.
        let received =
            unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if received < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("receive conntrack netlink dump");
        }
        let received = received as usize;
        let mut off = 0usize;
        while off + 16 <= received {
            let len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let flags = u16::from_ne_bytes([buf[off + 6], buf[off + 7]]);
            if len < 16 || off + len > received {
                bail!("malformed conntrack netlink response");
            }
            let body = &buf[off + 16..off + len];
            if typ == NLMSG_DONE {
                if body.len() >= 4 {
                    let code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if code < 0 {
                        return Err(std::io::Error::from_raw_os_error(-code))
                            .context("conntrack netlink dump failed");
                    }
                }
                if flags & NLM_F_DUMP_INTR != 0 {
                    bail!("conntrack netlink dump was interrupted");
                }
                return Ok(entries);
            }
            if typ == NLMSG_ERROR {
                if body.len() < 4 {
                    bail!("short conntrack netlink error message");
                }
                let code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                if code != 0 {
                    return Err(std::io::Error::from_raw_os_error(-code))
                        .context("conntrack netlink dump failed");
                }
            } else if (typ >> 8) == 1 && (typ & 0xff) == 0 {
                if let Some(entry) = parse_conntrack_nlmsg(body) {
                    entries.push(entry);
                    if entries.len() >= limit {
                        return Ok(entries);
                    }
                }
            }
            off += (len + 3) & !3;
            messages += 1;
            if messages > 100_000 {
                bail!("conntrack netlink dump exceeded message bound");
            }
        }
    }
}

fn read_conntrack_netlink(limit: usize) -> Result<Vec<ConntrackEntry>> {
    // SAFETY: creating a netlink socket has no pointer preconditions.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open NETLINK_NETFILTER socket");
    }
    let guard = FdGuard(fd);
    let addr = SockaddrNl {
        nl_family: libc::AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    // SAFETY: addr is a valid sockaddr_nl and length matches its size.
    let rc = unsafe {
        libc::bind(
            guard.0,
            &addr as *const SockaddrNl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrNl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("bind conntrack netlink socket");
    }
    // nlmsghdr (16 bytes) + nfgenmsg (4 bytes): AF_UNSPEC dump all families,
    // NFNETLINK_V0, zone/res_id 0.
    let mut request = Vec::with_capacity(20);
    request.extend_from_slice(&20u32.to_ne_bytes());
    request.extend_from_slice(&CTNETLINK_GET.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[0u8, 0, 0, 0]);
    // SAFETY: request points to a valid 20-byte netlink message buffer.
    let sent = unsafe {
        libc::send(
            guard.0,
            request.as_ptr() as *const libc::c_void,
            request.len(),
            0,
        )
    };
    if sent != request.len() as isize {
        if sent < 0 {
            return Err(std::io::Error::last_os_error()).context("send conntrack netlink dump");
        }
        bail!("short conntrack netlink dump request");
    }
    recv_conntrack_dump(guard.0, limit)
}

fn parse_u16(value: &str) -> Option<u16> {
    value.parse::<u16>().ok()
}
fn parse_u64(value: &str) -> Option<u64> {
    value.parse::<u64>().ok()
}

fn parse_conntrack_line(line: &str) -> Option<ConntrackEntry> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 6 {
        return None;
    }
    let family = tokens[0].to_string();
    let protocol = tokens[2].to_string();
    let timeout_seconds = parse_u64(tokens[4]);
    let state = tokens[5].to_string();
    let mut entry = ConntrackEntry {
        family,
        protocol,
        state,
        timeout_seconds,
        src: String::new(),
        dst: String::new(),
        src_port: None,
        dst_port: None,
        reply_src: None,
        reply_dst: None,
        reply_src_port: None,
        reply_dst_port: None,
        packets: None,
        bytes: None,
        reply_packets: None,
        reply_bytes: None,
        mark: None,
        zone: None,
    };
    let mut tuple_index = 0;
    let mut saw_key = 0u8;
    for token in tokens.iter().skip(6) {
        if let Some((key, value)) = token.split_once('=') {
            match key {
                "src" => {
                    if entry.src.is_empty() && tuple_index == 0 {
                        entry.src = value.to_string();
                    } else if entry.reply_src.is_none() {
                        entry.reply_src = Some(value.to_string());
                        tuple_index = 1;
                    }
                    saw_key = 1;
                }
                "dst" => {
                    if entry.dst.is_empty() && tuple_index == 0 {
                        entry.dst = value.to_string();
                    } else if entry.reply_dst.is_none() {
                        entry.reply_dst = Some(value.to_string());
                    }
                }
                "sport" | "srcport" => {
                    if let Some(port) = parse_u16(value) {
                        if entry.src_port.is_none() && tuple_index == 0 {
                            entry.src_port = Some(port);
                        } else if entry.reply_src_port.is_none() && tuple_index >= 1 {
                            entry.reply_src_port = Some(port);
                        }
                    }
                }
                "dport" | "dstport" => {
                    if let Some(port) = parse_u16(value) {
                        if entry.dst_port.is_none() && tuple_index == 0 {
                            entry.dst_port = Some(port);
                        } else if entry.reply_dst_port.is_none() && tuple_index >= 1 {
                            entry.reply_dst_port = Some(port);
                        }
                    }
                }
                "packets" => {
                    if entry.packets.is_none() {
                        entry.packets = parse_u64(value);
                    } else if entry.reply_packets.is_none() {
                        entry.reply_packets = parse_u64(value);
                    }
                }
                "bytes" => {
                    if entry.bytes.is_none() {
                        entry.bytes = parse_u64(value);
                    } else if entry.reply_bytes.is_none() {
                        entry.reply_bytes = parse_u64(value);
                    }
                }
                "mark" => entry.mark = Some(value.to_string()),
                "zone" => entry.zone = value.parse::<u32>().ok(),
                _ => {}
            }
        } else if *token == "[UNREPLIED]" && saw_key == 1 && entry.reply_src.is_none() {
            // The second tuple starts after [UNREPLIED].
            tuple_index = 1;
        }
    }
    if entry.src.is_empty() || entry.dst.is_empty() {
        return None;
    }
    Some(entry)
}

fn connections_inner(paths: &HelperPaths, limit: Option<usize>) -> HelperResponse {
    let state = &paths.state_dir;
    let pending = load_pending(state).ok().flatten();
    let last_good = load_last_good(state).ok().flatten();
    let table = pending
        .map(|p| p.target_table)
        .or_else(|| last_good.map(|g| g.active_table))
        .unwrap_or_else(|| "axion_gateway".to_string());
    match read_conntrack(limit.unwrap_or(500).clamp(1, 2000)) {
        Ok(entries) => {
            let mut resp = HelperResponse::ok("connections");
            resp.connections = Some(entries);
            resp.status = status_internal(state, &load_meta(state).unwrap_or_default()).ok();
            resp.message = Some(format!(
                "conntrack view for table inet {table}; shared conntrack state is read-only"
            ));
            resp
        }
        Err(err) => {
            let mut resp = HelperResponse::ok("connections");
            resp.connections = Some(Vec::new());
            resp.connections_error = Some(format!("conntrack unavailable: {err:#}"));
            resp
        }
    }
}

fn status_response(paths: &HelperPaths) -> HelperResponse {
    let state = &paths.state_dir;
    let meta = match load_meta(state) {
        Ok(meta) => meta,
        Err(err) => {
            return HelperResponse::error("status", "state_corrupt", format!("{err:#}"));
        }
    };
    match status_internal(state, &meta) {
        Ok(status) => {
            let mut resp = HelperResponse::ok("status");
            resp.revision = Some(meta.revision);
            resp.status = Some(status);
            resp
        }
        Err(err) => HelperResponse::error("status", "status_failed", format!("{err:#}")),
    }
}

/// Handle one request against a state directory. Assumes the caller already
/// owns any socket-level authentication (root/axion group-only socket).
pub fn handle_request(paths: &HelperPaths, request: HelperRequest) -> HelperResponse {
    match request {
        HelperRequest::Status => status_response(paths),
        HelperRequest::Preview {
            spec,
            base_revision,
        } => preview_with_paths(paths, &spec, base_revision),
        HelperRequest::Apply {
            spec,
            base_revision,
            timeout_seconds,
            actor,
        } => apply_inner(paths, &spec, base_revision, timeout_seconds, actor),
        HelperRequest::Confirm {
            revision,
            token,
            management_connection_verified,
            actor,
        } => confirm_inner(
            paths,
            revision,
            &token,
            management_connection_verified,
            actor,
        ),
        HelperRequest::Rollback { actor } => {
            rollback_to_last_good_or_snapshot(paths, "manual rollback via helper", actor, false)
        }
        HelperRequest::RestoreLastGood { actor } => rollback_to_last_good_or_snapshot(
            paths,
            "restore last-known-good via helper",
            actor,
            true,
        ),
        HelperRequest::Startup { spec } => startup_inner(paths, &spec),
        HelperRequest::Counters => counters_inner(paths),
        HelperRequest::Connections { limit } => connections_inner(paths, limit),
    }
}

// ---------------------------------------------------------------------------
// Socket server
// ---------------------------------------------------------------------------

fn write_response(stream: &mut UnixStream, response: &HelperResponse) -> Result<()> {
    let mut bytes = serde_json::to_vec(response)?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        bytes = serde_json::to_vec(&HelperResponse::error(
            &response.operation,
            "response_too_large",
            "response exceeded the bounded socket frame size",
        ))?;
    }
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn handle_connection(paths: &HelperPaths, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    });
    let mut line = String::new();
    match reader
        .by_ref()
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_line(&mut line)
    {
        Ok(0) => return,
        Ok(_) if line.len() > MAX_REQUEST_BYTES => {
            let _ = write_response(
                &mut stream,
                &HelperResponse::error("request", "request_too_large", "request exceeded bound"),
            );
            return;
        }
        Ok(_) => {}
        Err(_) => return,
    }
    let request: HelperRequest = match serde_json::from_str(line.trim_end()) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_response(
                &mut stream,
                &HelperResponse::error(
                    "request",
                    "invalid_request",
                    format!("invalid helper request: {err}"),
                ),
            );
            return;
        }
    };
    let operation = match &request {
        HelperRequest::Status => "status",
        HelperRequest::Preview { .. } => "preview",
        HelperRequest::Apply { .. } => "apply",
        HelperRequest::Confirm { .. } => "confirm",
        HelperRequest::Rollback { .. } => "rollback",
        HelperRequest::RestoreLastGood { .. } => "restore_last_good",
        HelperRequest::Startup { .. } => "startup",
        HelperRequest::Counters => "counters",
        HelperRequest::Connections { .. } => "connections",
    };
    // Never log request bodies (they include confirmation tokens).
    tracing::debug!(operation, "gateway helper request");
    let response = handle_request(paths, request);
    if !response.ok {
        tracing::warn!(
            operation = %response.operation,
            code = response.code.as_deref().unwrap_or("error"),
            "gateway helper request rejected"
        );
    }
    let _ = write_response(&mut stream, &response);
}

fn set_socket_group_axion(path: &Path) {
    if euid() != 0 {
        return;
    }
    // SAFETY: getgrnam returns a pointer to a static passwd entry; copy gid
    // immediately and do not retain the pointer.
    let gid = unsafe {
        let name = b"axion\0";
        let grp = libc::getgrnam(name.as_ptr() as *const libc::c_char);
        if grp.is_null() {
            None
        } else {
            Some((*grp).gr_gid)
        }
    };
    if let Some(gid) = gid {
        if let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) {
            // SAFETY: c_path is NUL-terminated and valid for the call.
            unsafe {
                libc::chown(c_path.as_ptr(), u32::MAX, gid);
            }
        }
    }
}

pub fn run_serve(paths: &HelperPaths) -> Result<()> {
    if euid() != 0 {
        // CAP_NET_ADMIN could suffice in theory, but root-owned state/socket
        // provisioning is deliberately required by the packaged helper unit.
        if !crate::diagnostics::capabilities().cap_net_admin {
            bail!("gateway-helper requires root or CAP_NET_ADMIN");
        }
    }
    ensure_state_dir(&paths.state_dir)?;
    if let Some(parent) = paths.socket_path.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create socket directory {}", parent.display()))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        } else {
            let meta = fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "socket directory must be a real directory: {}",
                    parent.display()
                );
            }
            if euid() == 0 {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&paths.socket_path) {
        if meta.file_type().is_symlink() {
            bail!("refusing symlinked helper socket path");
        }
        if meta.file_type().is_dir() {
            bail!("helper socket path is a directory");
        }
        fs::remove_file(&paths.socket_path).with_context(|| {
            format!("remove stale helper socket {}", paths.socket_path.display())
        })?;
    }
    let listener = UnixListener::bind(&paths.socket_path)
        .with_context(|| format!("bind helper socket {}", paths.socket_path.display()))?;
    fs::set_permissions(&paths.socket_path, fs::Permissions::from_mode(0o660))?;
    set_socket_group_axion(&paths.socket_path);
    // Write a readiness marker for tests/systemd; contains no secrets.
    let ready = paths.state_dir.join("helper.ready");
    let _ = atomic_write_private(
        &ready,
        format!(
            "pid={}\nsocket={}\n",
            std::process::id(),
            paths.socket_path.display()
        )
        .as_bytes(),
    );
    tracing::info!(
        socket = %paths.socket_path.display(),
        state_dir = %paths.state_dir.display(),
        "gateway helper listening"
    );
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if active.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNECTIONS {
                    let mut stream = stream;
                    let _ = write_response(
                        &mut stream,
                        &HelperResponse::error(
                            "request",
                            "busy",
                            "too many concurrent helper clients",
                        ),
                    );
                    continue;
                }
                let paths = paths.clone();
                let active = Arc::clone(&active);
                active.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    handle_connection(&paths, stream);
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(err) => {
                tracing::warn!(error = %err, "gateway helper accept failed");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Detached watchdog
// ---------------------------------------------------------------------------

pub fn run_watchdog(paths: &HelperPaths, revision: u64) -> Result<()> {
    ensure_state_dir(&paths.state_dir)?;
    let pid_path = watchdog_pid_path(&paths.state_dir, revision);
    let _ = atomic_write_private(&pid_path, format!("{}\n", std::process::id()).as_bytes());
    // Ignore SIGHUP from terminal/SSH disconnect; this process is already in
    // its own session and its stdio is /dev/null.
    // SAFETY: signal(SIGHUP, SIG_IGN) has no pointer arguments.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let result = watchdog_loop(paths, revision);
    let _ = fs::remove_file(&pid_path);
    result
}

fn watchdog_loop(paths: &HelperPaths, revision: u64) -> Result<()> {
    let state = &paths.state_dir;
    loop {
        let pending = match load_pending(state) {
            Ok(Some(pending)) if pending.revision == revision => pending,
            Ok(_) => return Ok(()),
            Err(err) => {
                append_journal(
                    state,
                    &serde_json::json!({
                        "ts_ms": now_ms(),
                        "operation": "watchdog",
                        "revision": revision,
                        "result": "error",
                        "error": format!("cannot read pending journal: {err:#}"),
                    }),
                );
                return Err(err);
            }
        };
        let now = now_ms();
        if now >= pending.armed_until_ms {
            let _lock = match StateLock::acquire_wait(state, Duration::from_secs(5)) {
                Ok(lock) => lock,
                Err(err) => {
                    // Retry shortly; never roll back without the lock because
                    // an apply/confirm may be in progress.
                    let _ = err;
                    std::thread::sleep(Duration::from_millis(WATCHDOG_POLL_MS));
                    continue;
                }
            };
            let current = match load_pending(state) {
                Ok(Some(current)) if current.revision == revision => current,
                _ => return Ok(()),
            };
            let target = current.target_table.clone();
            let restore_result = restore_snapshot(
                &current.snapshot,
                Some(&target),
                current.spec.gateway.manage_forwarding,
            );
            let mut meta = load_meta(state).unwrap_or_default();
            match restore_result {
                Ok(()) => {
                    let _ = remove_file_if_exists(pending_path(state));
                    let _ = remove_file_if_exists(managed_pending_path(state));
                    meta.last_rollback = Some(RollbackEvent {
                        ts_ms: now_ms(),
                        revision: Some(meta.revision),
                        reason: "watchdog_deadline_timeout".to_string(),
                        actor: Some("watchdog".to_string()),
                    });
                    meta.last_error = None;
                    let _ = save_meta(state, &meta);
                    append_journal(
                        state,
                        &serde_json::json!({
                            "ts_ms": now_ms(),
                            "operation": "watchdog",
                            "revision": revision,
                            "result": "rolled_back",
                            "reason": "confirmation deadline expired",
                        }),
                    );
                }
                Err(err) => {
                    meta.last_error = Some(format!("watchdog rollback failed: {err}"));
                    let _ = save_meta(state, &meta);
                    append_journal(
                        state,
                        &serde_json::json!({
                            "ts_ms": now_ms(),
                            "operation": "watchdog",
                            "revision": revision,
                            "result": "rollback_failed",
                            "error": err,
                        }),
                    );
                }
            }
            return Ok(());
        }
        let remaining = pending.armed_until_ms.saturating_sub(now);
        std::thread::sleep(Duration::from_millis(remaining.min(WATCHDOG_POLL_MS)));
    }
}

// ---------------------------------------------------------------------------
// Local CLI entry points (emergency recovery / restore / status)
// ---------------------------------------------------------------------------

pub fn run_local_status(paths: &HelperPaths) -> Result<HelperResponse> {
    ensure_state_dir(&paths.state_dir)?;
    Ok(status_response(paths))
}

pub fn run_local_emergency_recover(paths: &HelperPaths) -> Result<HelperResponse> {
    ensure_state_dir(&paths.state_dir)?;
    if euid() != 0 && !crate::diagnostics::capabilities().cap_net_admin {
        bail!("emergency recovery requires root or CAP_NET_ADMIN");
    }
    // Emergency recovery restores the latest confirmed last-known-good state,
    // or removes the pending snapshot target if no confirmed state exists.
    let mut resp = rollback_to_last_good_or_snapshot(
        paths,
        "local emergency recovery",
        Some("local-emergency-recover".to_string()),
        true,
    );
    if !resp.ok && resp.code.as_deref() == Some("no_last_good") {
        // If there is pending state, rollback handles it above; with no
        // last_good at all there is nothing Axion-owned to restore safely.
        resp.error = Some(
            "no last-known-good snapshot recorded; refusing to touch tables that are not recorded as Axion-owned"
                .to_string(),
        );
    }
    Ok(resp)
}

pub fn run_local_restore_last_good(paths: &HelperPaths) -> Result<HelperResponse> {
    ensure_state_dir(&paths.state_dir)?;
    if euid() != 0 && !crate::diagnostics::capabilities().cap_net_admin {
        bail!("restore-last-good requires root or CAP_NET_ADMIN");
    }
    Ok(rollback_to_last_good_or_snapshot(
        paths,
        "local restore last-known-good",
        Some("local-restore-last-good".to_string()),
        true,
    ))
}

// ---------------------------------------------------------------------------
// Local socket client (used by Runtime/API)
// ---------------------------------------------------------------------------

pub fn send_request(socket_path: &Path, request: &HelperRequest) -> Result<HelperResponse> {
    let mut stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "connect to gateway helper socket {} (is axion-gateway-helper running?)",
            socket_path.display()
        )
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut bytes = serde_json::to_vec(request)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES as u64 + 1));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.is_empty() {
        bail!("gateway helper closed the connection without a response");
    }
    if line.len() > MAX_RESPONSE_BYTES {
        bail!("gateway helper response exceeded bound");
    }
    serde_json::from_str(line.trim_end()).context("parse gateway helper response")
}

/// Compute the current configured gateway spec from a full Config.
pub fn spec_for_config(config: &Config) -> GatewaySpec {
    GatewaySpec::new(
        config.gateway.clone(),
        config.firewall.clone(),
        config
            .wireguard
            .enabled
            .then(|| config.wireguard.interface.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::gateway::*;

    #[test]
    fn token_hash_and_constant_time_compare() {
        let token = "a".repeat(64);
        let hash = token_hash(&token);
        assert_eq!(hash.len(), 64);
        assert!(compare_constant_time(
            hash.as_bytes(),
            token_hash(&token).as_bytes()
        ));
        assert!(!compare_constant_time(
            hash.as_bytes(),
            token_hash("other").as_bytes()
        ));
    }

    #[test]
    fn semantic_spec_hash_ignores_revision() {
        let mut a = GatewaySpec::new(GatewayConfig::default(), FirewallConfig::default(), None);
        let mut b = a.clone();
        a.revision = 1;
        b.revision = 9;
        assert_eq!(semantic_spec_hash(&a), semantic_spec_hash(&b));
        assert!(spec_semantically_equal(&a, &b));
    }

    #[test]
    fn parses_conntrack_line() {
        let line = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.1.10 dst=198.51.100.9 sport=51234 dport=443 packets=7 bytes=1234 src=198.51.100.9 dst=10.0.1.10 sport=443 dport=51234 packets=5 bytes=4321 mark=0 use=1";
        let entry = parse_conntrack_line(line).unwrap();
        assert_eq!(entry.family, "ipv4");
        assert_eq!(entry.protocol, "tcp");
        assert_eq!(entry.state, "ESTABLISHED");
        assert_eq!(entry.src, "10.0.1.10");
        assert_eq!(entry.dst, "198.51.100.9");
        assert_eq!(entry.src_port, Some(51234));
        assert_eq!(entry.dst_port, Some(443));
        assert_eq!(entry.reply_src.as_deref(), Some("198.51.100.9"));
        assert_eq!(entry.reply_dst_port, Some(51234));
        assert_eq!(entry.packets, Some(7));
        assert_eq!(entry.reply_packets, Some(5));
        assert_eq!(entry.bytes, Some(1234));
        assert_eq!(entry.reply_bytes, Some(4321));
    }

    #[test]
    fn parses_ctnetlink_dump_message() {
        fn nla(typ: u16, payload: &[u8]) -> Vec<u8> {
            let len = (4 + payload.len()) as u16;
            let mut out = Vec::new();
            out.extend_from_slice(&len.to_ne_bytes());
            out.extend_from_slice(&typ.to_ne_bytes());
            out.extend_from_slice(payload);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        fn nested(typ: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
            let payload: Vec<u8> = attrs.iter().flatten().copied().collect();
            nla(typ | 0x8000, &payload)
        }
        fn tuple(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, proto: u8) -> Vec<u8> {
            let ip = nested(1, &[nla(1, &src), nla(2, &dst)]);
            let l4 = nested(
                2,
                &[
                    nla(1, &[proto]),
                    nla(2, &sport.to_be_bytes()),
                    nla(3, &dport.to_be_bytes()),
                ],
            );
            nested(1, &[ip, l4])
        }
        let orig = {
            let t = tuple([10, 0, 1, 10], [198, 51, 100, 9], 51234, 443, 6);
            let mut raw = t;
            raw[2] = 1;
            raw[3] = 0x80;
            raw
        };
        let reply = {
            let t = tuple([198, 51, 100, 9], [10, 0, 1, 10], 443, 51234, 6);
            let mut raw = t;
            raw[2] = 2;
            raw[3] = 0x80;
            raw
        };
        let status = nla(3, &14u32.to_be_bytes());
        let tcp_state = nested(1, &[nla(1, &[3u8])]);
        let protoinfo = nested(4, &[tcp_state]);
        let timeout = nla(7, &431_999u32.to_be_bytes());
        let mark = nla(8, &0u32.to_be_bytes());
        let counters_orig = nested(
            9,
            &[nla(1, &7u64.to_be_bytes()), nla(2, &1234u64.to_be_bytes())],
        );
        let counters_reply = nested(
            10,
            &[nla(1, &5u64.to_be_bytes()), nla(2, &4321u64.to_be_bytes())],
        );
        let zone = nla(18, &3u16.to_be_bytes());
        let mut body = vec![2u8, 0, 0, 0];
        for attr in [
            orig,
            reply,
            status,
            protoinfo,
            timeout,
            mark,
            counters_orig,
            counters_reply,
            zone,
        ] {
            body.extend_from_slice(&attr);
        }
        let entry = parse_conntrack_nlmsg(&body).expect("netlink conntrack entry");
        assert_eq!(entry.family, "ipv4");
        assert_eq!(entry.protocol, "tcp");
        assert_eq!(entry.state, "ESTABLISHED");
        assert_eq!(entry.timeout_seconds, Some(431_999));
        assert_eq!(entry.src, "10.0.1.10");
        assert_eq!(entry.dst, "198.51.100.9");
        assert_eq!(entry.src_port, Some(51234));
        assert_eq!(entry.dst_port, Some(443));
        assert_eq!(entry.reply_src.as_deref(), Some("198.51.100.9"));
        assert_eq!(entry.reply_dst.as_deref(), Some("10.0.1.10"));
        assert_eq!(entry.reply_src_port, Some(443));
        assert_eq!(entry.reply_dst_port, Some(51234));
        assert_eq!(entry.packets, Some(7));
        assert_eq!(entry.bytes, Some(1234));
        assert_eq!(entry.reply_packets, Some(5));
        assert_eq!(entry.reply_bytes, Some(4321));
        assert_eq!(entry.mark.as_deref(), Some("0"));
        assert_eq!(entry.zone, Some(3));
    }

    #[test]
    fn helper_state_validation_rejects_group_writable_dir() {
        let dir = std::env::temp_dir().join(format!("axion-helper-perm-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let err = ensure_state_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("unsafe") || err.contains("root"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_validation_helpers_are_bounded() {
        let dir = std::env::temp_dir().join(format!("axion-helper-meta-{}", random_hex(4)));
        ensure_state_dir(&dir).unwrap();
        let meta = load_meta(&dir).unwrap();
        assert_eq!(meta.revision, 0);
        save_meta(&dir, &meta).unwrap();
        assert_eq!(load_meta(&dir).unwrap().revision, 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
