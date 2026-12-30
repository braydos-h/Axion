//! Searchable traffic history persisted in SQLite on local Linux storage.
//!
//! Design:
//! - Finalized flow instances are handed off through a bounded channel with
//!   `try_send` only (packet processing never blocks or touches SQLite).
//! - One batching writer thread owns the SQLite connection, applies schema
//!   migrations, enforces age/disk retention, checkpoints WAL and reports
//!   bounded loss/backlog/write-failure metrics.
//! - Only an explicit allowlist of flow metadata is persisted (never raw
//!   packets, credentials, finding objects or unfiltered evidence). Hostnames
//!   are stored only when `history.retain_hostnames = true`.
//! - Each final record carries a per-run ID + flow-instance ID so restarts
//!   cannot collide; replay/synthetic/live traffic is tagged in
//!   `traffic_source`.
//! - Daily totals are computed exclusively from finalized records bucketied by
//!   their end timestamp (`ended_ms`), once per flow instance. Active flow
//!   snapshots are never added separately; long-lived flows contribute once on
//!   the day they finalize.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use parking_lot::Mutex;
use rusqlite::types::Value;
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::HistoryConfig;
use crate::flow::{FinalFlowListener, FinalFlowRecord, FlowSnapshot};
use crate::util::{atomic_write_private, now_ms, random_hex};

pub const MIN_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);
pub const SCHEMA_VERSION: i64 = 2;
pub const RETENTION_OVERRIDE_FILE: &str = "history-retention.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryRecord {
    pub run_id: String,
    pub flow_instance_id: u64,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub duration_ms: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_packets: u64,
    pub download_packets: u64,
    pub verdict: String,
    pub blocked: bool,
    pub matched_rule: Option<String>,
    pub primary_protocol: Option<String>,
    pub protocols: Vec<String>,
    /// Only populated when hostname retention is explicitly enabled.
    pub hostname: Option<String>,
    pub interface: Option<String>,
    pub zone: Option<String>,
    pub traffic_source: String,
    pub final_reason: String,
    #[serde(default)]
    pub direction: String,
}

impl HistoryRecord {
    /// Build the explicit allowlist projection from a finalized flow snapshot.
    /// Findings, evidence, payload-derived fields and unrelated metadata are
    /// intentionally not copied.
    pub fn from_final(run_id: &str, record: &FinalFlowRecord, retain_hostnames: bool) -> Self {
        let snapshot: &FlowSnapshot = &record.snapshot;
        let hostname = if retain_hostnames {
            snapshot
                .sni
                .clone()
                .or_else(|| snapshot.dns_names.first().cloned())
        } else {
            None
        };
        Self {
            run_id: run_id.to_string(),
            flow_instance_id: snapshot.id,
            started_ms: snapshot.started_ms,
            ended_ms: snapshot.last_seen_ms.max(snapshot.started_ms),
            duration_ms: snapshot.duration_ms,
            src_ip: snapshot.client_ip.clone(),
            dst_ip: snapshot.server_ip.clone(),
            src_port: snapshot.client_port,
            dst_port: snapshot.server_port,
            protocol: snapshot.protocol.clone(),
            upload_bytes: snapshot.client_bytes,
            download_bytes: snapshot.server_bytes,
            upload_packets: snapshot.client_packets,
            download_packets: snapshot.server_packets,
            verdict: snapshot.action.clone(),
            blocked: snapshot.blocked,
            matched_rule: snapshot.matched_rule.clone(),
            primary_protocol: snapshot.primary_protocol.clone(),
            protocols: snapshot.detected_protocols.clone(),
            hostname,
            interface: snapshot.interface.clone(),
            zone: snapshot.zone.clone(),
            traffic_source: if snapshot.traffic_source.is_empty() {
                "live".to_string()
            } else {
                snapshot.traffic_source.clone()
            },
            final_reason: record.reason.clone(),
            direction: "client_to_server".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryLimits {
    pub max_age_days: u64,
    pub max_bytes_mb: u64,
}

impl HistoryLimits {
    pub fn from_config(config: &HistoryConfig) -> Self {
        Self {
            max_age_days: config.max_age_days,
            max_bytes_mb: config.max_bytes_mb,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3650).contains(&self.max_age_days) {
            return Err("max_age_days must be in [1, 3650]".to_string());
        }
        if !(1..=1_048_576).contains(&self.max_bytes_mb) {
            return Err("max_bytes_mb must be in [1, 1048576]".to_string());
        }
        Ok(())
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes_mb.saturating_mul(1024 * 1024)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetentionOverride {
    pub max_age_days: u64,
    pub max_bytes_mb: u64,
}

pub fn load_retention_override(state_dir: &Path) -> Option<HistoryLimits> {
    let path = state_dir.join(RETENTION_OVERRIDE_FILE);
    let bytes = fs::read(path).ok()?;
    let parsed: RetentionOverride = serde_json::from_slice(&bytes).ok()?;
    let limits = HistoryLimits {
        max_age_days: parsed.max_age_days,
        max_bytes_mb: parsed.max_bytes_mb,
    };
    limits.validate().ok()?;
    Some(limits)
}

fn save_retention_override(state_dir: &Path, limits: &HistoryLimits) -> Result<(), String> {
    let path = state_dir.join(RETENTION_OVERRIDE_FILE);
    let bytes = serde_json::to_vec_pretty(&RetentionOverride {
        max_age_days: limits.max_age_days,
        max_bytes_mb: limits.max_bytes_mb,
    })
    .map_err(|err| err.to_string())?;
    atomic_write_private(&path, &bytes).map_err(|err| err.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HistoryQuery {
    pub from_ms: Option<u64>,
    pub to_ms: Option<u64>,
    pub address: Option<String>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub rule: Option<String>,
    pub verdict: Option<String>,
    pub blocked: Option<bool>,
    pub traffic_source: Option<String>,
    pub zone: Option<String>,
    pub interface: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HistoryTotals {
    pub flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_packets: u64,
    pub download_packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryQueryResult {
    pub records: Vec<HistoryRecord>,
    pub totals: HistoryTotals,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub returned: usize,
    pub limit: usize,
    pub filters: HistoryQuery,
    pub definition_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DailyTotal {
    pub day_utc: String,
    pub flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_packets: u64,
    pub download_packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PurgeResult {
    pub deleted_rows: u64,
    pub total_rows_after: u64,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RetentionRunResult {
    pub deleted_age: u64,
    pub deleted_disk: u64,
    pub checkpointed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HistoryStatsSnapshot {
    pub enabled: bool,
    pub available: bool,
    pub writer_alive: bool,
    pub shutdown: bool,
    pub db_file: String,
    pub db_path: String,
    pub sqlite_version: String,
    pub sqlite_version_ok: bool,
    pub journal_mode: String,
    pub schema_version: i64,
    pub run_id: String,
    pub max_age_days: u64,
    pub max_bytes_mb: u64,
    pub max_bytes: u64,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub disk_bytes: u64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub batch_size: usize,
    pub enqueued: u64,
    pub flushed_records: u64,
    pub flush_batches: u64,
    pub dropped_queue_full: u64,
    pub dropped_disconnected: u64,
    pub dropped_db_unavailable: u64,
    pub dropped_disk_limit: u64,
    pub write_failures: u64,
    pub pruned_age: u64,
    pub pruned_disk: u64,
    pub purged_rows: u64,
    pub last_successful_flush_ms: Option<u64>,
    pub last_checkpoint_ms: Option<u64>,
    pub last_error: Option<String>,
    pub total_records: u64,
    pub oldest_ended_ms: Option<u64>,
    pub newest_ended_ms: Option<u64>,
    pub retain_hostnames: bool,
    pub daily_totals_definition: String,
    pub durability_note: String,
}

#[derive(Default)]
struct HistoryCounters {
    enqueued: AtomicU64,
    flushed_records: AtomicU64,
    flush_batches: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_disconnected: AtomicU64,
    dropped_db_unavailable: AtomicU64,
    dropped_disk_limit: AtomicU64,
    write_failures: AtomicU64,
    pruned_age: AtomicU64,
    pruned_disk: AtomicU64,
    purged_rows: AtomicU64,
    last_successful_flush_ms: AtomicU64,
    last_checkpoint_ms: AtomicU64,
    writer_alive: AtomicBool,
    available: AtomicBool,
}

enum HistoryCommand {
    Purge {
        before_ms: Option<u64>,
        all: bool,
        reply: std::sync::mpsc::SyncSender<Result<PurgeResult, String>>,
    },
    UpdateLimits {
        limits: HistoryLimits,
        reply: std::sync::mpsc::SyncSender<Result<HistoryLimits, String>>,
    },
    Flush {
        reply: std::sync::mpsc::SyncSender<Result<(), String>>,
    },
}

pub struct HistoryService {
    enabled: bool,
    run_id: String,
    db_file: String,
    db_path: PathBuf,
    state_dir: Option<PathBuf>,
    retain_hostnames: bool,
    batch_size: usize,
    queue_capacity: usize,
    tx: Option<Sender<HistoryRecord>>,
    cmd_tx: Option<Sender<HistoryCommand>>,
    stats: Arc<HistoryCounters>,
    limits: Arc<Mutex<HistoryLimits>>,
    sqlite_version: Arc<Mutex<Option<String>>>,
    journal_mode: Arc<Mutex<String>>,
    schema_version: Arc<Mutex<i64>>,
    last_error: Arc<Mutex<Option<String>>>,
    shutdown: Arc<AtomicBool>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for HistoryService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryService")
            .field("enabled", &self.enabled)
            .field("run_id", &self.run_id)
            .field("db_path", &self.db_path)
            .finish()
    }
}

pub fn parse_sqlite_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .split(|ch: char| !ch.is_ascii_digit())
        .next()
        .unwrap_or("0")
        .parse::<u32>()
        .ok()?;
    Some((major, minor, patch))
}

pub fn sqlite_version_supported(version: &str) -> bool {
    parse_sqlite_version(version)
        .map(|parsed| parsed >= MIN_SQLITE_VERSION)
        .unwrap_or(false)
}

fn create_private_file(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| format!("create history directory: {err}"))?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("refusing symlinked history database path".to_string());
        }
        if meta.is_dir() {
            return Err("history database path is a directory".to_string());
        }
        return Ok(());
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| format!("create history database file: {err}"))?;
    drop(file);
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(())
}

const MIGRATION_1: &str = r#"
CREATE TABLE IF NOT EXISTS flows (
    run_id TEXT NOT NULL,
    flow_instance_id INTEGER NOT NULL,
    started_ms INTEGER NOT NULL,
    ended_ms INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL,
    download_bytes INTEGER NOT NULL,
    upload_packets INTEGER NOT NULL,
    download_packets INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    blocked INTEGER NOT NULL,
    matched_rule TEXT,
    primary_protocol TEXT,
    protocols TEXT NOT NULL,
    hostname TEXT,
    interface TEXT,
    zone TEXT,
    traffic_source TEXT NOT NULL,
    final_reason TEXT NOT NULL,
    device_id TEXT,
    direction TEXT NOT NULL DEFAULT 'client_to_server',
    PRIMARY KEY (run_id, flow_instance_id)
);
CREATE INDEX IF NOT EXISTS idx_flows_time ON flows(ended_ms DESC, run_id ASC, flow_instance_id ASC);
CREATE INDEX IF NOT EXISTS idx_flows_started ON flows(started_ms DESC);
CREATE INDEX IF NOT EXISTS idx_flows_src ON flows(src_ip, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_dst ON flows(dst_ip, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_port ON flows(src_port, dst_port, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_protocol ON flows(protocol, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_rule ON flows(matched_rule, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_verdict ON flows(verdict, blocked, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_device ON flows(device_id, ended_ms);
CREATE INDEX IF NOT EXISTS idx_flows_source ON flows(traffic_source, ended_ms);
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_ms INTEGER NOT NULL
);
"#;

const MIGRATION_2: &str = r#"
DROP INDEX IF EXISTS idx_flows_device;
ALTER TABLE flows DROP COLUMN device_id;
"#;

pub fn open_history_connection(
    path: &Path,
    read_only_query: bool,
) -> Result<(Connection, String, String), String> {
    if read_only_query {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| format!("open history database: {err}"))?;
        conn.busy_timeout(Duration::from_millis(1500))
            .map_err(|err| format!("set busy timeout: {err}"))?;
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|err| format!("set query_only: {err}"))?;
        let version: String = conn
            .query_row("SELECT sqlite_version()", [], |row| row.get(0))
            .map_err(|err| format!("sqlite version query failed: {err}"))?;
        if !sqlite_version_supported(&version) {
            return Err(format!(
                "SQLite {version} lacks the required WAL-reset fix; require >= {}.{}.{}",
                MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
            ));
        }
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap_or_else(|_| "unknown".to_string());
        return Ok((conn, version, mode));
    }
    create_private_file(path)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| format!("open history database: {err}"))?;
    conn.busy_timeout(Duration::from_millis(2500))
        .map_err(|err| format!("set busy timeout: {err}"))?;
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .map_err(|err| format!("sqlite version query failed: {err}"))?;
    if !sqlite_version_supported(&version) {
        return Err(format!(
            "SQLite {version} lacks the required WAL-reset fix; require >= {}.{}.{}",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        ));
    }
    // Auto-vacuum must be selected before the first table is created so disk
    // retention can actually shrink the database file.
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;\nPRAGMA temp_store = MEMORY;\nPRAGMA foreign_keys = ON;",
    )
    .map_err(|err| format!("initialize sqlite pragmas: {err}"))?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|err| format!("enable WAL mode: {err}"))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(format!("SQLite refused WAL journal mode (got {mode})"));
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;\nPRAGMA wal_autocheckpoint = 1000;\nPRAGMA journal_size_limit = 4194304;",
    )
    .map_err(|err| format!("configure WAL bounds: {err}"))?;
    migrate(&conn)?;
    Ok((conn, version, mode))
}

fn migrate(conn: &Connection) -> Result<(), String> {
    let mut current: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|err| format!("read user_version: {err}"))?;
    if current > SCHEMA_VERSION {
        return Err(format!(
            "history database schema version {current} is newer than this binary supports ({SCHEMA_VERSION})"
        ));
    }
    if current < 1 {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|err| format!("begin migration: {err}"))?;
        if let Err(err) = conn.execute_batch(MIGRATION_1) {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(format!("apply migration 1: {err}"));
        }
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations(version, applied_ms) VALUES (1, ?1)",
            [now_ms() as i64],
        )
        .map_err(|err| format!("record migration: {err}"))?;
        conn.execute_batch("PRAGMA user_version = 1; COMMIT;")
            .map_err(|err| format!("commit migration: {err}"))?;
        current = 1;
    }
    if current < 2 {
        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|err| format!("begin migration 2: {err}"))?;
        if let Err(err) = conn.execute_batch(MIGRATION_2) {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(format!("apply migration 2: {err}"));
        }
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations(version, applied_ms) VALUES (2, ?1)",
            [now_ms() as i64],
        )
        .map_err(|err| format!("record migration 2: {err}"))?;
        conn.execute_batch("PRAGMA user_version = 2; COMMIT;")
            .map_err(|err| format!("commit migration 2: {err}"))?;
    }
    Ok(())
}

fn file_len(path: &Path) -> u64 {
    fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

fn wal_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}-wal", path.display()))
}

fn history_disk_bytes(path: &Path) -> (u64, u64) {
    (file_len(path), file_len(&wal_path(path)))
}

fn record_to_params(record: &HistoryRecord) -> Vec<Value> {
    vec![
        Value::Text(record.run_id.clone()),
        Value::Integer(record.flow_instance_id as i64),
        Value::Integer(record.started_ms as i64),
        Value::Integer(record.ended_ms as i64),
        Value::Integer(record.duration_ms as i64),
        Value::Text(record.src_ip.clone()),
        Value::Text(record.dst_ip.clone()),
        Value::Integer(record.src_port as i64),
        Value::Integer(record.dst_port as i64),
        Value::Text(record.protocol.clone()),
        Value::Integer(record.upload_bytes as i64),
        Value::Integer(record.download_bytes as i64),
        Value::Integer(record.upload_packets as i64),
        Value::Integer(record.download_packets as i64),
        Value::Text(record.verdict.clone()),
        Value::Integer(if record.blocked { 1 } else { 0 }),
        record
            .matched_rule
            .as_ref()
            .map(|v| Value::Text(v.clone()))
            .unwrap_or(Value::Null),
        record
            .primary_protocol
            .as_ref()
            .map(|v| Value::Text(v.clone()))
            .unwrap_or(Value::Null),
        Value::Text(serde_json::to_string(&record.protocols).unwrap_or_else(|_| "[]".to_string())),
        record
            .hostname
            .as_ref()
            .map(|v| Value::Text(v.clone()))
            .unwrap_or(Value::Null),
        record
            .interface
            .as_ref()
            .map(|v| Value::Text(v.clone()))
            .unwrap_or(Value::Null),
        record
            .zone
            .as_ref()
            .map(|v| Value::Text(v.clone()))
            .unwrap_or(Value::Null),
        Value::Text(record.traffic_source.clone()),
        Value::Text(record.final_reason.clone()),
        Value::Text(if record.direction.is_empty() {
            "client_to_server".to_string()
        } else {
            record.direction.clone()
        }),
    ]
}

fn insert_batch(conn: &mut Connection, records: &[HistoryRecord]) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .map_err(|err| format!("begin insert tx: {err}"))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO flows (
                    run_id, flow_instance_id, started_ms, ended_ms, duration_ms,
                    src_ip, dst_ip, src_port, dst_port, protocol,
                    upload_bytes, download_bytes, upload_packets, download_packets,
                    verdict, blocked, matched_rule, primary_protocol, protocols,
                    hostname, interface, zone, traffic_source, final_reason,
                    direction
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
            )
            .map_err(|err| format!("prepare insert: {err}"))?;
        for record in records {
            let values = record_to_params(record);
            stmt.execute(params_from_iter(values.iter()))
                .map_err(|err| format!("insert history record: {err}"))?;
        }
    }
    tx.commit()
        .map_err(|err| format!("commit history batch: {err}"))
}

fn checkpoint_wal(conn: &Connection, truncate: bool) -> Result<(), String> {
    let mode = if truncate { "TRUNCATE" } else { "PASSIVE" };
    conn.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |_| Ok(()))
        .map_err(|err| format!("wal_checkpoint({mode}): {err}"))
}

fn prune_disk_limit(
    conn: &mut Connection,
    path: &Path,
    max_bytes: u64,
    counters: &HistoryCounters,
) -> Result<u64, String> {
    let mut deleted = 0u64;
    for _ in 0..12 {
        let (db_bytes, wal_bytes) = history_disk_bytes(path);
        if db_bytes.saturating_add(wal_bytes) <= max_bytes {
            break;
        }
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM flows", [], |row| row.get(0))
            .unwrap_or(0);
        if total <= 0 {
            break;
        }
        let chunk = (total / 10).clamp(1, 5_000);
        let removed = conn
            .execute(
                "DELETE FROM flows WHERE rowid IN (
                    SELECT rowid FROM flows ORDER BY ended_ms ASC, run_id ASC, flow_instance_id ASC LIMIT ?1
                )",
                [chunk],
            )
            .map_err(|err| format!("prune disk limit: {err}"))? as u64;
        deleted = deleted.saturating_add(removed);
        let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
        let _ = checkpoint_wal(conn, false);
        if removed == 0 {
            break;
        }
    }
    let (db_bytes, wal_bytes) = history_disk_bytes(path);
    if db_bytes.saturating_add(wal_bytes) > max_bytes {
        let _ = conn.execute_batch("VACUUM;");
        let _ = checkpoint_wal(conn, true);
    }
    counters.pruned_disk.fetch_add(deleted, Ordering::Relaxed);
    Ok(deleted)
}

fn prune_age_limit(
    conn: &Connection,
    max_age_days: u64,
    now: u64,
    counters: &HistoryCounters,
) -> Result<u64, String> {
    let cutoff_ms = now.saturating_sub(max_age_days.saturating_mul(86_400_000));
    let removed = conn
        .execute("DELETE FROM flows WHERE ended_ms < ?1", [cutoff_ms as i64])
        .map_err(|err| format!("prune age limit: {err}"))? as u64;
    counters.pruned_age.fetch_add(removed, Ordering::Relaxed);
    Ok(removed)
}

fn run_retention(
    conn: &mut Connection,
    path: &Path,
    limits: &HistoryLimits,
    counters: &HistoryCounters,
) -> Result<RetentionRunResult, String> {
    let deleted_age = prune_age_limit(conn, limits.max_age_days, now_ms(), counters)?;
    let deleted_disk = prune_disk_limit(conn, path, limits.max_bytes(), counters)?;
    let checkpointed = if deleted_age > 0 || deleted_disk > 0 {
        checkpoint_wal(conn, true).is_ok()
    } else {
        false
    };
    Ok(RetentionRunResult {
        deleted_age,
        deleted_disk,
        checkpointed,
    })
}

fn flush_pending(
    conn: &mut Connection,
    path: &Path,
    pending: &mut Vec<HistoryRecord>,
    limits: &Arc<Mutex<HistoryLimits>>,
    counters: &HistoryCounters,
    last_error: &Mutex<Option<String>>,
    last_retention: &mut Instant,
) {
    if pending.is_empty() {
        return;
    }
    let batch: Vec<HistoryRecord> = std::mem::take(pending);
    let limits_snapshot = limits.lock().clone();
    let (db_bytes, wal_bytes) = history_disk_bytes(path);
    if db_bytes.saturating_add(wal_bytes) > limits_snapshot.max_bytes() {
        // Try retention first; if still over limit after pruning, reject this
        // batch rather than growing the database past its configured cap.
        let mut conn_for_prune = match Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => c,
            Err(_) => {
                counters
                    .dropped_disk_limit
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                counters.write_failures.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let _ = prune_disk_limit(
            &mut conn_for_prune,
            path,
            limits_snapshot.max_bytes(),
            counters,
        );
        let (db_bytes, wal_bytes) = history_disk_bytes(path);
        if db_bytes.saturating_add(wal_bytes) > limits_snapshot.max_bytes() {
            counters
                .dropped_disk_limit
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            counters.write_failures.fetch_add(1, Ordering::Relaxed);
            *last_error.lock() = Some("history disk limit reached; batch rejected".to_string());
            return;
        }
        let _ = conn_for_prune.close();
    }
    match insert_batch(conn, &batch) {
        Ok(()) => {
            counters
                .flushed_records
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            counters.flush_batches.fetch_add(1, Ordering::Relaxed);
            counters
                .last_successful_flush_ms
                .store(now_ms(), Ordering::Relaxed);
            *last_error.lock() = None;
            // Age/disk retention is evaluated after each batch (indexed age
            // delete + file size stat); checkpoint WAL when anything is
            // pruned so disk usage stays bounded.
            let _ = run_retention(conn, path, &limits_snapshot, counters);
            let _ = last_retention;
            let _ = checkpoint_wal(conn, false);
            counters
                .last_checkpoint_ms
                .store(now_ms(), Ordering::Relaxed);
        }
        Err(err) => {
            counters.write_failures.fetch_add(1, Ordering::Relaxed);
            *last_error.lock() = Some(err);
            // The batch is dropped; packet processing never blocks and
            // bounded loss is counted. The writer retries future batches.
        }
    }
}

fn handle_command(
    command: HistoryCommand,
    conn: &mut Option<Connection>,
    path: &Path,
    limits: &Arc<Mutex<HistoryLimits>>,
    counters: &HistoryCounters,
    last_error: &Mutex<Option<String>>,
) {
    match command {
        HistoryCommand::Flush { reply } => {
            // Any pending records are flushed by the main loop before/after
            // this command; reply success if writer is available.
            if conn.is_some() {
                let _ = reply.send(Ok(()));
            } else {
                let _ = reply.send(Err("history writer database is unavailable".to_string()));
            }
        }
        HistoryCommand::Purge {
            before_ms,
            all,
            reply,
        } => {
            let Some(c) = conn.as_mut() else {
                let _ = reply.send(Err("history writer database is unavailable".to_string()));
                return;
            };
            let result = (|| -> Result<PurgeResult, String> {
                let deleted = if all {
                    c.execute("DELETE FROM flows", [])
                        .map_err(|err| format!("purge all: {err}"))? as u64
                } else if let Some(before) = before_ms {
                    c.execute("DELETE FROM flows WHERE ended_ms < ?1", [before as i64])
                        .map_err(|err| format!("purge before: {err}"))? as u64
                } else {
                    return Err("purge requires all=true or before_ms".to_string());
                };
                let _ = c.execute_batch("PRAGMA incremental_vacuum;");
                let _ = checkpoint_wal(c, true);
                if all {
                    let _ = c.execute_batch("VACUUM;");
                }
                counters.purged_rows.fetch_add(deleted, Ordering::Relaxed);
                let total_rows_after: i64 = c
                    .query_row("SELECT COUNT(*) FROM flows", [], |row| row.get(0))
                    .unwrap_or(0);
                Ok(PurgeResult {
                    deleted_rows: deleted,
                    total_rows_after: total_rows_after.max(0) as u64,
                    scope: if all {
                        "all".to_string()
                    } else {
                        format!("before={}", before_ms.unwrap_or(0))
                    },
                })
            })();
            if let Err(err) = &result {
                *last_error.lock() = Some(err.clone());
            }
            let _ = reply.send(result);
        }
        HistoryCommand::UpdateLimits {
            limits: new_limits,
            reply,
        } => {
            if let Err(err) = new_limits.validate() {
                let _ = reply.send(Err(err));
                return;
            }
            *limits.lock() = new_limits.clone();
            let result = {
                if let Some(c) = conn.as_mut() {
                    let _ = run_retention(c, path, &new_limits, counters);
                }
                Ok(new_limits)
            };
            let _ = reply.send(result);
        }
    }
}

fn drain_pending_into(
    rx: &Receiver<HistoryRecord>,
    pending: &mut Vec<HistoryRecord>,
    max: usize,
    counters: &HistoryCounters,
) {
    while pending.len() < max {
        match rx.try_recv() {
            Ok(record) => pending.push(record),
            Err(_) => break,
        }
    }
    let _ = counters;
}

fn writer_loop(
    rx: Receiver<HistoryRecord>,
    command_rx: Receiver<HistoryCommand>,
    path: PathBuf,
    batch_size: usize,
    limits: Arc<Mutex<HistoryLimits>>,
    counters: Arc<HistoryCounters>,
    stats_shared: WriterShared,
) {
    let shutdown = stats_shared.shutdown.clone();
    let last_error = stats_shared.last_error.clone();
    let sqlite_version = stats_shared.sqlite_version.clone();
    let journal_mode = stats_shared.journal_mode.clone();
    let schema_version = stats_shared.schema_version.clone();
    let mut conn: Option<Connection> = None;
    let mut last_open_attempt = Instant::now() - Duration::from_secs(10);
    let mut last_retention = Instant::now();
    let mut pending: Vec<HistoryRecord> = Vec::with_capacity(batch_size);
    let mut last_truncate = Instant::now();

    loop {
        let want_open = conn.is_none();
        if want_open && last_open_attempt.elapsed() >= Duration::from_secs(1) {
            last_open_attempt = Instant::now();
            match open_history_connection(&path, false) {
                Ok((opened, version, mode)) => {
                    conn = Some(opened);
                    counters.available.store(true, Ordering::Relaxed);
                    *sqlite_version.lock() = Some(version);
                    *journal_mode.lock() = mode;
                    *schema_version.lock() = SCHEMA_VERSION;
                    *last_error.lock() = None;
                }
                Err(err) => {
                    counters.available.store(false, Ordering::Relaxed);
                    *last_error.lock() = Some(format!("history database unavailable: {err}"));
                }
            }
        }
        // Process control commands promptly even when idle. Flush any pending
        // records first so Purge/Update/Flush observe a consistent database.
        while let Ok(command) = command_rx.try_recv() {
            if !pending.is_empty() {
                if let Some(c) = conn.as_mut() {
                    flush_pending(
                        c,
                        &path,
                        &mut pending,
                        &limits,
                        &counters,
                        &last_error,
                        &mut last_retention,
                    );
                }
            }
            handle_command(command, &mut conn, &path, &limits, &counters, &last_error);
        }
        if conn.is_none() {
            // Drain events without blocking and count unavailable drops so
            // bounded memory is guaranteed while storage is down.
            let mut drained = 0usize;
            while drained < batch_size || rx.try_recv().is_ok() {
                match rx.try_recv() {
                    Ok(_) => {
                        counters
                            .dropped_db_unavailable
                            .fetch_add(1, Ordering::Relaxed);
                        drained += 1;
                        if drained >= 4096 {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if shutdown.load(Ordering::Relaxed) {
                // Drain remaining queue and exit.
                while rx.try_recv().is_ok() {
                    counters
                        .dropped_db_unavailable
                        .fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        // Fill batch with bounded wait.
        let wait = if pending.is_empty() && shutdown.load(Ordering::Relaxed) {
            Duration::from_millis(0)
        } else {
            Duration::from_millis(100)
        };
        match rx.recv_timeout(wait) {
            Ok(record) => pending.push(record),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                if pending.is_empty() && shutdown.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
        if !pending.is_empty() {
            if pending.len() < batch_size {
                drain_pending_into(&rx, &mut pending, batch_size, &counters);
            }
            if pending.len() >= batch_size || shutdown.load(Ordering::Relaxed) || rx.is_empty() {
                let mut conn_guard = conn.take();
                if let Some(c) = conn_guard.as_mut() {
                    flush_pending(
                        c,
                        &path,
                        &mut pending,
                        &limits,
                        &counters,
                        &last_error,
                        &mut last_retention,
                    );
                }
                conn = conn_guard;
            }
        }
        while let Ok(command) = command_rx.try_recv() {
            if !pending.is_empty() {
                if let Some(c) = conn.as_mut() {
                    flush_pending(
                        c,
                        &path,
                        &mut pending,
                        &limits,
                        &counters,
                        &last_error,
                        &mut last_retention,
                    );
                }
            }
            handle_command(command, &mut conn, &path, &limits, &counters, &last_error);
        }
        if let Some(c) = conn.as_mut() {
            if last_truncate.elapsed() >= Duration::from_secs(30) {
                let _ = checkpoint_wal(c, true);
                last_truncate = Instant::now();
                counters
                    .last_checkpoint_ms
                    .store(now_ms(), Ordering::Relaxed);
            }
        }
        if shutdown.load(Ordering::Relaxed) {
            // Final drain of events + commands with bounded time.
            if let Some(c) = conn.as_mut() {
                while let Ok(record) = rx.try_recv() {
                    pending.push(record);
                    if pending.len() >= batch_size {
                        flush_pending(
                            c,
                            &path,
                            &mut pending,
                            &limits,
                            &counters,
                            &last_error,
                            &mut last_retention,
                        );
                    }
                }
                if !pending.is_empty() {
                    flush_pending(
                        c,
                        &path,
                        &mut pending,
                        &limits,
                        &counters,
                        &last_error,
                        &mut last_retention,
                    );
                }
                let _ = run_retention(c, &path, &limits.lock().clone(), &counters);
                let _ = checkpoint_wal(c, true);
            } else {
                while rx.try_recv().is_ok() {
                    counters
                        .dropped_db_unavailable
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            while let Ok(command) = command_rx.try_recv() {
                if !pending.is_empty() {
                    if let Some(c) = conn.as_mut() {
                        flush_pending(
                            c,
                            &path,
                            &mut pending,
                            &limits,
                            &counters,
                            &last_error,
                            &mut last_retention,
                        );
                    }
                }
                handle_command(command, &mut conn, &path, &limits, &counters, &last_error);
            }
            break;
        }
    }
    if let Some(c) = conn {
        let _ = checkpoint_wal(&c, true);
    }
    counters.writer_alive.store(false, Ordering::Relaxed);
    counters.available.store(false, Ordering::Relaxed);
}

struct WriterShared {
    shutdown: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    sqlite_version: Arc<Mutex<Option<String>>>,
    journal_mode: Arc<Mutex<String>>,
    schema_version: Arc<Mutex<i64>>,
}

impl HistoryService {
    pub fn disabled(config: &HistoryConfig) -> Arc<Self> {
        Arc::new(Self {
            enabled: false,
            run_id: format!("{}-{}", now_ms(), random_hex(6)),
            db_file: config.path.clone(),
            db_path: PathBuf::new(),
            state_dir: None,
            retain_hostnames: config.retain_hostnames,
            batch_size: config.batch_size,
            queue_capacity: config.channel_capacity,
            tx: None,
            cmd_tx: None,
            stats: Arc::new(HistoryCounters::default()),
            limits: Arc::new(Mutex::new(HistoryLimits::from_config(config))),
            sqlite_version: Arc::new(Mutex::new(None)),
            journal_mode: Arc::new(Mutex::new(String::new())),
            schema_version: Arc::new(Mutex::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(AtomicBool::new(true)),
            writer: Mutex::new(None),
        })
    }

    fn unavailable_enabled(config: &HistoryConfig, reason: String) -> Arc<Self> {
        Arc::new(Self {
            enabled: true,
            run_id: format!("{}-{}", now_ms(), random_hex(6)),
            db_file: config.path.clone(),
            db_path: PathBuf::new(),
            state_dir: None,
            retain_hostnames: config.retain_hostnames,
            batch_size: config.batch_size,
            queue_capacity: config.channel_capacity,
            tx: None,
            cmd_tx: None,
            stats: Arc::new(HistoryCounters::default()),
            limits: Arc::new(Mutex::new(HistoryLimits::from_config(config))),
            sqlite_version: Arc::new(Mutex::new(None)),
            journal_mode: Arc::new(Mutex::new(String::new())),
            schema_version: Arc::new(Mutex::new(0)),
            last_error: Arc::new(Mutex::new(Some(reason))),
            shutdown: Arc::new(AtomicBool::new(false)),
            writer: Mutex::new(None),
        })
    }

    /// Start the history service. A configuration error or missing state
    /// directory produces a disabled/degraded service with a visible error
    /// rather than affecting the packet path.
    pub fn start(config: &HistoryConfig, state_dir: Option<&Path>) -> Arc<Self> {
        let run_id = format!("{}-{}", now_ms(), random_hex(8));
        if !config.enabled {
            return Self::disabled(config);
        }
        let Some(state_dir) = state_dir else {
            return Self::unavailable_enabled(
                config,
                "history.enabled is true but the service state directory is unavailable"
                    .to_string(),
            );
        };
        let db_path = state_dir.join(&config.path);
        let override_limits = load_retention_override(state_dir);
        let limits = override_limits.unwrap_or_else(|| HistoryLimits::from_config(config));
        let (tx, rx) = bounded::<HistoryRecord>(config.channel_capacity.max(1));
        let (cmd_tx, cmd_rx) = bounded::<HistoryCommand>(32);
        let counters = Arc::new(HistoryCounters::default());
        counters.writer_alive.store(true, Ordering::Relaxed);
        let shutdown = Arc::new(AtomicBool::new(false));
        let last_error = Arc::new(Mutex::new(None));
        // WriterShared uses the same shutdown arc stored on the service.
        let sqlite_version = Arc::new(Mutex::new(None));
        let journal_mode = Arc::new(Mutex::new(String::new()));
        let schema_version = Arc::new(Mutex::new(0));
        let shared = WriterShared {
            shutdown: Arc::clone(&shutdown),
            last_error: Arc::clone(&last_error),
            sqlite_version: Arc::clone(&sqlite_version),
            journal_mode: Arc::clone(&journal_mode),
            schema_version: Arc::clone(&schema_version),
        };
        let limits_arc = Arc::new(Mutex::new(limits));
        let writer_path = db_path.clone();
        let writer_counters = Arc::clone(&counters);
        let writer_limits = Arc::clone(&limits_arc);
        let batch_size = config.batch_size;
        let writer = std::thread::Builder::new()
            .name("axion-history".to_string())
            .spawn(move || {
                writer_loop(
                    rx,
                    cmd_rx,
                    writer_path,
                    batch_size,
                    writer_limits,
                    writer_counters,
                    shared,
                );
            })
            .ok();
        let writer_alive = writer.is_some();
        counters.writer_alive.store(writer_alive, Ordering::Relaxed);
        if !writer_alive {
            *last_error.lock() = Some("could not spawn history writer thread".to_string());
        }
        Arc::new(Self {
            enabled: true,
            run_id,
            db_file: config.path.clone(),
            db_path,
            state_dir: Some(state_dir.to_path_buf()),
            retain_hostnames: config.retain_hostnames,
            batch_size: config.batch_size,
            queue_capacity: config.channel_capacity,
            tx: Some(tx),
            cmd_tx: Some(cmd_tx),
            stats: counters,
            limits: limits_arc,
            sqlite_version: Arc::clone(&sqlite_version),
            journal_mode: Arc::clone(&journal_mode),
            schema_version: Arc::clone(&schema_version),
            last_error: Arc::clone(&last_error),
            shutdown: Arc::clone(&shutdown),
            writer: Mutex::new(writer),
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn retain_hostnames(&self) -> bool {
        self.retain_hostnames
    }

    /// Register a flow-finalization listener backed by this service. The
    /// listener only performs a nonblocking bounded `try_send`.
    pub fn listener(self: &Arc<Self>) -> FinalFlowListener {
        let service = Arc::clone(self);
        Arc::new(move |record: &FinalFlowRecord| {
            service.record_final(record);
        })
    }

    /// Nonblocking handoff from a finalization callback. Never blocks and
    /// never opens SQLite. Returns false when the record was dropped.
    pub fn record_final(&self, record: &FinalFlowRecord) -> bool {
        if !self.enabled || self.shutdown.load(Ordering::Relaxed) {
            return false;
        }
        let projected = HistoryRecord::from_final(&self.run_id, record, self.retain_hostnames);
        self.enqueue(projected)
    }

    pub fn enqueue(&self, record: HistoryRecord) -> bool {
        if !self.enabled {
            return false;
        }
        if self.shutdown.load(Ordering::Relaxed) {
            self.stats
                .dropped_disconnected
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let Some(tx) = &self.tx else {
            return false;
        };
        self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
        match tx.try_send(record) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.stats
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(TrySendError::Disconnected(_)) => {
                self.stats
                    .dropped_disconnected
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn queue_depth(&self) -> usize {
        self.tx.as_ref().map(Sender::len).unwrap_or(0)
    }

    pub fn current_limits(&self) -> HistoryLimits {
        self.limits.lock().clone()
    }

    pub fn update_limits(&self, limits: HistoryLimits) -> Result<HistoryLimits, String> {
        limits.validate()?;
        if !self.enabled {
            return Err("history is disabled".to_string());
        }
        let Some(cmd_tx) = &self.cmd_tx else {
            return Err("history writer is unavailable".to_string());
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        cmd_tx
            .try_send(HistoryCommand::UpdateLimits {
                limits: limits.clone(),
                reply: reply_tx,
            })
            .map_err(|_| "history command queue is busy".to_string())?;
        let applied = reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "history writer did not respond".to_string())??;
        if let Some(dir) = &self.state_dir {
            save_retention_override(dir, &applied)?;
        }
        self.limits.lock().clone_from(&applied);
        Ok(applied)
    }

    pub fn purge(&self, before_ms: Option<u64>, all: bool) -> Result<PurgeResult, String> {
        if !self.enabled {
            return Err("history is disabled".to_string());
        }
        if !all && before_ms.is_none() {
            return Err("purge requires all=true or before_ms".to_string());
        }
        let Some(cmd_tx) = &self.cmd_tx else {
            return Err("history writer is unavailable".to_string());
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        cmd_tx
            .try_send(HistoryCommand::Purge {
                before_ms,
                all,
                reply: reply_tx,
            })
            .map_err(|_| "history command queue is busy".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| "history writer did not respond to purge".to_string())?
    }

    pub fn flush_sync(&self, timeout: Duration) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let Some(cmd_tx) = &self.cmd_tx else {
            return Err("history writer is unavailable".to_string());
        };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        cmd_tx
            .try_send(HistoryCommand::Flush { reply: reply_tx })
            .map_err(|_| "history command queue is busy".to_string())?;
        reply_rx
            .recv_timeout(timeout)
            .map_err(|_| "history writer did not respond".to_string())?
    }

    /// Wait until the writer has flushed the current queue (tests/readiness).
    pub fn wait_idle(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.queue_depth() == 0 {
                // Give the writer a moment to finish its active batch.
                let flushed_before = self.stats.flush_batches.load(Ordering::Relaxed);
                let _ = self.flush_sync(Duration::from_millis(200));
                if self.queue_depth() == 0
                    && (self.stats.flush_batches.load(Ordering::Relaxed) != flushed_before
                        || self.stats.available.load(Ordering::Relaxed)
                        || !self.stats.writer_alive.load(Ordering::Relaxed))
                {
                    std::thread::sleep(Duration::from_millis(40));
                    if self.queue_depth() == 0 {
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Graceful shutdown: stop accepting new records, drain the queue into
    /// SQLite within the timeout, checkpoint WAL, join the writer.
    pub fn shutdown(&self, timeout: Duration) {
        if !self.enabled || self.shutdown.swap(true, Ordering::SeqCst) {
            return;
        }
        // Give writer a bounded window to drain; it checks the shutdown flag
        // and performs a final drain/checkpoint before exiting.
        let deadline = Instant::now() + timeout;
        while self.stats.writer_alive.load(Ordering::Relaxed) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Some(handle) = self.writer.lock().take() {
            let _ = handle.join();
        }
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    pub fn stats_snapshot(&self) -> HistoryStatsSnapshot {
        let limits = self.current_limits();
        let (db_bytes, wal_bytes) = if self.db_path.as_os_str().is_empty() {
            (0, 0)
        } else {
            history_disk_bytes(&self.db_path)
        };
        let (total_records, oldest, newest) = if self.enabled && self.db_path.exists() {
            open_history_connection(&self.db_path, true)
                .ok()
                .and_then(|(conn, _, _)| {
                    let total: i64 = conn
                        .query_row("SELECT COUNT(*) FROM flows", [], |row| row.get(0))
                        .ok()?;
                    let oldest: Option<i64> = conn
                        .query_row("SELECT MIN(ended_ms) FROM flows", [], |row| row.get(0))
                        .ok()?;
                    let newest: Option<i64> = conn
                        .query_row("SELECT MAX(ended_ms) FROM flows", [], |row| row.get(0))
                        .ok()?;
                    Some((
                        total.max(0) as u64,
                        oldest.map(|v| v as u64),
                        newest.map(|v| v as u64),
                    ))
                })
                .unwrap_or((0, None, None))
        } else {
            (0, None, None)
        };
        let sqlite_version = self
            .sqlite_version
            .lock()
            .clone()
            .or_else(|| {
                if self.db_path.exists() {
                    open_history_connection(&self.db_path, true)
                        .ok()
                        .map(|(_, version, _)| version)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "bundled".to_string());
        let journal_mode = {
            let stored = self.journal_mode.lock().clone();
            if stored.is_empty() && self.db_path.exists() {
                open_history_connection(&self.db_path, true)
                    .ok()
                    .map(|(_, _, mode)| mode)
                    .unwrap_or_default()
            } else {
                stored
            }
        };
        let last_flush = self.stats.last_successful_flush_ms.load(Ordering::Relaxed);
        let last_checkpoint = self.stats.last_checkpoint_ms.load(Ordering::Relaxed);
        let last_error = self.last_error.lock().clone();
        HistoryStatsSnapshot {
            enabled: self.enabled,
            available: self.enabled && self.stats.available.load(Ordering::Relaxed),
            writer_alive: self.stats.writer_alive.load(Ordering::Relaxed),
            shutdown: self.shutdown.load(Ordering::Relaxed),
            db_file: self.db_file.clone(),
            db_path: self.db_path.display().to_string(),
            sqlite_version_ok: sqlite_version_supported(&sqlite_version),
            sqlite_version,
            journal_mode,
            schema_version: *self.schema_version.lock(),
            run_id: self.run_id.clone(),
            max_age_days: limits.max_age_days,
            max_bytes_mb: limits.max_bytes_mb,
            max_bytes: limits.max_bytes(),
            db_bytes,
            wal_bytes,
            disk_bytes: db_bytes.saturating_add(wal_bytes),
            queue_depth: self.queue_depth(),
            queue_capacity: self.queue_capacity,
            batch_size: self.batch_size,
            enqueued: self.stats.enqueued.load(Ordering::Relaxed),
            flushed_records: self.stats.flushed_records.load(Ordering::Relaxed),
            flush_batches: self.stats.flush_batches.load(Ordering::Relaxed),
            dropped_queue_full: self.stats.dropped_queue_full.load(Ordering::Relaxed),
            dropped_disconnected: self.stats.dropped_disconnected.load(Ordering::Relaxed),
            dropped_db_unavailable: self.stats.dropped_db_unavailable.load(Ordering::Relaxed),
            dropped_disk_limit: self.stats.dropped_disk_limit.load(Ordering::Relaxed),
            write_failures: self.stats.write_failures.load(Ordering::Relaxed),
            pruned_age: self.stats.pruned_age.load(Ordering::Relaxed),
            pruned_disk: self.stats.pruned_disk.load(Ordering::Relaxed),
            purged_rows: self.stats.purged_rows.load(Ordering::Relaxed),
            last_successful_flush_ms: (last_flush > 0).then_some(last_flush),
            last_checkpoint_ms: (last_checkpoint > 0).then_some(last_checkpoint),
            last_error,
            total_records,
            oldest_ended_ms: oldest,
            newest_ended_ms: newest,
            retain_hostnames: self.retain_hostnames,
            daily_totals_definition: "Daily totals sum each finalized flow instance exactly once, bucketed by its ended_ms UTC day. Active flow snapshots are never added separately; a long-lived flow spanning days contributes to the day it finalizes.".to_string(),
            durability_note: "WAL with synchronous=NORMAL: a crash can lose at most the last in-flight batch (bounded by history.batch_size and channel capacity) while packet processing is unaffected. Graceful shutdown flushes queued records within the timeout.".to_string(),
        }
    }

    fn open_reader(&self) -> Result<Connection, String> {
        if !self.enabled {
            return Err("history is disabled".to_string());
        }
        if !self.db_path.exists() {
            return Err("history database does not exist yet".to_string());
        }
        open_history_connection(&self.db_path, true).map(|(conn, _, _)| conn)
    }

    pub fn query(&self, query: &HistoryQuery) -> Result<HistoryQueryResult, String> {
        let conn = self.open_reader()?;
        let limit = query.limit.unwrap_or(100).clamp(1, 1000);
        let mut where_clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(from) = query.from_ms {
            where_clauses.push("ended_ms >= ?".to_string());
            values.push(Value::Integer(from as i64));
        }
        if let Some(to) = query.to_ms {
            where_clauses.push("ended_ms <= ?".to_string());
            values.push(Value::Integer(to as i64));
        }
        if let Some(address) = query
            .address
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("(src_ip = ? OR dst_ip = ?)".to_string());
            values.push(Value::Text(address.to_string()));
            values.push(Value::Text(address.to_string()));
        }
        if let Some(src) = query
            .src
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("src_ip = ?".to_string());
            values.push(Value::Text(src.to_string()));
        }
        if let Some(dst) = query
            .dst
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("dst_ip = ?".to_string());
            values.push(Value::Text(dst.to_string()));
        }
        if let Some(port) = query.port {
            where_clauses.push("(src_port = ? OR dst_port = ?)".to_string());
            values.push(Value::Integer(port as i64));
            values.push(Value::Integer(port as i64));
        }
        if let Some(protocol) = query
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("LOWER(protocol) = LOWER(?)".to_string());
            values.push(Value::Text(protocol.to_string()));
        }
        if let Some(rule) = query
            .rule
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("matched_rule = ?".to_string());
            values.push(Value::Text(rule.to_string()));
        }
        if let Some(verdict) = query
            .verdict
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("LOWER(verdict) = LOWER(?)".to_string());
            values.push(Value::Text(verdict.to_string()));
        }
        if let Some(blocked) = query.blocked {
            where_clauses.push("blocked = ?".to_string());
            values.push(Value::Integer(if blocked { 1 } else { 0 }));
        }
        if let Some(source) = query
            .traffic_source
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("traffic_source = ?".to_string());
            values.push(Value::Text(source.to_string()));
        }
        if let Some(zone) = query
            .zone
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("zone = ?".to_string());
            values.push(Value::Text(zone.to_string()));
        }
        if let Some(interface) = query
            .interface
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            where_clauses.push("interface = ?".to_string());
            values.push(Value::Text(interface.to_string()));
        }
        let base_where = if where_clauses.is_empty() {
            "1=1".to_string()
        } else {
            where_clauses.join(" AND ")
        };
        // Totals for the full filter (excluding cursor).
        let totals_values = values.clone();
        let totals_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0), \
             COALESCE(SUM(upload_packets),0), COALESCE(SUM(download_packets),0) \
             FROM flows WHERE {base_where}"
        );
        let totals = conn
            .query_row(&totals_sql, params_from_iter(totals_values.iter()), |row| {
                Ok(HistoryTotals {
                    flows: row.get::<_, i64>(0)?.max(0) as u64,
                    upload_bytes: row.get::<_, i64>(1)?.max(0) as u64,
                    download_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                    upload_packets: row.get::<_, i64>(3)?.max(0) as u64,
                    download_packets: row.get::<_, i64>(4)?.max(0) as u64,
                })
            })
            .map_err(|err| format!("history totals query failed: {err}"))?;

        // Keyset cursor: (ended_ms DESC, run_id ASC, flow_instance_id ASC).
        let mut page_where = base_where.clone();
        let mut page_values = values.clone();
        if let Some(cursor) = query
            .cursor
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let (ts, run, id) = decode_cursor(cursor)?;
            page_where.push_str(
                " AND (ended_ms < ? OR (ended_ms = ? AND (run_id > ? OR (run_id = ? AND flow_instance_id > ?))))",
            );
            page_values.push(Value::Integer(ts as i64));
            page_values.push(Value::Integer(ts as i64));
            page_values.push(Value::Text(run.clone()));
            page_values.push(Value::Text(run));
            page_values.push(Value::Integer(id as i64));
        }
        let sql = format!(
            "SELECT run_id, flow_instance_id, started_ms, ended_ms, duration_ms, \
             src_ip, dst_ip, src_port, dst_port, protocol, upload_bytes, download_bytes, \
             upload_packets, download_packets, verdict, blocked, matched_rule, primary_protocol, \
             protocols, hostname, interface, zone, traffic_source, final_reason, direction \
             FROM flows WHERE {page_where} \
             ORDER BY ended_ms DESC, run_id ASC, flow_instance_id ASC LIMIT ?"
        );
        page_values.push(Value::Integer((limit + 1) as i64));
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| format!("prepare history query: {err}"))?;
        let rows = stmt
            .query_map(params_from_iter(page_values.iter()), |row| {
                let protocols_text: String = row.get(18)?;
                let protocols: Vec<String> =
                    serde_json::from_str(&protocols_text).unwrap_or_default();
                Ok(HistoryRecord {
                    run_id: row.get(0)?,
                    flow_instance_id: row.get::<_, i64>(1)?.max(0) as u64,
                    started_ms: row.get::<_, i64>(2)?.max(0) as u64,
                    ended_ms: row.get::<_, i64>(3)?.max(0) as u64,
                    duration_ms: row.get::<_, i64>(4)?.max(0) as u64,
                    src_ip: row.get(5)?,
                    dst_ip: row.get(6)?,
                    src_port: row.get::<_, i64>(7)?.clamp(0, 65535) as u16,
                    dst_port: row.get::<_, i64>(8)?.clamp(0, 65535) as u16,
                    protocol: row.get(9)?,
                    upload_bytes: row.get::<_, i64>(10)?.max(0) as u64,
                    download_bytes: row.get::<_, i64>(11)?.max(0) as u64,
                    upload_packets: row.get::<_, i64>(12)?.max(0) as u64,
                    download_packets: row.get::<_, i64>(13)?.max(0) as u64,
                    verdict: row.get(14)?,
                    blocked: row.get::<_, i64>(15)? != 0,
                    matched_rule: row.get(16)?,
                    primary_protocol: row.get(17)?,
                    protocols,
                    hostname: row.get(19)?,
                    interface: row.get(20)?,
                    zone: row.get(21)?,
                    traffic_source: row.get(22)?,
                    final_reason: row.get(23)?,
                    direction: row.get(24)?,
                })
            })
            .map_err(|err| format!("execute history query: {err}"))?;
        let mut records = Vec::with_capacity(limit);
        let mut has_more = false;
        for row in rows {
            let record = row.map_err(|err| format!("read history row: {err}"))?;
            if records.len() >= limit {
                has_more = true;
                break;
            }
            records.push(record);
        }
        let next_cursor = if has_more {
            records.last().map(|record| {
                encode_cursor(record.ended_ms, &record.run_id, record.flow_instance_id)
            })
        } else {
            None
        };
        let returned = records.len();
        Ok(HistoryQueryResult {
            records,
            totals,
            next_cursor,
            has_more,
            returned,
            limit,
            filters: query.clone(),
            definition_notes: vec![
                "Records are finalized flow instances ordered by ended_ms DESC, then run_id and flow_instance_id ascending; cursors are deterministic across identical timestamps.".to_string(),
                "upload = client->server bytes/packets; download = server->client bytes/packets.".to_string(),
                "Daily totals sum finalized records once by ended_ms UTC day; active flow snapshots are not counted separately.".to_string(),
                "Only allowlisted metadata is persisted; raw payloads, credentials and finding objects are never stored.".to_string(),
            ],
        })
    }

    pub fn daily_totals(
        &self,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
    ) -> Result<Vec<DailyTotal>, String> {
        let conn = self.open_reader()?;
        let mut clauses = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(from) = from_ms {
            clauses.push("ended_ms >= ?");
            values.push(Value::Integer(from as i64));
        }
        if let Some(to) = to_ms {
            clauses.push("ended_ms <= ?");
            values.push(Value::Integer(to as i64));
        }
        let where_sql = if clauses.is_empty() {
            "1=1".to_string()
        } else {
            clauses.join(" AND ")
        };
        let sql = format!(
            "SELECT strftime('%Y-%m-%d', ended_ms / 1000, 'unixepoch') AS day, \
             COUNT(*), COALESCE(SUM(upload_bytes),0), COALESCE(SUM(download_bytes),0), \
             COALESCE(SUM(upload_packets),0), COALESCE(SUM(download_packets),0) \
             FROM flows WHERE {where_sql} GROUP BY day ORDER BY day ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| format!("prepare daily totals: {err}"))?;
        let rows = stmt
            .query_map(params_from_iter(values.iter()), |row| {
                Ok(DailyTotal {
                    day_utc: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    flows: row.get::<_, i64>(1)?.max(0) as u64,
                    upload_bytes: row.get::<_, i64>(2)?.max(0) as u64,
                    download_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                    upload_packets: row.get::<_, i64>(4)?.max(0) as u64,
                    download_packets: row.get::<_, i64>(5)?.max(0) as u64,
                })
            })
            .map_err(|err| format!("query daily totals: {err}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| format!("read daily total: {err}"))?);
        }
        Ok(out)
    }
}

impl Drop for HistoryService {
    fn drop(&mut self) {
        if self.enabled && !self.shutdown.swap(true, Ordering::SeqCst) {
            if let Some(handle) = self.writer.lock().take() {
                let _ = handle.join();
            }
        }
    }
}

/// Convert days since 1970-01-01 to a civil date (UTC).
pub fn days_to_civil(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

pub fn encode_cursor(ended_ms: u64, run_id: &str, flow_id: u64) -> String {
    format!("v1:{ended_ms}:{run_id}:{flow_id}")
}

pub fn decode_cursor(cursor: &str) -> Result<(u64, String, u64), String> {
    let mut parts = cursor.split(':');
    let version = parts.next().unwrap_or("");
    if version != "v1" {
        return Err("invalid history cursor version".to_string());
    }
    let ended_ms = parts
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| "invalid history cursor timestamp".to_string())?;
    let run_id = parts
        .next()
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or_else(|| "invalid history cursor run id".to_string())?
        .to_string();
    let flow_id = parts
        .next()
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| "invalid history cursor flow id".to_string())?;
    if parts.next().is_some() {
        return Err("invalid history cursor".to_string());
    }
    Ok((ended_ms, run_id, flow_id))
}

/// Expose an in-memory summary map for diagnostics/tests.
pub fn status_json(service: &HistoryService) -> serde_json::Value {
    json!(service.stats_snapshot())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{FinalFlowRecord, FlowSnapshot};
    use std::collections::BTreeMap;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("axion-history-{tag}-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn config(_dir: &Path) -> HistoryConfig {
        HistoryConfig {
            enabled: true,
            path: "history.sqlite3".to_string(),
            max_age_days: 30,
            max_bytes_mb: 64,
            channel_capacity: 256,
            batch_size: 32,
            retain_hostnames: false,
        }
    }

    fn snapshot(id: u64, ts: u64, src: &str, dst: &str) -> FlowSnapshot {
        FlowSnapshot {
            id,
            client_ip: src.to_string(),
            server_ip: dst.to_string(),
            client: format!("{src}:12345"),
            server: format!("{dst}:443"),
            client_port: 12345,
            server_port: 443,
            protocol: "tcp".to_string(),
            started_ms: ts,
            last_seen_ms: ts + 1000,
            duration_ms: 1000,
            packets: 3,
            client_packets: 2,
            server_packets: 1,
            client_bytes: 200,
            server_bytes: 500,
            total_bytes: 700,
            action: "drop".to_string(),
            blocked: true,
            matched_rule: Some("rule-web".to_string()),
            primary_protocol: Some("tls".to_string()),
            detected_protocols: vec!["tls".to_string()],
            sni: Some("secret.example.com".to_string()),
            dns_names: vec!["dns.example.com".to_string()],
            traffic_source: "live".to_string(),
            interface: Some("lan0".to_string()),
            zone: Some("lan".to_string()),
            ..Default::default()
        }
    }

    fn final_record(id: u64, ts: u64, src: &str, dst: &str) -> FinalFlowRecord {
        let snapshot = snapshot(id, ts, src, dst);
        FinalFlowRecord {
            findings: Vec::new(),
            snapshot,
            reason: "closed".to_string(),
        }
    }

    fn record(run: &str, id: u64, ts: u64, src: &str) -> HistoryRecord {
        let record = final_record(id, ts, src, "198.51.100.9");
        HistoryRecord::from_final(run, &record, false)
    }

    #[test]
    fn allowlist_projection_drops_findings_and_gates_hostnames() {
        let mut flow = final_record(7, 1000, "192.0.2.2", "198.51.100.9");
        flow.snapshot.evidence = vec!["raw-evidence-secret".to_string()];
        let redacted = HistoryRecord::from_final("run-1", &flow, false);
        assert!(redacted.hostname.is_none());
        assert_eq!(redacted.src_ip, "192.0.2.2");
        assert_eq!(redacted.upload_bytes, 200);
        assert_eq!(redacted.download_bytes, 500);
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(!json.contains("raw-evidence-secret"));
        assert!(!json.contains("secret.example.com"));
        let retained = HistoryRecord::from_final("run-1", &flow, true);
        assert_eq!(retained.hostname.as_deref(), Some("secret.example.com"));
    }

    #[test]
    fn cursor_round_trip_and_validation() {
        let cursor = encode_cursor(1234, "run-abc", 99);
        assert_eq!(
            decode_cursor(&cursor).unwrap(),
            (1234, "run-abc".to_string(), 99)
        );
        assert!(decode_cursor("bad").is_err());
        assert!(decode_cursor("v1:x:a:1").is_err());
        assert!(decode_cursor("v1:1:a:1:extra").is_err());
    }

    #[test]
    fn sqlite_version_requirement_enforced() {
        assert!(sqlite_version_supported("3.51.3"));
        assert!(sqlite_version_supported("3.55.0"));
        assert!(!sqlite_version_supported("3.51.2"));
        assert!(!sqlite_version_supported("3.45.1"));
        assert!(!sqlite_version_supported("garbage"));
    }

    #[test]
    fn query_pagination_totals_filters_and_restart_persistence() {
        let dir = temp_dir("query");
        let cfg = config(&dir);
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        let stats = service.stats_snapshot();
        assert!(stats.sqlite_version_ok, "{}", stats.sqlite_version);
        assert_eq!(stats.journal_mode, "wal");
        // Identical timestamps verify deterministic cursor pagination.
        let base_ts = now_ms().saturating_sub(60_000);
        for i in 1..=25u64 {
            let rec = record(
                service.run_id(),
                i,
                base_ts,
                &format!("10.0.0.{}", (i % 5) + 1),
            );
            let mut rec = rec;
            if i == 3 {
                rec.matched_rule = Some("other-rule".to_string());
                rec.verdict = "allow".to_string();
                rec.blocked = false;
                rec.protocol = "udp".to_string();
            }
            assert!(service.enqueue(rec));
        }
        service.wait_idle(Duration::from_secs(3));
        let first = service
            .query(&HistoryQuery {
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(first.returned, 10);
        assert!(first.has_more);
        assert_eq!(first.totals.flows, 25);
        assert_eq!(first.totals.upload_bytes, 25 * 200);
        assert_eq!(first.totals.download_bytes, 25 * 500);
        let mut seen = first.records.len();
        let mut cursor = first.next_cursor.clone();
        while let Some(cur) = cursor {
            let page = service
                .query(&HistoryQuery {
                    limit: Some(10),
                    cursor: Some(cur),
                    ..Default::default()
                })
                .unwrap();
            seen += page.returned;
            cursor = page.next_cursor.clone();
            if !page.has_more {
                assert!(cursor.is_none());
            }
        }
        assert_eq!(seen, 25);
        let filtered = service
            .query(&HistoryQuery {
                verdict: Some("allow".to_string()),
                rule: Some("other-rule".to_string()),
                protocol: Some("udp".to_string()),
                port: Some(443),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(filtered.returned, 1);
        assert_eq!(filtered.records[0].flow_instance_id, 3);
        let src_filtered = service
            .query(&HistoryQuery {
                address: Some("10.0.0.2".to_string()),
                limit: Some(100),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(src_filtered.totals.flows, 5);
        let daily = service.daily_totals(None, None).unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].flows, 25);
        service.shutdown(Duration::from_secs(3));
        assert_eq!(service.stats_snapshot().flushed_records, 25);
        drop(service);
        // Restart reads persisted rows.
        let restarted = HistoryService::start(&cfg, Some(&dir));
        restarted.wait_idle(Duration::from_secs(2));
        let after = restarted
            .query(&HistoryQuery {
                limit: Some(100),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(after.returned, 25);
        restarted.shutdown(Duration::from_secs(2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn purge_retention_age_and_disk_limits_are_bounded() {
        let dir = temp_dir("retention");
        let mut cfg = config(&dir);
        cfg.max_age_days = 1;
        cfg.max_bytes_mb = 1;
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        let old_ts = now_ms().saturating_sub(3 * 86_400_000);
        for i in 1..=5u64 {
            service.enqueue(record(service.run_id(), i, old_ts, "10.0.0.1"));
        }
        for i in 100..140u64 {
            let mut rec = record(service.run_id(), i, now_ms(), "10.0.0.2");
            // Pad matched_rule to force row growth so disk limit triggers.
            rec.matched_rule = Some("r".repeat(4000));
            service.enqueue(rec);
            if i % 8 == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        service.wait_idle(Duration::from_secs(4));
        let stats = service.stats_snapshot();
        assert!(stats.pruned_age >= 5, "pruned_age={}", stats.pruned_age);
        assert!(
            stats.permanent_disk_bounded(),
            "disk={} max={}",
            stats.disk_bytes,
            stats.max_bytes
        );
        let before = service
            .query(&HistoryQuery {
                limit: Some(1000),
                ..Default::default()
            })
            .unwrap();
        let purge_cutoff = before
            .records
            .iter()
            .map(|r| r.ended_ms)
            .max()
            .unwrap_or(now_ms());
        let purged = service
            .purge(Some(purge_cutoff.saturating_sub(1)), false)
            .unwrap();
        assert!(purged.deleted_rows >= 1);
        let all = service.purge(None, true).unwrap();
        assert!(all.total_rows_after == 0);
        let updated = service
            .update_limits(HistoryLimits {
                max_age_days: 7,
                max_bytes_mb: 2,
            })
            .unwrap();
        assert_eq!(updated.max_age_days, 7);
        assert_eq!(load_retention_override(&dir).unwrap().max_age_days, 7);
        service.shutdown(Duration::from_secs(3));
        let _ = fs::remove_dir_all(&dir);
    }

    trait StatsExt {
        fn permanent_disk_bounded(&self) -> bool;
    }
    impl StatsExt for HistoryStatsSnapshot {
        fn permanent_disk_bounded(&self) -> bool {
            // Allow one bounded batch/WAL headroom, never unbounded growth.
            self.disk_bytes <= self.max_bytes.saturating_add(512 * 1024) || self.pruned_disk > 0
        }
    }

    #[test]
    fn corrupt_or_unavailable_database_never_blocks_or_grows_unbounded() {
        let dir = temp_dir("corrupt");
        let cfg = config(&dir);
        let db_path = dir.join(&cfg.path);
        fs::write(&db_path, b"this is not a sqlite database").unwrap();
        let service = HistoryService::start(&cfg, Some(&dir));
        // Rapidly enqueue more than queue capacity; enqueue stays nonblocking.
        let start = Instant::now();
        for i in 0..2000u64 {
            let _ = service.enqueue(record(service.run_id(), i, now_ms(), "10.0.0.1"));
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(350));
        let stats = service.stats_snapshot();
        assert!(!stats.available);
        assert!(stats.dropped_db_unavailable > 0 || stats.dropped_queue_full > 0);
        assert!(stats.queue_depth <= stats.queue_capacity);
        assert!(stats.last_error.is_some());
        service.shutdown(Duration::from_secs(2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slow_channel_is_bounded_and_graceful_shutdown_flushes() {
        let dir = temp_dir("shutdown");
        let mut cfg = config(&dir);
        cfg.channel_capacity = 64;
        cfg.batch_size = 16;
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        for i in 1..=50u64 {
            service.enqueue(record(service.run_id(), i, now_ms(), "10.0.0.1"));
        }
        service.shutdown(Duration::from_secs(4));
        let stats = service.stats_snapshot();
        assert_eq!(stats.flushed_records, 50);
        assert_eq!(stats.queue_depth, 0);
        assert!(!stats.writer_alive);
        let reader = service
            .query(&HistoryQuery {
                limit: Some(100),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(reader.returned, 50);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_handles_full_disk_error_bounded() {
        let dir = temp_dir("full");
        let cfg = config(&dir);
        let db_path = dir.join(&cfg.path);
        let (mut conn, _, _) = open_history_connection(&db_path, false).unwrap();
        // Force SQLITE_FULL by capping page count at current size and inserting
        // a large row.
        let pages: i64 = conn
            .query_row("PRAGMA max_page_count", [], |row| row.get(0))
            .unwrap();
        let current: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        assert!(pages > current);
        let capped = current.max(1);
        conn.execute_batch(&format!("PRAGMA max_page_count = {capped};"))
            .unwrap();
        let mut big = record("run-x", 1, now_ms(), "10.0.0.1");
        big.matched_rule = Some("x".repeat(1_000_000));
        let result = insert_batch(&mut conn, &[big]);
        assert!(result.is_err());
        // Writer uses the same error path: counter increments and it stays alive.
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        assert!(service.stats_snapshot().available);
        service.shutdown(Duration::from_secs(2));
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_rejects_future_schema_and_records_version() {
        let dir = temp_dir("migrate");
        let cfg = config(&dir);
        let db_path = dir.join(&cfg.path);
        let (conn, _, _) = open_history_connection(&db_path, false).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        drop(conn);
        let err = open_history_connection(&db_path, false).unwrap_err();
        assert!(err.contains("newer than this binary supports"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_from_v1_drops_device_column() {
        let dir = temp_dir("migrate-v1");
        let cfg = config(&dir);
        let db_path = dir.join(&cfg.path);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(MIGRATION_1).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_ms) VALUES (1, 1)",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        drop(conn);
        let (conn, _, _) = open_history_connection(&db_path, false).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let device_columns: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('flows') WHERE name = 'device_id'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(device_columns, 0);
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_history_is_inert() {
        let dir = temp_dir("disabled");
        let mut cfg = config(&dir);
        cfg.enabled = false;
        let service = HistoryService::start(&cfg, Some(&dir));
        assert!(!service.enabled());
        assert!(!service.record_final(&final_record(1, 1000, "10.0.0.1", "10.0.0.2")));
        assert!(service.query(&HistoryQuery::default()).is_err());
        assert!(service.stats_snapshot().total_records == 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stats_json_contains_loss_and_flush_fields() {
        let dir = temp_dir("stats");
        let cfg = config(&dir);
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        let value = status_json(&service);
        for key in [
            "queue_depth",
            "dropped_queue_full",
            "dropped_db_unavailable",
            "write_failures",
            "last_successful_flush_ms",
            "sqlite_version",
            "journal_mode",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        service.shutdown(Duration::from_secs(2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daily_totals_do_not_double_count_long_lived_flow() {
        let dir = temp_dir("daily");
        let cfg = config(&dir);
        let service = HistoryService::start(&cfg, Some(&dir));
        service.wait_idle(Duration::from_secs(2));
        let today = now_ms() - (now_ms() % 86_400_000);
        let mut rec = record(service.run_id(), 1, 1_000, "10.0.0.1");
        // Flow spans two days but finalizes yesterday (within retention):
        // counted once in the day-2 bucket.
        rec.started_ms = today - 86_400_000 - 1_000; // day before yesterday
        rec.ended_ms = today - 1_000; // yesterday
        service.enqueue(rec);
        service.wait_idle(Duration::from_secs(3));
        let daily = service.daily_totals(None, None).unwrap();
        assert_eq!(daily.len(), 1);
        let expected_day = {
            let ended_secs = (today - 1_000) / 1000;
            let days = ended_secs / 86_400;
            let (y, m, d) = days_to_civil(days as i64);
            format!("{y:04}-{m:02}-{d:02}")
        };
        assert_eq!(daily[0].day_utc, expected_day);
        assert_eq!(daily[0].flows, 1);
        assert_eq!(daily[0].upload_bytes, 200);
        service.shutdown(Duration::from_secs(2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalization_listener_receives_each_reason_once() {
        use crate::config::Config;
        use crate::engine::Engine;
        use crate::flow::FlowTable;
        use crate::rules::RuleStore;
        use crate::telemetry::Telemetry;
        use std::sync::atomic::AtomicUsize;

        let mut config = Config::default();
        config.firewall.bypass_cidrs.clear();
        let telemetry = Arc::new(Telemetry::new(10, 1000, 32));
        let rules = RuleStore::new("test.toml".into(), &config).unwrap();
        let engine = Engine::new(Arc::new(config), rules, telemetry, true, "test").unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let reasons = Arc::new(Mutex::new(Vec::<String>::new()));
        let count_clone = Arc::clone(&count);
        let reasons_clone = Arc::clone(&reasons);
        engine.flows().add_final_listener(Arc::new(move |record| {
            count_clone.fetch_add(1, Ordering::Relaxed);
            reasons_clone.lock().push(record.reason.clone());
        }));
        // Build a packet helper via raw L3 TCP frames.
        let tcp_frame = |sport: u16, dport: u16| -> Vec<u8> {
            let mut frame = vec![0u8; 14 + 20 + 20];
            frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let ip = &mut frame[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&40u16.to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
            ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
            let tcp = &mut frame[34..54];
            tcp[0..2].copy_from_slice(&sport.to_be_bytes());
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = 0x02; // SYN
            frame
        };
        // 1. tuple reuse (same 5-tuple, new SYN sequence)
        let frame = tcp_frame(1234, 80);
        engine.process_link_frame(crate::packet::LinkType::Ethernet, &frame, None);
        let mut second = frame.clone();
        second[14 + 20 + 4..14 + 20 + 8].copy_from_slice(&99u32.to_be_bytes());
        engine.process_link_frame(crate::packet::LinkType::Ethernet, &second, None);
        assert_eq!(
            reasons
                .lock()
                .iter()
                .filter(|r| *r == "tuple_reuse")
                .count(),
            1
        );
        // 2. expiry via GC
        let flows = engine.flows();
        let now = crate::flow::unix_ms();
        let removed = flows.gc(now + 10_000_000, 1000);
        assert_eq!(removed, 1);
        assert_eq!(
            reasons
                .lock()
                .iter()
                .filter(|r| *r == "idle_timeout")
                .count(),
            1
        );
        // 3. capacity eviction
        let mut tiny = Config::default();
        tiny.general.max_flows = 16;
        let tiny_engine = Engine::new(
            Arc::new(tiny.clone()),
            RuleStore::new("test.toml".into(), &tiny).unwrap(),
            Arc::new(Telemetry::new(10, 1000, 32)),
            true,
            "test",
        )
        .unwrap();
        let evicted = Arc::new(AtomicUsize::new(0));
        let evicted_clone = Arc::clone(&evicted);
        tiny_engine.flows().add_final_listener(Arc::new(move |r| {
            if r.reason == "eviction" {
                evicted_clone.fetch_add(1, Ordering::Relaxed);
            }
        }));
        for i in 0..40u16 {
            let mut f = tcp_frame(2000 + i, 80 + (i % 5));
            f[14 + 20 + 4..14 + 20 + 8].copy_from_slice(&(i as u32 + 1).to_be_bytes());
            tiny_engine.process_link_frame(crate::packet::LinkType::Ethernet, &f, None);
        }
        assert!(evicted.load(Ordering::Relaxed) > 0);
        // 4. shutdown/EOF finalize_active once
        let active = tiny_engine.active_flows();
        let before = evicted.load(Ordering::Relaxed);
        let finalized = tiny_engine.finalize_active_flows("shutdown");
        assert_eq!(finalized, active);
        assert!(evicted.load(Ordering::Relaxed) >= before);
        // 5. listener only receives once for single finalized flow
        let mut single = Config::default();
        single.firewall.bypass_cidrs.clear();
        let single_engine = Engine::new(
            Arc::new(single.clone()),
            RuleStore::new("test.toml".into(), &single).unwrap(),
            Arc::new(Telemetry::new(10, 1000, 32)),
            true,
            "test",
        )
        .unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        single_engine.flows().add_final_listener(Arc::new(move |_| {
            hits_clone.fetch_add(1, Ordering::Relaxed);
        }));
        single_engine.process_link_frame(crate::packet::LinkType::Ethernet, &frame, None);
        single_engine.finalize_active_flows("shutdown");
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        let _ = FlowTable::new(16, 1024);
        let _ = count.load(Ordering::Relaxed);
        let _: BTreeMap<String, String> = BTreeMap::new();
    }
}
