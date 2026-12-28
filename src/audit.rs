//! Bounded, best-effort append-only audit trail for management mutations.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub result: String,
    pub remote: Option<String>,
}

pub struct AuditLog {
    entries: Mutex<VecDeque<AuditEntry>>,
    file: Option<Mutex<File>>,
    path: Option<PathBuf>,
    next_id: AtomicU64,
    dropped_writes: AtomicU64,
}

impl AuditLog {
    pub fn new(state_dir: Option<&Path>, capacity: usize) -> Arc<Self> {
        let path = state_dir.map(|dir| dir.join("audit.jsonl"));
        let file = path.as_ref().and_then(|path| {
            rotate_if_large(path);
            match open_private_append(path) {
                Ok(file) => Some(Mutex::new(file)),
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "audit file unavailable");
                    None
                }
            }
        });
        Arc::new(Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity.clamp(32, 16_384))),
            file,
            path,
            next_id: AtomicU64::new(1),
            dropped_writes: AtomicU64::new(0),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        actor: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        summary: impl Into<String>,
        result: impl Into<String>,
        remote: Option<String>,
    ) {
        let entry = AuditEntry {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            ts_ms: now_ms(),
            actor: actor.into(),
            action: action.into(),
            target: target.into(),
            summary: summary.into(),
            result: result.into(),
            remote,
        };
        if let Some(file) = &self.file {
            if let Ok(line) = serde_json::to_string(&entry) {
                let mut file = file.lock();
                let wrote = writeln!(file, "{line}").and_then(|_| file.flush()).is_ok();
                if !wrote {
                    self.dropped_writes.fetch_add(1, Ordering::Relaxed);
                }
                // Rotate in-process once the active file grows past the bound;
                // startup rotation alone lets a long-running daemon grow it
                // without limit.
                let oversized = file
                    .metadata()
                    .map(|meta| meta.len() > MAX_AUDIT_FILE_BYTES)
                    .unwrap_or(false);
                if oversized {
                    if let Some(path) = &self.path {
                        drop(file);
                        rotate_if_large(path);
                        if let Ok(reopened) = open_private_append(path) {
                            *self.file.as_ref().expect("file present").lock() = reopened;
                        } else {
                            tracing::warn!(path = %path.display(), "could not reopen audit log after rotation");
                        }
                    }
                }
            }
        }
        let mut entries = self.entries.lock();
        while entries.len() >= 4_096 {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    pub fn recent(&self, limit: usize, action: Option<&str>) -> Vec<AuditEntry> {
        let entries = self.entries.lock();
        entries
            .iter()
            .rev()
            .filter(|entry| action.is_none_or(|wanted| entry.action == wanted))
            .take(limit.clamp(1, 2_000))
            .cloned()
            .collect()
    }

    pub fn dropped_writes(&self) -> u64 {
        self.dropped_writes.load(Ordering::Relaxed)
    }
}

const MAX_AUDIT_FILE_BYTES: u64 = 10 * 1024 * 1024;

fn rotate_if_large(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_file() || meta.len() <= MAX_AUDIT_FILE_BYTES {
        return;
    }
    let rotated = path.with_extension("jsonl.1");
    let _ = std::fs::remove_file(&rotated);
    if std::fs::rename(path, rotated).is_err() {
        tracing::warn!(path = %path.display(), "could not rotate audit log");
    }
}

fn open_private_append(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        // Refuse to follow a symlink placed at the audit log path.
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit log path is not a regular file",
        ));
    }
    Ok(file)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
