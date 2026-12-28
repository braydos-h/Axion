//! Bounded offline capture analysis jobs for the console's PCAP Lab.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::Serialize;

use crate::config::Config;
use crate::inspect::{inspect_with, InspectReport};
use crate::util::{atomic_write_private, now_ms, random_hex};

const MAX_JOBS: usize = 20;
const MAX_RUNNING: usize = 2;
const JOB_TTL_MS: u64 = 60 * 60 * 1000;
const MAX_FLOWS: usize = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapJobSummary {
    pub id: String,
    pub name: String,
    pub status: JobStatus,
    pub progress_records: u64,
    pub created_ms: u64,
    pub started_ms: Option<u64>,
    pub finished_ms: Option<u64>,
    pub error: Option<String>,
    pub records: Option<u64>,
    pub flows: Option<usize>,
    pub detections: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PcapJobDetail {
    #[serde(flatten)]
    pub summary: PcapJobSummary,
    pub report: Option<Arc<InspectReport>>,
}

struct JobInfo {
    id: String,
    name: String,
    status: JobStatus,
    created_ms: u64,
    started_ms: Option<u64>,
    finished_ms: Option<u64>,
    error: Option<String>,
    report: Option<Arc<InspectReport>>,
}

struct JobHandle {
    info: Mutex<JobInfo>,
    cancel: Arc<AtomicBool>,
    progress: Arc<AtomicU64>,
    path: PathBuf,
}

pub struct PcapManager {
    jobs: Mutex<HashMap<String, Arc<JobHandle>>>,
    dir: PathBuf,
}

impl PcapManager {
    pub fn new(state_dir: Option<&Path>) -> Result<Arc<Self>> {
        let dir = state_dir
            .map(|dir| dir.join("pcap-jobs"))
            .unwrap_or_else(|| {
                // No persistent state directory: use an unpredictable,
                // owner-only per-process directory rather than a shared
                // predictable path.
                std::env::temp_dir().join(format!(
                    "axion-pcap-{}-{}",
                    std::process::id(),
                    random_hex(6)
                ))
            });
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        // Old process jobs cannot be addressed after restart; clear leftovers.
        cleanup_dir(&dir);
        Ok(Arc::new(Self {
            jobs: Mutex::new(HashMap::new()),
            dir,
        }))
    }

    /// Create an owner-only destination for a streamed upload. The caller
    /// must remove it if it decides not to submit the job.
    pub fn new_upload_path(&self) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)?;
        Ok(self.dir.join(format!("upload-{}.pcap", random_hex(12))))
    }

    pub fn submit(&self, path: PathBuf, name: String, config: Config) -> Result<PcapJobSummary> {
        let mut jobs = self.jobs.lock();
        purge_expired(&mut jobs);
        let running = jobs
            .values()
            .filter(|job| {
                matches!(
                    job.info.lock().status,
                    JobStatus::Queued | JobStatus::Running
                )
            })
            .count();
        if running >= MAX_RUNNING {
            bail!(
                "PCAP analysis queue is busy ({MAX_RUNNING} jobs running); wait for one to finish"
            );
        }
        if jobs.len() >= MAX_JOBS {
            bail!("PCAP job limit reached; delete an old analysis first");
        }
        let id = random_hex(8);
        let created_ms = now_ms();
        let display_name = sanitize_name(&name);
        let handle = Arc::new(JobHandle {
            info: Mutex::new(JobInfo {
                id: id.clone(),
                name: display_name,
                status: JobStatus::Queued,
                created_ms,
                started_ms: None,
                finished_ms: None,
                error: None,
                report: None,
            }),
            cancel: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(AtomicU64::new(0)),
            path,
        });
        let summary = summary_of(&handle);
        let worker_handle = Arc::clone(&handle);
        if let Err(err) = std::thread::Builder::new()
            .name(format!("axion-pcap-{id}"))
            .spawn(move || run_job(worker_handle, config, MAX_FLOWS))
        {
            let _ = std::fs::remove_file(&handle.path);
            return Err(err).context("spawn pcap worker");
        }
        jobs.insert(id, Arc::clone(&handle));
        drop(jobs);
        Ok(summary)
    }

    pub fn submit_bytes(&self, bytes: &[u8], name: &str, config: Config) -> Result<PcapJobSummary> {
        let path = self.new_upload_path()?;
        if let Err(err) = atomic_write_private(&path, bytes) {
            let _ = std::fs::remove_file(&path);
            return Err(err).context("store temporary capture");
        }
        match self.submit(path.clone(), name.to_string(), config) {
            Ok(job) => Ok(job),
            Err(err) => {
                let _ = std::fs::remove_file(&path);
                Err(err)
            }
        }
    }

    pub fn list(&self) -> Vec<PcapJobSummary> {
        let mut jobs = self.jobs.lock();
        purge_expired(&mut jobs);
        let mut out: Vec<_> = jobs.values().map(|job| summary_of(job)).collect();
        out.sort_by_key(|job| std::cmp::Reverse(job.created_ms));
        out
    }

    pub fn get(&self, id: &str) -> Option<PcapJobDetail> {
        let mut jobs = self.jobs.lock();
        purge_expired(&mut jobs);
        let job = jobs.get(id)?;
        let info = job.info.lock();
        Some(PcapJobDetail {
            summary: summary_from_info(job, &info),
            report: info.report.clone(),
        })
    }

    pub fn cancel(&self, id: &str) -> bool {
        let jobs = self.jobs.lock();
        if let Some(job) = jobs.get(id) {
            job.cancel.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    pub fn delete(&self, id: &str) -> bool {
        let mut jobs = self.jobs.lock();
        if let Some(job) = jobs.remove(id) {
            job.cancel.store(true, Ordering::Relaxed);
            let _ = std::fs::remove_file(&job.path);
            return true;
        }
        false
    }
}

fn run_job(handle: Arc<JobHandle>, config: Config, limit: usize) {
    {
        let mut info = handle.info.lock();
        info.status = JobStatus::Running;
        info.started_ms = Some(now_ms());
    }
    let path = handle.path.clone();
    let job_path = path.clone();
    let cancel = Arc::clone(&handle.cancel);
    let progress = Arc::clone(&handle.progress);
    let result = std::panic::catch_unwind(move || {
        inspect_with(&job_path, config, limit, |records| {
            progress.store(records, Ordering::Relaxed);
            !cancel.load(Ordering::Relaxed)
        })
    });
    // The report is kept in memory; the uploaded capture is no longer needed.
    let _ = std::fs::remove_file(&path);
    let mut info = handle.info.lock();
    info.finished_ms = Some(now_ms());
    match result {
        Ok(Ok(Some(mut report))) => {
            report.pcap = info.name.clone();
            handle.progress.store(report.records, Ordering::Relaxed);
            info.report = Some(Arc::new(report));
            info.status = JobStatus::Completed;
        }
        Ok(Ok(None)) => {
            info.status = JobStatus::Cancelled;
        }
        Ok(Err(err)) => {
            info.error = Some(format!("{err:#}"));
            info.status = JobStatus::Failed;
        }
        Err(_) => {
            info.error = Some("analysis worker panicked".to_string());
            info.status = JobStatus::Failed;
        }
    }
}

fn summary_of(handle: &JobHandle) -> PcapJobSummary {
    let info = handle.info.lock();
    summary_from_info(handle, &info)
}

fn summary_from_info(handle: &JobHandle, info: &JobInfo) -> PcapJobSummary {
    let (records, flows, detections) = match &info.report {
        Some(report) => (
            Some(report.records),
            Some(report.flows.len()),
            Some(report.events.len()),
        ),
        None => (None, None, None),
    };
    let progress = handle.progress.load(Ordering::Relaxed);
    PcapJobSummary {
        id: info.id.clone(),
        name: info.name.clone(),
        status: info.status,
        progress_records: if info.status == JobStatus::Completed {
            records.unwrap_or(progress)
        } else {
            progress
        },
        created_ms: info.created_ms,
        started_ms: info.started_ms,
        finished_ms: info.finished_ms,
        error: info.error.clone(),
        records,
        flows,
        detections,
    }
}

fn purge_expired(jobs: &mut HashMap<String, Arc<JobHandle>>) {
    let now = now_ms();
    let expired: Vec<String> = jobs
        .iter()
        .filter_map(|(id, job)| {
            let info = job.info.lock();
            let done = !matches!(info.status, JobStatus::Queued | JobStatus::Running);
            (done && now.saturating_sub(info.created_ms) > JOB_TTL_MS).then(|| id.clone())
        })
        .collect();
    for id in expired {
        if let Some(job) = jobs.remove(&id) {
            let _ = std::fs::remove_file(&job.path);
        }
    }
}

fn cleanup_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn sanitize_name(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("capture.pcap");
    let clean: String = base
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' '))
        .take(96)
        .collect();
    if clean.is_empty() {
        "capture.pcap".to_string()
    } else {
        clean
    }
}
