//! Bounded offline capture analysis jobs for the console's PCAP Lab.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::Config;
use crate::inspect::{inspect_with, InspectReport};
use crate::util::{now_ms, random_hex};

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
}

pub(crate) struct PcapUpload {
    path: PathBuf,
    _slot: OwnedSemaphorePermit,
}

impl Drop for PcapUpload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub struct PcapManager {
    jobs: Mutex<HashMap<String, Arc<JobHandle>>>,
    active: Arc<Semaphore>,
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
            active: Arc::new(Semaphore::new(MAX_RUNNING)),
            dir,
        }))
    }

    /// Generate a temporary destination path without opening the file.
    pub fn new_upload_path(&self) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)?;
        Ok(self.dir.join(format!("upload-{}.pcap", random_hex(12))))
    }

    fn reserve_slot(&self) -> Result<OwnedSemaphorePermit> {
        Arc::clone(&self.active)
            .try_acquire_owned()
            .with_context(|| {
                format!("PCAP analysis is busy ({MAX_RUNNING} uploads or jobs active)")
            })
    }

    pub(crate) fn begin_upload(&self) -> Result<(PcapUpload, File)> {
        let slot = self.reserve_slot()?;
        let path = self.new_upload_path()?;
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).context("create temporary capture")?;
        Ok((PcapUpload { path, _slot: slot }, file))
    }

    pub fn submit(&self, path: PathBuf, name: String, config: Config) -> Result<PcapJobSummary> {
        let slot = self.reserve_slot()?;
        self.submit_reserved(name, config, || PcapUpload { path, _slot: slot })
    }

    pub(crate) fn submit_upload(
        &self,
        upload: PcapUpload,
        name: String,
        config: Config,
    ) -> Result<PcapJobSummary> {
        self.submit_reserved(name, config, || upload)
    }

    fn submit_reserved(
        &self,
        name: String,
        config: Config,
        take_upload: impl FnOnce() -> PcapUpload,
    ) -> Result<PcapJobSummary> {
        let mut jobs = self.jobs.lock();
        purge_expired(&mut jobs);
        if jobs.len() >= MAX_JOBS {
            bail!("PCAP job limit reached; delete an old analysis first");
        }
        let upload = take_upload();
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
        });
        let summary = summary_of(&handle);
        let worker_handle = Arc::clone(&handle);
        std::thread::Builder::new()
            .name(format!("axion-pcap-{id}"))
            .spawn(move || run_job(worker_handle, upload, config, MAX_FLOWS))
            .context("spawn pcap worker")?;
        jobs.insert(id, handle);
        Ok(summary)
    }

    pub fn submit_bytes(&self, bytes: &[u8], name: &str, config: Config) -> Result<PcapJobSummary> {
        let (upload, mut file) = self.begin_upload()?;
        file.write_all(bytes).context("store temporary capture")?;
        drop(file);
        self.submit_upload(upload, name.to_string(), config)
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
            return true;
        }
        false
    }
}

fn run_job(handle: Arc<JobHandle>, upload: PcapUpload, config: Config, limit: usize) {
    {
        let mut info = handle.info.lock();
        info.status = JobStatus::Running;
        info.started_ms = Some(now_ms());
    }
    let cancel = Arc::clone(&handle.cancel);
    let progress = Arc::clone(&handle.progress);
    let path = &upload.path;
    let result = std::panic::catch_unwind(|| {
        inspect_with(path, config, limit, |records| {
            progress.store(records, Ordering::Relaxed);
            !cancel.load(Ordering::Relaxed)
        })
    });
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
    // Release the file and slot before the terminal status becomes observable.
    drop(upload);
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
        jobs.remove(&id);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn unfinished_uploads_share_worker_slots_and_drop_their_files() {
        let manager = PcapManager::new(None).unwrap();
        let (first, first_file) = manager.begin_upload().unwrap();
        let (second, second_file) = manager.begin_upload().unwrap();
        assert!(manager.begin_upload().is_err());
        let sample = crate::samples::find("benign-dns").unwrap();
        assert!(manager
            .submit_bytes(sample.bytes, sample.name, Config::default())
            .is_err());

        drop(first_file);
        let path = first.path.clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = path.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        drop(first);
        assert!(!path.exists());

        let job = manager
            .submit_bytes(sample.bytes, sample.name, Config::default())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let detail = manager.get(&job.id).unwrap();
            if detail.summary.status == JobStatus::Completed {
                assert!(detail.summary.records.unwrap() > 0);
                break;
            }
            assert!(matches!(
                detail.summary.status,
                JobStatus::Queued | JobStatus::Running
            ));
            assert!(Instant::now() < deadline, "PCAP analysis did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(manager.active.available_permits(), 1);
        assert_eq!(std::fs::read_dir(&manager.dir).unwrap().count(), 1);
        drop(second_file);
        drop(second);

        // A full job table must not consume a path supplied by a direct caller.
        {
            let mut jobs = manager.jobs.lock();
            let completed = Arc::clone(jobs.get(&job.id).unwrap());
            for i in 1..MAX_JOBS {
                jobs.insert(format!("retained-{i}"), Arc::clone(&completed));
            }
        }
        let path = manager.new_upload_path().unwrap();
        std::fs::write(&path, sample.bytes).unwrap();
        assert!(manager
            .submit(path.clone(), sample.name.to_string(), Config::default())
            .is_err());
        assert!(path.exists());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(&manager.dir).unwrap();
    }
}
