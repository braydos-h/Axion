//! Inline enforcement backend. NFQUEUE supports ACCEPT and DROP directly;
//! REJECT is deliberately enforced as DROP (kernel-side gateway rules provide
//! ICMP/TCP-reset reject semantics). Supports one or more contiguous queues,
//! each with its own socket and ordered verdict worker sharing the engine's
//! flow table.

pub mod nfqueue;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::engine::Engine;
use nfqueue::{NfQueue, Verdict};

/// Fixed-bucket user-space latency histogram (microseconds). Latency is
/// measured around engine processing of one packet inside its originating
/// queue worker: from immediately before `process_l3_frame` until the verdict
/// for that packet is decided. Queue wait time and kernel delivery are not
/// included; benchmark harnesses measure end-to-end latency separately.
pub const LATENCY_BUCKETS_US: [u64; 16] = [
    10,
    25,
    50,
    100,
    250,
    500,
    1_000,
    2_500,
    5_000,
    10_000,
    25_000,
    50_000,
    100_000,
    250_000,
    500_000,
    u64::MAX,
];

pub struct LatencyHistogram {
    buckets: [AtomicU64; 16],
    samples: AtomicU64,
    total_us: AtomicU64,
    max_us: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            samples: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    pub fn record(&self, micros: u64) {
        let index = LATENCY_BUCKETS_US
            .iter()
            .position(|bound| micros <= *bound)
            .unwrap_or(LATENCY_BUCKETS_US.len() - 1);
        self.buckets[index].fetch_add(1, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(micros, Ordering::Relaxed);
        self.max_us.fetch_max(micros, Ordering::Relaxed);
    }

    fn percentile(&self, p: f64) -> Option<u64> {
        let samples = self.samples.load(Ordering::Relaxed);
        if samples == 0 {
            return None;
        }
        let target = ((samples as f64) * p).ceil().max(1.0) as u64;
        let mut seen = 0u64;
        for (index, bucket) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(bucket.load(Ordering::Relaxed));
            if seen >= target {
                return Some(LATENCY_BUCKETS_US[index]);
            }
        }
        Some(self.max_us.load(Ordering::Relaxed))
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        let samples = self.samples.load(Ordering::Relaxed);
        let total = self.total_us.load(Ordering::Relaxed);
        LatencySnapshot {
            samples,
            average_us: total.checked_div(samples).unwrap_or(0),
            max_us: self.max_us.load(Ordering::Relaxed),
            p50_us: self.percentile(0.50),
            p95_us: self.percentile(0.95),
            p99_us: self.percentile(0.99),
            buckets_us: LATENCY_BUCKETS_US.to_vec(),
            bucket_counts: self
                .buckets
                .iter()
                .map(|bucket| bucket.load(Ordering::Relaxed))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LatencySnapshot {
    pub samples: u64,
    pub average_us: u64,
    pub max_us: u64,
    pub p50_us: Option<u64>,
    pub p95_us: Option<u64>,
    pub p99_us: Option<u64>,
    pub buckets_us: Vec<u64>,
    pub bucket_counts: Vec<u64>,
}

pub struct QueueWorkerStats {
    pub queue_num: u16,
    pub received: AtomicU64,
    pub verdicts: AtomicU64,
    pub dropped: AtomicU64,
    pub accepted: AtomicU64,
    pub malformed: AtomicU64,
    pub recv_errors: AtomicU64,
    pub send_errors: AtomicU64,
    pub verdict_failures: AtomicU64,
    pub kernel_queue_drops: AtomicU64,
    pub worker_running: AtomicBool,
    pub latency: LatencyHistogram,
    pub last_error: parking_lot::Mutex<Option<String>>,
}

impl QueueWorkerStats {
    fn new(queue_num: u16) -> Self {
        Self {
            queue_num,
            received: AtomicU64::new(0),
            verdicts: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            malformed: AtomicU64::new(0),
            recv_errors: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            verdict_failures: AtomicU64::new(0),
            kernel_queue_drops: AtomicU64::new(0),
            worker_running: AtomicBool::new(false),
            latency: LatencyHistogram::new(),
            last_error: parking_lot::Mutex::new(None),
        }
    }

    pub fn snapshot(&self, queue_max_len: u32) -> QueueStatsSnapshot {
        let received = self.received.load(Ordering::Relaxed);
        let capacity = queue_max_len as u64;
        let utilization_pct = if capacity == 0 {
            0.0
        } else {
            ((received as f64) / (capacity as f64)) * 100.0
        };
        QueueStatsSnapshot {
            queue_num: self.queue_num,
            healthy: self.worker_running.load(Ordering::Relaxed),
            received,
            verdicts: self.verdicts.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
            verdict_failures: self.verdict_failures.load(Ordering::Relaxed),
            kernel_queue_drops: self.kernel_queue_drops.load(Ordering::Relaxed),
            queue_max_len,
            // Utilization is instantaneous occupancy divided by bounded queue
            // capacity sampled at snapshot time; this field reports the
            // cumulative processed-per-capacity ratio as a bounded-secondary
            // indicator and the kernel occupancy is also available in
            // /proc/net/netfilter/nfnetlink_queue.
            utilization_ratio: utilization_pct.min(100.0),
            latency: self.latency.snapshot(),
            last_error: self.last_error.lock().clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct QueueStatsSnapshot {
    pub queue_num: u16,
    pub healthy: bool,
    pub received: u64,
    pub verdicts: u64,
    pub dropped: u64,
    pub accepted: u64,
    pub malformed: u64,
    pub recv_errors: u64,
    pub send_errors: u64,
    pub verdict_failures: u64,
    pub kernel_queue_drops: u64,
    pub queue_max_len: u32,
    pub utilization_ratio: f64,
    pub latency: LatencySnapshot,
    pub last_error: Option<String>,
}

struct QueueWorker {
    stats: Arc<QueueWorkerStats>,
    thread: Option<JoinHandle<()>>,
}

pub struct EnforcementHandle {
    shutdown: Arc<AtomicBool>,
    workers: Vec<QueueWorker>,
    queue_num: u16,
    queue_count: u16,
    parser_fail_open: bool,
    queue_max_len: u32,
}

/// Legacy-compatible entry point: one queue, parser policy equals the queue's
/// kernel fail-open flag (matching the pre-split configuration semantics).
pub fn spawn(
    engine: Arc<Engine>,
    queue: NfQueue,
    shutdown: Arc<AtomicBool>,
    batch_size: usize,
) -> std::io::Result<EnforcementHandle> {
    let parser_fail_open = queue.fail_open();
    spawn_multi(
        engine,
        vec![queue],
        shutdown,
        batch_size,
        parser_fail_open,
        1024,
    )
}

/// Spawn one ordered verdict worker per supplied queue. All queues are
/// already bound by the caller; any spawn failure stops workers already
/// started and unbinds remaining queues so partial resources are unwound.
pub fn spawn_multi(
    engine: Arc<Engine>,
    queues: Vec<NfQueue>,
    shutdown: Arc<AtomicBool>,
    batch_size: usize,
    parser_fail_open: bool,
    queue_max_len: u32,
) -> std::io::Result<EnforcementHandle> {
    if queues.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one NFQUEUE must be bound",
        ));
    }
    let queue_num = queues.iter().map(NfQueue::queue_num).min().unwrap_or(0);
    let queue_count = queues.len() as u16;
    let mut workers: Vec<QueueWorker> = Vec::with_capacity(queues.len());
    let mut pending_queues: Vec<NfQueue> = queues;
    while !pending_queues.is_empty() {
        let mut queue = pending_queues.remove(0);
        let queue_number = queue.queue_num();
        let kernel_fail_open = queue.fail_open();
        let worker_shutdown = Arc::clone(&shutdown);
        let stats = Arc::new(QueueWorkerStats::new(queue_number));
        stats.worker_running.store(true, Ordering::Relaxed);
        let worker_stats = Arc::clone(&stats);
        let worker_engine = Arc::clone(&engine);
        let batch = batch_size.max(1);
        let thread_name = format!("axion-nfqueue-{queue_number}");
        let spawn_result = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                run_worker(
                    worker_engine,
                    &mut queue,
                    &worker_shutdown,
                    &worker_stats,
                    batch,
                    parser_fail_open,
                    kernel_fail_open,
                );
                worker_stats.worker_running.store(false, Ordering::Relaxed);
            });
        match spawn_result {
            Ok(thread) => workers.push(QueueWorker {
                stats,
                thread: Some(thread),
            }),
            Err(err) => {
                shutdown.store(true, Ordering::Relaxed);
                for worker in &mut workers {
                    if let Some(thread) = worker.thread.take() {
                        let _ = thread.join();
                    }
                    worker.stats.worker_running.store(false, Ordering::Relaxed);
                }
                for mut unbound in pending_queues.drain(..) {
                    unbound.unbind();
                }
                // The failed queue was moved into the closure and is closed on
                // drop, which releases any kernel binding.
                return Err(err);
            }
        }
    }
    // If shutdown was pre-set or a worker failed immediately, report failure
    // by stopping and cleaning all owned resources.
    if shutdown.load(Ordering::Relaxed)
        || workers
            .iter()
            .any(|worker| !worker.stats.worker_running.load(Ordering::Relaxed))
    {
        let handle = EnforcementHandle {
            shutdown,
            workers,
            queue_num,
            queue_count,
            parser_fail_open,
            queue_max_len,
        };
        handle.stop();
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "NFQUEUE worker stopped during startup",
        ));
    }
    Ok(EnforcementHandle {
        shutdown,
        workers,
        queue_num,
        queue_count,
        parser_fail_open,
        queue_max_len,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_worker(
    engine: Arc<Engine>,
    queue: &mut NfQueue,
    shutdown: &Arc<AtomicBool>,
    stats: &Arc<QueueWorkerStats>,
    batch_size: usize,
    parser_fail_open: bool,
    kernel_fail_open: bool,
) {
    let queue_num = queue.queue_num();
    tracing::info!(
        queue = queue_num,
        kernel_fail_open,
        parser_fail_open,
        "NFQUEUE enforcement worker started"
    );
    let malformed_verdict = if parser_fail_open {
        Verdict::Accept
    } else {
        Verdict::Drop
    };
    let mut last_error_seen: Option<String> = None;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let recv_started = Instant::now();
        match queue.recv_batch(batch_size) {
            Ok(packets) => {
                if packets.is_empty() {
                    continue;
                }
                let _queue_handling_started = recv_started;
                let mut verdicts = Vec::with_capacity(packets.len());
                for packet in packets {
                    stats.received.fetch_add(1, Ordering::Relaxed);
                    let process_started = Instant::now();
                    let packet_interface = packet
                        .in_dev
                        .or(packet.out_dev)
                        .and_then(interface_name_by_index);
                    let context = crate::flow::FlowContext {
                        traffic_source: "live".to_string(),
                        zone: packet_interface
                            .as_deref()
                            .and_then(|name| engine.zone_for_interface(name)),
                        interface: packet_interface,
                    };
                    match packet.payload {
                        Some(payload) => {
                            let result = engine.process_l3_frame_with_context(
                                &payload,
                                packet.timestamp,
                                context,
                            );
                            let drop = result.blocked || (result.malformed && !parser_fail_open);
                            if result.malformed {
                                stats.malformed.fetch_add(1, Ordering::Relaxed);
                                engine.telemetry().metrics.record_enforcement_error();
                            }
                            let verdict = if drop { Verdict::Drop } else { Verdict::Accept };
                            if drop {
                                stats.dropped.fetch_add(1, Ordering::Relaxed);
                            } else {
                                stats.accepted.fetch_add(1, Ordering::Relaxed);
                            }
                            stats
                                .latency
                                .record(process_started.elapsed().as_micros() as u64);
                            verdicts.push((packet.id, verdict));
                        }
                        None => {
                            // Every packet with a recoverable id gets a
                            // verdict on its originating queue, even when the
                            // payload attribute is absent/malformed.
                            engine.telemetry().metrics.record_enforcement_error();
                            stats.malformed.fetch_add(1, Ordering::Relaxed);
                            let is_drop = matches!(malformed_verdict, Verdict::Drop);
                            engine.telemetry().metrics.record_verdict(is_drop);
                            if is_drop {
                                stats.dropped.fetch_add(1, Ordering::Relaxed);
                            } else {
                                stats.accepted.fetch_add(1, Ordering::Relaxed);
                            }
                            stats
                                .latency
                                .record(process_started.elapsed().as_micros() as u64);
                            verdicts.push((packet.id, malformed_verdict));
                        }
                    }
                }
                let mut delivered = false;
                for attempt in 0..4 {
                    match queue.send_verdicts(&verdicts) {
                        Ok(()) => {
                            delivered = true;
                            stats
                                .verdicts
                                .fetch_add(verdicts.len() as u64, Ordering::Relaxed);
                            break;
                        }
                        Err(err) => {
                            stats.send_errors.fetch_add(1, Ordering::Relaxed);
                            engine.telemetry().metrics.record_enforcement_error();
                            let message = format!("send NFQUEUE verdicts failed: {err}");
                            *stats.last_error.lock() = Some(message.clone());
                            last_error_seen = Some(message);
                            tracing::error!(
                                error = %err,
                                queue = queue_num,
                                attempt,
                                "failed to send NFQUEUE verdicts"
                            );
                            if attempt < 3 {
                                std::thread::sleep(Duration::from_millis(
                                    10 * (attempt as u64 + 1),
                                ));
                            }
                        }
                    }
                }
                if !delivered {
                    stats.verdict_failures.fetch_add(1, Ordering::Relaxed);
                    // The kernel owns these packets now; avoid a hot error
                    // loop, but surface the failure instead of spinning.
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            Err(err) => {
                stats.recv_errors.fetch_add(1, Ordering::Relaxed);
                engine.telemetry().metrics.record_enforcement_error();
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    stats.kernel_queue_drops.fetch_add(1, Ordering::Relaxed);
                    engine.telemetry().metrics.record_queue_drop();
                }
                let message = format!("NFQUEUE receive error: {err}");
                *stats.last_error.lock() = Some(message.clone());
                last_error_seen = Some(message);
                tracing::error!(
                    error = %err,
                    queue = queue_num,
                    kernel_fail_open,
                    "NFQUEUE receive error"
                );
                if err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(libc::EBADF)
                {
                    engine.set_backend("nfqueue-failed");
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    if let Some(err) = &last_error_seen {
        tracing::debug!(queue = queue_num, error = %err, "NFQUEUE worker stopping after error");
    }
    // Drain already-queued packets so kernel packet ids do not linger.
    for _ in 0..2 {
        match queue.recv_batch(batch_size.max(1)) {
            Ok(packets) if !packets.is_empty() => {
                let verdicts: Vec<(u32, Verdict)> = packets
                    .iter()
                    .map(|packet| {
                        stats.received.fetch_add(1, Ordering::Relaxed);
                        let verdict = if parser_fail_open {
                            Verdict::Accept
                        } else {
                            Verdict::Drop
                        };
                        if matches!(verdict, Verdict::Drop) {
                            stats.dropped.fetch_add(1, Ordering::Relaxed);
                        } else {
                            stats.accepted.fetch_add(1, Ordering::Relaxed);
                        }
                        (packet.id, verdict)
                    })
                    .collect();
                if queue.send_verdicts(&verdicts).is_ok() {
                    stats
                        .verdicts
                        .fetch_add(verdicts.len() as u64, Ordering::Relaxed);
                } else {
                    stats.verdict_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(_) => break,
            Err(_) => break,
        }
    }
    queue.unbind();
    // A dead verdict loop must never keep reporting enforcement as healthy.
    // Multi-queue handles check every worker; the engine capability is only
    // revoked when this worker stops unexpectedly (all workers share it and
    // runtime detects the unhealthy handle).
    if !queue_is_intentional_shutdown(shutdown) {
        engine.set_can_enforce(false);
        if engine.mode() == crate::config::Mode::Enforce {
            let _ = engine.set_mode(crate::config::Mode::Monitor);
        }
        engine.set_backend("nfqueue-stopped");
    }
    tracing::info!(queue = queue_num, "NFQUEUE enforcement worker stopped");
}

fn queue_is_intentional_shutdown(shutdown: &Arc<AtomicBool>) -> bool {
    shutdown.load(Ordering::Relaxed)
}

fn interface_name_by_index(index: u32) -> Option<String> {
    if index == 0 || index > i32::MAX as u32 {
        return None;
    }
    let mut buf: [libc::c_char; libc::IF_NAMESIZE] = [0; libc::IF_NAMESIZE];
    // SAFETY: buf is a valid writable buffer of IF_NAMESIZE bytes; if_indextoname
    // writes at most IF_NAMESIZE bytes including the NUL terminator.
    let ptr = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: on success ptr points to a NUL-terminated string inside buf.
    let text = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_string_lossy()
        .to_string();
    (!text.is_empty()).then_some(text)
}

impl EnforcementHandle {
    pub fn queue_num(&self) -> u16 {
        self.queue_num
    }

    pub fn queue_count(&self) -> u16 {
        self.queue_count
    }

    pub fn queue_end(&self) -> u16 {
        self.queue_num
            .saturating_add(self.queue_count.saturating_sub(1))
    }

    pub fn parser_fail_open(&self) -> bool {
        self.parser_fail_open
    }

    /// Healthy only while every required queue worker is running.
    pub fn is_running(&self) -> bool {
        !self.workers.is_empty()
            && self.workers.iter().all(|worker| {
                worker.stats.worker_running.load(Ordering::Relaxed) && worker.thread.is_some()
            })
    }

    pub fn stats(&self) -> Vec<QueueStatsSnapshot> {
        self.workers
            .iter()
            .map(|worker| worker.stats.snapshot(self.queue_max_len))
            .collect()
    }

    /// Stop and drain every worker. Sets shutdown first so all receive loops
    /// exit promptly; joins each worker (which drains pending verdicts and
    /// unbinds its own queue).
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for worker in &mut self.workers {
            if let Some(thread) = worker.thread.take() {
                let _ = thread.join();
            }
            worker.stats.worker_running.store(false, Ordering::Relaxed);
        }
    }
}

impl Drop for EnforcementHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        for worker in &mut self.workers {
            if let Some(thread) = worker.thread.take() {
                let _ = thread.join();
            }
            worker.stats.worker_running.store(false, Ordering::Relaxed);
        }
    }
}
