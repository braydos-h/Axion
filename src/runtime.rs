//! Shared runtime control plane: capture/enforcement supervision, mutable
//! configuration, backups, audit, logs and offline analysis jobs.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::Serialize;
use tokio::sync::broadcast;

use crate::alerts::AlertManager;
use crate::audit::AuditLog;
use crate::capture::CapturePipeline;
use crate::config::{Config, FirewallConfig, Mode, ValidationIssue};
use crate::devices::DeviceStore;
use crate::engine::Engine;
use crate::firewall::{self, nfqueue::NfQueue, EnforcementHandle};
use crate::gateway::compiler::GatewaySpec;
use crate::gateway::helper::{
    self, GatewayHelperStatus, HelperRequest, HelperResponse, StartupOutcome,
    DEFAULT_GATEWAY_HELPER_SOCKET,
};
use crate::history::HistoryService;
use crate::integrations::IntegrationManager;
use crate::logbuf::LogBuffer;
use crate::pcap_jobs::PcapManager;
use crate::util::{atomic_write_private, now_ms, random_hex};
use crate::wireguard::{runtime_settings_changed, WireGuardManager};

#[derive(Debug, Clone, Serialize)]
pub struct CaptureState {
    pub running: bool,
    pub source: String,
    pub workers: usize,
    pub drops: u64,
    pub finished: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnforcementState {
    pub available: bool,
    pub running: bool,
    pub queue_num: u16,
    pub queue_count: u16,
    pub queue_end: u16,
    pub fail_open: bool,
    pub parser_fail_open: bool,
    pub mode: String,
    pub dry_run: bool,
    pub active: bool,
    pub healthy: bool,
    pub queues: Vec<firewall::QueueStatsSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupInfo {
    pub name: String,
    pub size: u64,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigApplyOutcome {
    pub version: u64,
    pub restart_required: Vec<String>,
    pub backup: Option<String>,
}

#[derive(Debug)]
pub enum ConfigApplyError {
    Invalid(Vec<ValidationIssue>),
    Conflict(u64),
    ReadOnly,
    BadRequest(String),
    Io(String),
    Runtime(String),
}

impl std::fmt::Display for ConfigApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(issues) => write!(
                f,
                "configuration is invalid: {}",
                issues
                    .iter()
                    .map(|issue| format!("{}: {}", issue.field, issue.message))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::Conflict(version) => {
                write!(
                    f,
                    "configuration changed (current version {version}); reload and retry"
                )
            }
            Self::ReadOnly => f.write_str(
                "the configuration file is not writable by this process; edits are read-only",
            ),
            Self::BadRequest(message) => write!(f, "invalid request: {message}"),
            Self::Io(message) => write!(f, "configuration storage error: {message}"),
            Self::Runtime(message) => write!(f, "configuration could not be applied: {message}"),
        }
    }
}

impl std::error::Error for ConfigApplyError {}

pub struct Runtime {
    pub engine: Arc<Engine>,
    pub config_path: PathBuf,
    pub config_writable: bool,
    pub state_dir: Option<PathBuf>,
    pub boot_id: String,
    pub started_ms: u64,
    pub logs: Arc<LogBuffer>,
    pub audit: Arc<AuditLog>,
    pub pcap: Arc<PcapManager>,
    pub alerts: Arc<AlertManager>,
    pub integrations: Arc<IntegrationManager>,
    pub wireguard: Arc<WireGuardManager>,
    pub history: Arc<HistoryService>,
    pub devices: Arc<DeviceStore>,
    capture: Mutex<Option<CapturePipeline>>,
    enforcement: Mutex<Option<EnforcementHandle>>,
    enforcement_firewall: Mutex<Option<FirewallConfig>>,
    gateway_owned_enforcement: AtomicBool,
    gateway_socket: PathBuf,
    gateway_startup: Mutex<Option<StartupOutcome>>,
    gateway_effective_spec: Mutex<Option<GatewaySpec>>,
    gateway_last_error: Mutex<Option<String>>,
    last_gateway_sync_ms: AtomicU64,
    config_lock: Mutex<()>,
    stream_tx: broadcast::Sender<()>,
}

impl Runtime {
    pub fn new(
        engine: Arc<Engine>,
        config_path: PathBuf,
        state_dir: Option<PathBuf>,
        logs: Arc<LogBuffer>,
    ) -> Result<Arc<Self>> {
        Self::new_with_gateway_socket(engine, config_path, state_dir, logs, None)
    }

    pub fn new_with_gateway_socket(
        engine: Arc<Engine>,
        config_path: PathBuf,
        state_dir: Option<PathBuf>,
        logs: Arc<LogBuffer>,
        gateway_socket: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let state_dir = state_dir.and_then(|dir| match fs::create_dir_all(&dir) {
            Ok(()) => {
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                Some(dir)
            }
            Err(err) => {
                tracing::warn!(path = %dir.display(), error = %err, "state directory unavailable; persistence disabled");
                None
            }
        });
        let audit = AuditLog::new(state_dir.as_deref(), 1_024);
        let pcap = PcapManager::new(state_dir.as_deref())?;
        let alerts = AlertManager::new(state_dir.as_deref());
        engine.telemetry().events.set_observer(alerts.clone());
        let integrations = IntegrationManager::new(&engine.config().integrations.pihole);
        let wireguard = Arc::new(WireGuardManager::new(state_dir.clone()));
        let initial_config = engine.config();
        let devices = DeviceStore::new(initial_config.devices.clone(), state_dir.clone());
        let history = HistoryService::start(&initial_config.history, state_dir.as_deref());
        let zone_map = interface_zone_map(&initial_config);
        engine.set_interface_zones(zone_map.clone());
        devices.set_interface_zones(zone_map);
        engine.set_traffic_source(if initial_config.capture.pcap_file.is_some() {
            "replay"
        } else {
            "live"
        });
        let devices_sink = Arc::clone(&devices);
        let history_sink = Arc::clone(&history);
        engine.flows().add_final_listener(Arc::new(move |record| {
            let device_id = devices_sink.observe_final(record);
            if history_sink.enabled() {
                history_sink.record_final(record, device_id);
            }
        }));
        let writable = config_path_is_writable(&config_path);
        let (stream_tx, _) = broadcast::channel(32);
        let boot_id = format!("{}-{}", now_ms(), std::process::id());
        let gateway_socket = gateway_socket.unwrap_or_else(|| {
            std::env::var("AXION_GATEWAY_SOCKET")
                .ok()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_GATEWAY_HELPER_SOCKET))
        });
        Ok(Arc::new(Self {
            engine,
            config_path,
            config_writable: writable,
            state_dir,
            boot_id,
            started_ms: now_ms(),
            logs,
            audit,
            pcap,
            alerts,
            integrations,
            wireguard,
            history,
            devices,
            capture: Mutex::new(None),
            enforcement: Mutex::new(None),
            enforcement_firewall: Mutex::new(None),
            gateway_owned_enforcement: AtomicBool::new(false),
            gateway_socket,
            gateway_startup: Mutex::new(None),
            gateway_effective_spec: Mutex::new(None),
            gateway_last_error: Mutex::new(None),
            last_gateway_sync_ms: AtomicU64::new(0),
            config_lock: Mutex::new(()),
            stream_tx,
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.stream_tx.subscribe()
    }

    pub fn notify(&self) {
        let _ = self.stream_tx.send(());
    }

    /// Start the backend selected by the effective configuration.
    pub fn start_initial(&self, inline: bool) -> Result<()> {
        let config = self.engine.config();
        self.engine.set_dry_run(config.general.dry_run);
        // Recover an interrupted pending gateway transaction before any
        // gateway service/queue starts. The helper rolls back pending state
        // and reapplies a confirmed last-known-good only when the configured
        // spec still matches.
        match self.gateway_startup_blocking() {
            Ok(resp) => {
                if let Some(outcome) = &resp.startup {
                    if outcome.recovered_pending {
                        tracing::warn!(
                            "gateway helper recovered an interrupted pending transaction before startup"
                        );
                    }
                    if let Some(message) = resp.message.as_deref() {
                        tracing::info!(message, "gateway startup recovery");
                    }
                }
                if !resp.ok {
                    tracing::error!(
                        code = resp.code.as_deref().unwrap_or("error"),
                        error = resp.error.as_deref().unwrap_or("unknown"),
                        "gateway helper startup failed; gateway services remain inactive"
                    );
                }
            }
            Err(err) => {
                let message = format!("gateway helper unavailable during startup: {err:#}");
                if config.gateway.enabled {
                    tracing::warn!(error = %message, "configured gateway is blocked until the privileged helper is available");
                }
                *self.gateway_last_error.lock() = Some(message);
            }
        }
        let effective_gateway = self.gateway_effective_spec.lock().clone();
        if inline {
            self.start_enforcement_with(&config)?;
            if config.wireguard.enabled {
                if let Err(err) = self.start_wireguard() {
                    self.stop_enforcement();
                    return Err(err).with_context(|| "start WireGuard ingress");
                }
            }
            self.engine.set_mode(config.general.mode)?;
        } else {
            if config.wireguard.enabled {
                self.start_wireguard()
                    .with_context(|| "start WireGuard ingress")?;
            }
            let gateway_dpi_effective = effective_gateway
                .as_ref()
                .filter(|spec| spec.gateway.dpi.enabled)
                .filter(|spec| spec.gateway.enabled);
            if let Some(spec) = gateway_dpi_effective {
                if !self.enforcement_attached() {
                    if let Err(err) = self.switch_enforcement_firewall(&spec.firewall, true) {
                        let message = format!("gateway DPI queue workers could not start: {err:#}");
                        tracing::error!(error = %message);
                        *self.gateway_last_error.lock() = Some(message);
                    }
                }
            }
            let capture_running = self.capture_state().running;
            if !capture_running
                && !self.enforcement_attached()
                && (config.capture.backend != crate::config::CaptureBackend::None
                    || config.capture.pcap_file.is_some())
            {
                self.start_capture_with(&config)?;
            } else if !capture_running && !self.enforcement_attached() {
                self.engine.set_capture_info("none", 0);
                self.engine.set_backend("none");
            }
            self.engine.set_mode(config.general.mode)?;
        }
        Ok(())
    }

    pub fn start_capture(&self) -> Result<()> {
        let config = self.engine.config();
        self.start_capture_with(&config)
    }

    fn start_capture_with(&self, config: &Config) -> Result<()> {
        if self.enforcement.lock().is_some() {
            bail!("stop inline enforcement before starting passive capture");
        }
        let mut slot = self.capture.lock();
        if slot.is_some() {
            bail!("capture is already running");
        }
        // While an Axion-managed WireGuard interface is running, capture the
        // decrypted inner packets on that interface instead of the configured
        // external interface. A pcap replay cannot observe live tunnel traffic.
        let effective =
            capture_config_for_wireguard(config, self.wireguard.active_interface().as_deref());
        let replay = effective.capture.pcap_file.is_some();
        self.engine.set_replay_clock(replay);
        let pipeline_result = if replay {
            CapturePipeline::start_replay(Arc::clone(&self.engine), &effective)
        } else {
            CapturePipeline::start(Arc::clone(&self.engine), &effective)
        };
        let pipeline = match pipeline_result {
            Ok(pipeline) => pipeline,
            Err(err) => {
                self.engine.set_replay_clock(false);
                return Err(err)
                    .with_context(|| "start packet capture (CAP_NET_RAW/root may be required)");
            }
        };
        self.engine
            .set_capture_info(pipeline.source_name().to_string(), pipeline.worker_count());
        self.engine
            .set_backend(backend_from_source(pipeline.source_name()));
        self.engine
            .set_default_interface(Some(effective.capture.interface.clone()));
        *slot = Some(pipeline);
        drop(slot);
        self.notify();
        Ok(())
    }

    pub fn stop_capture(&self) -> bool {
        let mut slot = self.capture.lock();
        let existed = slot.is_some();
        if let Some(mut pipeline) = slot.take() {
            pipeline.shutdown();
            self.engine.set_replay_clock(false);
            self.engine.set_default_interface(None);
            self.engine.set_capture_info("none", 0);
            if self.enforcement.lock().is_none() {
                self.engine.set_backend("none");
            }
        }
        drop(slot);
        if existed {
            self.notify();
        }
        existed
    }

    pub fn restart_capture(&self) -> Result<()> {
        self.stop_capture();
        let config = self.engine.config();
        self.start_capture_with(&config)
    }

    /// Start the configured kernel WireGuard ingress and, in passive mode,
    /// switch capture to the WireGuard interface so decrypted traffic reaches
    /// the DPI pipeline. Inline NFQUEUE mode keeps its existing packet path.
    pub fn start_wireguard(&self) -> Result<()> {
        let config = self.engine.config();
        let enforcement_attached = self.enforcement_attached();
        let want_capture = config.wireguard.capture_traffic && !enforcement_attached;
        let had_capture = self.capture_state().running;
        self.wireguard
            .start(&config.wireguard)
            .with_context(|| "start WireGuard ingress (CAP_NET_ADMIN/root may be required)")?;
        if want_capture {
            self.stop_capture();
            if let Err(err) = self.start_capture_with(&config) {
                let _ = self.wireguard.stop();
                if had_capture {
                    let _ = self.start_capture_with(&config);
                }
                self.notify();
                return Err(err).with_context(|| "start capture on WireGuard interface");
            }
        }
        self.notify();
        Ok(())
    }

    /// Stop the WireGuard ingress. If passive capture had followed the
    /// WireGuard interface, it is stopped and restored to the configured
    /// interface when capture is enabled there. Returns whether it was running.
    pub fn stop_wireguard(&self) -> Result<bool> {
        let active_interface = self.wireguard.active_interface();
        let capture_on_wg = active_interface.as_deref().is_some_and(|interface| {
            self.capture_state()
                .source
                .rsplit(':')
                .next()
                .is_some_and(|name| name == interface)
        });
        let stop_result = self.wireguard.stop();
        let mut restore_error = None;
        if capture_on_wg && !self.enforcement_attached() {
            self.stop_capture();
            let config = self.engine.config();
            if config.capture.backend != crate::config::CaptureBackend::None
                || config.capture.pcap_file.is_some()
            {
                if let Err(err) = self.start_capture_with(&config) {
                    tracing::warn!(error = %format!("{err:#}"), "could not restore capture after WireGuard stop");
                    restore_error = Some(err);
                }
            }
        }
        self.notify();
        match (stop_result, restore_error) {
            (Err(err), _) => Err(anyhow::Error::new(err)),
            (Ok(stopped), Some(err)) => Err(err.context(format!(
                "WireGuard was stopped (running: {stopped}) but capture could not be restored"
            ))),
            (Ok(stopped), None) => Ok(stopped),
        }
    }

    pub fn restart_wireguard(&self) -> Result<()> {
        self.stop_wireguard()?;
        self.start_wireguard()
    }

    pub fn capture_state(&self) -> CaptureState {
        let slot = self.capture.lock();
        match slot.as_ref() {
            Some(pipeline) => CaptureState {
                running: !pipeline.finished(),
                source: pipeline.source_name().to_string(),
                workers: pipeline.worker_count(),
                drops: pipeline.capture_drops(),
                finished: pipeline.finished(),
                last_error: pipeline.last_error(),
            },
            None => CaptureState {
                running: false,
                source: "none".to_string(),
                workers: 0,
                drops: 0,
                finished: false,
                last_error: None,
            },
        }
    }

    pub fn capture_finished(&self) -> bool {
        self.capture
            .lock()
            .as_ref()
            .is_some_and(|pipeline| pipeline.finished())
    }

    pub fn start_enforcement(&self) -> Result<()> {
        let config = self.engine.config();
        self.start_enforcement_with(&config)
    }

    fn start_enforcement_with(&self, config: &Config) -> Result<()> {
        self.start_enforcement_with_firewall(&config.firewall)
    }

    /// Bind all contiguous NFQUEUE sockets before activating the rule/worker
    /// path. On any partial bind failure all already-opened queues are
    /// unbound and previous capture is preserved. Never leaves a partially
    /// attached multi-queue handle.
    pub fn start_enforcement_with_firewall(&self, firewall: &FirewallConfig) -> Result<()> {
        if self.enforcement.lock().is_some() {
            bail!("inline enforcement queue is already attached");
        }
        if firewall.queue_count == 0 || firewall.queue_count > 64 {
            bail!("firewall.queue_count must be in [1, 64]");
        }
        let queue_end = firewall.queue_num as u32 + firewall.queue_count as u32 - 1;
        if queue_end > 65_535 {
            bail!("queue range overflows 65535");
        }
        let slots = firewall.queue_count as u64 * firewall.queue_max_len as u64;
        if slots > crate::config::gateway::MAX_TOTAL_QUEUE_SLOTS {
            bail!(
                "queue resource overcommit: {} queues x {} slots exceeds bounded budget",
                firewall.queue_count,
                firewall.queue_max_len
            );
        }
        let mut queues: Vec<NfQueue> = Vec::with_capacity(firewall.queue_count as usize);
        for offset in 0..firewall.queue_count {
            let queue_num = firewall.queue_num + offset;
            match NfQueue::open(
                queue_num,
                firewall.queue_max_len,
                65_535,
                firewall.fail_open,
            ) {
                Ok(queue) => queues.push(queue),
                Err(err) => {
                    for mut opened in queues {
                        opened.unbind();
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "could not bind NFQUEUE {queue_num} (range {}..={}; need CAP_NET_ADMIN/root and nfnetlink_queue). \
                             Install queue rules such as: nft add rule inet filter forward tcp dport 443 queue num {}",
                            firewall.queue_num,
                            queue_end,
                            firewall.queue_num
                        )
                    });
                }
            }
        }
        // Inline and passive capture are mutually exclusive data paths. Stop
        // capture only after every queue bound successfully; restore it if
        // worker startup fails.
        let had_capture = self.capture_state().running;
        self.stop_capture();
        let mut slot = self.enforcement.lock();
        if slot.is_some() {
            for mut queue in queues {
                queue.unbind();
            }
            if had_capture {
                let config = self.engine.config();
                let _ = self.start_capture_with(&config);
            }
            bail!("inline enforcement queue is already attached");
        }
        let handle = match firewall::spawn_multi(
            Arc::clone(&self.engine),
            queues,
            Arc::new(AtomicBool::new(false)),
            firewall.batch_size,
            firewall.effective_parser_fail_open(),
            firewall.queue_max_len,
        ) {
            Ok(handle) => handle,
            Err(err) => {
                drop(slot);
                if had_capture {
                    let config = self.engine.config();
                    let _ = self.start_capture_with(&config);
                }
                return Err(err).context("spawn NFQUEUE verdict workers");
            }
        };
        let queue_num = handle.queue_num();
        let queue_count = handle.queue_count();
        let queue_end = handle.queue_end();
        self.engine.set_can_enforce(true);
        self.engine.set_backend("nfqueue");
        let source = if queue_count == 1 {
            format!("nfqueue:queue{queue_num}")
        } else {
            format!("nfqueue:queues{queue_num}-{queue_end}")
        };
        self.engine.set_capture_info(source, queue_count as usize);
        *slot = Some(handle);
        *self.enforcement_firewall.lock() = Some(firewall.clone());
        drop(slot);
        self.notify();
        Ok(())
    }

    pub fn stop_enforcement(&self) -> bool {
        let mut slot = self.enforcement.lock();
        let existed = slot.is_some();
        if let Some(handle) = slot.take() {
            handle.stop();
            self.engine.set_can_enforce(false);
            self.engine.set_backend("none");
            self.engine.set_capture_info("none", 0);
            if self.engine.mode() == Mode::Enforce {
                let _ = self.engine.set_mode(Mode::Monitor);
            }
        }
        *self.enforcement_firewall.lock() = None;
        self.gateway_owned_enforcement
            .store(false, Ordering::Relaxed);
        drop(slot);
        if existed {
            self.notify();
        }
        existed
    }

    /// Atomically switch the queue worker set to a new firewall/queue config.
    /// Existing workers are stopped/drained first because contiguous public
    /// queue numbers cannot be bound twice; on failure the previous worker
    /// set is restored so the previous service is preserved.
    pub fn switch_enforcement_firewall(
        &self,
        firewall: &FirewallConfig,
        owned_by_gateway: bool,
    ) -> Result<()> {
        let old_firewall = self.enforcement_firewall.lock().clone();
        let old_owned = self.gateway_owned_enforcement.load(Ordering::Relaxed);
        let was_attached = self.enforcement_attached();
        let was_enforce = self.engine.mode() == Mode::Enforce;
        if was_attached {
            let handle = self.enforcement.lock().take();
            if let Some(handle) = handle {
                handle.stop();
            }
            *self.enforcement_firewall.lock() = None;
            self.gateway_owned_enforcement
                .store(false, Ordering::Relaxed);
            self.engine.set_can_enforce(false);
        }
        match self.start_enforcement_with_firewall(firewall) {
            Ok(()) => {
                self.gateway_owned_enforcement
                    .store(owned_by_gateway, Ordering::Relaxed);
                if was_enforce {
                    self.engine.set_mode(Mode::Enforce)?;
                }
                Ok(())
            }
            Err(err) => {
                if let Some(old) = old_firewall {
                    match self.start_enforcement_with_firewall(&old) {
                        Ok(()) => {
                            self.gateway_owned_enforcement
                                .store(old_owned, Ordering::Relaxed);
                            if was_enforce {
                                let _ = self.engine.set_mode(Mode::Enforce);
                            }
                        }
                        Err(restore_err) => {
                            tracing::error!(
                                error = %format!("{restore_err:#}"),
                                "could not restore previous NFQUEUE workers after failed transition"
                            );
                            self.engine.set_backend("none");
                            self.engine.set_capture_info("none", 0);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    pub fn restart_enforcement(&self) -> Result<()> {
        let was_enforce = self.engine.mode() == Mode::Enforce;
        self.stop_enforcement();
        self.start_enforcement()?;
        if was_enforce {
            self.engine.set_mode(Mode::Enforce)?;
        }
        Ok(())
    }

    pub fn enforcement_running(&self) -> bool {
        self.enforcement
            .lock()
            .as_ref()
            .is_some_and(EnforcementHandle::is_running)
    }

    pub fn enforcement_attached(&self) -> bool {
        self.enforcement.lock().is_some()
    }

    pub fn enforcement_state(&self) -> EnforcementState {
        let config = self.engine.config();
        let handle = self.enforcement.lock();
        let (queue_num, queue_count, queues, healthy) = match handle.as_ref() {
            Some(handle) => {
                let stats = handle.stats();
                let healthy = handle.is_running();
                (handle.queue_num(), handle.queue_count(), stats, healthy)
            }
            None => (
                config.firewall.queue_num,
                config.firewall.queue_count,
                Vec::new(),
                false,
            ),
        };
        EnforcementState {
            available: self.engine.can_enforce(),
            running: handle
                .as_ref()
                .map(EnforcementHandle::is_running)
                .unwrap_or(false),
            queue_num,
            queue_count,
            queue_end: queue_num.saturating_add(queue_count.saturating_sub(1)),
            fail_open: config.firewall.fail_open,
            parser_fail_open: config.firewall.effective_parser_fail_open(),
            mode: self.engine.mode().to_string(),
            dry_run: self.engine.dry_run(),
            active: self.engine.enforcement_active(),
            healthy,
            queues,
        }
    }

    pub fn shutdown(&self) {
        self.stop_enforcement();
        self.stop_capture();
        // Clean up the Axion-owned interface/NAT directly; do not restore
        // capture while shutting down.
        if let Err(err) = self.wireguard.stop() {
            tracing::warn!(error = %err, "could not stop WireGuard ingress during shutdown");
        }
        self.devices.persist_if_due(true);
        self.history.shutdown(Duration::from_secs(3));
        self.integrations.shutdown();
    }

    /// Periodic auxiliary maintenance for history/device persistence and
    /// passive neighbor discovery (read-only, bounded).
    pub fn maintenance_auxiliary(&self) {
        self.devices.refresh_neighbors_if_due(false);
        self.devices.persist_if_due(false);
        if self.engine.config().integrations.pihole.enabled {
            let queries = self.integrations.recent_queries(512);
            if !queries.is_empty() {
                self.devices.apply_pihole_queries(&queries);
            }
        }
    }

    pub fn gateway_socket(&self) -> &Path {
        &self.gateway_socket
    }

    /// Effective configured gateway spec including explicit armed device
    /// policies (bounded rules derived from non-suspended device bindings).
    pub fn gateway_spec(&self) -> GatewaySpec {
        let mut spec = helper::spec_for_config(&self.engine.config());
        spec.revision = self.config_revision();
        for rule in self.devices.firewall_rules() {
            if !spec
                .gateway
                .rules
                .iter()
                .any(|existing| existing.id == rule.id)
            {
                spec.gateway.rules.push(rule);
            }
        }
        spec
    }

    pub fn merge_device_rules(&self, spec: &mut GatewaySpec) {
        for rule in self.devices.firewall_rules() {
            if !spec
                .gateway
                .rules
                .iter()
                .any(|existing| existing.id == rule.id)
            {
                spec.gateway.rules.push(rule);
            }
        }
    }

    pub fn update_interface_context(&self, config: &Config) {
        let map = interface_zone_map(config);
        self.engine.set_interface_zones(map.clone());
        self.devices.set_interface_zones(map);
    }

    pub fn gateway_request(&self, request: &HelperRequest) -> Result<HelperResponse> {
        helper::send_request(&self.gateway_socket, request)
    }

    pub fn gateway_startup_blocking(&self) -> Result<HelperResponse> {
        let spec = self.gateway_spec();
        let response = self.gateway_request(&HelperRequest::Startup { spec })?;
        *self.gateway_startup.lock() = response.startup.clone();
        if let Some(status) = &response.status {
            *self.gateway_last_error.lock() = None;
            *self.gateway_effective_spec.lock() = status.effective_spec.clone();
        } else if !response.ok {
            *self.gateway_last_error.lock() = response
                .error
                .clone()
                .or_else(|| Some("gateway helper startup failed".to_string()));
        }
        Ok(response)
    }

    pub fn gateway_effective_spec(&self) -> Option<GatewaySpec> {
        self.gateway_effective_spec.lock().clone()
    }

    pub fn gateway_last_error(&self) -> Option<String> {
        self.gateway_last_error.lock().clone()
    }

    pub fn gateway_owned_enforcement(&self) -> bool {
        self.gateway_owned_enforcement.load(Ordering::Relaxed)
    }

    pub fn gateway_startup_outcome(&self) -> Option<StartupOutcome> {
        self.gateway_startup.lock().clone()
    }

    /// Apply effective gateway/queue state observed from helper status to the
    /// runtime NFQUEUE workers. Pending unconfirmed transactions do not change
    /// effective state; when no pending transaction exists the workers track
    /// the confirmed last-known-good spec (or stop if gateway DPI is off).
    fn sync_workers_to_effective_status(&self, status: &GatewayHelperStatus) {
        if status.pending.is_some() {
            return;
        }
        let effective = status.effective_spec.clone();
        let previous = self.gateway_effective_spec.lock().clone();
        let worker_relevant_changed = match (&previous, &effective) {
            (Some(old), Some(new)) => {
                old.gateway.dpi != new.gateway.dpi
                    || old.firewall != new.firewall
                    || old.gateway.enabled != new.gateway.enabled
            }
            (None, None) => false,
            _ => true,
        };
        if !worker_relevant_changed {
            // Effective queue/DPI settings did not change. Do not auto-restart
            // workers that an operator explicitly stopped via the API; changed
            // effective transactions above are the only automatic transition.
            *self.gateway_effective_spec.lock() = effective;
            return;
        }
        let current_owned = self.gateway_owned_enforcement.load(Ordering::Relaxed);
        if let Some(spec) = &effective {
            if spec.gateway.enabled && spec.gateway.dpi.enabled {
                let same_queues = self
                    .enforcement
                    .lock()
                    .as_ref()
                    .map(|handle| {
                        handle.queue_num() == spec.firewall.queue_num
                            && handle.queue_count() == spec.firewall.queue_count
                            && handle.is_running()
                    })
                    .unwrap_or(false);
                if !same_queues {
                    let should_manage = !self.enforcement_attached()
                        || current_owned
                        || self.engine.config().gateway.enabled;
                    if should_manage {
                        if let Err(err) = self.switch_enforcement_firewall(&spec.firewall, true) {
                            let message = format!(
                                "could not sync NFQUEUE workers to effective gateway queues: {err:#}"
                            );
                            tracing::error!(error = %message);
                            *self.gateway_last_error.lock() = Some(message);
                        }
                    }
                }
            } else if current_owned {
                self.stop_enforcement();
            }
        } else if current_owned {
            self.stop_enforcement();
        }
        *self.gateway_effective_spec.lock() = effective;
    }

    /// Query helper status and sync effective worker state. Used by gateway
    /// status/confirm/rollback handlers and the periodic maintenance tick so
    /// watchdog-triggered rollbacks are reflected in userspace workers.
    pub fn gateway_status_sync(&self) -> Result<HelperResponse> {
        let response = self.gateway_request(&HelperRequest::Status)?;
        if let Some(status) = &response.status {
            *self.gateway_last_error.lock() = None;
            self.sync_workers_to_effective_status(status);
        } else if !response.ok {
            *self.gateway_last_error.lock() = response.error.clone();
        }
        Ok(response)
    }

    pub fn sync_gateway_state_if_due(&self) {
        let now = now_ms();
        let last = self.last_gateway_sync_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 2_000 {
            return;
        }
        self.last_gateway_sync_ms.store(now, Ordering::Relaxed);
        let gateway_relevant = self.engine.config().gateway.enabled
            || self.gateway_effective_spec.lock().is_some()
            || self.gateway_owned_enforcement.load(Ordering::Relaxed)
            || self.gateway_socket.exists();
        if !gateway_relevant {
            return;
        }
        if let Err(err) = self.gateway_status_sync() {
            let message = format!("gateway helper unavailable: {err:#}");
            let mut slot = self.gateway_last_error.lock();
            if slot.as_deref() != Some(message.as_str()) {
                tracing::debug!(error = %message, "gateway helper status sync failed");
                *slot = Some(message);
            }
        }
    }

    pub fn config_revision(&self) -> u64 {
        self.engine.rules().version()
    }

    /// SIGHUP path: reload the on-disk config, validate it and atomically
    /// replace the policy snapshot without writing the file.
    pub fn reload_policy_from_disk(&self) -> Result<usize> {
        let _guard = self.config_lock.lock();
        let old_config = self.engine.config();
        let config = Config::load(&self.config_path)?;
        if config.general.mode == Mode::Enforce && !self.engine.can_enforce() {
            bail!("enforce mode requires an active NFQUEUE backend");
        }
        if let Err(message) = self.wireguard.validate_config(&config.wireguard) {
            bail!("invalid wireguard configuration: {message}");
        }
        let count = self
            .engine
            .rules()
            .replace_config(Arc::new(config.clone()))?;
        self.update_interface_context(&config);
        self.integrations.reconfigure(&config.integrations.pihole);
        self.engine.set_dry_run(config.general.dry_run);
        self.engine.set_mode(config.general.mode)?;
        let pending = restart_required(&old_config, &config);
        if !pending.is_empty() {
            tracing::warn!(
                sections = %pending.join(", "),
                "configuration reloaded; changed components were not restarted and may still be running with previous settings"
            );
        }
        self.notify();
        Ok(count)
    }

    pub fn raw_config_text(&self) -> Result<String> {
        match fs::read_to_string(&self.config_path) {
            Ok(text) => Ok(text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.engine.config().to_toml()
            }
            Err(err) => Err(err).with_context(|| format!("read {}", self.config_path.display())),
        }
    }

    pub fn redacted_config(&self) -> Config {
        let mut config = (*self.engine.config()).clone();
        if config.api.token.is_some() {
            config.api.token = Some("[redacted]".to_string());
        }
        config.integrations.pihole.password = None;
        config
    }

    pub fn apply_config_text(
        &self,
        text: &str,
        expected_version: Option<u64>,
        actor: &str,
        remote: Option<String>,
    ) -> std::result::Result<ConfigApplyOutcome, ConfigApplyError> {
        let candidate = Config::validate_toml(text).map_err(ConfigApplyError::Invalid)?;
        if candidate.general.mode == Mode::Enforce && !self.engine.can_enforce() {
            return Err(ConfigApplyError::Invalid(vec![ValidationIssue {
                field: "general.mode".to_string(),
                message: "enforce mode requires an active NFQUEUE backend; start inline mode or use monitor".to_string(),
            }]));
        }
        // Compile rules before touching the on-disk file.
        crate::rules::Rules::from_config(&candidate).map_err(|err| {
            ConfigApplyError::Invalid(vec![ValidationIssue {
                field: "rules".to_string(),
                message: format!("{err:#}"),
            }])
        })?;
        if let Err(message) = self.wireguard.validate_config(&candidate.wireguard) {
            return Err(ConfigApplyError::Invalid(vec![ValidationIssue {
                field: "wireguard".to_string(),
                message,
            }]));
        }

        let _guard = self.config_lock.lock();
        let current_version = self.config_revision();
        if let Some(expected) = expected_version {
            if expected != current_version {
                return Err(ConfigApplyError::Conflict(current_version));
            }
        }
        if !self.config_writable {
            return Err(ConfigApplyError::ReadOnly);
        }

        let old_config = self.engine.config();
        let old_raw = fs::read_to_string(&self.config_path).ok();
        let old_existed = self.config_path.exists();
        let old_dry_run = self.engine.dry_run();
        let old_mode = self.engine.mode();
        let backup = self
            .backup_current_config(current_version)
            .map_err(|err| ConfigApplyError::Io(format!("{err:#}")))?;
        let restore_file = || {
            if old_existed {
                if let Some(raw) = &old_raw {
                    let _ = self.write_config_file(raw);
                }
            } else {
                let _ = fs::remove_file(&self.config_path);
            }
        };
        self.write_config_file(text)
            .map_err(|err| ConfigApplyError::Io(err.to_string()))?;
        if let Err(err) = self
            .engine
            .rules()
            .replace_config(Arc::new(candidate.clone()))
        {
            // Put the previous file back if compilation unexpectedly fails.
            restore_file();
            return Err(ConfigApplyError::Runtime(format!("{err:#}")));
        }
        self.update_interface_context(&candidate);
        self.integrations
            .reconfigure(&candidate.integrations.pihole);
        self.engine.set_dry_run(candidate.general.dry_run);
        if let Err(err) = self.engine.set_mode(candidate.general.mode) {
            // Roll back both the in-memory snapshot and the file if mode
            // activation fails after the write.
            restore_file();
            let _ = self
                .engine
                .rules()
                .replace_config(Arc::new((*old_config).clone()));
            self.update_interface_context(&old_config);
            self.integrations
                .reconfigure(&old_config.integrations.pihole);
            self.engine.set_dry_run(old_dry_run);
            let _ = self.engine.set_mode(old_mode);
            return Err(ConfigApplyError::Runtime(format!("{err:#}")));
        }
        let restart_required = restart_required(&old_config, &candidate);
        self.audit.record(
            actor,
            "config.apply",
            self.config_path.display().to_string(),
            format!(
                "configuration updated to version {}; restart required: {}",
                self.config_revision(),
                if restart_required.is_empty() {
                    "none".to_string()
                } else {
                    restart_required.join(", ")
                }
            ),
            "ok",
            remote,
        );
        self.notify();
        Ok(ConfigApplyOutcome {
            version: self.config_revision(),
            restart_required,
            backup,
        })
    }

    fn backup_current_config(&self, version: u64) -> Result<Option<String>> {
        let Some(dir) = &self.state_dir else {
            return Ok(None);
        };
        if !self.config_path.exists() {
            return Ok(None);
        }
        let old = fs::read(&self.config_path)?;
        let backups = dir.join("backups");
        fs::create_dir_all(&backups)?;
        let name = format!("config-{}-v{version}.toml", now_ms());
        atomic_write_private(&backups.join(&name), &old)?;
        Ok(Some(name))
    }

    fn write_config_file(&self, text: &str) -> Result<()> {
        let parent = self.config_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let preserved_mode = fs::metadata(&self.config_path)
            .map(|meta| meta.permissions().mode() & 0o777)
            .unwrap_or(0o600);
        // Config files may contain api.token or a Pi-hole password. Never
        // widen a secret-bearing config to group/world-readable permissions.
        let mode = config_file_mode(text, preserved_mode);
        if let Ok(meta) = fs::symlink_metadata(&self.config_path) {
            if meta.file_type().is_symlink() {
                bail!("refusing to write configuration through a symlink");
            }
        }
        let tmp = parent.join(format!(
            ".{}.tmp-{}-{}",
            self.config_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("axion"),
            std::process::id(),
            random_hex(4)
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true).mode(0o600);
        let mut file = options.open(&tmp)?;
        let result = (|| -> Result<()> {
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
            fs::rename(&tmp, &self.config_path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    pub fn backups(&self) -> Vec<BackupInfo> {
        let Some(dir) = &self.state_dir else {
            return Vec::new();
        };
        let backups = dir.join("backups");
        let Ok(entries) = fs::read_dir(&backups) else {
            return Vec::new();
        };
        let mut out: Vec<BackupInfo> = entries
            .flatten()
            .filter_map(|entry| {
                let meta = entry.metadata().ok()?;
                if !meta.is_file() {
                    return None;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let modified_ms = meta
                    .modified()
                    .ok()?
                    .duration_since(UNIX_EPOCH)
                    .ok()?
                    .as_millis() as u64;
                Some(BackupInfo {
                    name,
                    size: meta.len(),
                    modified_ms,
                })
            })
            .collect();
        out.sort_by_key(|backup| std::cmp::Reverse(backup.modified_ms));
        out.truncate(100);
        out
    }

    fn backup_path(&self, name: &str) -> PathBuf {
        self.state_dir
            .as_ref()
            .map(|dir| dir.join("backups").join(name))
            .unwrap_or_default()
    }

    pub fn restore_backup(
        &self,
        name: &str,
        actor: &str,
        remote: Option<String>,
    ) -> std::result::Result<ConfigApplyOutcome, ConfigApplyError> {
        if !is_safe_backup_name(name) {
            return Err(ConfigApplyError::BadRequest(
                "invalid backup name".to_string(),
            ));
        }
        let expected_version = self.config_revision();
        let path = self.backup_path(name);
        let text =
            fs::read_to_string(&path).map_err(|err| ConfigApplyError::Io(err.to_string()))?;
        let outcome =
            self.apply_config_text(&text, Some(expected_version), actor, remote.clone())?;
        self.audit.record(
            actor,
            "config.restore",
            name,
            format!("restored configuration backup; version {}", outcome.version),
            "ok",
            remote,
        );
        Ok(outcome)
    }

    pub fn state_usage(&self) -> Option<(u64, u64)> {
        let dir = self.state_dir.as_ref()?;
        let total = dir_size(dir);
        let available = fs2_available(dir).unwrap_or(0);
        Some((total, available))
    }
}

fn config_file_mode(text: &str, preserved_mode: u32) -> u32 {
    match toml::from_str::<Config>(text) {
        Ok(config)
            if config.api.token.is_none() && config.integrations.pihole.password.is_none() =>
        {
            preserved_mode
        }
        _ => 0o600,
    }
}

fn restart_required(old: &Config, new: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if toml_value(old, "capture") != toml_value(new, "capture") {
        out.push("capture".to_string());
    }
    if toml_value(old, "firewall") != toml_value(new, "firewall") {
        out.push("enforcement".to_string());
    }
    if old.gateway != new.gateway {
        out.push("gateway (preview and apply+confirm to activate)".to_string());
    }
    if old.history != new.history {
        out.push("history".to_string());
    }
    if old.devices != new.devices {
        out.push("devices".to_string());
    }
    if runtime_settings_changed(&old.wireguard, &new.wireguard)
        || old.wireguard.enabled != new.wireguard.enabled
    {
        out.push("wireguard".to_string());
    }
    if toml_value(old, "api") != toml_value(new, "api") {
        out.push("api".to_string());
    }
    if old.telemetry.sample_interval_ms != new.telemetry.sample_interval_ms
        || old.telemetry.history_seconds != new.telemetry.history_seconds
    {
        out.push("telemetry".to_string());
    }
    let limits_changed = old.general.worker_threads != new.general.worker_threads
        || old.general.max_flows != new.general.max_flows
        || old.general.fragment_timeout_seconds != new.general.fragment_timeout_seconds
        || old.general.max_fragment_sets != new.general.max_fragment_sets
        || old.general.max_fragment_bytes != new.general.max_fragment_bytes
        || old.general.max_reassembly_bytes != new.general.max_reassembly_bytes
        || old.general.event_capacity != new.general.event_capacity;
    if limits_changed {
        out.push("engine limits".to_string());
    }
    if old.general.log_level != new.general.log_level {
        out.push("logging".to_string());
    }
    out
}

fn toml_value(config: &Config, section: &str) -> Option<toml::Value> {
    toml::Value::try_from(config)
        .ok()
        .and_then(|value| value.get(section).cloned())
}

fn is_safe_backup_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        && !name.contains("..")
}

pub fn config_path_is_writable(path: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return false;
    }
    let probe = parent.join(format!(
        ".axion-write-probe-{}-{}",
        std::process::id(),
        random_hex(4)
    ));
    match OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Apply the WireGuard capture override for a running Axion-managed tunnel.
/// Passive capture observes decrypted packets on the tunnel interface; a pcap
/// file replay cannot observe live tunnel traffic so it is replaced with a
/// live backend.
fn capture_config_for_wireguard(config: &Config, active_interface: Option<&str>) -> Config {
    let mut effective = config.clone();
    if let (Some(interface), true) = (active_interface, effective.wireguard.capture_traffic) {
        effective.capture.interface = interface.to_string();
        effective.capture.pcap_file = None;
        if effective.capture.backend == crate::config::CaptureBackend::None {
            effective.capture.backend = crate::config::CaptureBackend::Auto;
        }
    }
    effective
}

fn interface_zone_map(config: &Config) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    for binding in &config.gateway.interfaces {
        map.insert(binding.name.clone(), binding.zone.clone());
    }
    if config.wireguard.enabled {
        map.entry(config.wireguard.interface.clone())
            .or_insert_with(|| "vpn".to_string());
    }
    map
}

fn backend_from_source(source: &str) -> &'static str {
    if source.starts_with("af_packet") {
        "af_packet"
    } else if source.starts_with("libpcap") {
        "libpcap"
    } else if source.starts_with("pcap:") {
        "pcap-replay"
    } else {
        "unknown"
    }
}

pub fn default_state_dir() -> PathBuf {
    if let Ok(path) = std::env::var("AXION_STATE_DIR") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("axion");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".local/state/axion");
        }
    }
    PathBuf::from("/var/lib/axion")
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    total += dir_size(&entry.path());
                } else {
                    total += meta.len();
                }
            }
        }
    }
    total
}

/// Available bytes on the filesystem containing `dir` via statvfs.
fn fs2_available(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the provided struct and path is NUL-terminated.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut stat) != 0 {
            return None;
        }
        Some(stat.f_bavail as u64 * stat.f_frsize as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleStore;
    use crate::telemetry::Telemetry;

    #[test]
    fn config_permissions_follow_parsed_secret_fields() {
        assert_eq!(config_file_mode("[api]\nenabled = true", 0o640), 0o640);
        assert_eq!(
            config_file_mode(r#"api = { "to\u006ben" = "fixture-token" }"#, 0o644),
            0o600
        );
        assert_eq!(
            config_file_mode(
                r#"integrations.pihole = { "pass\u0077ord" = "fixture-password" }"#,
                0o644
            ),
            0o600
        );
        assert_eq!(config_file_mode("[api", 0o644), 0o600);
    }

    fn runtime_for(config: &Config, path: &Path) -> Arc<Runtime> {
        let config = Arc::new(config.clone());
        let telemetry = Arc::new(Telemetry::new(10, 1000, 64));
        let rules = RuleStore::new(path.to_path_buf(), &config).unwrap();
        let engine = Engine::new(Arc::clone(&config), rules, telemetry, false, "none").unwrap();
        Runtime::new(
            engine,
            path.to_path_buf(),
            Some(std::env::temp_dir().join(format!("axion-rt-{}", random_hex(4)))),
            Arc::new(LogBuffer::new(64)),
        )
        .unwrap()
    }

    #[test]
    fn wireguard_capture_override_targets_tunnel_and_replaces_offline_replay() {
        let mut config = Config::default();
        config.capture.interface = "eth0".to_string();
        config.capture.backend = crate::config::CaptureBackend::None;
        config.capture.pcap_file = Some("/tmp/capture.pcap".into());
        config.wireguard.capture_traffic = true;

        let effective = capture_config_for_wireguard(&config, Some("axion-wg"));
        assert_eq!(effective.capture.interface, "axion-wg");
        assert!(effective.capture.pcap_file.is_none());
        assert_eq!(
            effective.capture.backend,
            crate::config::CaptureBackend::Auto
        );

        config.capture.backend = crate::config::CaptureBackend::AfPacket;
        let effective = capture_config_for_wireguard(&config, Some("axion-wg"));
        assert_eq!(
            effective.capture.backend,
            crate::config::CaptureBackend::AfPacket
        );
        assert!(effective.capture.pcap_file.is_none());

        config.wireguard.capture_traffic = false;
        let untouched = capture_config_for_wireguard(&config, Some("axion-wg"));
        assert_eq!(untouched.capture.interface, "eth0");
        assert_eq!(
            untouched.capture.backend,
            crate::config::CaptureBackend::AfPacket
        );

        config.wireguard.capture_traffic = true;
        let inactive = capture_config_for_wireguard(&config, None);
        assert_eq!(inactive.capture.interface, "eth0");
        assert_eq!(inactive.capture.pcap_file, config.capture.pcap_file);
        // No active interface leaves the configured source untouched.
        assert_eq!(
            inactive.capture.backend,
            crate::config::CaptureBackend::AfPacket
        );
    }

    #[test]
    fn config_apply_reports_wireguard_changes_as_restart_required() {
        let dir = std::env::temp_dir().join(format!("axion-rt-wg-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("axion.toml");
        let mut config = Config::default();
        config.api.enabled = false;
        config.capture.backend = crate::config::CaptureBackend::None;
        let initial = config.to_toml().unwrap();
        assert!(initial.contains("[wireguard]"));
        fs::write(&path, &initial).unwrap();
        let runtime = runtime_for(&config, &path);
        let updated = initial.replace("listen_port = 51820", "listen_port = 51821");
        let outcome = runtime
            .apply_config_text(&updated, Some(1), "test", None)
            .unwrap();
        assert!(outcome.restart_required.contains(&"wireguard".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_apply_rejects_wireguard_subnet_that_orphans_peers() {
        let dir = std::env::temp_dir().join(format!("axion-rt-wg-peer-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("axion.toml");
        let mut config = Config::default();
        config.api.enabled = false;
        config.capture.backend = crate::config::CaptureBackend::None;
        let initial = config.to_toml().unwrap();
        fs::write(&path, &initial).unwrap();
        let runtime = runtime_for(&config, &path);
        runtime
            .wireguard
            .add_peer(&config.wireguard, "laptop", Some("10.66.0.9"))
            .unwrap();
        let updated = initial.replace("address = \"10.66.0.1/24\"", "address = \"10.77.0.1/24\"");
        assert_ne!(updated, initial);
        let err = runtime
            .apply_config_text(&updated, Some(1), "test", None)
            .unwrap_err();
        match err {
            ConfigApplyError::Invalid(issues) => {
                assert!(
                    issues
                        .iter()
                        .any(|issue| issue.field == "wireguard"
                            && issue.message.contains("10.66.0.9"))
                );
            }
            other => panic!("expected validation failure, got {other:?}"),
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), initial);
        assert_eq!(runtime.engine.config().wireguard.address, "10.66.0.1/24");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_apply_updates_snapshot_and_survives_validation_failure() {
        let dir = std::env::temp_dir().join(format!("axion-rt-test-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("axion.toml");
        let mut config = Config::default();
        config.api.enabled = false;
        config.capture.backend = crate::config::CaptureBackend::None;
        let initial = config.to_toml().unwrap();
        fs::write(&path, &initial).unwrap();
        let runtime = runtime_for(&config, &path);

        let invalid = initial.replace("monitor_confidence = 0.5", "monitor_confidence = 2.0");
        let err = runtime
            .apply_config_text(&invalid, Some(1), "test", None)
            .unwrap_err();
        assert!(matches!(err, ConfigApplyError::Invalid(_)));
        assert_eq!(fs::read_to_string(&path).unwrap(), initial);

        let updated = initial.replace("monitor_confidence = 0.5", "monitor_confidence = 0.6");
        let outcome = runtime
            .apply_config_text(&updated, Some(1), "test", None)
            .unwrap();
        assert_eq!(outcome.version, 2);
        assert!((runtime.engine.config().general.monitor_confidence - 0.6).abs() < 1e-6);
        assert!(fs::read_to_string(&path).unwrap().contains("0.6"));
        let _ = fs::remove_dir_all(&dir);
    }
}
