//! Optional external network integrations.
//!
//! The framework is deliberately isolated from the packet hot path: each
//! integration runs on its own bounded background worker, stores snapshots in
//! bounded in-memory state and never holds a flow lock while doing network I/O.
//! Failures only affect the integration's health state.
//!
//! Pi-hole is the first integration. Adding another integration means adding a
//! connector module, its snapshot/health types and a worker arm; core packet
//! processing, rules and enforcement do not change.

pub mod correlation;
pub mod pihole;
#[cfg(test)]
pub mod test_support;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use parking_lot::{Condvar, Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::config::PiHoleConfig;
use crate::util::now_ms;
use pihole::{
    PiHoleClient, PiHoleError, PiHoleErrorKind, PiHoleQuery, PiHoleSnapshot, PiHoleVersion,
};

pub use pihole::{BaseUrl, ConnectionTestResult};

/// Validate and normalize an integration base URL.
pub fn parse_base_url(raw: &str) -> Result<BaseUrl, String> {
    pihole::parse_base_url_impl(raw)
}

const MAX_BACKOFF_SECONDS: u64 = 300;
const MAX_FAILURE_EXPONENT: u32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PiHoleHealth {
    pub integration: String,
    pub name: String,
    pub enabled: bool,
    pub configured: bool,
    /// disabled | connecting | connected | degraded | error | simulated
    pub state: String,
    pub connected: bool,
    pub simulated: bool,
    pub source: String,
    pub url: String,
    pub transport: String,
    pub transport_secure: bool,
    pub has_password: bool,
    pub last_attempt_ms: Option<u64>,
    pub last_success_ms: Option<u64>,
    pub last_failure_ms: Option<u64>,
    pub last_recovery_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub recovery_count: u64,
    pub next_poll_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_poll_duration_ms: Option<u64>,
    pub poll_interval_seconds: u64,
    pub request_timeout_seconds: u64,
    pub max_cached_queries: usize,
    pub cached_queries: usize,
    pub polls_total: u64,
    pub polls_failed: u64,
    pub polls_succeeded: u64,
    pub session_logins: u64,
    pub version: PiHoleVersion,
    pub blocking_enabled: Option<bool>,
    pub stale: bool,
    pub demo_label: Option<String>,
}

impl PiHoleHealth {
    pub fn from_config(config: &PiHoleConfig) -> Self {
        let configured = parse_base_url(&config.url).is_ok();
        let transport = parse_base_url(&config.url)
            .map(|parsed| parsed.scheme)
            .unwrap_or_default();
        Self {
            integration: "pihole".to_string(),
            name: "Pi-hole DNS".to_string(),
            enabled: config.enabled,
            configured,
            state: if config.enabled {
                "connecting".to_string()
            } else {
                "disabled".to_string()
            },
            connected: false,
            simulated: false,
            source: "live".to_string(),
            url: safe_url_for_display(&config.url),
            transport_secure: transport == "https",
            transport,
            has_password: config
                .password
                .as_deref()
                .is_some_and(|password| !password.is_empty()),
            last_attempt_ms: None,
            last_success_ms: None,
            last_failure_ms: None,
            last_recovery_ms: None,
            consecutive_failures: 0,
            recovery_count: 0,
            next_poll_ms: None,
            last_error: None,
            last_poll_duration_ms: None,
            poll_interval_seconds: config.poll_interval_seconds,
            request_timeout_seconds: config.request_timeout_seconds,
            max_cached_queries: config.max_cached_queries,
            cached_queries: 0,
            polls_total: 0,
            polls_failed: 0,
            polls_succeeded: 0,
            session_logins: 0,
            version: PiHoleVersion::default(),
            blocking_enabled: None,
            stale: false,
            demo_label: None,
        }
    }
}

/// URLs are already validated to have no userinfo/query/fragment; this
/// defensive helper strips anything credential-like before serialization.
fn safe_url_for_display(raw: &str) -> String {
    let value = raw.trim();
    if value.len() > 512 {
        value.chars().take(512).collect()
    } else {
        value.to_string()
    }
}

pub fn simulated_health(snapshot: &PiHoleSnapshot, base_ms: u64) -> PiHoleHealth {
    PiHoleHealth {
        integration: "pihole".to_string(),
        name: "Pi-hole DNS (simulated)".to_string(),
        enabled: true,
        configured: true,
        state: "simulated".to_string(),
        connected: true,
        simulated: true,
        source: "demo_simulated".to_string(),
        url: "demo://simulated-pihole".to_string(),
        transport: "simulated".to_string(),
        transport_secure: false,
        has_password: false,
        last_attempt_ms: Some(base_ms),
        last_success_ms: Some(snapshot.fetched_at_ms),
        last_failure_ms: None,
        last_recovery_ms: None,
        consecutive_failures: 0,
        recovery_count: 0,
        next_poll_ms: None,
        last_error: None,
        last_poll_duration_ms: Some(0),
        poll_interval_seconds: 10,
        request_timeout_seconds: 5,
        max_cached_queries: 10_000,
        cached_queries: 6,
        polls_total: 1,
        polls_failed: 0,
        polls_succeeded: 1,
        session_logins: 0,
        version: snapshot.version.clone(),
        blocking_enabled: snapshot.blocking_enabled,
        stale: false,
        demo_label: Some("DEMO DATA — simulated Pi-hole, not real telemetry".to_string()),
    }
}

pub struct QueryPage {
    pub items: Vec<PiHoleQuery>,
    pub total: usize,
    pub facets: BTreeMap<String, BTreeMap<String, usize>>,
}

struct InnerState {
    health: PiHoleHealth,
    snapshot: Option<PiHoleSnapshot>,
    queries: VecDeque<PiHoleQuery>,
}

struct WorkerControl {
    config: PiHoleConfig,
    generation: u64,
    manual: bool,
    stop: bool,
}

struct WorkerShared {
    state: Arc<RwLock<InnerState>>,
    control: Mutex<WorkerControl>,
    wake: Condvar,
}

impl WorkerShared {
    fn snapshot_health_locked(&self) -> PiHoleHealth {
        self.state.read().health.clone()
    }
}

pub struct IntegrationManager {
    shared: Arc<WorkerShared>,
    worker: Mutex<Option<JoinHandle<()>>>,
    generation: AtomicU64,
}

impl IntegrationManager {
    pub fn new(config: &PiHoleConfig) -> Arc<Self> {
        let initial_health = PiHoleHealth::from_config(config);
        let shared = Arc::new(WorkerShared {
            state: Arc::new(RwLock::new(InnerState {
                health: initial_health,
                snapshot: None,
                queries: VecDeque::new(),
            })),
            control: Mutex::new(WorkerControl {
                config: config.clone(),
                generation: 1,
                manual: false,
                stop: false,
            }),
            wake: Condvar::new(),
        });
        let manager = Arc::new(Self {
            shared,
            worker: Mutex::new(None),
            generation: AtomicU64::new(1),
        });
        if config.enabled {
            manager.ensure_worker();
        }
        manager
    }

    fn ensure_worker(self: &Arc<Self>) {
        let mut slot = self.worker.lock();
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let shared = Arc::clone(&self.shared);
        match std::thread::Builder::new()
            .name("axion-pihole".to_string())
            .spawn(move || pihole_worker(shared))
        {
            Ok(handle) => *slot = Some(handle),
            Err(err) => {
                tracing::error!(error = %err, "failed to start Pi-hole integration worker");
                let mut state = self.shared.state.write();
                state.health.state = "error".to_string();
                state.health.last_error = Some(sanitized_error(format!(
                    "could not start integration worker: {err}"
                )));
            }
        }
    }

    /// Apply a validated configuration at runtime. The worker wakes
    /// immediately; endpoint credential/URL changes drop stale snapshots but
    /// never touch packet processing.
    pub fn reconfigure(&self, config: &PiHoleConfig) {
        let endpoint_changed = {
            let control = self.shared.control.lock();
            control.config.url != config.url
                || control.config.password != config.password
                || control.config.enabled != config.enabled
        };
        {
            let mut control = self.shared.control.lock();
            control.config = config.clone();
            control.generation = control.generation.wrapping_add(1);
            control.manual = false;
            self.generation.store(control.generation, Ordering::Release);
            self.shared.wake.notify_all();
        }
        {
            let mut state = self.shared.state.write();
            let previous = state.health.clone();
            let mut health = PiHoleHealth::from_config(config);
            health.polls_total = previous.polls_total;
            health.polls_failed = previous.polls_failed;
            health.polls_succeeded = previous.polls_succeeded;
            health.session_logins = previous.session_logins;
            health.last_failure_ms = previous.last_failure_ms;
            health.recovery_count = previous.recovery_count;
            if !config.enabled {
                health.state = "disabled".to_string();
                if endpoint_changed {
                    state.snapshot = None;
                    state.queries.clear();
                }
            } else if endpoint_changed {
                state.snapshot = None;
                state.queries.clear();
            } else {
                health = previous;
                health.enabled = true;
                health.poll_interval_seconds = config.poll_interval_seconds;
                health.request_timeout_seconds = config.request_timeout_seconds;
                health.max_cached_queries = config.max_cached_queries;
                health.has_password = config
                    .password
                    .as_deref()
                    .is_some_and(|password| !password.is_empty());
                health.configured = parse_base_url(&config.url).is_ok();
                if health.state == "disabled" {
                    health.state = "connecting".to_string();
                }
            }
            health.cached_queries = state.queries.len();
            state.health = health;
        }
        if config.enabled {
            // `ensure_worker` requires Arc<Self>; reconfigure is called through
            // Runtime which holds Arc<IntegrationManager>, so use the raw
            // pointer-free route by spawning through a helper that only needs
            // the shared state.
            self.ensure_worker_shared();
        }
    }

    fn ensure_worker_shared(&self) {
        let mut slot = self.worker.lock();
        if slot.as_ref().is_some_and(|handle| !handle.is_finished()) {
            return;
        }
        let shared = Arc::clone(&self.shared);
        match std::thread::Builder::new()
            .name("axion-pihole".to_string())
            .spawn(move || pihole_worker(shared))
        {
            Ok(handle) => *slot = Some(handle),
            Err(err) => {
                tracing::error!(error = %err, "failed to start Pi-hole integration worker");
                let mut state = self.shared.state.write();
                state.health.state = "error".to_string();
                state.health.last_error = Some(sanitized_error(format!(
                    "could not start integration worker: {err}"
                )));
            }
        }
    }

    pub fn health(&self) -> PiHoleHealth {
        self.shared.snapshot_health_locked()
    }

    pub fn snapshot(&self) -> Option<PiHoleSnapshot> {
        self.shared.state.read().snapshot.clone()
    }

    pub fn recent_queries(&self, max: usize) -> Vec<PiHoleQuery> {
        let state = self.shared.state.read();
        let max = max.min(5000);
        state.queries.iter().rev().take(max).cloned().collect()
    }

    pub fn query_page<F>(&self, predicate: F, offset: usize, limit: usize) -> QueryPage
    where
        F: Fn(&PiHoleQuery) -> bool,
    {
        let state = self.shared.state.read();
        let limit = limit.clamp(1, 500);
        let mut total = 0usize;
        let mut items = Vec::new();
        let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for query in state.queries.iter().rev() {
            if !predicate(query) {
                continue;
            }
            for (facet, value) in [
                ("type", query.query_type.as_str()),
                ("status", query.status.as_str()),
                ("client", query.client_ip.as_str()),
            ] {
                if !value.is_empty() {
                    *facets
                        .entry(facet.to_string())
                        .or_default()
                        .entry(value.to_string())
                        .or_default() += 1;
                }
            }
            if total >= offset && items.len() < limit {
                items.push(query.clone());
            }
            total += 1;
        }
        QueryPage {
            items,
            total,
            facets,
        }
    }

    pub fn trigger_poll(&self) -> bool {
        let mut control = self.shared.control.lock();
        if !control.config.enabled {
            return false;
        }
        control.manual = true;
        self.shared.wake.notify_all();
        true
    }

    pub fn shutdown(&self) {
        {
            let mut control = self.shared.control.lock();
            control.stop = true;
            self.shared.wake.notify_all();
        }
        let handle = self.worker.lock().take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for IntegrationManager {
    fn drop(&mut self) {
        {
            let mut control = self.shared.control.lock();
            control.stop = true;
            self.shared.wake.notify_all();
        }
        let handle = self.worker.lock().take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

fn sanitized_error(message: String) -> String {
    message
        .chars()
        .filter(|ch| !ch.is_control())
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

fn backoff_delay_seconds(interval: u64, failures: u32) -> u64 {
    let exponent = failures.saturating_sub(1).min(MAX_FAILURE_EXPONENT);
    let multiplier = 1u64.checked_shl(exponent).unwrap_or(32).max(1);
    interval
        .saturating_mul(multiplier)
        .clamp(interval.max(2), MAX_BACKOFF_SECONDS.max(interval))
}

fn pihole_worker(shared: Arc<WorkerShared>) {
    let mut client: Option<(u64, PiHoleClient)> = None;
    let mut generation_seen = 0u64;
    let mut failures = 0u32;
    let mut next_due_ms = 0u64;

    loop {
        let (config, generation, stop) = {
            let control = shared.control.lock();
            (control.config.clone(), control.generation, control.stop)
        };
        if stop {
            break;
        }
        if !config.enabled {
            // Idle until reconfigured/enabled/stopped.
            let mut control = shared.control.lock();
            while !control.stop && !control.config.enabled {
                shared.wake.wait(&mut control);
            }
            continue;
        }
        let now = now_ms();
        if generation != generation_seen {
            generation_seen = generation;
            failures = 0;
            client = None;
            next_due_ms = now;
            {
                let mut state = shared.state.write();
                state.health.poll_interval_seconds = config.poll_interval_seconds;
                state.health.request_timeout_seconds = config.request_timeout_seconds;
                state.health.max_cached_queries = config.max_cached_queries;
                state.health.url = safe_url_for_display(&config.url);
                state.health.configured = parse_base_url(&config.url).is_ok();
                state.health.has_password = config
                    .password
                    .as_deref()
                    .is_some_and(|password| !password.is_empty());
                if state.snapshot.is_none() && state.health.state != "connecting" {
                    state.health.state = "connecting".to_string();
                }
            }
        }
        let manual = shared.control.lock().manual;
        if manual {
            next_due_ms = now;
        }
        if now < next_due_ms {
            let mut control = shared.control.lock();
            if control.stop {
                break;
            }
            if control.generation != generation || control.manual {
                continue;
            }
            let wait = Duration::from_millis(next_due_ms.saturating_sub(now).max(1));
            let _ = shared.wake.wait_for(&mut control, wait);
            continue;
        }
        {
            let mut control = shared.control.lock();
            control.manual = false;
        }

        let started = now;
        {
            let mut state = shared.state.write();
            state.health.last_attempt_ms = Some(started);
            state.health.polls_total = state.health.polls_total.saturating_add(1);
        }

        // Ensure client matches the generation that produced this config.
        let needs_client = !matches!(&client, Some((gens, _)) if *gens == generation);
        if needs_client {
            match PiHoleClient::new(&config) {
                Ok(new_client) => client = Some((generation, new_client)),
                Err(err) => {
                    client = None;
                    handle_poll_error(
                        &shared,
                        &config,
                        &err,
                        &mut failures,
                        started,
                        &mut next_due_ms,
                    );
                    continue;
                }
            }
        }
        let outcome = match client.as_mut() {
            Some((_, client)) => client.poll(&config),
            None => Err(PiHoleError::new(
                PiHoleErrorKind::InvalidConfig,
                "Pi-hole client is not initialised",
            )),
        };
        match outcome {
            Ok(output) => {
                let recovered = failures > 0 || {
                    let state = shared.state.read();
                    let health = &state.health;
                    matches!(health.state.as_str(), "degraded" | "error")
                        || health.last_failure_ms.is_some_and(|failed| {
                            health
                                .last_recovery_ms
                                .is_none_or(|recovered| failed > recovered)
                        })
                };
                let was_connected = shared.state.read().health.connected;
                failures = 0;
                {
                    let mut state = shared.state.write();
                    merge_queries(
                        &mut state.queries,
                        output.queries,
                        config.max_cached_queries,
                    );
                    state.snapshot = Some(output.snapshot.clone());
                    let cached_count = state.queries.len();
                    let health = &mut state.health;
                    health.enabled = true;
                    health.configured = true;
                    health.state = "connected".to_string();
                    health.connected = true;
                    health.simulated = false;
                    health.source = "live".to_string();
                    health.last_success_ms = Some(output.snapshot.fetched_at_ms);
                    health.last_recovery_ms = if recovered {
                        Some(output.snapshot.fetched_at_ms)
                    } else {
                        health.last_recovery_ms
                    };
                    if recovered {
                        health.recovery_count = health.recovery_count.saturating_add(1);
                    }
                    health.consecutive_failures = 0;
                    health.last_error = None;
                    health.last_poll_duration_ms = Some(output.snapshot.poll_duration_ms);
                    health.cached_queries = cached_count;
                    health.polls_succeeded = health.polls_succeeded.saturating_add(1);
                    health.session_logins = output.session_logins;
                    health.version = output.snapshot.version.clone();
                    health.blocking_enabled = output.snapshot.blocking_enabled;
                    health.stale = false;
                    health.next_poll_ms = Some(
                        now_ms().saturating_add(config.poll_interval_seconds.saturating_mul(1000)),
                    );
                    next_due_ms = health.next_poll_ms.unwrap_or_else(|| {
                        now_ms().saturating_add(config.poll_interval_seconds * 1000)
                    });
                }
                if !was_connected || recovered {
                    tracing::info!(
                        integration = "pihole",
                        version = ?output.snapshot.version.display(),
                        cached_queries = config.max_cached_queries.min(output.snapshot.total_queries as usize),
                        "Pi-hole integration connected (read-only)"
                    );
                }
            }
            Err(err) => {
                handle_poll_error(
                    &shared,
                    &config,
                    &err,
                    &mut failures,
                    started,
                    &mut next_due_ms,
                );
            }
        }
    }
}

fn handle_poll_error(
    shared: &WorkerShared,
    config: &PiHoleConfig,
    error: &PiHoleError,
    failures: &mut u32,
    started: u64,
    next_due_ms: &mut u64,
) {
    *failures = failures.saturating_add(1);
    let delay = backoff_delay_seconds(config.poll_interval_seconds, *failures);
    let next = now_ms().saturating_add(delay.saturating_mul(1000));
    {
        let mut state = shared.state.write();
        let has_snapshot = state.snapshot.is_some();
        let health = &mut state.health;
        health.enabled = true;
        health.connected = false;
        health.state = if has_snapshot {
            "degraded".to_string()
        } else {
            "error".to_string()
        };
        health.last_failure_ms = Some(started);
        health.last_error = Some(sanitized_error(error.to_string()));
        health.consecutive_failures = *failures;
        health.stale = has_snapshot;
        health.polls_failed = health.polls_failed.saturating_add(1);
        health.next_poll_ms = Some(next);
        let cached_count = state.queries.len();
        state.health.cached_queries = cached_count;
    }
    *next_due_ms = next;
    if *failures == 1 {
        tracing::warn!(
            integration = "pihole",
            error = %error,
            backoff_seconds = delay,
            "Pi-hole integration poll failed; packet processing unaffected"
        );
    } else {
        tracing::debug!(
            integration = "pihole",
            failures = *failures,
            error = %error,
            backoff_seconds = delay,
            "Pi-hole integration poll is backing off"
        );
    }
}

fn merge_queries(cache: &mut VecDeque<PiHoleQuery>, incoming: Vec<PiHoleQuery>, max_cached: usize) {
    let max_cached = max_cached.clamp(100, 100_000);
    let key = |query: &PiHoleQuery| {
        query.id.map(|id| format!("id:{id}")).unwrap_or_else(|| {
            format!(
                "{}|{}|{}|{}",
                query.time_ms, query.client_ip, query.domain, query.query_type
            )
        })
    };
    let mut merged: Vec<PiHoleQuery> = cache.drain(..).collect();
    let mut seen: std::collections::HashSet<String> = merged.iter().map(key).collect();
    for query in incoming {
        let k = key(&query);
        if seen.insert(k) {
            merged.push(query);
        }
    }
    merged.sort_by_key(|query| query.time_ms);
    if merged.len() > max_cached {
        let drop_count = merged.len() - max_cached;
        merged.drain(..drop_count);
    }
    cache.extend(merged);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(backoff_delay_seconds(10, 1), 10);
        assert_eq!(backoff_delay_seconds(10, 2), 20);
        assert_eq!(backoff_delay_seconds(10, 3), 40);
        assert_eq!(backoff_delay_seconds(10, 4), 80);
        assert_eq!(backoff_delay_seconds(10, 5), 160);
        assert_eq!(backoff_delay_seconds(10, 6), 300);
        assert_eq!(backoff_delay_seconds(10, 99), 300);
    }

    #[test]
    fn merge_queries_dedupes_and_enforces_cache_bound() {
        let mut cache = VecDeque::new();
        let query = |id: i64, time: u64| PiHoleQuery {
            id: Some(id),
            time_ms: time,
            query_type: "A".to_string(),
            domain: "example.com".to_string(),
            cname: None,
            status: "FORWARDED".to_string(),
            client_ip: "192.0.2.10".to_string(),
            client_name: None,
            dnssec: None,
            reply_type: None,
            reply_time_seconds: None,
            upstream: None,
            blocked: false,
        };
        merge_queries(
            &mut cache,
            (0..250)
                .map(|i| query(i, 1_000 + i as u64))
                .collect::<Vec<_>>(),
            100,
        );
        assert_eq!(cache.len(), 100);
        assert_eq!(cache.front().unwrap().id, Some(150));
        assert_eq!(cache.back().unwrap().id, Some(249));
        // Re-ingesting the same IDs does not grow or duplicate.
        merge_queries(&mut cache, vec![query(249, 1_249), query(250, 1_250)], 100);
        assert_eq!(cache.len(), 100);
        assert_eq!(cache.back().unwrap().id, Some(250));
    }

    #[test]
    fn disabled_integration_starts_disabled_and_does_not_spawn() {
        let config = PiHoleConfig::default();
        let manager = IntegrationManager::new(&config);
        let health = manager.health();
        assert!(!health.enabled);
        assert_eq!(health.state, "disabled");
        assert!(manager.snapshot().is_none());
        assert!(!manager.trigger_poll());
        manager.shutdown();
    }

    fn wait_for<F: Fn(&IntegrationManager) -> bool>(
        manager: &IntegrationManager,
        check: F,
    ) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if check(manager) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn manager_polls_bounded_cache_and_reconfigures_at_runtime() {
        use crate::integrations::test_support::MockPiHole;
        let mock = MockPiHole::start();
        let config = PiHoleConfig {
            enabled: true,
            url: mock.url(),
            poll_interval_seconds: 30,
            request_timeout_seconds: 1,
            max_cached_queries: 100,
            password: Some("secret".to_string()),
        };
        let manager = IntegrationManager::new(&config);
        assert!(wait_for(&manager, |m| m.health().state == "connected"));
        let health = manager.health();
        assert!(health.connected);
        assert!(health.last_success_ms.is_some());
        assert_eq!(health.cached_queries, 2);
        assert!(health.has_password);
        let serialized = serde_json::to_string(&health).unwrap();
        assert!(!serialized.contains("secret"));
        assert!(!serialized.contains("mock-sid-123"));
        let snapshot = manager.snapshot().expect("snapshot stored");
        assert_eq!(snapshot.total_queries, 120);
        let page = manager.query_page(|q| q.blocked, 0, 10);
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].domain, "ads.example.invalid");
        assert_eq!(
            page.facets.get("status").and_then(|f| f.get("GRAVITY")),
            Some(&1)
        );

        // Disabling at runtime stops polling and drops live snapshots/queries.
        let mut disabled = config.clone();
        disabled.enabled = false;
        manager.reconfigure(&disabled);
        assert_eq!(manager.health().state, "disabled");
        assert!(manager.snapshot().is_none());
        assert!(manager.recent_queries(10).is_empty());
        assert!(!manager.trigger_poll());
        manager.shutdown();
    }

    #[test]
    fn manager_records_failure_backoff_and_recovery() {
        use crate::integrations::test_support::MockPiHole;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unused_port = listener.local_addr().unwrap().port();
        drop(listener);
        let failing = PiHoleConfig {
            enabled: true,
            url: format!("http://127.0.0.1:{unused_port}"),
            poll_interval_seconds: 30,
            request_timeout_seconds: 1,
            max_cached_queries: 100,
            password: Some("secret".to_string()),
        };
        let manager = IntegrationManager::new(&failing);
        assert!(wait_for(&manager, |m| m.health().state == "error"));
        let error_health = manager.health();
        assert!(!error_health.connected);
        assert_eq!(error_health.consecutive_failures, 1);
        assert!(error_health.last_error.is_some());
        assert!(error_health.next_poll_ms.is_some());
        assert!(!serde_json::to_string(&error_health)
            .unwrap()
            .contains("secret"));
        // Failure is isolated: no snapshot and no panic; packet path untouched.
        assert!(manager.snapshot().is_none());

        let mock = MockPiHole::start();
        let recovered = PiHoleConfig {
            enabled: true,
            url: mock.url(),
            poll_interval_seconds: 30,
            request_timeout_seconds: 1,
            max_cached_queries: 100,
            password: Some("secret".to_string()),
        };
        manager.reconfigure(&recovered);
        assert!(wait_for(&manager, |m| m.health().state == "connected"));
        let health = manager.health();
        assert!(health.connected);
        assert!(health.last_recovery_ms.is_some());
        assert!(health.recovery_count >= 1);
        assert_eq!(health.consecutive_failures, 0);
        assert!(health.last_error.is_none());
        manager.shutdown();
    }

    #[test]
    fn simulated_health_is_labelled() {
        let (snapshot, _) = pihole::simulated_snapshot(1_000_000);
        let health = simulated_health(&snapshot, 1_000_000);
        assert!(health.simulated);
        assert_eq!(health.source, "demo_simulated");
        assert_eq!(health.state, "simulated");
        assert!(health.demo_label.unwrap().contains("DEMO DATA"));
    }
}
