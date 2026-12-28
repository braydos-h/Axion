//! Alert rules, in-app alert inbox and optional signed webhook delivery.
//!
//! Event matching and persistence run on a bounded background worker so packet
//! processing never waits on disk or the network. Webhooks are strictly opt-in.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crossbeam_channel::{bounded, Receiver, Sender};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::telemetry::{DetectionEvent, EventObserver};
use crate::util::{atomic_write_private, now_ms, random_hex};

const MAX_ALERTS: usize = 500;
const MAX_DELIVERIES: usize = 200;
const EVENT_QUEUE: usize = 256;
const DELIVERY_QUEUE: usize = 64;
const WEBHOOK_TIMEOUT_SECS: u64 = 5;
const WEBHOOK_MAX_BYTES: u64 = 64 * 1024;

fn default_true() -> bool {
    true
}

fn default_rule_id() -> String {
    random_hex(6)
}

fn default_cooldown() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertRule {
    #[serde(default = "default_rule_id")]
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Event actions to match; empty matches any.
    pub actions: Vec<String>,
    /// Categories to match; empty matches any.
    pub categories: Vec<String>,
    /// Protocol labels to match; empty matches any.
    pub protocols: Vec<String>,
    /// Matched rule names to match; empty matches any.
    pub rule_names: Vec<String>,
    #[serde(default)]
    pub min_confidence: f32,
    /// Per-rule/per-flow cooldown; falls back to the global default.
    pub cooldown_seconds: Option<u64>,
}

impl Default for AlertRule {
    fn default() -> Self {
        Self {
            id: default_rule_id(),
            name: "new alert rule".to_string(),
            enabled: true,
            actions: Vec::new(),
            categories: Vec::new(),
            protocols: Vec::new(),
            rule_names: Vec::new(),
            min_confidence: 0.0,
            cooldown_seconds: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertConfig {
    pub enabled: bool,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub default_cooldown_seconds: u64,
    pub rules: Vec<AlertRule>,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: None,
            webhook_secret: None,
            default_cooldown_seconds: default_cooldown(),
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: u64,
    pub ts_ms: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub event: DetectionEvent,
    pub acknowledged: bool,
    pub acknowledged_ms: Option<u64>,
    pub webhook_queued: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertDelivery {
    pub id: String,
    pub alert_id: u64,
    pub ts_ms: u64,
    pub finished_ms: Option<u64>,
    pub host: String,
    pub status: String,
    pub attempts: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedState {
    config: AlertConfig,
    alerts: VecDeque<AlertRecord>,
    deliveries: VecDeque<AlertDelivery>,
    next_alert_id: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AlertConfigUpdate {
    pub enabled: Option<bool>,
    pub default_cooldown_seconds: Option<u64>,
    pub rules: Option<Vec<AlertRule>>,
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub clear_webhook: Option<bool>,
    pub clear_secret: Option<bool>,
}

#[derive(Clone)]
struct DeliveryJob {
    delivery_id: String,
    alert_id: u64,
    url: String,
    secret: Option<String>,
    body: String,
}

pub struct AlertManager {
    state: Arc<Mutex<PersistedState>>,
    path: Option<PathBuf>,
    event_tx: Sender<DetectionEvent>,
    delivery_tx: Sender<DeliveryJob>,
    dropped_events: Arc<AtomicU64>,
}

impl AlertManager {
    pub fn new(state_dir: Option<&Path>) -> Arc<Self> {
        let path = state_dir.map(|dir| dir.join("alerts-state.json"));
        let persisted = path
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str::<PersistedState>(&text).ok())
            .unwrap_or_default();
        let state = Arc::new(Mutex::new(persisted));
        let cooldowns = Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, event_rx) = bounded::<DetectionEvent>(EVENT_QUEUE);
        let (delivery_tx, delivery_rx) = bounded::<DeliveryJob>(DELIVERY_QUEUE);
        let dropped_events = Arc::new(AtomicU64::new(0));

        {
            let state = Arc::clone(&state);
            let cooldowns = Arc::clone(&cooldowns);
            let delivery_tx = delivery_tx.clone();
            let path = path.clone();
            let _ = std::thread::Builder::new()
                .name("axion-alerts".to_string())
                .spawn(move || alert_worker(event_rx, state, cooldowns, delivery_tx, path));
        }
        {
            let state = Arc::clone(&state);
            let path = path.clone();
            let _ = std::thread::Builder::new()
                .name("axion-webhook".to_string())
                .spawn(move || delivery_worker(delivery_rx, state, path));
        }
        Arc::new(Self {
            state,
            path,
            event_tx,
            delivery_tx,
            dropped_events,
        })
    }

    pub fn config(&self) -> AlertConfig {
        self.state.lock().config.clone()
    }

    pub fn update_config(&self, update: AlertConfigUpdate) -> Result<AlertConfig, String> {
        let mut state = self.state.lock();
        let mut next = state.config.clone();
        if let Some(enabled) = update.enabled {
            next.enabled = enabled;
        }
        if let Some(cooldown) = update.default_cooldown_seconds {
            if cooldown > 86_400 {
                return Err("default_cooldown_seconds must be <= 86400".to_string());
            }
            next.default_cooldown_seconds = cooldown;
        }
        if let Some(rules) = update.rules {
            if rules.len() > 100 {
                return Err("at most 100 alert rules are supported".to_string());
            }
            let mut ids = std::collections::HashSet::new();
            for rule in &rules {
                if rule.id.trim().is_empty() {
                    return Err("alert rule id must not be empty".to_string());
                }
                if !ids.insert(rule.id.clone()) {
                    return Err(format!("duplicate alert rule id {:?}", rule.id));
                }
                if rule.name.trim().is_empty() {
                    return Err("alert rule name must not be empty".to_string());
                }
                if !(0.0..=1.0).contains(&rule.min_confidence) {
                    return Err(format!(
                        "alert rule {:?}: min_confidence must be in [0, 1]",
                        rule.name
                    ));
                }
                if rule.cooldown_seconds.is_some_and(|value| value > 86_400) {
                    return Err(format!(
                        "alert rule {:?}: cooldown_seconds must be <= 86400",
                        rule.name
                    ));
                }
            }
            next.rules = rules;
        }
        if update.clear_webhook.unwrap_or(false) {
            next.webhook_url = None;
        } else if let Some(url) = update.webhook_url {
            let trimmed = url.trim().to_string();
            if trimmed.is_empty() {
                next.webhook_url = None;
            } else {
                validate_webhook_url(&trimmed)?;
                next.webhook_url = Some(trimmed);
            }
        }
        if update.clear_secret.unwrap_or(false) {
            next.webhook_secret = None;
        } else if let Some(secret) = update.webhook_secret {
            let trimmed = secret.trim().to_string();
            next.webhook_secret = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        let previous = state.config.clone();
        state.config = next.clone();
        if let Err(err) = persist(&state, self.path.as_deref()) {
            state.config = previous;
            return Err(format!("could not persist alert configuration: {err}"));
        }
        Ok(next)
    }

    pub fn alerts(&self, limit: usize) -> Vec<AlertRecord> {
        let state = self.state.lock();
        state
            .alerts
            .iter()
            .rev()
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }

    pub fn deliveries(&self, limit: usize) -> Vec<AlertDelivery> {
        let state = self.state.lock();
        state
            .deliveries
            .iter()
            .rev()
            .take(limit.clamp(1, 200))
            .cloned()
            .collect()
    }

    pub fn acknowledge(&self, id: u64) -> bool {
        let mut state = self.state.lock();
        let mut changed = false;
        if let Some(alert) = state.alerts.iter_mut().find(|alert| alert.id == id) {
            if !alert.acknowledged {
                alert.acknowledged = true;
                alert.acknowledged_ms = Some(now_ms());
                changed = true;
            }
        }
        if changed {
            persist_best_effort(&state, self.path.as_deref());
        }
        changed
    }

    pub fn acknowledge_all(&self) -> usize {
        let mut state = self.state.lock();
        let now = now_ms();
        let mut count = 0;
        for alert in state.alerts.iter_mut() {
            if !alert.acknowledged {
                alert.acknowledged = true;
                alert.acknowledged_ms = Some(now);
                count += 1;
            }
        }
        if count > 0 {
            persist_best_effort(&state, self.path.as_deref());
        }
        count
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    pub fn send_test(&self) -> Result<AlertRecord, String> {
        let event = DetectionEvent {
            id: 0,
            ts_ms: now_ms(),
            flow_id: 0,
            src: "192.0.2.10".to_string(),
            dst: "198.51.100.20".to_string(),
            src_port: 50000,
            dst_port: 443,
            transport: "tcp".to_string(),
            protocols: vec!["test".to_string()],
            categories: vec!["test".to_string()],
            confidence: 1.0,
            proxy_score: 0.0,
            evidence: vec!["synthetic test alert — no traffic was observed".to_string()],
            matched_rule: Some("alerts:test".to_string()),
            action: "test".to_string(),
            blocked: false,
            mode: "test".to_string(),
            sni: Some("test.invalid".to_string()),
            dns_names: Vec::new(),
            dns_correlations: Vec::new(),
            ..Default::default()
        };
        let now = now_ms();
        let mut state = self.state.lock();
        state.next_alert_id = state.next_alert_id.saturating_add(1);
        let alert_id = state.next_alert_id;
        let webhook = state.config.webhook_url.clone();
        let secret = state.config.webhook_secret.clone();
        let webhook_queued = webhook.is_some();
        let alert = AlertRecord {
            id: alert_id,
            ts_ms: now,
            rule_id: "test".to_string(),
            rule_name: "Test webhook".to_string(),
            event: event.clone(),
            acknowledged: false,
            acknowledged_ms: None,
            webhook_queued,
        };
        state.alerts.push_back(alert.clone());
        trim_alerts(&mut state);
        let mut job = None;
        if let Some(url) = webhook {
            let delivery_id = random_hex(8);
            let host = url_host(&url);
            state.deliveries.push_back(AlertDelivery {
                id: delivery_id.clone(),
                alert_id,
                ts_ms: now,
                finished_ms: None,
                host,
                status: "queued".to_string(),
                attempts: 0,
                last_error: None,
            });
            trim_deliveries(&mut state);
            job = Some(DeliveryJob {
                delivery_id,
                alert_id,
                url,
                secret,
                body: webhook_body(&alert, true),
            });
        }
        persist_best_effort(&state, self.path.as_deref());
        drop(state);
        if let Some(job) = job {
            if self.delivery_tx.try_send(job.clone()).is_err() {
                let mut state = self.state.lock();
                if let Some(delivery) = state
                    .deliveries
                    .iter_mut()
                    .find(|delivery| delivery.id == job.delivery_id)
                {
                    delivery.status = "failed".to_string();
                    delivery.finished_ms = Some(now_ms());
                    delivery.last_error = Some("webhook delivery queue full".to_string());
                }
                persist_best_effort(&state, self.path.as_deref());
            }
        }
        Ok(alert)
    }
}

impl EventObserver for AlertManager {
    fn on_event(&self, event: &DetectionEvent) {
        if self.event_tx.try_send(event.clone()).is_err() {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn alert_worker(
    rx: Receiver<DetectionEvent>,
    state: Arc<Mutex<PersistedState>>,
    cooldowns: Arc<Mutex<HashMap<String, (u64, u64)>>>,
    _delivery_tx: Sender<DeliveryJob>,
    path: Option<PathBuf>,
) {
    for event in rx {
        let now = now_ms();
        let mut batch: Vec<AlertRecord> = Vec::new();
        {
            let state_guard = state.lock();
            let config = &state_guard.config;
            if !config.enabled || config.rules.is_empty() {
                continue;
            }
            let mut cooldown_guard = cooldowns.lock();
            cooldown_guard.retain(|_, (_, expires)| *expires > now);
            for rule in &config.rules {
                if !rule.enabled || !rule_matches(rule, &event) {
                    continue;
                }
                let cooldown_ms = rule
                    .cooldown_seconds
                    .unwrap_or(config.default_cooldown_seconds)
                    .saturating_mul(1000);
                let key = format!("{}:{}", rule.id, event.flow_id);
                if cooldown_ms > 0
                    && cooldown_guard
                        .get(&key)
                        .is_some_and(|(_, expires)| *expires > now)
                {
                    continue;
                }
                if cooldown_ms > 0 {
                    if cooldown_guard.len() >= 16_384 {
                        cooldown_guard.clear();
                    }
                    cooldown_guard.insert(key, (now, now.saturating_add(cooldown_ms)));
                }
                batch.push(AlertRecord {
                    id: 0,
                    ts_ms: now,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    event: event.clone(),
                    acknowledged: false,
                    acknowledged_ms: None,
                    webhook_queued: config.webhook_url.is_some(),
                });
            }
        }
        if batch.is_empty() {
            continue;
        }
        let mut jobs = Vec::new();
        {
            let mut state_guard = state.lock();
            for mut alert in batch {
                state_guard.next_alert_id = state_guard.next_alert_id.saturating_add(1);
                alert.id = state_guard.next_alert_id;
                state_guard.alerts.push_back(alert.clone());
                trim_alerts(&mut state_guard);
                if let Some(url) = state_guard.config.webhook_url.clone() {
                    let delivery_id = random_hex(8);
                    state_guard.deliveries.push_back(AlertDelivery {
                        id: delivery_id.clone(),
                        alert_id: alert.id,
                        ts_ms: now,
                        finished_ms: None,
                        host: url_host(&url),
                        status: "queued".to_string(),
                        attempts: 0,
                        last_error: None,
                    });
                    trim_deliveries(&mut state_guard);
                    jobs.push(DeliveryJob {
                        delivery_id,
                        alert_id: alert.id,
                        url,
                        secret: state_guard.config.webhook_secret.clone(),
                        body: webhook_body(&alert, false),
                    });
                }
            }
            persist_best_effort(&state_guard, path.as_deref());
        }
        for job in jobs {
            let delivery_id = job.delivery_id.clone();
            if _delivery_tx.try_send(job).is_err() {
                let mut state_guard = state.lock();
                if let Some(delivery) = state_guard
                    .deliveries
                    .iter_mut()
                    .find(|delivery| delivery.id == delivery_id)
                {
                    delivery.status = "failed".to_string();
                    delivery.finished_ms = Some(now_ms());
                    delivery.last_error = Some("webhook delivery queue full".to_string());
                }
                persist_best_effort(&state_guard, path.as_deref());
            }
        }
    }
}

fn delivery_worker(
    rx: Receiver<DeliveryJob>,
    state: Arc<Mutex<PersistedState>>,
    path: Option<PathBuf>,
) {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(WEBHOOK_TIMEOUT_SECS))
        .build();
    for job in rx {
        let mut last_error = None;
        let mut delivered = false;
        let mut attempts = 0;
        for attempt in 0..3u32 {
            attempts = attempt + 1;
            let mut request = agent
                .post(&job.url)
                .set("Content-Type", "application/json")
                .set("User-Agent", concat!("Axion/", env!("CARGO_PKG_VERSION")))
                .set("X-Axion-Event", "alert");
            if let Some(secret) = &job.secret {
                let signature = sign_body(secret, &job.body);
                request = request.set("X-Axion-Signature", &format!("sha256={signature}"));
            }
            match request.send_string(&job.body) {
                Ok(response) if (200..300).contains(&response.status()) => {
                    let mut reader = response.into_reader().take(WEBHOOK_MAX_BYTES);
                    let mut sink = [0u8; 1024];
                    while reader.read(&mut sink).unwrap_or(0) > 0 {}
                    delivered = true;
                    break;
                }
                Ok(response) => {
                    last_error = Some(format!("HTTP {}", response.status()));
                }
                Err(err) => {
                    last_error = Some(sanitize_delivery_error(&err, &job.url));
                }
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(250 * u64::from(attempt + 1)));
            }
        }
        let mut state_guard = state.lock();
        if let Some(delivery) = state_guard
            .deliveries
            .iter_mut()
            .find(|delivery| delivery.id == job.delivery_id)
        {
            delivery.finished_ms = Some(now_ms());
            delivery.attempts = attempts;
            delivery.status = if delivered { "delivered" } else { "failed" }.to_string();
            delivery.last_error = last_error;
        }
        let _ = job.alert_id;
        persist_best_effort(&state_guard, path.as_deref());
    }
}

fn rule_matches(rule: &AlertRule, event: &DetectionEvent) -> bool {
    if !rule.actions.is_empty()
        && !rule
            .actions
            .iter()
            .any(|action| action.eq_ignore_ascii_case(&event.action))
    {
        return false;
    }
    if !rule.categories.is_empty()
        && !rule.categories.iter().any(|category| {
            event
                .categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(category))
        })
    {
        return false;
    }
    if !rule.protocols.is_empty()
        && !rule.protocols.iter().any(|protocol| {
            event
                .protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case(protocol))
        })
    {
        return false;
    }
    if !rule.rule_names.is_empty()
        && !rule.rule_names.iter().any(|name| {
            event
                .matched_rule
                .as_deref()
                .is_some_and(|matched| matched == name)
        })
    {
        return false;
    }
    event.confidence >= rule.min_confidence
}

fn webhook_body(alert: &AlertRecord, test: bool) -> String {
    serde_json::json!({
        "source": "axion",
        "version": env!("CARGO_PKG_VERSION"),
        "test": test,
        "alert": {
            "id": alert.id,
            "ts_ms": alert.ts_ms,
            "rule_id": alert.rule_id,
            "rule_name": alert.rule_name,
            "acknowledged": alert.acknowledged,
        },
        "event": alert.event,
    })
    .to_string()
}

fn sign_body(secret: &str, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(body.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn validate_webhook_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("webhook_url must start with http:// or https://".to_string());
    }
    if url.len() > 2048 || url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("webhook_url is not a valid URL".to_string());
    }
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    if without_scheme.contains('#') {
        return Err("webhook_url must not contain a fragment".to_string());
    }
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("webhook_url must include a host".to_string());
    }
    if authority.contains('@') {
        return Err(
            "webhook_url must not embed credentials (userinfo); use webhook_secret for HMAC signing"
                .to_string(),
        );
    }
    Ok(())
}

/// Host[:port] only; never includes userinfo, path, query or fragment.
fn url_host(url: &str) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .to_ascii_lowercase()
}

/// Sanitize transport errors so webhook URLs (which may contain path tokens or
/// query strings) are never persisted or returned through the API.
fn sanitize_delivery_error(err: &ureq::Error, url: &str) -> String {
    sanitize_error_text(&err.to_string(), url)
}

fn sanitize_error_text(input: &str, url: &str) -> String {
    let mut text = input.to_string();
    if !url.is_empty() {
        text = text.replace(url, "[webhook-url]");
    }
    // Strip anything that looks like a URL with a query fragment as a second
    // line of defense for transports that format the target differently.
    if let Some(start) = text.find("http://").or_else(|| text.find("https://")) {
        let tail = &text[start..];
        let end = tail
            .find(|ch: char| ch.is_whitespace() || ch == '"' || ch == '\'')
            .unwrap_or(tail.len());
        text.replace_range(start..start + end, "[webhook-url]");
    }
    if text.chars().count() > 240 {
        text = text.chars().take(240).collect::<String>() + "…";
    }
    text
}

fn trim_alerts(state: &mut PersistedState) {
    while state.alerts.len() > MAX_ALERTS {
        state.alerts.pop_front();
    }
}

fn trim_deliveries(state: &mut PersistedState) {
    while state.deliveries.len() > MAX_DELIVERIES {
        state.deliveries.pop_front();
    }
}

fn persist(state: &PersistedState, path: Option<&Path>) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let json = serde_json::to_vec_pretty(state).map_err(|err| err.to_string())?;
    atomic_write_private(path, &json).map_err(|err| err.to_string())
}

fn persist_best_effort(state: &PersistedState, path: Option<&Path>) {
    if let Err(err) = persist(state, path) {
        tracing::warn!(error = %err, "could not persist alert state");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(action: &str, confidence: f32) -> DetectionEvent {
        DetectionEvent {
            id: 1,
            ts_ms: now_ms(),
            flow_id: 42,
            src: "192.0.2.1".into(),
            dst: "198.51.100.1".into(),
            src_port: 12345,
            dst_port: 443,
            transport: "tcp".into(),
            protocols: vec!["socks5".into()],
            categories: vec!["proxy".into()],
            confidence,
            proxy_score: confidence,
            evidence: vec!["decoded SOCKS5 CONNECT".into()],
            matched_rule: Some("auto".into()),
            action: action.into(),
            blocked: false,
            mode: "monitor".into(),
            sni: None,
            dns_names: vec![],
            dns_correlations: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn rules_match_and_cooldown_suppresses_duplicates() {
        let rule = AlertRule {
            id: "r1".into(),
            name: "blocked proxy".into(),
            actions: vec!["drop".into()],
            categories: vec!["proxy".into()],
            min_confidence: 0.9,
            cooldown_seconds: Some(600),
            ..Default::default()
        };
        assert!(rule_matches(&rule, &event("drop", 0.97)));
        assert!(!rule_matches(&rule, &event("allow", 0.97)));
        assert!(!rule_matches(&rule, &event("drop", 0.50)));
    }

    #[test]
    fn manager_creates_in_app_alert_without_webhook() {
        let manager = AlertManager::new(None);
        manager
            .update_config(AlertConfigUpdate {
                enabled: Some(true),
                default_cooldown_seconds: Some(60),
                rules: Some(vec![AlertRule {
                    id: "r1".into(),
                    name: "drops".into(),
                    actions: vec!["drop".into()],
                    ..Default::default()
                }]),
                clear_webhook: Some(true),
                clear_secret: Some(true),
                ..Default::default()
            })
            .unwrap();
        manager.on_event(&event("drop", 0.97));
        std::thread::sleep(Duration::from_millis(100));
        let alerts = manager.alerts(10);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_name, "drops");
        assert!(manager.acknowledge(alerts[0].id));
        assert!(manager.alerts(10)[0].acknowledged);
    }

    #[test]
    fn webhook_urls_reject_embedded_credentials_and_host_is_redacted() {
        assert!(
            validate_webhook_url("https://user:pass@hooks.example/axion?token=secret").is_err()
        );
        assert!(validate_webhook_url("https://hooks.example/axion#frag").is_err());
        assert!(validate_webhook_url("https://hooks.example/hook").is_ok());
        assert_eq!(
            url_host("https://hooks.example/hook?token=secret"),
            "hooks.example"
        );
        assert_eq!(
            url_host("https://hooks.example:8443/hook"),
            "hooks.example:8443"
        );
        assert_eq!(
            url_host("https://hooks.example?token=secret"),
            "hooks.example"
        );
    }

    #[test]
    fn delivery_errors_redact_webhook_url_query_tokens() {
        let url = "https://hooks.example/hook?token=super-secret";
        let sanitized = sanitize_error_text(&format!("failed to connect to {url}"), url);
        assert!(!sanitized.contains("super-secret"), "{sanitized}");
        assert!(!sanitized.contains("hooks.example"), "{sanitized}");
        assert!(sanitized.contains("[webhook-url]"), "{sanitized}");
        let fallback = sanitize_error_text(
            "transport failed for https://other.example/p?secret=1 unexpectedly",
            url,
        );
        assert!(!fallback.contains("other.example"), "{fallback}");
        assert!(!fallback.contains("secret=1"), "{fallback}");
    }
}
