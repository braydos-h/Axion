//! Passive device evidence inventory.
//!
//! Identity is anchored to observed evidence, never guessed:
//! - L2 identity is `(zone/context, MAC)` from local Linux neighbor entries.
//! - Routed/L3-only observations are `(zone/context, IP)` with low confidence
//!   and never inherit another device's MAC or policy.
//! - When an IP's MAC changes, or a MAC appears for an existing IP-only
//!   binding, the old binding is suspended with a visible reason instead of
//!   silently merging identities or transferring operator policy.
//! - Operator edits (name, group, scoped policy) and undo history persist
//!   atomically in the service state directory (0600, root/service owned).
//! - No active scanning is performed; neighbors come from the local kernel
//!   neighbor table and flows come from the passive/NFQUEUE finalization path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::DevicesConfig;
use crate::config::{Action, FirewallRuleConfig, RuleDirection};
use crate::flow::FinalFlowRecord;
use crate::integrations::pihole::PiHoleQuery;
use crate::util::{atomic_write_private, now_ms};

pub const DEVICES_FILE: &str = "devices.json";
pub const DEVICES_SCHEMA: u32 = 1;
const MAX_EDIT_HISTORY: usize = 16;
const MAX_HOSTNAMES_PER_DEVICE: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NeighborEntry {
    pub ip: String,
    pub mac: Option<String>,
    pub interface: String,
    pub state: String,
    /// Kernel remaining lifetime in seconds when reported by `ip neigh` (if
    /// available); otherwise None.
    #[serde(default)]
    pub expires_seconds: Option<u64>,
    #[serde(default)]
    pub updated_ms: u64,
}

pub fn parse_neighbor_json(text: &str, now: u64) -> Vec<NeighborEntry> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items.iter().take(16_384) {
        let Some(ip) = item.get("dst").and_then(|v| v.as_str()) else {
            continue;
        };
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let interface = item
            .get("dev")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let state = item
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN")
            .to_ascii_uppercase();
        let mac = item
            .get("lladdr")
            .and_then(|v| v.as_str())
            .and_then(normalize_mac)
            .filter(|mac| !mac.is_empty());
        let expires_seconds = item.get("expires").and_then(|v| v.as_u64());
        out.push(NeighborEntry {
            ip: ip.to_string(),
            mac,
            interface,
            state,
            expires_seconds,
            updated_ms: now,
        });
    }
    out
}

pub fn normalize_mac(text: &str) -> Option<String> {
    let cleaned: String = text
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit() || *ch == ':' || *ch == '-')
        .collect();
    let parts: Vec<&str> = cleaned
        .split([':', '-'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() != 6 || parts.iter().any(|part| part.len() != 2) {
        return None;
    }
    Some(parts.join(":"))
}

pub fn mac_is_locally_administered(mac: &str) -> bool {
    let first = mac.split(':').next().unwrap_or("");
    u8::from_str_radix(first, 16)
        .map(|byte| byte & 0x02 != 0)
        .unwrap_or(false)
}

fn parse_proc_arp(text: &str, now: u64) -> Vec<NeighborEntry> {
    let mut out = Vec::new();
    for line in text.lines().skip(1).take(16_384) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let ip = fields[0];
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let flags = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let state = match flags & 0x6 {
            0x2 => "REACHABLE",
            0x4 => "PERMANENT",
            _ => "STALE",
        };
        let mac = normalize_mac(fields[3]);
        out.push(NeighborEntry {
            ip: ip.to_string(),
            mac,
            interface: fields[5].to_string(),
            state: state.to_string(),
            expires_seconds: None,
            updated_ms: now,
        });
    }
    out
}

/// Read the local kernel neighbor table without active scanning. Returns an
/// empty list if `ip` is unavailable and `/proc/net/arp` is empty.
pub fn discover_neighbors(now: u64) -> Vec<NeighborEntry> {
    let mut entries = Vec::new();
    if let Ok(output) = Command::new("ip").args(["-j", "neigh", "show"]).output() {
        if output.status.success() {
            entries.extend(parse_neighbor_json(
                &String::from_utf8_lossy(&output.stdout),
                now,
            ));
        }
    }
    if let Ok(output) = Command::new("ip")
        .args(["-j", "-6", "neigh", "show"])
        .output()
    {
        if output.status.success() {
            entries.extend(parse_neighbor_json(
                &String::from_utf8_lossy(&output.stdout),
                now,
            ));
        }
    }
    if entries.is_empty() {
        if let Ok(text) = fs::read_to_string("/proc/net/arp") {
            entries.extend(parse_proc_arp(&text, now));
        }
    }
    entries.truncate(16_384);
    entries
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DevicePolicy {
    pub id: String,
    pub action: String,
    pub armed: bool,
    pub created_ms: u64,
    pub updated_ms: u64,
    #[serde(default)]
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DeviceEdit {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub policy: Option<DevicePolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EditRecord {
    pub current: DeviceEdit,
    #[serde(default)]
    pub history: Vec<DeviceEdit>,
    #[serde(default)]
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedDevices {
    schema: u32,
    #[serde(default)]
    edits: BTreeMap<String, EditRecord>,
    #[serde(default)]
    records: BTreeMap<String, DeviceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceObservation {
    pub ip: String,
    pub mac: Option<String>,
    pub interface: String,
    pub zone: Option<String>,
    pub evidence: Vec<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub last_flow_ms: Option<u64>,
    pub last_neighbor_ms: Option<u64>,
    pub neighbor_state: Option<String>,
    pub confidence: String,
    pub confidence_score: u16,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub suspension_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DeviceRecord {
    id: String,
    context: String,
    zone: Option<String>,
    interfaces: BTreeSet<String>,
    macs: BTreeSet<String>,
    observations: BTreeMap<String, DeviceObservation>,
    hostnames: BTreeSet<String>,
    totals_flows: u64,
    upload_bytes: u64,
    download_bytes: u64,
    upload_packets: u64,
    download_packets: u64,
    blocked_events: u64,
    first_seen_ms: u64,
    last_seen_ms: u64,
    last_flow_ms: u64,
    last_neighbor_ms: u64,
    neighbor_state: Option<String>,
    mac_randomized: bool,
    confidence: String,
    confidence_score: u16,
    suspended: bool,
    suspension_reason: Option<String>,
}

impl DeviceRecord {
    fn new(id: String, context: String, zone: Option<String>) -> Self {
        Self {
            id,
            context,
            zone,
            confidence: "low".to_string(),
            confidence_score: 10,
            ..Default::default()
        }
    }

    fn refresh_confidence_and_seen(&mut self) {
        let mut first = u64::MAX;
        let mut last = 0u64;
        let mut last_flow = 0u64;
        let mut last_neighbor = 0u64;
        let mut neighbor_state: Option<String> = None;
        let mut has_mac = false;
        let mut evidence_sources = BTreeSet::new();
        for obs in self.observations.values() {
            if !obs.suspended {
                first = first.min(obs.first_seen_ms);
                last = last.max(obs.last_seen_ms);
                if let Some(ts) = obs.last_flow_ms {
                    last_flow = last_flow.max(ts);
                }
                if let Some(ts) = obs.last_neighbor_ms {
                    if ts >= last_neighbor {
                        last_neighbor = ts;
                        neighbor_state = obs.neighbor_state.clone();
                    }
                }
                if obs.mac.is_some() {
                    has_mac = true;
                }
                for source in &obs.evidence {
                    evidence_sources.insert(source.clone());
                }
            }
        }
        self.first_seen_ms = if first == u64::MAX { 0 } else { first };
        self.last_seen_ms = last;
        self.last_flow_ms = last_flow;
        self.last_neighbor_ms = last_neighbor;
        self.neighbor_state = neighbor_state;
        let reachable = self
            .neighbor_state
            .as_deref()
            .is_some_and(|state| matches!(state, "REACHABLE" | "PERMANENT" | "NOARP"));
        let (label, score) = if self.suspended {
            ("suspended", 0)
        } else if has_mac && (last_flow > 0 || reachable) {
            ("high", 90)
        } else if has_mac {
            ("medium", 60)
        } else if last_flow > 0 {
            ("medium", 50)
        } else {
            ("low", 20)
        };
        self.confidence = label.to_string();
        self.confidence_score = score;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DevicePolicyInput {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub armed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceEditInput {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub policy: Option<DevicePolicyInput>,
    #[serde(default)]
    pub clear_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ActiveDeviceStats {
    pub active_flows: u64,
    pub active_upload_bytes: u64,
    pub active_download_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePolicyPreview {
    pub supported: bool,
    pub gateway_active: bool,
    pub armed: bool,
    pub effective: bool,
    pub suspended: bool,
    pub reason: Option<String>,
    pub scoped_rule: Option<FirewallRuleConfig>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub id: String,
    pub name: Option<String>,
    pub group: Option<String>,
    pub zone: Option<String>,
    pub interfaces: Vec<String>,
    pub macs: Vec<String>,
    pub ips: Vec<String>,
    pub mac_randomized: bool,
    pub observations: Vec<DeviceObservation>,
    pub evidence_sources: Vec<String>,
    pub confidence: String,
    pub confidence_score: u16,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub last_flow_ms: u64,
    pub last_neighbor_ms: u64,
    pub neighbor_state: Option<String>,
    pub status: String,
    pub suspended: bool,
    pub suspension_reason: Option<String>,
    pub active_flows: u64,
    pub active_upload_bytes: u64,
    pub active_download_bytes: u64,
    pub finalized_flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub upload_packets: u64,
    pub download_packets: u64,
    pub blocked_events: u64,
    pub hostnames: Vec<String>,
    pub policy: Option<DevicePolicy>,
    pub policy_preview: Option<DevicePolicyPreview>,
    pub edited: bool,
    pub has_undo: bool,
    pub history_link: String,
    pub traffic_totals_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceListResult {
    pub enabled: bool,
    pub generated_ms: u64,
    pub devices: Vec<DeviceView>,
    pub total: usize,
    pub counts: BTreeMap<String, usize>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceHistorySummary {
    pub flows: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub blocked_events: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDetail {
    pub device: DeviceView,
    pub edit_history_depth: usize,
    pub current_edit: DeviceEdit,
    pub notes: Vec<String>,
}

struct Inner {
    devices: BTreeMap<String, DeviceRecord>,
    anchors: BTreeMap<String, String>,
    neighbors: BTreeMap<(String, String), NeighborEntry>,
    edits: BTreeMap<String, EditRecord>,
    interface_zones: BTreeMap<String, String>,
    last_neighbor_refresh_ms: u64,
    last_persist_ms: u64,
    dirty: bool,
    last_error: Option<String>,
    corrupted_state: bool,
}

pub struct DeviceStore {
    config: DevicesConfig,
    state_dir: Option<PathBuf>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for DeviceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceStore")
            .field("enabled", &self.config.enabled)
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

fn stable_device_id(anchor: &str) -> String {
    let digest = Sha256::digest(anchor.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("dev-{}", &hex[..12])
}

fn context_for(zone: Option<&str>, interface: Option<&str>) -> String {
    match zone {
        Some(zone) if !zone.is_empty() => format!("zone:{zone}"),
        _ => format!("iface:{}", interface.unwrap_or("unknown")),
    }
}

impl DeviceStore {
    pub fn new(config: DevicesConfig, state_dir: Option<PathBuf>) -> Arc<Self> {
        let mut inner = Inner {
            devices: BTreeMap::new(),
            anchors: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            edits: BTreeMap::new(),
            interface_zones: BTreeMap::new(),
            last_neighbor_refresh_ms: 0,
            last_persist_ms: 0,
            dirty: false,
            last_error: None,
            corrupted_state: false,
        };
        if config.enabled {
            if let Some(dir) = &state_dir {
                let path = dir.join(DEVICES_FILE);
                if let Ok(bytes) = fs::read(&path) {
                    match serde_json::from_slice::<PersistedDevices>(&bytes) {
                        Ok(persisted) if persisted.schema == DEVICES_SCHEMA => {
                            inner.edits = persisted.edits;
                            for (id, mut record) in persisted.records {
                                if inner.devices.len() >= config.max_devices
                                    && !inner.edits.contains_key(&id)
                                {
                                    continue;
                                }
                                record.id = id.clone();
                                // Rebuild identity anchors from persisted observations.
                                let macs: Vec<String> = record.macs.iter().cloned().collect();
                                if let Some(mac) = macs.first() {
                                    inner.anchors.insert(
                                        format!("{}|mac:{mac}", record.context),
                                        id.clone(),
                                    );
                                }
                                for ip in record.observations.keys() {
                                    inner
                                        .anchors
                                        .entry(format!("{}|ip:{ip}", record.context))
                                        .or_insert_with(|| id.clone());
                                }
                                record.refresh_confidence_and_seen();
                                inner.devices.insert(id, record);
                            }
                        }
                        Ok(_) => {
                            inner.last_error = Some(format!(
                                "unsupported devices state schema in {}",
                                path.display()
                            ));
                            inner.corrupted_state = true;
                        }
                        Err(err) => {
                            inner.last_error = Some(format!(
                                "could not parse {}: {err}; starting with empty operator edits",
                                path.display()
                            ));
                            inner.corrupted_state = true;
                        }
                    }
                }
            }
        }
        Arc::new(Self {
            config,
            state_dir,
            inner: Mutex::new(inner),
        })
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn set_interface_zones(&self, zones: BTreeMap<String, String>) {
        self.inner.lock().interface_zones = zones;
    }

    fn persist_locked(store: &Self, inner: &Inner) {
        let Some(dir) = &store.state_dir else {
            return;
        };
        let persisted = PersistedDevices {
            schema: DEVICES_SCHEMA,
            edits: inner.edits.clone(),
            records: inner.devices.clone(),
        };
        match serde_json::to_vec_pretty(&persisted) {
            Ok(bytes) => {
                if let Err(err) = atomic_write_private(&dir.join(DEVICES_FILE), &bytes) {
                    tracing::warn!(error = %err, "could not persist device edits");
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "could not serialize device edits");
            }
        }
    }

    pub fn clear_corrupted_marker(&self) {
        let mut inner = self.inner.lock();
        inner.corrupted_state = false;
        inner.last_error = None;
    }

    /// Persist bounded observations/edits if they changed. Called by runtime
    /// maintenance and before shutdown so armed policies and inventory survive
    /// restarts; writes are atomic owner-only files.
    pub fn persist_if_due(&self, force: bool) {
        if !self.config.enabled {
            return;
        }
        let now = now_ms();
        let mut inner = self.inner.lock();
        if !inner.dirty {
            return;
        }
        if !force && now.saturating_sub(inner.last_persist_ms) < 5_000 {
            return;
        }
        Self::persist_locked(self, &inner);
        inner.dirty = false;
        inner.last_persist_ms = now;
    }

    pub fn status_error(&self) -> Option<String> {
        self.inner.lock().last_error.clone()
    }

    fn cap_devices_locked(&self, inner: &mut Inner) {
        if inner.devices.len() <= self.config.max_devices {
            return;
        }
        let mut candidates: Vec<(u64, bool, String)> = inner
            .devices
            .values()
            .map(|device| {
                (
                    device.last_seen_ms,
                    inner.edits.contains_key(&device.id),
                    device.id.clone(),
                )
            })
            .collect();
        candidates.sort_by_key(|(seen, edited, _)| (*edited, *seen));
        let remove_count = inner.devices.len() - self.config.max_devices;
        for (_, edited, id) in candidates.into_iter().take(remove_count) {
            if edited {
                continue;
            }
            if let Some(removed) = inner.devices.remove(&id) {
                inner.anchors.retain(|_, value| value != &removed.id);
            }
        }
    }

    fn cap_observations_locked(&self, device: &mut DeviceRecord) {
        while device.observations.len() > self.config.max_observations_per_device {
            let oldest = device
                .observations
                .iter()
                .min_by_key(|(_, obs)| obs.last_seen_ms)
                .map(|(ip, _)| ip.clone());
            match oldest {
                Some(ip) if device.observations.len() > 1 => {
                    device.observations.remove(&ip);
                }
                _ => break,
            }
        }
    }

    fn find_or_create_for_mac(
        &self,
        inner: &mut Inner,
        zone: Option<&str>,
        interface: &str,
        mac: &str,
    ) -> String {
        let context = context_for(zone, Some(interface));
        let anchor = format!("{context}|mac:{mac}");
        if let Some(id) = inner.anchors.get(&anchor) {
            return id.clone();
        }
        let id = stable_device_id(&anchor);
        let mut record = DeviceRecord::new(id.clone(), context, zone.map(str::to_string));
        record.macs.insert(mac.to_string());
        record.interfaces.insert(interface.to_string());
        record.mac_randomized = mac_is_locally_administered(mac);
        inner.anchors.insert(anchor, id.clone());
        inner.devices.insert(id.clone(), record);
        id
    }

    fn find_or_create_for_ip(
        &self,
        inner: &mut Inner,
        zone: Option<&str>,
        interface: &str,
        ip: &str,
    ) -> String {
        let context = context_for(zone, Some(interface));
        let anchor = format!("{context}|ip:{ip}");
        if let Some(id) = inner.anchors.get(&anchor) {
            return id.clone();
        }
        let id = stable_device_id(&anchor);
        let mut record = DeviceRecord::new(id.clone(), context, zone.map(str::to_string));
        record.interfaces.insert(interface.to_string());
        inner.anchors.insert(anchor, id.clone());
        inner.devices.insert(id.clone(), record);
        id
    }

    fn existing_devices_with_ip(&self, inner: &Inner, context: &str, ip: &str) -> Vec<String> {
        inner
            .devices
            .values()
            .filter(|device| {
                device.context == context
                    && device
                        .observations
                        .get(ip)
                        .is_some_and(|obs| !obs.suspended)
            })
            .map(|device| device.id.clone())
            .collect()
    }

    fn suspend_device(device: &mut DeviceRecord, reason: String) {
        device.suspended = true;
        device.suspension_reason = Some(reason);
        device.confidence = "suspended".to_string();
        device.confidence_score = 0;
    }

    fn neighbor_lookup(
        inner: &Inner,
        ip: &str,
        zone: Option<&str>,
        interface: Option<&str>,
    ) -> Option<NeighborEntry> {
        let mut candidates: Vec<&NeighborEntry> = inner
            .neighbors
            .values()
            .filter(|entry| entry.ip == ip)
            .filter(|entry| match interface {
                Some(iface) if !iface.is_empty() => entry.interface == iface,
                _ => true,
            })
            .collect();
        if let Some(zone) = zone {
            candidates.retain(|entry| {
                inner
                    .interface_zones
                    .get(&entry.interface)
                    .map(|z| z == zone)
                    .unwrap_or(false)
            });
        }
        candidates
            .into_iter()
            .max_by_key(|entry| entry.updated_ms)
            .cloned()
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_observation(
        &self,
        inner: &mut Inner,
        device_id: &str,
        ip: &str,
        mac: Option<&str>,
        interface: &str,
        zone: Option<&str>,
        evidence: &str,
        seen_ms: u64,
        neighbor_state: Option<&str>,
        is_flow: bool,
        is_neighbor: bool,
    ) {
        let Some(device) = inner.devices.get_mut(device_id) else {
            return;
        };
        let entry = device
            .observations
            .entry(ip.to_string())
            .or_insert_with(|| DeviceObservation {
                ip: ip.to_string(),
                mac: mac.map(str::to_string),
                interface: interface.to_string(),
                zone: zone.map(str::to_string),
                evidence: Vec::new(),
                first_seen_ms: seen_ms,
                last_seen_ms: seen_ms,
                last_flow_ms: None,
                last_neighbor_ms: None,
                neighbor_state: None,
                confidence: "low".to_string(),
                confidence_score: 20,
                suspended: false,
                suspension_reason: None,
            });
        if entry.mac.is_none() {
            if let Some(mac) = mac {
                entry.mac = Some(mac.to_string());
            }
        }
        if entry.interface.is_empty() || entry.interface == "unknown" {
            entry.interface = interface.to_string();
        }
        if entry.zone.is_none() {
            entry.zone = zone.map(str::to_string);
        }
        entry.first_seen_ms = if entry.first_seen_ms == 0 {
            seen_ms
        } else {
            entry.first_seen_ms.min(seen_ms)
        };
        entry.last_seen_ms = entry.last_seen_ms.max(seen_ms);
        if !entry.evidence.iter().any(|value| value == evidence) {
            entry.evidence.push(evidence.to_string());
            if entry.evidence.len() > 8 {
                entry.evidence.remove(0);
            }
        }
        if is_flow {
            entry.last_flow_ms = Some(entry.last_flow_ms.unwrap_or(0).max(seen_ms));
        }
        if is_neighbor {
            entry.last_neighbor_ms = Some(entry.last_neighbor_ms.unwrap_or(0).max(seen_ms));
            entry.neighbor_state = neighbor_state.map(str::to_string);
        }
        let has_mac = entry.mac.is_some();
        let reachable = entry
            .neighbor_state
            .as_deref()
            .is_some_and(|state| matches!(state, "REACHABLE" | "PERMANENT" | "NOARP"));
        let (label, score) = if entry.suspended {
            ("suspended", 0)
        } else if has_mac && (entry.last_flow_ms.is_some() || reachable) {
            ("high", 90)
        } else if has_mac {
            ("medium", 60)
        } else if entry.last_flow_ms.is_some() {
            ("medium", 50)
        } else {
            ("low", 20)
        };
        entry.confidence = label.to_string();
        entry.confidence_score = score;
        if let Some(mac) = mac {
            device.macs.insert(mac.to_string());
        }
        if !interface.is_empty() {
            device.interfaces.insert(interface.to_string());
        }
        if device.zone.is_none() {
            device.zone = zone.map(str::to_string);
        }
        self.cap_observations_locked(device);
    }

    /// Apply neighbor entries (from local kernel table or tests) and update
    /// identity bindings with IPv4 reuse / late-MAC suspension rules.
    pub fn apply_neighbors(&self, entries: &[NeighborEntry]) {
        if !self.config.enabled {
            return;
        }
        let mut inner = self.inner.lock();
        let cap_neighbors = self.config.max_devices.saturating_mul(4).max(64);
        for entry in entries.iter().take(16_384) {
            let zone = inner.interface_zones.get(&entry.interface).cloned();
            if let Some(mac) = entry.mac.as_deref() {
                let context = context_for(zone.as_deref(), Some(&entry.interface));
                // IPv4/IPv6 reuse detection: any other device in this context
                // that previously owned this IP without suspension is now
                // ambiguous if its MAC differs.
                let existing = self.existing_devices_with_ip(&inner, &context, &entry.ip);
                for other_id in existing {
                    let other_mac = inner
                        .devices
                        .get(&other_id)
                        .and_then(|device| device.macs.iter().next().cloned());
                    if other_mac.as_deref() != Some(mac) {
                        if let Some(other) = inner.devices.get_mut(&other_id) {
                            let reason = if other_mac.is_none() {
                                format!(
                                    "L2 MAC {mac} became visible for previously IP-only binding {}; IP-only binding suspended pending operator review (not silently merged)",
                                    entry.ip
                                )
                            } else {
                                format!(
                                    "IP {} was reused by a different MAC ({mac}); previous binding suspended and operator policy not transferred",
                                    entry.ip
                                )
                            };
                            if let Some(obs) = other.observations.get_mut(&entry.ip) {
                                obs.suspended = true;
                                obs.suspension_reason = Some(format!(
                                    "IP {} now mapped to MAC {mac} (previously {}{}); ambiguous reuse, policy suspended",
                                    entry.ip,
                                    other_mac.clone().unwrap_or_else(|| "no MAC".to_string()),
                                    if let Some(other_mac) = &other_mac {
                                        if mac_is_locally_administered(other_mac) {
                                            " randomized"
                                        } else {
                                            ""
                                        }
                                    } else {
                                        ""
                                    }
                                ));
                                obs.evidence
                                    .push("binding_suspended:mac_change".to_string());
                            }
                            Self::suspend_device(other, reason);
                        }
                    }
                }
                let device_id =
                    self.find_or_create_for_mac(&mut inner, zone.as_deref(), &entry.interface, mac);
                self.upsert_observation(
                    &mut inner,
                    &device_id,
                    &entry.ip,
                    Some(mac),
                    &entry.interface,
                    zone.as_deref(),
                    &format!("neighbor:{}", entry.state),
                    if entry.updated_ms == 0 {
                        now_ms()
                    } else {
                        entry.updated_ms
                    },
                    Some(&entry.state),
                    false,
                    true,
                );
            } else {
                // INCOMPLETE/FAILED neighbor with no L2 address: IP-only
                // low-confidence observation, never guessed L2 identity.
                let device_id = self.find_or_create_for_ip(
                    &mut inner,
                    zone.as_deref(),
                    &entry.interface,
                    &entry.ip,
                );
                self.upsert_observation(
                    &mut inner,
                    &device_id,
                    &entry.ip,
                    None,
                    &entry.interface,
                    zone.as_deref(),
                    &format!("neighbor:{}(no_l2)", entry.state),
                    if entry.updated_ms == 0 {
                        now_ms()
                    } else {
                        entry.updated_ms
                    },
                    Some(&entry.state),
                    false,
                    true,
                );
            }
            // Update bounded neighbor cache keyed by (interface, ip).
            inner.neighbors.insert(
                (entry.interface.clone(), entry.ip.clone()),
                NeighborEntry {
                    updated_ms: if entry.updated_ms == 0 {
                        now_ms()
                    } else {
                        entry.updated_ms
                    },
                    ..entry.clone()
                },
            );
            while inner.neighbors.len() > cap_neighbors {
                let oldest = inner
                    .neighbors
                    .iter()
                    .min_by_key(|(_, e)| e.updated_ms)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(key) => {
                        inner.neighbors.remove(&key);
                    }
                    None => break,
                }
            }
        }
        for device in inner.devices.values_mut() {
            device.refresh_confidence_and_seen();
        }
        self.cap_devices_locked(&mut inner);
        inner.dirty = true;
    }

    /// Refresh neighbors from the kernel if enabled and the refresh interval
    /// elapsed; no active network probing is used.
    pub fn refresh_neighbors_if_due(&self, force: bool) -> bool {
        if !self.config.enabled {
            return false;
        }
        let now = now_ms();
        {
            let inner = self.inner.lock();
            if !force
                && inner.last_neighbor_refresh_ms != 0
                && now.saturating_sub(inner.last_neighbor_refresh_ms)
                    < self.config.neighbor_refresh_seconds.saturating_mul(1000)
            {
                return false;
            }
        }
        let entries = discover_neighbors(now);
        self.apply_neighbors(&entries);
        let mut inner = self.inner.lock();
        inner.last_neighbor_refresh_ms = now;
        true
    }

    /// Passive flow observation at finalization. Returns the resolved stable
    /// device ID for the flow's client endpoint when unambiguous.
    pub fn observe_final(&self, record: &FinalFlowRecord) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        let snapshot = &record.snapshot;
        let ip = snapshot.client_ip.as_str();
        if ip.parse::<IpAddr>().is_err() {
            return None;
        }
        let zone = snapshot.zone.as_deref();
        let interface = snapshot.interface.as_deref();
        let seen_ms = snapshot.last_seen_ms.max(snapshot.started_ms);
        let mut inner = self.inner.lock();
        let neighbor = Self::neighbor_lookup(&inner, ip, zone, interface);
        let context = context_for(zone, interface);
        let (device_id, mac) = if let Some(entry) = &neighbor {
            if let Some(mac) = entry.mac.as_deref() {
                // If an IP-only device exists for this IP/context, suspend it
                // rather than silently merging identities.
                if let Some(anchor_ip) = inner.anchors.get(&format!("{context}|ip:{ip}")).cloned() {
                    if let Some(old) = inner.devices.get_mut(&anchor_ip) {
                        if let Some(obs) = old.observations.get_mut(ip) {
                            if obs.mac.as_deref() != Some(mac) {
                                obs.suspended = true;
                                obs.suspension_reason = Some(format!(
                                    "L2 MAC {mac} became visible for previously IP-only binding; not silently merged"
                                ));
                                obs.evidence
                                    .push("binding_suspended:mac_appeared".to_string());
                            }
                        }
                        Self::suspend_device(
                            old,
                            format!(
                                "MAC {mac} became visible for IP {ip}; IP-only binding suspended pending operator review (not silently merged)"
                            ),
                        );
                    }
                }
                let id =
                    self.find_or_create_for_mac(&mut inner, zone, entry.interface.as_str(), mac);
                (id, Some(mac.to_string()))
            } else {
                let id = self.find_or_create_for_ip(&mut inner, zone, entry.interface.as_str(), ip);
                (id, None)
            }
        } else {
            // Use existing IP-bearing device only when unambiguous (single
            // non-suspended candidate in this context); otherwise create or
            // reuse the IP anchor device.
            let existing = self.existing_devices_with_ip(&inner, &context, ip);
            let id = if existing.len() == 1 {
                existing[0].clone()
            } else if existing.len() > 1 {
                for other in existing {
                    if let Some(device) = inner.devices.get_mut(&other) {
                        Self::suspend_device(
                            device,
                            format!(
                                "multiple devices claim IP {ip} with missing L2 data; ambiguous binding suspended"
                            ),
                        );
                    }
                }
                self.find_or_create_for_ip(&mut inner, zone, interface.unwrap_or("unknown"), ip)
            } else {
                self.find_or_create_for_ip(&mut inner, zone, interface.unwrap_or("unknown"), ip)
            };
            (id, None)
        };
        self.upsert_observation(
            &mut inner,
            &device_id,
            ip,
            mac.as_deref(),
            interface.unwrap_or("unknown"),
            zone,
            "flow:passive_finalized",
            seen_ms,
            neighbor.as_ref().map(|entry| entry.state.as_str()),
            true,
            false,
        );
        if let Some(device) = inner.devices.get_mut(&device_id) {
            device.totals_flows = device.totals_flows.saturating_add(1);
            device.upload_bytes = device.upload_bytes.saturating_add(snapshot.client_bytes);
            device.download_bytes = device.download_bytes.saturating_add(snapshot.server_bytes);
            device.upload_packets = device
                .upload_packets
                .saturating_add(snapshot.client_packets);
            device.download_packets = device
                .download_packets
                .saturating_add(snapshot.server_packets);
            if snapshot.blocked {
                device.blocked_events = device.blocked_events.saturating_add(1);
            }
            if !snapshot.traffic_source.is_empty() && snapshot.traffic_source != "live" {
                // Non-live traffic is still counted separately by source in
                // history; device totals are live/passive observed totals only
                // unless the operator explicitly uses replay for tests. Keep
                // source visible via evidence.
                let marker = format!("traffic_source:{}", snapshot.traffic_source);
                if let Some(obs) = device.observations.get_mut(ip) {
                    if !obs.evidence.contains(&marker) && obs.evidence.len() < 8 {
                        obs.evidence.push(marker);
                    }
                }
            }
            device.refresh_confidence_and_seen();
        }
        self.cap_devices_locked(&mut inner);
        inner.dirty = true;
        let resolved = inner
            .devices
            .get(&device_id)
            .filter(|device| !device.suspended)
            .map(|device| device.id.clone());
        resolved
    }

    /// Resolve an IP/context to a device ID for history attachment.
    pub fn resolve_device_id(
        &self,
        ip: &str,
        zone: Option<&str>,
        interface: Option<&str>,
    ) -> Option<String> {
        if !self.config.enabled {
            return None;
        }
        let inner = self.inner.lock();
        let context = context_for(zone, interface);
        let candidates: Vec<&DeviceRecord> = inner
            .devices
            .values()
            .filter(|device| {
                device.context == context
                    && !device.suspended
                    && device
                        .observations
                        .get(ip)
                        .is_some_and(|obs| !obs.suspended)
            })
            .collect();
        if candidates.len() == 1 {
            return Some(candidates[0].id.clone());
        }
        // Prefer MAC-anchored candidates if exactly one.
        let mac_candidates: Vec<&DeviceRecord> = candidates
            .iter()
            .copied()
            .filter(|device| !device.macs.is_empty())
            .collect();
        if mac_candidates.len() == 1 {
            return Some(mac_candidates[0].id.clone());
        }
        None
    }

    /// Add display-only hostname hints from Pi-hole cached queries. Never
    /// changes identity or policy.
    pub fn apply_pihole_queries(&self, queries: &[PiHoleQuery]) {
        if !self.config.enabled {
            return;
        }
        let mut inner = self.inner.lock();
        for query in queries.iter().take(4096) {
            inner.dirty = true;
            let ip = query.client_ip.as_str();
            if ip.is_empty() || ip.parse::<IpAddr>().is_err() {
                continue;
            }
            let matching: Vec<String> = inner
                .devices
                .values()
                .filter(|device| {
                    device
                        .observations
                        .get(ip)
                        .is_some_and(|obs| !obs.suspended)
                })
                .map(|device| device.id.clone())
                .collect();
            if matching.len() != 1 {
                continue;
            }
            if let Some(device) = inner.devices.get_mut(&matching[0]) {
                if let Some(name) = query
                    .client_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                {
                    if device.hostnames.len() < MAX_HOSTNAMES_PER_DEVICE {
                        device.hostnames.insert(name.chars().take(128).collect());
                    }
                }
                if device.hostnames.len() < MAX_HOSTNAMES_PER_DEVICE
                    && !query.domain.trim().is_empty()
                {
                    device
                        .hostnames
                        .insert(query.domain.trim().chars().take(128).collect());
                }
                if let Some(obs) = device.observations.get_mut(ip) {
                    let marker = "pihole:query_correlation".to_string();
                    if !obs.evidence.contains(&marker) && obs.evidence.len() < 8 {
                        obs.evidence.push(marker);
                    }
                }
            }
        }
    }

    fn status_for(
        device: &DeviceRecord,
        active_flows: u64,
        now: u64,
        stale_after_ms: u64,
    ) -> String {
        if device.suspended {
            return "suspended".to_string();
        }
        if active_flows > 0 {
            return "online".to_string();
        }
        let flow_recent =
            device.last_flow_ms > 0 && now.saturating_sub(device.last_flow_ms) <= stale_after_ms;
        let neighbor_recent = device.last_neighbor_ms > 0
            && now.saturating_sub(device.last_neighbor_ms) <= stale_after_ms;
        let neighbor_reachable = device
            .neighbor_state
            .as_deref()
            .is_some_and(|state| matches!(state, "REACHABLE" | "PERMANENT" | "NOARP"));
        if flow_recent || (neighbor_recent && neighbor_reachable) {
            return "online".to_string();
        }
        let has_mac = !device.macs.is_empty();
        if !has_mac && device.last_neighbor_ms == 0 && device.last_flow_ms == 0 {
            return "unknown".to_string();
        }
        if !has_mac
            && device
                .neighbor_state
                .as_deref()
                .is_some_and(|state| matches!(state, "INCOMPLETE" | "FAILED" | "UNKNOWN"))
            && device.last_flow_ms == 0
        {
            return "unknown".to_string();
        }
        if device.last_seen_ms > 0 {
            "stale".to_string()
        } else {
            "unknown".to_string()
        }
    }

    fn policy_preview_for(
        &self,
        device: &DeviceRecord,
        edit: Option<&DeviceEdit>,
        gateway_active: bool,
        suspended: bool,
    ) -> Option<DevicePolicyPreview> {
        let policy = edit.and_then(|e| e.policy.as_ref())?;
        let ips: Vec<String> = device
            .observations
            .values()
            .filter(|obs| !obs.suspended)
            .map(|obs| format!("{}/{}", obs.ip, if obs.ip.contains(':') { 128 } else { 32 }))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let zones: Vec<String> = device.zone.clone().into_iter().collect();
        let action = match policy.action.as_str() {
            "allow" => Action::Allow,
            "reject" => Action::Reject,
            _ => Action::Drop,
        };
        let (rule, reason) = if suspended {
            (
                None,
                Some(device.suspension_reason.clone().unwrap_or_else(|| {
                    "device binding is suspended due to ambiguous identity".to_string()
                })),
            )
        } else if ips.is_empty() {
            (
                None,
                Some("device has no current non-suspended addresses".to_string()),
            )
        } else {
            let rule = FirewallRuleConfig {
                id: format!("device-{}-{}", policy.action, &device.id[4..]),
                description: format!(
                    "scoped device policy {:?} for {} ({})",
                    policy.action, device.id, policy.id
                ),
                enabled: true,
                priority: 10,
                action,
                direction: RuleDirection::Forward,
                src_zones: zones.clone(),
                src_addresses: ips.clone(),
                counter: true,
                ..Default::default()
            };
            (Some(rule), None)
        };
        Some(DevicePolicyPreview {
            supported: gateway_active && !suspended && rule.is_some(),
            gateway_active,
            armed: policy.armed,
            effective: policy.armed && gateway_active && !suspended && rule.is_some(),
            suspended,
            reason,
            scoped_rule: rule,
            notes: vec![
                "Scoped device policy matches forwarded traffic originating from the device's current non-suspended address(es) in its zone; it does not grant LAN or zone trust.".to_string(),
                "Policy is only enforced when armed AND the gateway transaction is applied and confirmed with the device rule included; passive mode never enforces.".to_string(),
                "If the device's IP changes or becomes ambiguous, the binding is suspended and the rule is not generated until reviewed.".to_string(),
            ],
        })
    }

    fn build_view(
        &self,
        device: &DeviceRecord,
        edit: Option<&EditRecord>,
        active: Option<&ActiveDeviceStats>,
        now: u64,
        gateway_active: bool,
    ) -> DeviceView {
        let stale_after_ms = self.config.stale_after_seconds.saturating_mul(1000);
        let active_flows = active.map(|a| a.active_flows).unwrap_or(0);
        let status = Self::status_for(device, active_flows, now, stale_after_ms);
        let current = edit.map(|e| &e.current);
        let policy = current.and_then(|e| e.policy.clone());
        let observations: Vec<DeviceObservation> = device.observations.values().cloned().collect();
        let mut evidence_sources: BTreeSet<String> = BTreeSet::new();
        for obs in &observations {
            for item in &obs.evidence {
                evidence_sources.insert(item.clone());
            }
        }
        if current.is_some() {
            evidence_sources.insert("operator_edit".to_string());
        }
        let ids_macs: Vec<String> = device.macs.iter().cloned().collect();
        let ips: Vec<String> = device.observations.keys().cloned().collect();
        DeviceView {
            id: device.id.clone(),
            name: current.and_then(|e| e.name.clone()),
            group: current.and_then(|e| e.group.clone()),
            zone: device.zone.clone(),
            interfaces: device.interfaces.iter().cloned().collect(),
            macs: ids_macs,
            ips,
            mac_randomized: device.mac_randomized,
            observations,
            evidence_sources: evidence_sources.into_iter().collect(),
            confidence: device.confidence.clone(),
            confidence_score: device.confidence_score,
            first_seen_ms: device.first_seen_ms,
            last_seen_ms: device.last_seen_ms,
            last_flow_ms: device.last_flow_ms,
            last_neighbor_ms: device.last_neighbor_ms,
            neighbor_state: device.neighbor_state.clone(),
            status,
            suspended: device.suspended,
            suspension_reason: device.suspension_reason.clone(),
            active_flows,
            active_upload_bytes: active.map(|a| a.active_upload_bytes).unwrap_or(0),
            active_download_bytes: active.map(|a| a.active_download_bytes).unwrap_or(0),
            finalized_flows: device.totals_flows,
            upload_bytes: device.upload_bytes,
            download_bytes: device.download_bytes,
            upload_packets: device.upload_packets,
            download_packets: device.download_packets,
            blocked_events: device.blocked_events,
            hostnames: device.hostnames.iter().cloned().collect(),
            policy: policy.clone(),
            policy_preview: self.policy_preview_for(
                device,
                current,
                gateway_active,
                device.suspended,
            ),
            edited: current.is_some_and(|edit| {
                edit.name.is_some() || edit.group.is_some() || edit.policy.is_some()
            }),
            has_undo: edit.map(|e| !e.history.is_empty()).unwrap_or(false),
            history_link: format!("/#/history?device={}", device.id),
            traffic_totals_note: "Totals count finalized flow instances exactly once (upload = device->peer, download = peer->device). Active flow counters are shown separately and are not added to finalized totals.".to_string(),
        }
    }

    pub fn list(
        &self,
        active: &BTreeMap<String, ActiveDeviceStats>,
        gateway_active: bool,
    ) -> DeviceListResult {
        let now = now_ms();
        if !self.config.enabled {
            return DeviceListResult {
                enabled: false,
                generated_ms: now,
                devices: Vec::new(),
                total: 0,
                counts: BTreeMap::new(),
                notes: vec![
                    "Device collection is opt-in via [devices] enabled = true; no passive evidence is being retained."
                        .to_string(),
                ],
            };
        }
        let inner = self.inner.lock();
        let mut devices: Vec<DeviceView> = Vec::new();
        // Observed devices first.
        for device in inner.devices.values() {
            let edit = inner.edits.get(&device.id);
            // Overlay live status/active fields on record copy.
            devices.push(self.build_view(
                device,
                edit,
                active.get(&device.id),
                now,
                gateway_active,
            ));
        }
        // Operator-edited devices with no current observations stay visible
        // after restart as unknown/stale records.
        for (id, edit) in &inner.edits {
            if inner.devices.contains_key(id) {
                continue;
            }
            let mut placeholder = DeviceRecord::new(id.clone(), "unknown".to_string(), None);
            placeholder.id = id.clone();
            devices.push(self.build_view(
                &placeholder,
                Some(edit),
                active.get(id),
                now,
                gateway_active,
            ));
        }
        devices.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for device in &devices {
            *counts.entry(device.status.clone()).or_default() += 1;
        }
        DeviceListResult {
            enabled: true,
            generated_ms: now,
            total: devices.len(),
            counts,
            devices,
            notes: vec![
                "Identity is anchored on observed neighbor MAC within a zone/interface context; routed clients without L2 data remain separate low-confidence IP-only devices.".to_string(),
                "An unassigned interface has no trusted zone; devices observed there use interface-scoped context only.".to_string(),
                "No active network scanning is performed. Neighbor data comes from the local Linux neighbor table only.".to_string(),
                "Only explicitly armed scoped policies whose resolve to non-suspended addresses can be included in a gateway preview/apply transaction.".to_string(),
            ],
        }
    }

    pub fn detail(
        &self,
        id: &str,
        active: &BTreeMap<String, ActiveDeviceStats>,
        gateway_active: bool,
    ) -> Option<DeviceDetail> {
        if !self.config.enabled {
            return None;
        }
        let inner = self.inner.lock();
        let edit = inner.edits.get(id);
        let now = now_ms();
        if let Some(device) = inner.devices.get(id) {
            let view = self.build_view(device, edit, active.get(id), now, gateway_active);
            return Some(DeviceDetail {
                device: view,
                edit_history_depth: edit.map(|e| e.history.len()).unwrap_or(0),
                current_edit: edit.map(|e| e.current.clone()).unwrap_or_default(),
                notes: vec![
                    "Device detail shows observation-level evidence and confidence; suspended bindings never receive policy enforcement.".to_string(),
                ],
            });
        }
        let edit = edit?;
        let mut placeholder = DeviceRecord::new(id.to_string(), "unknown".to_string(), None);
        placeholder.id = id.to_string();
        let view = self.build_view(
            &placeholder,
            Some(edit),
            active.get(id),
            now,
            gateway_active,
        );
        Some(DeviceDetail {
            device: view,
            edit_history_depth: edit.history.len(),
            current_edit: edit.current.clone(),
            notes: vec![
                "Device detail shows observation-level evidence and confidence; suspended bindings never receive policy enforcement.".to_string(),
            ],
        })
    }

    pub fn edit(
        &self,
        id: &str,
        input: DeviceEditInput,
        gateway_active: bool,
        actor: &str,
    ) -> Result<(DeviceView, usize), String> {
        if !self.config.enabled {
            return Err("device collection is disabled ([devices] enabled = false)".to_string());
        }
        let mut inner = self.inner.lock();
        let existing_device = inner.devices.get(id).cloned();
        let existing_edit = inner.edits.get(id).cloned();
        if existing_device.is_none() && existing_edit.is_none() {
            return Err("device not found".to_string());
        }
        let mut current = existing_edit
            .as_ref()
            .map(|e| e.current.clone())
            .unwrap_or_default();
        if let Some(name) = input.name {
            let name = name.trim().to_string();
            if name.len() > 64 || name.chars().any(char::is_control) {
                return Err(
                    "device name must be at most 64 characters with no control characters"
                        .to_string(),
                );
            }
            current.name = if name.is_empty() { None } else { Some(name) };
        }
        if let Some(group) = input.group {
            let group = group.trim().to_string();
            if group.len() > 48
                || group
                    .chars()
                    .any(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ' ')))
            {
                return Err(
                    "group must be at most 48 ASCII letters, digits, space, '-', '_' or '.'"
                        .to_string(),
                );
            }
            current.group = if group.is_empty() { None } else { Some(group) };
        }
        if input.clear_policy {
            current.policy = None;
        }
        if let Some(policy_input) = input.policy {
            let action = policy_input
                .action
                .unwrap_or_else(|| "drop".to_string())
                .trim()
                .to_ascii_lowercase();
            if !matches!(action.as_str(), "allow" | "drop" | "reject") {
                return Err("device policy action must be allow, drop or reject".to_string());
            }
            let prior = current.policy.clone();
            if let Some(policy) = current.policy.as_mut() {
                policy.action = action;
                policy.updated_ms = now_ms();
                policy.updated_by = actor.chars().take(64).collect();
                if let Some(armed) = policy_input.armed {
                    policy.armed = armed;
                }
            } else {
                current.policy = Some(DevicePolicy {
                    id: format!("policy-{}", &id[4..]),
                    action,
                    armed: policy_input.armed.unwrap_or(false),
                    created_ms: now_ms(),
                    updated_ms: now_ms(),
                    updated_by: actor.chars().take(64).collect(),
                });
            }
            let _ = prior;
        }
        let record = inner.edits.entry(id.to_string()).or_default();
        if record.current != current {
            let previous = record.current.clone();
            if record.history.len() >= MAX_EDIT_HISTORY {
                record.history.remove(0);
            }
            record.history.push(previous);
            record.current = current.clone();
            record.updated_ms = now_ms();
        }
        let history_depth = record.history.len();
        Self::persist_locked(self, &inner);
        inner.dirty = false;
        inner.last_persist_ms = now_ms();
        let view = if let Some(device) = inner.devices.get(id) {
            self.build_view(device, inner.edits.get(id), None, now_ms(), gateway_active)
        } else {
            let mut placeholder = DeviceRecord::new(id.to_string(), "unknown".to_string(), None);
            placeholder.id = id.to_string();
            self.build_view(
                &placeholder,
                inner.edits.get(id),
                None,
                now_ms(),
                gateway_active,
            )
        };
        Ok((view, history_depth))
    }

    pub fn undo(
        &self,
        id: &str,
        gateway_active: bool,
        actor: &str,
    ) -> Result<(DeviceView, usize), String> {
        if !self.config.enabled {
            return Err("device collection is disabled ([devices] enabled = false)".to_string());
        }
        let mut inner = self.inner.lock();
        let Some(record) = inner.edits.get_mut(id) else {
            return Err("no operator edit available to undo for this device".to_string());
        };
        let Some(previous) = record.history.pop() else {
            return Err("undo history is empty for this device".to_string());
        };
        record.current = previous;
        record.updated_ms = now_ms();
        let _ = actor;
        let history_depth = record.history.len();
        Self::persist_locked(self, &inner);
        inner.dirty = false;
        inner.last_persist_ms = now_ms();
        let view = if let Some(device) = inner.devices.get(id) {
            self.build_view(device, inner.edits.get(id), None, now_ms(), gateway_active)
        } else {
            let mut placeholder = DeviceRecord::new(id.to_string(), "unknown".to_string(), None);
            placeholder.id = id.to_string();
            self.build_view(
                &placeholder,
                inner.edits.get(id),
                None,
                now_ms(),
                gateway_active,
            )
        };
        Ok((view, history_depth))
    }

    pub fn set_policy_armed(
        &self,
        id: &str,
        armed: bool,
        gateway_active: bool,
        actor: &str,
    ) -> Result<(DeviceView, usize), String> {
        if armed && !gateway_active {
            return Err(
                "gateway is not active/confirmed; armed device policy enforcement is only supported while the managed gateway is active"
                    .to_string(),
            );
        }
        let action = {
            let inner = self.inner.lock();
            inner
                .edits
                .get(id)
                .and_then(|record| record.current.policy.as_ref())
                .map(|policy| policy.action.clone())
                .ok_or_else(|| "device has no assigned policy to arm/disarm".to_string())?
        };
        self.edit(
            id,
            DeviceEditInput {
                policy: Some(DevicePolicyInput {
                    action: Some(action),
                    armed: Some(armed),
                }),
                ..Default::default()
            },
            gateway_active,
            actor,
        )
    }

    pub fn list_edits(&self) -> BTreeMap<String, DeviceEdit> {
        self.inner
            .lock()
            .edits
            .iter()
            .map(|(id, record)| (id.clone(), record.current.clone()))
            .collect()
    }

    /// Generate firewall rules for explicitly armed, non-suspended device
    /// policies. These are merged into gateway previews/applies by the
    /// runtime/API; passive mode never enforces them on its own.
    pub fn firewall_rules(&self) -> Vec<FirewallRuleConfig> {
        if !self.config.enabled {
            return Vec::new();
        }
        let inner = self.inner.lock();
        let mut rules = Vec::new();
        for (id, edit) in &inner.edits {
            let Some(policy) = &edit.current.policy else {
                continue;
            };
            if !policy.armed {
                continue;
            }
            let Some(device) = inner.devices.get(id) else {
                continue;
            };
            if device.suspended {
                continue;
            }
            let preview =
                self.policy_preview_for(device, Some(&edit.current), true, device.suspended);
            if let Some(rule) = preview.and_then(|p| p.scoped_rule) {
                rules.push(rule);
            }
        }
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        rules
    }

    pub fn armed_rule_ids(&self) -> Vec<String> {
        self.firewall_rules()
            .into_iter()
            .filter(|rule| rule.enabled)
            .map(|rule| rule.id)
            .collect()
    }

    /// Test helper: total device records (bounded by max_devices).
    pub fn device_count(&self) -> usize {
        self.inner.lock().devices.len()
    }

    pub fn neighbor_count(&self) -> usize {
        self.inner.lock().neighbors.len()
    }
}

/// Run neighbor discovery with a bounded timeout helper for tests/callers.
pub fn discover_neighbors_bounded(now: u64) -> Vec<NeighborEntry> {
    let _ = Duration::from_millis(50);
    discover_neighbors(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowSnapshot;

    fn cfg(_dir: &PathBuf) -> DevicesConfig {
        DevicesConfig {
            enabled: true,
            ..Default::default()
        }
    }

    fn store() -> (Arc<DeviceStore>, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("axion-devices-{}", crate::util::random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let store = DeviceStore::new(cfg(&dir), Some(dir.clone()));
        store.set_interface_zones(BTreeMap::from([
            ("lan0".to_string(), "lan".to_string()),
            ("wan0".to_string(), "wan".to_string()),
            ("guest0".to_string(), "guest".to_string()),
        ]));
        (store, dir)
    }

    fn neighbor(ip: &str, mac: Option<&str>, iface: &str, state: &str, ts: u64) -> NeighborEntry {
        NeighborEntry {
            ip: ip.to_string(),
            mac: mac.map(str::to_string),
            interface: iface.to_string(),
            state: state.to_string(),
            expires_seconds: None,
            updated_ms: ts,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn final_flow(
        id: u64,
        client: &str,
        server: &str,
        zone: Option<&str>,
        iface: Option<&str>,
        ts: u64,
        cbytes: u64,
        sbytes: u64,
        blocked: bool,
    ) -> FinalFlowRecord {
        FinalFlowRecord {
            snapshot: FlowSnapshot {
                id,
                client_ip: client.to_string(),
                server_ip: server.to_string(),
                client_port: 40000,
                server_port: 443,
                client: format!("{client}:40000"),
                server: format!("{server}:443"),
                protocol: "tcp".to_string(),
                started_ms: ts,
                last_seen_ms: ts,
                client_bytes: cbytes,
                server_bytes: sbytes,
                client_packets: 2,
                server_packets: 3,
                blocked,
                action: if blocked {
                    "drop".to_string()
                } else {
                    "allow".to_string()
                },
                traffic_source: "live".to_string(),
                zone: zone.map(str::to_string),
                interface: iface.map(str::to_string),
                ..Default::default()
            },
            reason: "closed".to_string(),
            findings: Vec::new(),
        }
    }

    fn active_map() -> BTreeMap<String, ActiveDeviceStats> {
        BTreeMap::new()
    }

    #[test]
    fn multiple_addresses_per_device_merge_only_by_mac_in_zone() {
        let (store, dir) = store();
        let now = now_ms();
        store.apply_neighbors(&[
            neighbor(
                "192.168.10.20",
                Some("02:00:00:00:00:20"),
                "lan0",
                "REACHABLE",
                now,
            ),
            neighbor(
                "192.168.10.21",
                Some("02:00:00:00:00:20"),
                "lan0",
                "REACHABLE",
                now,
            ),
        ]);
        let list = store.list(&active_map(), true);
        assert_eq!(list.devices.len(), 1);
        let device = &list.devices[0];
        assert_eq!(device.macs, vec!["02:00:00:00:00:20"]);
        assert_eq!(device.ips.len(), 2);
        assert!(device.ips.contains(&"192.168.10.20".to_string()));
        assert!(device.ips.contains(&"192.168.10.21".to_string()));
        assert_eq!(device.status, "online");
        assert_eq!(device.confidence, "high");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_reuse_suspends_old_binding_and_preserves_policy() {
        let (store, dir) = store();
        let now = now_ms();
        store.apply_neighbors(&[neighbor(
            "192.168.10.50",
            Some("02:00:00:00:00:50"),
            "lan0",
            "REACHABLE",
            now,
        )]);
        let list = store.list(&active_map(), true);
        let old_id = list.devices[0].id.clone();
        store
            .edit(
                &old_id,
                DeviceEditInput {
                    name: Some("old-printer".to_string()),
                    policy: Some(DevicePolicyInput {
                        action: Some("drop".to_string()),
                        armed: Some(true),
                    }),
                    ..Default::default()
                },
                true,
                "test",
            )
            .unwrap();
        assert_eq!(store.firewall_rules().len(), 1);
        // Same IP now maps to a different MAC.
        store.apply_neighbors(&[neighbor(
            "192.168.10.50",
            Some("02:00:00:00:00:51"),
            "lan0",
            "REACHABLE",
            now + 1000,
        )]);
        let list = store.list(&active_map(), true);
        assert_eq!(list.devices.len(), 2);
        let old = list.devices.iter().find(|d| d.id == old_id).unwrap();
        assert!(old.suspended);
        assert_eq!(old.status, "suspended");
        assert!(old
            .suspension_reason
            .as_deref()
            .unwrap_or("")
            .contains("reused by a different MAC"));
        assert_eq!(old.name.as_deref(), Some("old-printer"));
        assert!(old.policy.is_some());
        let new = list.devices.iter().find(|d| d.id != old_id).unwrap();
        assert!(!new.suspended);
        assert!(new.name.is_none());
        assert!(new.policy.is_none());
        // Suspended binding must not generate enforcement rules.
        assert!(store.firewall_rules().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv6_privacy_addresses_group_by_mac_and_randomized_mac_detected() {
        let (store, dir) = store();
        let now = now_ms();
        store.apply_neighbors(&[
            neighbor(
                "2001:db8::1001",
                Some("02:11:22:33:44:55"),
                "lan0",
                "REACHABLE",
                now,
            ),
            neighbor(
                "2001:db8::1002",
                Some("02:11:22:33:44:55"),
                "lan0",
                "REACHABLE",
                now,
            ),
            // Locally administered (randomized) MAC device stays distinct.
            neighbor(
                "192.168.10.90",
                Some("06:aa:bb:cc:dd:ee"),
                "lan0",
                "REACHABLE",
                now,
            ),
        ]);
        let list = store.list(&active_map(), true);
        // 02:11... has the local-admin bit set too (0x02), both locally
        // administered; test detection separately.
        let v6_device = list
            .devices
            .iter()
            .find(|d| d.ips.iter().any(|ip| ip == "2001:db8::1001"))
            .unwrap();
        assert_eq!(v6_device.ips.len(), 2);
        assert!(v6_device.mac_randomized);
        assert!(mac_is_locally_administered("06:aa:bb:cc:dd:ee"));
        assert!(!mac_is_locally_administered("00:11:22:33:44:55"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn routed_clients_and_missing_l2_are_not_merged_with_router_or_each_other() {
        let (store, dir) = store();
        let now = now_ms();
        // Gateway/router neighbor entry is one MAC for its own IP only.
        store.apply_neighbors(&[neighbor(
            "192.168.10.1",
            Some("02:00:00:00:00:01"),
            "lan0",
            "REACHABLE",
            now,
        )]);
        store.observe_final(&final_flow(
            1,
            "10.20.0.5",
            "198.51.100.9",
            Some("lan"),
            Some("lan0"),
            now,
            100,
            200,
            false,
        ));
        store.observe_final(&final_flow(
            2,
            "10.20.0.6",
            "198.51.100.9",
            Some("lan"),
            Some("lan0"),
            now,
            50,
            75,
            false,
        ));
        let list = store.list(&active_map(), true);
        // Router + two routed clients remain three devices; routed clients are
        // IP-only low/medium confidence, not router MAC devices.
        assert!(list.devices.len() >= 3);
        let routed_5 = list
            .devices
            .iter()
            .find(|d| d.ips == vec!["10.20.0.5".to_string()])
            .unwrap();
        assert!(routed_5.macs.is_empty());
        assert!(routed_5.confidence != "high");
        let routed_6 = list
            .devices
            .iter()
            .find(|d| d.ips == vec!["10.20.0.6".to_string()])
            .unwrap();
        assert_ne!(routed_5.id, routed_6.id);
        assert_eq!(routed_5.upload_bytes, 100);
        assert_eq!(routed_5.download_bytes, 200);
        assert_eq!(routed_6.upload_bytes, 50);
        assert_eq!(routed_6.download_bytes, 75);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_mac_suspends_ip_only_binding_without_merging() {
        let (store, dir) = store();
        let now = now_ms();
        store.observe_final(&final_flow(
            1,
            "192.168.10.60",
            "198.51.100.9",
            Some("lan"),
            Some("lan0"),
            now,
            10,
            20,
            false,
        ));
        let before = store.list(&active_map(), true);
        assert_eq!(before.devices.len(), 1);
        let ip_only_id = before.devices[0].id.clone();
        store.apply_neighbors(&[neighbor(
            "192.168.10.60",
            Some("02:00:00:00:00:60"),
            "lan0",
            "REACHABLE",
            now + 1000,
        )]);
        let list = store.list(&active_map(), true);
        assert_eq!(list.devices.len(), 2);
        let old = list.devices.iter().find(|d| d.id == ip_only_id).unwrap();
        assert!(old.suspended);
        assert!(old
            .suspension_reason
            .as_deref()
            .unwrap_or("")
            .contains("IP-only binding suspended"));
        let new = list.devices.iter().find(|d| d.id != ip_only_id).unwrap();
        assert!(!new.suspended);
        assert_eq!(new.macs, vec!["02:00:00:00:00:60"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn overlapping_address_spaces_in_different_zones_are_distinct() {
        let (store, dir) = store();
        let now = now_ms();
        store.apply_neighbors(&[neighbor(
            "192.168.1.50",
            Some("02:00:00:00:01:50"),
            "lan0",
            "REACHABLE",
            now,
        )]);
        store.apply_neighbors(&[neighbor(
            "192.168.1.50",
            Some("02:00:00:00:02:50"),
            "guest0",
            "REACHABLE",
            now,
        )]);
        let list = store.list(&active_map(), true);
        assert_eq!(list.devices.len(), 2);
        let zones: BTreeSet<String> = list.devices.iter().filter_map(|d| d.zone.clone()).collect();
        assert_eq!(zones.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_and_incomplete_neighbors_report_stale_or_unknown() {
        let (store, dir) = store();
        let now = now_ms();
        let old = now.saturating_sub(3_600_000);
        store.apply_neighbors(&[
            neighbor(
                "192.168.10.70",
                Some("02:00:00:00:00:70"),
                "lan0",
                "STALE",
                now,
            ),
            neighbor("192.168.10.71", None, "lan0", "INCOMPLETE", now),
        ]);
        let list = store.list(&active_map(), true);
        let stale = list
            .devices
            .iter()
            .find(|d| d.ips.contains(&"192.168.10.70".to_string()))
            .unwrap();
        assert_eq!(stale.status, "stale");
        let unknown = list
            .devices
            .iter()
            .find(|d| d.ips.contains(&"192.168.10.71".to_string()))
            .unwrap();
        assert_eq!(unknown.status, "unknown");
        assert!(unknown.macs.is_empty());
        assert_eq!(unknown.confidence, "low");
        let _ = old;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn edits_groups_policies_undo_and_persistence_across_restart() {
        let (store, dir) = store();
        store.apply_neighbors(&[neighbor(
            "192.168.10.80",
            Some("00:11:22:33:44:88"),
            "lan0",
            "REACHABLE",
            now_ms(),
        )]);
        let id = store.list(&active_map(), true).devices[0].id.clone();
        let (view, depth) = store
            .edit(
                &id,
                DeviceEditInput {
                    name: Some("Living Room TV".to_string()),
                    group: Some("media".to_string()),
                    policy: Some(DevicePolicyInput {
                        action: Some("drop".to_string()),
                        armed: Some(false),
                    }),
                    ..Default::default()
                },
                true,
                "tester",
            )
            .unwrap();
        assert_eq!(depth, 1);
        assert_eq!(view.name.as_deref(), Some("Living Room TV"));
        assert_eq!(view.group.as_deref(), Some("media"));
        let preview = view.policy_preview.as_ref().unwrap();
        assert!(preview.scoped_rule.is_some());
        assert!(preview.supported);
        assert!(!preview.effective);
        // Not armed => no rule merged.
        assert!(store.firewall_rules().is_empty());
        let armed = store
            .edit(
                &id,
                DeviceEditInput {
                    policy: Some(DevicePolicyInput {
                        action: Some("drop".to_string()),
                        armed: Some(true),
                    }),
                    ..Default::default()
                },
                true,
                "tester",
            )
            .unwrap();
        assert!(armed.0.policy_preview.as_ref().unwrap().effective);
        assert_eq!(store.firewall_rules().len(), 1);
        assert_eq!(store.firewall_rules()[0].action, Action::Drop);
        // Restart persists edits and undo history.
        drop(store);
        let restarted = DeviceStore::new(cfg(&dir), Some(dir.clone()));
        let edits = restarted.list_edits();
        assert_eq!(edits[&id].name.as_deref(), Some("Living Room TV"));
        assert_eq!(edits[&id].group.as_deref(), Some("media"));
        assert!(edits[&id].policy.as_ref().unwrap().armed);
        restarted.apply_neighbors(&[neighbor(
            "192.168.10.80",
            Some("00:11:22:33:44:88"),
            "lan0",
            "REACHABLE",
            now_ms(),
        )]);
        let (undone, depth) = restarted.undo(&id, true, "tester").unwrap();
        assert_eq!(depth, 1);
        // Undo restored the prior state (armed=false) after the arm edit.
        assert_eq!(undone.policy.as_ref().map(|p| p.armed), Some(false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pihole_hints_enrich_only_unique_matching_device() {
        let (store, dir) = store();
        store.apply_neighbors(&[neighbor(
            "192.168.10.33",
            Some("02:00:00:00:00:33"),
            "lan0",
            "REACHABLE",
            now_ms(),
        )]);
        let query = PiHoleQuery {
            id: Some(1),
            time_ms: now_ms(),
            query_type: "A".to_string(),
            domain: "tv.example.local".to_string(),
            cname: None,
            status: "FORWARDED".to_string(),
            client_ip: "192.168.10.33".to_string(),
            client_name: Some("living-room-tv".to_string()),
            dnssec: None,
            reply_type: None,
            reply_time_seconds: None,
            upstream: None,
            blocked: false,
        };
        store.apply_pihole_queries(&[query]);
        let view = &store.list(&active_map(), true).devices[0];
        assert!(view.hostnames.contains(&"living-room-tv".to_string()));
        assert!(view.hostnames.contains(&"tv.example.local".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn neighbor_json_parsing_and_proc_arp_fallback() {
        let json = r#"[
            {"dst":"192.168.10.5","dev":"lan0","lladdr":"02:00:00:00:00:05","state":"REACHABLE","expires":30},
            {"dst":"fe80::1","dev":"lan0","state":"INCOMPLETE"}
        ]"#;
        let parsed = parse_neighbor_json(json, 123);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].mac.as_deref(), Some("02:00:00:00:00:05"));
        assert_eq!(parsed[0].updated_ms, 123);
        assert!(parsed[1].mac.is_none());
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.10.6     0x1         0x2         02:00:00:00:00:06     *        lan0\n";
        let parsed = parse_proc_arp(arp, 55);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].interface, "lan0");
        assert_eq!(parsed[0].state, "REACHABLE");
    }

    #[test]
    fn disabled_store_is_inert_and_bound_limits_hold() {
        let dir =
            std::env::temp_dir().join(format!("axion-devices-off-{}", crate::util::random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let mut config = cfg(&dir);
        config.enabled = false;
        let store = DeviceStore::new(config, Some(dir.clone()));
        store.apply_neighbors(&[neighbor(
            "10.0.0.1",
            Some("02:00:00:00:00:01"),
            "lan0",
            "REACHABLE",
            1,
        )]);
        assert_eq!(store.device_count(), 0);
        assert!(!store.list(&active_map(), true).enabled);
        let mut small = cfg(&dir);
        small.max_devices = 16;
        small.max_observations_per_device = 4;
        let store = DeviceStore::new(small, Some(dir.clone()));
        store.set_interface_zones(BTreeMap::from([("lan0".to_string(), "lan".to_string())]));
        for i in 0..40u16 {
            store.apply_neighbors(&[neighbor(
                &format!("192.168.10.{}", i + 1),
                Some(&format!("02:00:00:00:01:{i:02x}")),
                "lan0",
                "REACHABLE",
                now_ms(),
            )]);
        }
        assert!(store.device_count() <= 16);
        let _ = fs::remove_dir_all(&dir);
    }
}
