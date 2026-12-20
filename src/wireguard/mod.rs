//! Built-in WireGuard ingress.
//!
//! Axion drives the Linux kernel WireGuard device directly through generic
//! netlink (`src/wireguard/netlink.rs`) and creates/configures the interface
//! with `ip`. Server and client private keys are persisted only in the
//! owner-only state file (`wireguard.json`); they never live in the main TOML
//! configuration and are never returned by status endpoints.

pub mod netlink;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ipnet::Ipv4Net;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::{valid_endpoint_host, WireGuardConfig};
use crate::util::{atomic_write_private, now_ms, random_hex};

pub const STATE_FILE: &str = "wireguard.json";
pub const MAX_PEERS: usize = 128;
const STATE_VERSION: u32 = 1;
const NAT_TABLE: &str = "axion_wireguard";

#[derive(Debug, Clone)]
pub enum WireGuardError {
    NotFound(String),
    Invalid(String),
    Conflict(String),
    Unavailable(String),
    Failed(String),
}

impl std::fmt::Display for WireGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message)
            | Self::Invalid(message)
            | Self::Conflict(message)
            | Self::Unavailable(message)
            | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for WireGuardError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedState {
    version: u32,
    server_private_key: String,
    peers: Vec<PeerRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRecord {
    id: String,
    name: String,
    address: String,
    client_private_key: String,
    client_public_key: String,
    created_ms: u64,
}

/// Public peer view returned by the API. Private key material is deliberately
/// absent from this type.
#[derive(Debug, Clone, Serialize)]
pub struct PeerView {
    pub id: String,
    pub name: String,
    pub address: String,
    pub allowed_ips: Vec<String>,
    pub public_key: String,
    pub created_ms: u64,
    pub last_handshake_ms: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireGuardSnapshot {
    pub enabled: bool,
    pub running: bool,
    pub available: bool,
    pub kernel_available: bool,
    pub ip_available: bool,
    pub nft_available: bool,
    pub state_dir_available: bool,
    pub initialized: bool,
    pub state_error: Option<String>,
    pub last_error: Option<String>,
    pub server_public_key: Option<String>,
    pub interface: String,
    pub active_interface: Option<String>,
    pub address: String,
    pub subnet: String,
    pub listen_port: u16,
    pub endpoint_host: String,
    pub dns: String,
    pub mtu: u16,
    pub nat: bool,
    pub nat_active: bool,
    pub nat_interface: String,
    pub active_nat_interface: Option<String>,
    pub capture_traffic: bool,
    pub persistent_keepalive_seconds: u16,
    pub started_ms: Option<u64>,
    pub restart_required: bool,
    pub peers: Vec<PeerView>,
}

#[derive(Debug, Clone, Default)]
struct RuntimeState {
    running: bool,
    interface: String,
    active_config: Option<WireGuardConfig>,
    started_ms: Option<u64>,
    nat_active: bool,
    nat_interface: Option<String>,
    ip_forward_changed: bool,
    created_interface: bool,
    last_error: Option<String>,
}

struct Inner {
    state: Option<PersistedState>,
    load_error: Option<String>,
    runtime: RuntimeState,
}

pub struct WireGuardManager {
    state_dir: Option<PathBuf>,
    state_dir_writable: bool,
    inner: Mutex<Inner>,
}

impl WireGuardManager {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        let (state, load_error) = match load_state(state_dir.as_deref()) {
            Ok(state) => (state, None),
            Err(err) => (None, Some(err)),
        };
        if let Some(err) = &load_error {
            tracing::warn!(error = %err, "WireGuard state could not be loaded");
        }
        let state_dir_writable = state_dir_is_writable(state_dir.as_deref());
        Self {
            state_dir,
            state_dir_writable,
            inner: Mutex::new(Inner {
                state,
                load_error,
                runtime: RuntimeState::default(),
            }),
        }
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().runtime.running
    }

    pub fn active_interface(&self) -> Option<String> {
        let inner = self.inner.lock();
        inner
            .runtime
            .running
            .then(|| inner.runtime.interface.clone())
            .filter(|name| !name.is_empty())
    }

    pub fn snapshot(&self, config: &WireGuardConfig, include_stats: bool) -> WireGuardSnapshot {
        let (state, runtime, load_error) = {
            let inner = self.inner.lock();
            (
                inner.state.clone(),
                inner.runtime.clone(),
                inner.load_error.clone(),
            )
        };
        let kernel_available = netlink::family_available().is_ok();
        let ip_available = executable_in_path("ip");
        let nft_available = executable_in_path("nft");
        let state_dir_available = self.state_dir_writable;
        let state_error = load_error.or_else(|| {
            (!state_dir_available).then(|| {
                "state directory unavailable or not writable; WireGuard keys cannot be persisted"
                    .to_string()
            })
        });
        let server_public_key = state
            .as_ref()
            .and_then(|state| public_key_from_private(&state.server_private_key).ok());
        let subnet = config
            .address
            .parse::<Ipv4Net>()
            .map(|net| format!("{}/{}", net.network(), net.prefix_len()))
            .unwrap_or_else(|_| config.address.clone());

        let mut stats_map = HashMap::new();
        if include_stats && runtime.running {
            let interface = if runtime.interface.is_empty() {
                config.interface.as_str()
            } else {
                runtime.interface.as_str()
            };
            match interface_index(interface) {
                Some(ifindex) => match netlink::peer_stats(ifindex) {
                    Ok(stats) => stats_map = stats,
                    Err(err) => {
                        tracing::debug!(error = %err, "WireGuard peer statistics unavailable");
                    }
                },
                None => {
                    tracing::debug!(
                        interface,
                        "WireGuard interface missing while reading statistics"
                    );
                }
            }
        }

        let peers = state
            .as_ref()
            .map(|state| {
                state
                    .peers
                    .iter()
                    .map(|peer| {
                        let stats = decode_key_bytes(&peer.client_public_key)
                            .ok()
                            .and_then(|key| stats_map.get(&key).cloned())
                            .unwrap_or_default();
                        PeerView {
                            id: peer.id.clone(),
                            name: peer.name.clone(),
                            address: peer.address.clone(),
                            allowed_ips: vec![format!("{}/32", peer.address)],
                            public_key: peer.client_public_key.clone(),
                            created_ms: peer.created_ms,
                            last_handshake_ms: stats.last_handshake_ms,
                            rx_bytes: stats.rx_bytes,
                            tx_bytes: stats.tx_bytes,
                            endpoint: stats.endpoint,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let upper_available = kernel_available
            && ip_available
            && state_dir_available
            && (!config.nat || nft_available);
        let restart_required = runtime.running
            && runtime
                .active_config
                .as_ref()
                .is_some_and(|active| runtime_settings_changed(active, config));

        WireGuardSnapshot {
            enabled: config.enabled,
            running: runtime.running,
            available: upper_available,
            kernel_available,
            ip_available,
            nft_available,
            state_dir_available,
            initialized: state.is_some(),
            state_error,
            last_error: runtime.last_error.clone(),
            server_public_key,
            interface: config.interface.clone(),
            active_interface: runtime
                .running
                .then_some(runtime.interface)
                .filter(|name| !name.is_empty()),
            address: config.address.clone(),
            subnet,
            listen_port: config.listen_port,
            endpoint_host: config.endpoint_host.trim().to_string(),
            dns: config.dns.clone(),
            mtu: config.mtu,
            nat: config.nat,
            nat_active: runtime.nat_active,
            nat_interface: config.nat_interface.clone(),
            active_nat_interface: runtime.nat_interface.clone(),
            capture_traffic: config.capture_traffic,
            persistent_keepalive_seconds: config.persistent_keepalive_seconds,
            started_ms: runtime.started_ms,
            restart_required,
            peers,
        }
    }

    /// Start the kernel WireGuard interface, apply keys/peers/address, and
    /// configure optional NAT forwarding. The runtime supervises capture and
    /// rolls this back if the capture pipeline cannot start.
    pub fn start(&self, config: &WireGuardConfig) -> Result<(), WireGuardError> {
        config.issues_check().map_err(WireGuardError::Invalid)?;
        let net = config
            .address
            .parse::<Ipv4Net>()
            .map_err(|err| WireGuardError::Invalid(format!("invalid wireguard.address: {err}")))?;

        let mut inner = self.inner.lock();
        if inner.runtime.running {
            return Err(WireGuardError::Conflict(
                "WireGuard is already running".to_string(),
            ));
        }
        if let Some(err) = inner.load_error.clone() {
            return Err(WireGuardError::Unavailable(err));
        }
        if !self.state_dir_writable {
            return Err(WireGuardError::Unavailable(
                "state directory unavailable or not writable; WireGuard keys cannot be persisted"
                    .to_string(),
            ));
        }
        let state_dir = self.state_dir.as_deref();
        let state = {
            let state = ensure_state(state_dir, &mut inner)?;
            validate_state_for_config(state, &net, net.addr())?;
            state.clone()
        };
        netlink::family_available().map_err(|err| {
            WireGuardError::Unavailable(format!(
                "Linux kernel WireGuard is unavailable ({err}); load the wireguard kernel module"
            ))
        })?;

        let interface = config.interface.trim().to_string();
        let existed = interface_index(&interface).is_some();
        if existed && !interface_kind_is_wireguard(&interface)? {
            return Err(WireGuardError::Conflict(format!(
                "interface {interface:?} already exists and is not a WireGuard interface; choose a different wireguard.interface"
            )));
        }
        let mut created_interface = false;
        if !existed {
            run_ip(&["link", "add", "dev", &interface, "type", "wireguard"]).map_err(|err| {
                WireGuardError::Failed(format!("create WireGuard interface {interface}: {err}"))
            })?;
            created_interface = true;
        } else {
            tracing::info!(
                interface = %interface,
                "adopting existing WireGuard interface; it will be left in place on stop"
            );
        }

        let mut nat_created = false;
        let mut ip_forward_changed = false;
        let started = (|| -> Result<(Option<String>, bool), WireGuardError> {
            apply_device_records(&interface, &state, config.listen_port)?;
            run_ip(&["addr", "flush", "dev", &interface])?;
            run_ip(&["addr", "replace", &config.address, "dev", &interface])?;
            let mtu = config.mtu.to_string();
            run_ip(&["link", "set", "dev", &interface, "mtu", &mtu, "up"])?;
            let mut nat_interface = None;
            let mut nat_active = false;
            if config.nat {
                let outbound = if config.nat_interface.trim().is_empty() {
                    default_route_interface()?
                } else {
                    config.nat_interface.trim().to_string()
                };
                if outbound == interface {
                    return Err(WireGuardError::Invalid(
                        "wireguard.nat_interface must differ from wireguard.interface".to_string(),
                    ));
                }
                if interface_index(&outbound).is_none() {
                    return Err(WireGuardError::Invalid(format!(
                        "NAT outbound interface {outbound:?} was not found"
                    )));
                }
                ip_forward_changed = enable_ipv4_forward()?;
                apply_nat(&interface, &outbound, &net)?;
                nat_created = true;
                nat_interface = Some(outbound);
                nat_active = true;
            }
            Ok((nat_interface, nat_active))
        })();

        match started {
            Ok((nat_interface, nat_active)) => {
                inner.runtime = RuntimeState {
                    running: true,
                    interface: interface.clone(),
                    active_config: Some(config.clone()),
                    started_ms: Some(now_ms()),
                    nat_active,
                    nat_interface: nat_interface.clone(),
                    ip_forward_changed,
                    created_interface,
                    last_error: None,
                };
                tracing::info!(
                    interface = %interface,
                    listen_port = config.listen_port,
                    nat = nat_active,
                    nat_interface = nat_interface.as_deref().unwrap_or("none"),
                    peers = state.peers.len(),
                    "WireGuard ingress started"
                );
                Ok(())
            }
            Err(err) => {
                if nat_created {
                    let _ = delete_nat_table();
                }
                if ip_forward_changed {
                    set_ipv4_forward("0");
                }
                if created_interface {
                    let _ = delete_interface(&interface);
                }
                inner.runtime.running = false;
                inner.runtime.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Stop the active WireGuard interface and remove Axion-owned NAT rules.
    /// Returns `true` if a running instance was stopped.
    pub fn stop(&self) -> Result<bool, WireGuardError> {
        let mut inner = self.inner.lock();
        if !inner.runtime.running {
            return Ok(false);
        }
        let runtime = inner.runtime.clone();
        let mut first_error = None;
        if runtime.nat_active {
            if let Err(err) = delete_nat_table() {
                tracing::warn!(error = %err, "could not remove WireGuard nftables table");
                first_error = Some(err);
            }
        }
        if runtime.ip_forward_changed {
            set_ipv4_forward("0");
        }
        if !runtime.interface.is_empty() {
            if runtime.created_interface {
                if let Err(err) = delete_interface(&runtime.interface) {
                    tracing::warn!(interface = %runtime.interface, error = %err, "could not remove WireGuard interface");
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            } else {
                tracing::info!(
                    interface = %runtime.interface,
                    "leaving pre-existing WireGuard interface in place"
                );
            }
        }
        inner.runtime = RuntimeState {
            last_error: first_error.as_ref().map(|err| err.to_string()),
            ..RuntimeState::default()
        };
        tracing::info!(interface = %runtime.interface, "WireGuard ingress stopped");
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(true)
    }

    pub fn add_peer(
        &self,
        config: &WireGuardConfig,
        name: &str,
        requested_address: Option<&str>,
    ) -> Result<PeerView, WireGuardError> {
        let name = validate_peer_name(name)?;
        let net = config
            .address
            .parse::<Ipv4Net>()
            .map_err(|err| WireGuardError::Invalid(format!("invalid wireguard.address: {err}")))?;
        let server_ip = net.addr();
        let mut inner = self.inner.lock();
        if let Some(err) = inner.load_error.clone() {
            return Err(WireGuardError::Unavailable(err));
        }
        if !self.state_dir_writable {
            return Err(WireGuardError::Unavailable(
                "state directory unavailable or not writable; WireGuard keys cannot be persisted"
                    .to_string(),
            ));
        }
        if inner.runtime.running {
            if let Some(active) = &inner.runtime.active_config {
                if !kernel_settings_equal(active, config) {
                    return Err(WireGuardError::Conflict(
                        "WireGuard configuration changed while running; restart WireGuard before adding peers".to_string(),
                    ));
                }
            }
        }
        let state_dir = self.state_dir.as_deref();
        let current = {
            let state = ensure_state(state_dir, &mut inner)?;
            if state.peers.len() >= MAX_PEERS {
                return Err(WireGuardError::Conflict(format!(
                    "WireGuard peer limit reached ({MAX_PEERS}); remove a peer first"
                )));
            }
            state.clone()
        };
        let ip = match requested_address
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            Some(text) => parse_requested_peer_ip(text)?,
            None => allocate_peer_ip(&current, &net, server_ip)?,
        };
        validate_peer_ip(ip, &net, server_ip)?;
        if current
            .peers
            .iter()
            .any(|peer| peer.address.parse::<Ipv4Addr>().ok() == Some(ip))
        {
            return Err(WireGuardError::Invalid(format!(
                "peer address {ip} is already assigned"
            )));
        }
        let (private_key, public_key) = generate_keypair()?;
        let id = loop {
            let candidate = random_hex(8);
            if current.peers.iter().all(|peer| peer.id != candidate) {
                break candidate;
            }
        };
        let record = PeerRecord {
            id,
            name: name.to_string(),
            address: ip.to_string(),
            client_private_key: private_key,
            client_public_key: public_key,
            created_ms: now_ms(),
        };
        let mut candidate = current.clone();
        candidate.peers.push(record.clone());
        let running = inner.runtime.running;
        if running {
            let interface = inner.runtime.interface.clone();
            let listen_port = active_listen_port(&inner, config);
            apply_device_records(&interface, &candidate, listen_port)?;
            if let Some(dir) = state_dir {
                if let Err(err) = persist_state(dir, &candidate) {
                    if let Err(rollback) = apply_device_records(&interface, &current, listen_port) {
                        tracing::error!(error = %rollback, "could not roll back WireGuard kernel peer list");
                    }
                    return Err(err);
                }
            } else {
                if let Err(rollback) = apply_device_records(&interface, &current, listen_port) {
                    tracing::error!(error = %rollback, "could not roll back WireGuard kernel peer list");
                }
                return Err(WireGuardError::Unavailable(
                    "state directory unavailable; WireGuard keys cannot be persisted".to_string(),
                ));
            }
        } else {
            let dir = state_dir.ok_or_else(|| {
                WireGuardError::Unavailable(
                    "state directory unavailable; WireGuard keys cannot be persisted".to_string(),
                )
            })?;
            persist_state(dir, &candidate)?;
        }
        inner.state = Some(candidate);
        tracing::info!(peer = %record.name, id = %record.id, address = %record.address, "WireGuard peer added");
        Ok(peer_view(&record, None))
    }

    pub fn remove_peer(&self, peer_id: &str) -> Result<PeerView, WireGuardError> {
        let peer_id = peer_id.trim();
        if peer_id.is_empty() || peer_id.len() > 64 {
            return Err(WireGuardError::Invalid("invalid peer id".to_string()));
        }
        let mut inner = self.inner.lock();
        if let Some(err) = inner.load_error.clone() {
            return Err(WireGuardError::Unavailable(err));
        }
        if !self.state_dir_writable {
            return Err(WireGuardError::Unavailable(
                "state directory unavailable or not writable; WireGuard state cannot be persisted"
                    .to_string(),
            ));
        }
        let current = inner.state.clone().ok_or_else(|| {
            WireGuardError::NotFound(format!("WireGuard peer {peer_id:?} not found"))
        })?;
        let removed = current
            .peers
            .iter()
            .find(|peer| peer.id == peer_id)
            .cloned()
            .ok_or_else(|| {
                WireGuardError::NotFound(format!("WireGuard peer {peer_id:?} not found"))
            })?;
        let mut candidate = current.clone();
        candidate.peers.retain(|peer| peer.id != peer_id);
        let state_dir = self.state_dir.as_deref();
        if inner.runtime.running {
            let interface = inner.runtime.interface.clone();
            let listen_port = inner
                .runtime
                .active_config
                .as_ref()
                .map(|config| config.listen_port)
                .ok_or_else(|| {
                    WireGuardError::Failed(
                        "internal error: active WireGuard listen port missing".to_string(),
                    )
                })?;
            apply_device_records(&interface, &candidate, listen_port)?;
            if let Some(dir) = state_dir {
                if let Err(err) = persist_state(dir, &candidate) {
                    let _ = apply_device_records(&interface, &current, listen_port);
                    return Err(err);
                }
            } else {
                let _ = apply_device_records(&interface, &current, listen_port);
                return Err(WireGuardError::Unavailable(
                    "state directory unavailable; WireGuard state cannot be persisted".to_string(),
                ));
            }
        } else {
            let dir = state_dir.ok_or_else(|| {
                WireGuardError::Unavailable(
                    "state directory unavailable; WireGuard state cannot be persisted".to_string(),
                )
            })?;
            persist_state(dir, &candidate)?;
        }
        inner.state = Some(candidate);
        tracing::info!(peer = %removed.name, id = %removed.id, "WireGuard peer removed");
        Ok(peer_view(&removed, None))
    }

    /// Validate a candidate WireGuard configuration against persisted peer
    /// state before it is saved. Returns the first incompatibility, if any.
    pub fn validate_config(&self, config: &WireGuardConfig) -> Result<(), String> {
        let net = config
            .address
            .parse::<Ipv4Net>()
            .map_err(|err| format!("invalid wireguard.address: {err}"))?;
        let inner = self.inner.lock();
        let Some(state) = inner.state.as_ref() else {
            return Ok(());
        };
        validate_state_for_config(state, &net, net.addr()).map_err(|err| err.to_string())
    }

    /// Render a downloadable client configuration. This is the only method
    /// that returns client private key material, and only for the requested
    /// peer id.
    pub fn client_config(
        &self,
        config: &WireGuardConfig,
        peer_id: &str,
        endpoint_host: &str,
    ) -> Result<String, WireGuardError> {
        let inner = self.inner.lock();
        if let Some(err) = inner.load_error.clone() {
            return Err(WireGuardError::Unavailable(err));
        }
        let state = inner.state.as_ref().ok_or_else(|| {
            WireGuardError::NotFound(format!("WireGuard peer {peer_id:?} not found"))
        })?;
        let peer = state
            .peers
            .iter()
            .find(|peer| peer.id == peer_id)
            .ok_or_else(|| {
                WireGuardError::NotFound(format!("WireGuard peer {peer_id:?} not found"))
            })?;
        let server_public = public_key_from_private(&state.server_private_key)?;
        render_client_config(peer, &server_public, config, endpoint_host)
    }
}

impl PeerView {
    pub fn address_ipv4(&self) -> Option<Ipv4Addr> {
        self.address.parse().ok()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PeerStats {
    last_handshake_ms: Option<u64>,
    rx_bytes: u64,
    tx_bytes: u64,
    endpoint: Option<String>,
}

trait IssueCheck {
    fn issues_check(&self) -> Result<(), String>;
}

impl IssueCheck for WireGuardConfig {
    fn issues_check(&self) -> Result<(), String> {
        let cfg = crate::config::Config {
            wireguard: self.clone(),
            ..Default::default()
        };
        let issues = cfg.issues();
        let relevant: Vec<_> = issues
            .into_iter()
            .filter(|issue| issue.field.starts_with("wireguard."))
            .collect();
        if relevant.is_empty() {
            Ok(())
        } else {
            Err(relevant
                .iter()
                .map(|issue| format!("{}: {}", issue.field, issue.message))
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
}

fn state_dir_is_writable(dir: Option<&Path>) -> bool {
    let Some(dir) = dir else {
        return false;
    };
    if !fs::metadata(dir).map(|meta| meta.is_dir()).unwrap_or(false) {
        return false;
    }
    let probe = dir.join(format!(
        ".axion-wireguard-probe-{}-{}",
        std::process::id(),
        random_hex(4)
    ));
    match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn load_state(state_dir: Option<&Path>) -> Result<Option<PersistedState>, String> {
    let Some(dir) = state_dir else {
        return Ok(None);
    };
    let path = dir.join(STATE_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    let state: PersistedState =
        serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))?;
    validate_state_structure(&state).map_err(|err| format!("invalid {}: {err}", path.display()))?;
    Ok(Some(state))
}

fn ensure_state<'a>(
    state_dir: Option<&Path>,
    inner: &'a mut Inner,
) -> Result<&'a mut PersistedState, WireGuardError> {
    if let Some(err) = &inner.load_error {
        return Err(WireGuardError::Unavailable(err.clone()));
    }
    if inner.state.is_none() {
        let dir = state_dir.ok_or_else(|| {
            WireGuardError::Unavailable(
                "state directory unavailable; WireGuard keys cannot be persisted".to_string(),
            )
        })?;
        let private_key = generate_private_key()?;
        let state = PersistedState {
            version: STATE_VERSION,
            server_private_key: private_key,
            peers: Vec::new(),
        };
        persist_state(dir, &state)?;
        inner.state = Some(state);
    }
    Ok(inner.state.as_mut().expect("state initialized"))
}

fn persist_state(state_dir: &Path, state: &PersistedState) -> Result<(), WireGuardError> {
    let mut bytes = serde_json::to_vec_pretty(state)
        .map_err(|err| WireGuardError::Failed(format!("serialize WireGuard state: {err}")))?;
    bytes.push(b'\n');
    atomic_write_private(&state_dir.join(STATE_FILE), &bytes)
        .map_err(|err| WireGuardError::Failed(format!("write WireGuard state: {err}")))
}

fn validate_state_structure(state: &PersistedState) -> Result<(), String> {
    if state.version != STATE_VERSION {
        return Err(format!("unsupported state version {}", state.version));
    }
    decode_key_bytes(&state.server_private_key)
        .map_err(|err| format!("invalid server private key: {err}"))?;
    if state.peers.len() > MAX_PEERS {
        return Err(format!("too many peers ({})", state.peers.len()));
    }
    let mut ids = HashSet::new();
    let mut addresses = HashSet::new();
    let mut public_keys = HashSet::new();
    for peer in &state.peers {
        validate_peer_name(&peer.name).map_err(|err| err.to_string())?;
        if !is_safe_id(&peer.id) || !ids.insert(peer.id.clone()) {
            return Err(format!("invalid or duplicate peer id {:?}", peer.id));
        }
        let address: Ipv4Addr = peer
            .address
            .parse()
            .map_err(|_| format!("invalid peer address {:?}", peer.address))?;
        if !addresses.insert(address) {
            return Err(format!("duplicate peer address {address}"));
        }
        let derived = public_key_from_private(&peer.client_private_key)
            .map_err(|err| format!("peer {}: {err}", peer.id))?;
        if derived != peer.client_public_key {
            return Err(format!(
                "peer {} public key does not match private key",
                peer.id
            ));
        }
        if !public_keys.insert(peer.client_public_key.clone()) {
            return Err(format!("duplicate peer public key for {}", peer.id));
        }
    }
    Ok(())
}

fn validate_state_for_config(
    state: &PersistedState,
    net: &Ipv4Net,
    server_ip: Ipv4Addr,
) -> Result<(), WireGuardError> {
    validate_state_structure(state).map_err(WireGuardError::Unavailable)?;
    let mut seen = HashSet::new();
    for peer in &state.peers {
        let ip: Ipv4Addr = peer.address.parse().map_err(|_| {
            WireGuardError::Invalid(format!("invalid peer address {:?}", peer.address))
        })?;
        validate_peer_ip(ip, net, server_ip).map_err(|err| {
            WireGuardError::Conflict(format!(
                "peer {:?} ({}) is not usable with wireguard.address {}: {err}; update the subnet or remove the peer",
                peer.name, peer.address, net
            ))
        })?;
        if !seen.insert(ip) {
            return Err(WireGuardError::Conflict(format!(
                "duplicate peer address {ip}"
            )));
        }
    }
    Ok(())
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
}

fn validate_peer_name(name: &str) -> Result<&str, WireGuardError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(WireGuardError::Invalid(
            "peer name must be 1-64 printable characters with no control characters".to_string(),
        ));
    }
    Ok(trimmed)
}

fn parse_requested_peer_ip(text: &str) -> Result<Ipv4Addr, WireGuardError> {
    let text = text.trim();
    let ip_text = match text.split_once('/') {
        Some((addr, "32")) => addr,
        Some(_) => {
            return Err(WireGuardError::Invalid(
                "peer address must be an IPv4 address (optional /32)".to_string(),
            ))
        }
        None => text,
    };
    ip_text.parse::<Ipv4Addr>().map_err(|_| {
        WireGuardError::Invalid("peer address must be a valid IPv4 address".to_string())
    })
}

fn validate_peer_ip(
    ip: Ipv4Addr,
    net: &Ipv4Net,
    server_ip: Ipv4Addr,
) -> Result<(), WireGuardError> {
    if !net.contains(&ip) {
        return Err(WireGuardError::Invalid(format!(
            "{ip} is outside the WireGuard subnet {}/{}",
            net.network(),
            net.prefix_len()
        )));
    }
    if ip == server_ip {
        return Err(WireGuardError::Invalid(format!(
            "{ip} is the WireGuard server address"
        )));
    }
    if ip == net.network() || ip == net.broadcast() {
        return Err(WireGuardError::Invalid(format!(
            "{ip} is the network or broadcast address"
        )));
    }
    Ok(())
}

fn allocate_peer_ip(
    state: &PersistedState,
    net: &Ipv4Net,
    server_ip: Ipv4Addr,
) -> Result<Ipv4Addr, WireGuardError> {
    let used: HashSet<Ipv4Addr> = state
        .peers
        .iter()
        .filter_map(|peer| peer.address.parse().ok())
        .collect();
    let network = u32::from(net.network()) as u64;
    let broadcast = u32::from(net.broadcast()) as u64;
    for candidate in (network + 1)..broadcast {
        let ip = Ipv4Addr::from(candidate as u32);
        if ip != server_ip && !used.contains(&ip) {
            return Ok(ip);
        }
    }
    Err(WireGuardError::Conflict(
        "no free addresses remain in the WireGuard subnet".to_string(),
    ))
}

fn kernel_settings_equal(a: &WireGuardConfig, b: &WireGuardConfig) -> bool {
    a.interface == b.interface
        && a.address == b.address
        && a.listen_port == b.listen_port
        && a.mtu == b.mtu
        && a.nat == b.nat
        && a.nat_interface == b.nat_interface
}

/// True when changing between two configs requires restarting the active
/// WireGuard interface/capture wiring. DNS, keepalive and endpoint/autostart
/// settings only affect newly generated client configs or future starts.
pub fn runtime_settings_changed(a: &WireGuardConfig, b: &WireGuardConfig) -> bool {
    !kernel_settings_equal(a, b) || a.capture_traffic != b.capture_traffic
}

fn random_key_bytes() -> Result<[u8; 32], WireGuardError> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|err| WireGuardError::Failed(format!("read OS random bytes: {err}")))?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(WireGuardError::Failed(
            "OS random source returned an all-zero key".to_string(),
        ));
    }
    Ok(bytes)
}

/// Generate a WireGuard key pair encoded as standard padded base64.
pub fn generate_keypair() -> Result<(String, String), WireGuardError> {
    let private = generate_private_key()?;
    let public = public_key_from_private(&private)?;
    Ok((private, public))
}

fn generate_private_key() -> Result<String, WireGuardError> {
    Ok(encode_key_bytes(&random_key_bytes()?))
}

fn encode_key_bytes(bytes: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn decode_key_bytes(encoded: &str) -> Result<[u8; 32], WireGuardError> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| WireGuardError::Invalid("invalid base64 key".to_string()))?;
    if decoded.len() != 32 {
        return Err(WireGuardError::Invalid(
            "WireGuard key must decode to 32 bytes".to_string(),
        ));
    }
    if decoded.iter().all(|byte| *byte == 0) {
        return Err(WireGuardError::Invalid(
            "WireGuard key must not be all zero".to_string(),
        ));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
}

pub fn public_key_from_private(private_b64: &str) -> Result<String, WireGuardError> {
    let bytes = decode_key_bytes(private_b64)?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(encode_key_bytes(public.as_bytes()))
}

pub fn format_endpoint_host(host: &str, port: u16) -> String {
    let host = host.trim();
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.contains(':') {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

fn render_client_config(
    peer: &PeerRecord,
    server_public_key: &str,
    config: &WireGuardConfig,
    endpoint_host: &str,
) -> Result<String, WireGuardError> {
    if !valid_endpoint_host(endpoint_host) {
        return Err(WireGuardError::Invalid(
            "invalid WireGuard endpoint host".to_string(),
        ));
    }
    let endpoint = format_endpoint_host(endpoint_host, config.listen_port);
    let mut out = String::new();
    out.push_str("[Interface]\n");
    out.push_str(&format!("# Axion peer: {} ({})\n", peer.name, peer.id));
    out.push_str(&format!("PrivateKey = {}\n", peer.client_private_key));
    out.push_str(&format!("Address = {}/32\n", peer.address));
    out.push_str(&format!("MTU = {}\n", config.mtu));
    if !config.dns.trim().is_empty() {
        out.push_str(&format!("DNS = {}\n", config.dns.trim()));
    }
    out.push_str("\n[Peer]\n");
    out.push_str("# Axion WireGuard server\n");
    out.push_str(&format!("PublicKey = {server_public_key}\n"));
    out.push_str("AllowedIPs = 0.0.0.0/0\n");
    out.push_str(&format!("Endpoint = {endpoint}\n"));
    if config.persistent_keepalive_seconds > 0 {
        out.push_str(&format!(
            "PersistentKeepalive = {}\n",
            config.persistent_keepalive_seconds
        ));
    }
    Ok(out)
}

fn peer_view(record: &PeerRecord, stats: Option<PeerStats>) -> PeerView {
    let stats = stats.unwrap_or_default();
    PeerView {
        id: record.id.clone(),
        name: record.name.clone(),
        address: record.address.clone(),
        allowed_ips: vec![format!("{}/32", record.address)],
        public_key: record.client_public_key.clone(),
        created_ms: record.created_ms,
        last_handshake_ms: stats.last_handshake_ms,
        rx_bytes: stats.rx_bytes,
        tx_bytes: stats.tx_bytes,
        endpoint: stats.endpoint,
    }
}

fn apply_device_records(
    interface: &str,
    state: &PersistedState,
    listen_port: u16,
) -> Result<(), WireGuardError> {
    let ifindex = interface_index(interface).ok_or_else(|| {
        WireGuardError::Failed(format!("WireGuard interface {interface:?} is not present"))
    })?;
    let private = decode_key_bytes(&state.server_private_key)?;
    let mut peers = Vec::with_capacity(state.peers.len());
    for peer in &state.peers {
        let public_key = decode_key_bytes(&peer.client_public_key)?;
        let ip: Ipv4Addr = peer.address.parse().map_err(|_| {
            WireGuardError::Invalid(format!("invalid peer address {:?}", peer.address))
        })?;
        let allowed_ips = vec![Ipv4Net::new(ip, 32).map_err(|err| {
            WireGuardError::Failed(format!("invalid peer allowed IP {ip}/32: {err}"))
        })?];
        peers.push(netlink::PeerConfig {
            public_key,
            allowed_ips,
        });
    }
    netlink::set_device(ifindex, &private, listen_port, &peers).map_err(|err| {
        WireGuardError::Failed(format!("configure WireGuard device {interface}: {err}"))
    })
}

fn active_listen_port(inner: &Inner, fallback: &WireGuardConfig) -> u16 {
    inner
        .runtime
        .active_config
        .as_ref()
        .map(|config| config.listen_port)
        .unwrap_or(fallback.listen_port)
}

fn interface_index(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: if_nametoindex reads the NUL-terminated string only.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    (index != 0).then_some(index)
}

fn executable_in_path(name: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(name);
        std::fs::metadata(candidate)
            .map(|meta| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    meta.is_file() && meta.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    meta.is_file()
                }
            })
            .unwrap_or(false)
    })
}

fn run_ip(args: &[&str]) -> Result<String, WireGuardError> {
    let output = Command::new("ip").args(args).output().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            WireGuardError::Unavailable("`ip` (iproute2) was not found on PATH".to_string())
        } else {
            WireGuardError::Failed(format!("run ip: {err}"))
        }
    })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        let detail = if detail.is_empty() {
            format!("exit status {}", output.status)
        } else {
            detail.to_string()
        };
        if args.first() == Some(&"link")
            && args.get(1) == Some(&"del")
            && detail.contains("Cannot find device")
        {
            return Ok(String::new());
        }
        Err(WireGuardError::Failed(format!(
            "ip {} failed: {detail}",
            args.join(" ")
        )))
    }
}

fn delete_interface(interface: &str) -> Result<(), WireGuardError> {
    run_ip(&["link", "del", "dev", interface]).map(|_| ())
}

/// Guard against commandeering an unrelated pre-existing interface (such as
/// `eth0`) when `wireguard.interface` is misconfigured. An existing WireGuard
/// device is adopted for the duration of the run but is not deleted on stop.
fn interface_kind_is_wireguard(interface: &str) -> Result<bool, WireGuardError> {
    let output = run_ip(&["-d", "link", "show", "dev", interface])?;
    Ok(link_show_reports_wireguard(&output))
}

fn link_show_reports_wireguard(output: &str) -> bool {
    output
        .lines()
        .any(|line| line.split_whitespace().any(|token| token == "wireguard"))
}

fn run_nft(script: &str) -> Result<(), WireGuardError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                WireGuardError::Unavailable(
                    "`nft` (nftables) is required when wireguard.nat = true".to_string(),
                )
            } else {
                WireGuardError::Failed(format!("run nft: {err}"))
            }
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(script.as_bytes()) {
            let _ = child.kill();
            return Err(WireGuardError::Failed(format!("write nft script: {err}")));
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|err| WireGuardError::Failed(format!("wait for nft: {err}")))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        Err(WireGuardError::Failed(format!(
            "nft failed: {}",
            if detail.is_empty() {
                format!("exit status {}", output.status)
            } else {
                detail.to_string()
            }
        )))
    }
}

fn apply_nat(interface: &str, outbound: &str, net: &Ipv4Net) -> Result<(), WireGuardError> {
    let _ = run_nft(&format!("delete table inet {NAT_TABLE}\n"));
    let subnet = format!("{}/{}", net.network(), net.prefix_len());
    let script = format!(
        "table inet {NAT_TABLE} {{\n  chain forward {{\n    type filter hook forward priority filter; policy accept;\n    iifname \"{interface}\" oifname \"{outbound}\" accept\n    iifname \"{outbound}\" oifname \"{interface}\" ct state established,related accept\n  }}\n  chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n    ip saddr {subnet} oifname \"{outbound}\" masquerade\n  }}\n}}\n"
    );
    run_nft(&script)
}

fn delete_nat_table() -> Result<(), WireGuardError> {
    match run_nft(&format!("delete table inet {NAT_TABLE}\n")) {
        Ok(()) => Ok(()),
        Err(WireGuardError::Failed(message))
            if message.contains("No such file or directory")
                || message.contains("does not exist") =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn default_route_interface() -> Result<String, WireGuardError> {
    let output = run_ip(&["-4", "route", "show", "default"])?;
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        while let Some(part) = parts.next() {
            if part == "dev" {
                if let Some(interface) = parts.next() {
                    if crate::config::valid_interface_name(interface) {
                        return Ok(interface.to_string());
                    }
                }
            }
        }
    }
    Err(WireGuardError::Invalid(
        "no IPv4 default route found; set wireguard.nat_interface explicitly".to_string(),
    ))
}

fn enable_ipv4_forward() -> Result<bool, WireGuardError> {
    let current = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").map_err(|err| {
        WireGuardError::Failed(format!("read /proc/sys/net/ipv4/ip_forward: {err}"))
    })?;
    if current.trim() == "1" {
        return Ok(false);
    }
    set_ipv4_forward_checked("1")?;
    Ok(true)
}

fn set_ipv4_forward_checked(value: &str) -> Result<(), WireGuardError> {
    fs::write("/proc/sys/net/ipv4/ip_forward", format!("{value}\n")).map_err(|err| {
        WireGuardError::Failed(format!(
            "enable IPv4 forwarding (/proc/sys/net/ipv4/ip_forward): {err}"
        ))
    })
}

fn set_ipv4_forward(value: &str) {
    if let Err(err) = fs::write("/proc/sys/net/ipv4/ip_forward", format!("{value}\n")) {
        tracing::warn!(error = %err, "could not restore IPv4 forwarding setting");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("axion-{prefix}-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn key_generation_is_base64_32_bytes_and_derives_public_key() {
        let (private, public) = generate_keypair().unwrap();
        assert_eq!(decode_key_bytes(&private).unwrap().len(), 32);
        assert_eq!(decode_key_bytes(&public).unwrap().len(), 32);
        assert_eq!(private.len(), 44);
        assert_eq!(public.len(), 44);
        assert_eq!(public_key_from_private(&private).unwrap(), public);
        assert_ne!(private, public);
        // RFC 7748 X25519 test vector.
        let alice_private = encode_key_bytes(&[
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ]);
        assert_eq!(
            public_key_from_private(&alice_private).unwrap(),
            encode_key_bytes(&[
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
                0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
                0xaa, 0x9b, 0x4e, 0x6a,
            ])
        );
    }

    #[test]
    fn peer_lifecycle_persists_with_private_permissions_and_renders_config() {
        let dir = temp_dir("wg-test");
        let manager = WireGuardManager::new(Some(dir.clone()));
        let config = WireGuardConfig {
            listen_port: 51821,
            endpoint_host: "vpn.example.com".to_string(),
            ..Default::default()
        };
        let peer = manager
            .add_peer(&config, "  laptop  ", Some("10.66.0.9"))
            .unwrap();
        assert_eq!(peer.name, "laptop");
        assert_eq!(peer.address, "10.66.0.9");
        assert_eq!(peer.allowed_ips, vec!["10.66.0.9/32"]);
        let state_path = dir.join(STATE_FILE);
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&state_path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o600);
        let raw = fs::read_to_string(&state_path).unwrap();
        assert!(!raw.contains("vpn.example.com"));
        assert!(raw.contains("client_private_key"));

        let config_text = manager
            .client_config(&config, &peer.id, "vpn.example.com")
            .unwrap();
        assert!(config_text.contains("[Interface]"));
        assert!(config_text.contains("[Peer]"));
        assert!(config_text.contains("Address = 10.66.0.9/32"));
        assert!(config_text.contains("Endpoint = vpn.example.com:51821"));
        assert!(config_text.contains("PersistentKeepalive = 25"));
        assert!(config_text.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(!config_text.contains("preshared"));

        let public_key = manager.snapshot(&config, false).server_public_key.unwrap();
        assert!(config_text.contains(&format!("PublicKey = {public_key}")));

        // Reload from disk with a second manager and verify stable server key.
        let reloaded = WireGuardManager::new(Some(dir.clone()));
        let snapshot = reloaded.snapshot(&config, false);
        assert_eq!(snapshot.peers.len(), 1);
        assert_eq!(
            snapshot.server_public_key.as_deref(),
            Some(public_key.as_str())
        );
        let config_text2 = reloaded
            .client_config(&config, &peer.id, "vpn.example.com")
            .unwrap();
        assert_eq!(config_text, config_text2);

        // Allocation picks the first free host address.
        let second = reloaded.add_peer(&config, "phone", None).unwrap();
        assert_eq!(second.address, "10.66.0.2");

        // Removing persists and frees the address again.
        let removed = reloaded.remove_peer(&peer.id).unwrap();
        assert_eq!(removed.id, peer.id);
        let third = reloaded.add_peer(&config, "tablet", None).unwrap();
        assert_eq!(third.address, "10.66.0.3");
        assert!(matches!(
            reloaded.remove_peer(&peer.id),
            Err(WireGuardError::NotFound(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_peers_and_unavailable_state_dir() {
        let dir = temp_dir("wg-invalid");
        let manager = WireGuardManager::new(Some(dir));
        let config = WireGuardConfig::default();
        assert!(matches!(
            manager.add_peer(&config, "", None),
            Err(WireGuardError::Invalid(_))
        ));
        assert!(matches!(
            manager.add_peer(&config, "bad\nname", None),
            Err(WireGuardError::Invalid(_))
        ));
        for bad in ["10.66.0.1", "10.66.0.0", "10.66.0.255", "10.67.0.5", "x"] {
            assert!(
                matches!(
                    manager.add_peer(&config, "peer", Some(bad)),
                    Err(WireGuardError::Invalid(_))
                ),
                "expected {bad} rejected"
            );
        }
        assert!(manager
            .add_peer(&config, "ok", Some("10.66.0.5/32"))
            .is_ok());
        assert!(matches!(
            manager.add_peer(&config, "dup", Some("10.66.0.5")),
            Err(WireGuardError::Invalid(_))
        ));
        assert!(matches!(
            manager.client_config(&config, "missing", "vpn.example.com"),
            Err(WireGuardError::NotFound(_))
        ));

        let no_dir = WireGuardManager::new(None);
        assert!(matches!(
            no_dir.add_peer(&config, "peer", None),
            Err(WireGuardError::Unavailable(_))
        ));
        let snap = no_dir.snapshot(&config, false);
        assert!(!snap.state_dir_available);
        assert!(snap.state_error.is_some());
    }

    #[test]
    fn corrupt_state_is_reported_and_never_silently_overwritten() {
        let dir = temp_dir("wg-corrupt");
        fs::write(dir.join(STATE_FILE), b"{not json").unwrap();
        let manager = WireGuardManager::new(Some(dir.clone()));
        let config = WireGuardConfig::default();
        let snapshot = manager.snapshot(&config, false);
        assert!(snapshot.state_error.is_some());
        assert!(!snapshot.initialized);
        assert!(matches!(
            manager.add_peer(&config, "peer", None),
            Err(WireGuardError::Unavailable(_))
        ));
        assert_eq!(fs::read(dir.join(STATE_FILE)).unwrap(), b"{not json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_rendering_handles_ipv6_endpoint_and_optional_lines() {
        let config = WireGuardConfig {
            listen_port: 51820,
            dns: String::new(),
            persistent_keepalive_seconds: 0,
            mtu: 1380,
            ..Default::default()
        };
        let (private, public) = generate_keypair().unwrap();
        let peer = PeerRecord {
            id: "abc123".to_string(),
            name: "phone".to_string(),
            address: "10.66.0.2".to_string(),
            client_private_key: private,
            client_public_key: public,
            created_ms: 1,
        };
        let server_public = public_key_from_private(&generate_private_key().unwrap()).unwrap();
        let rendered =
            render_client_config(&peer, &server_public, &config, "2001:db8::10").unwrap();
        assert!(rendered.contains("Endpoint = [2001:db8::10]:51820"));
        assert!(rendered.contains("MTU = 1380"));
        assert!(!rendered.contains("DNS ="));
        assert!(!rendered.contains("PersistentKeepalive"));
        assert!(matches!(
            render_client_config(&peer, &server_public, &config, "bad host"),
            Err(WireGuardError::Invalid(_))
        ));
    }

    #[test]
    fn ip_link_output_identifies_wireguard_kind() {
        let wireguard = "5: axion-wg: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN\n    link/none  promiscuity 0\n    wireguard addrgenmode eui64\n";
        let ethernet = "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n";
        assert!(link_show_reports_wireguard(wireguard));
        assert!(!link_show_reports_wireguard(ethernet));
    }

    #[test]
    fn validate_config_rejects_peer_outside_candidate_subnet() {
        let dir = temp_dir("wg-validate");
        let manager = WireGuardManager::new(Some(dir.clone()));
        let config = WireGuardConfig::default();
        let peer = manager
            .add_peer(&config, "laptop", Some("10.66.0.9"))
            .unwrap();
        assert!(manager.validate_config(&config).is_ok());
        let mut changed = config.clone();
        changed.address = "10.77.0.1/24".to_string();
        let error = manager.validate_config(&changed).unwrap_err();
        assert!(error.contains("10.66.0.9"));
        assert!(error.contains("10.77.0.0/24"));
        manager.remove_peer(&peer.id).unwrap();
        assert!(manager.validate_config(&changed).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_directory_state_path_is_reported_unavailable() {
        let parent = temp_dir("wg-notdir");
        let missing = parent.join("missing");
        let manager = WireGuardManager::new(Some(missing));
        let config = WireGuardConfig::default();
        let snapshot = manager.snapshot(&config, false);
        assert!(!snapshot.state_dir_available);
        assert!(snapshot
            .state_error
            .as_deref()
            .is_some_and(|message| message.contains("not writable")));
        assert!(matches!(
            manager.add_peer(&config, "peer", None),
            Err(WireGuardError::Unavailable(_))
        ));
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn state_validation_detects_public_key_mismatch_and_duplicate_ids() {
        let (private, public) = generate_keypair().unwrap();
        let (other_private, _) = generate_keypair().unwrap();
        let state = PersistedState {
            version: 1,
            server_private_key: private.clone(),
            peers: vec![PeerRecord {
                id: "a".into(),
                name: "laptop".into(),
                address: "10.66.0.2".into(),
                client_private_key: private.clone(),
                client_public_key: public.clone(),
                created_ms: 1,
            }],
        };
        validate_state_structure(&state).unwrap();
        let mut mismatched = state.clone();
        mismatched.peers[0].client_public_key = public_key_from_private(&other_private).unwrap();
        assert!(validate_state_structure(&mismatched).is_err());
        let mut duplicate = state;
        duplicate.peers.push(PeerRecord {
            id: "a".into(),
            name: "phone".into(),
            address: "10.66.0.3".into(),
            client_private_key: private,
            client_public_key: public,
            created_ms: 2,
        });
        assert!(validate_state_structure(&duplicate).is_err());
    }
}
