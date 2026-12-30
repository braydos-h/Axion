//! Configuration schema, defaults, loading and validation.
//!
//! The on-disk format is TOML. Unknown fields are rejected so operators get
//! immediate feedback for typos instead of silently running with defaults.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/axion/axion.toml";

pub mod gateway;
pub use gateway::{
    DevicesConfig, FirewallRuleConfig, GatewayConfig, GatewayDpiConfig, GatewayGroupsConfig,
    HistoryConfig, HostPolicyConfig, InterfaceBindingConfig, MasqueradeConfig, NatConfig,
    PortForwardConfig, RateLimitConfig, RejectKind, RuleDirection, SnatConfig, ZoneConfig,
    ZoneKind, ZonePolicyConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Passive observation. Never alters traffic (except returning ACCEPT on
    /// an inline NFQUEUE backend).
    Monitor,
    /// Inline enforcement. Requires the NFQUEUE backend.
    Enforce,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mode::Monitor => f.write_str("monitor"),
            Mode::Enforce => f.write_str("enforce"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Drop,
    Reject,
    Log,
    Monitor,
}

impl Action {
    pub fn is_blocking(self) -> bool {
        matches!(self, Action::Drop | Action::Reject)
    }
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::Allow => f.write_str("allow"),
            Action::Drop => f.write_str("drop"),
            Action::Reject => f.write_str("reject"),
            Action::Log => f.write_str("log"),
            Action::Monitor => f.write_str("monitor"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: GeneralConfig,
    pub capture: CaptureConfig,
    pub api: ApiConfig,
    pub telemetry: TelemetryConfig,
    pub firewall: FirewallConfig,
    pub detection: DetectionConfig,
    pub policy: PolicyConfig,
    pub wireguard: WireGuardConfig,
    pub integrations: IntegrationsConfig,
    pub updates: UpdatesConfig,
    /// Opt-in stateful gateway configuration (zones, firewall, NAT, DPI hook).
    pub gateway: GatewayConfig,
    /// Opt-in searchable traffic history persistence.
    pub history: HistoryConfig,
    /// Opt-in passive device evidence collection.
    pub devices: DevicesConfig,
    pub rules: Vec<RuleConfig>,
    /// Explicit, time-bound endpoint enrollment/deny policies. Kept separate
    /// from protocol detection: denying a verified endpoint earns no
    /// protocol-detection credit.
    #[serde(default)]
    pub endpoint_policies: Vec<EndpointPolicyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EndpointPolicyConfig {
    pub id: String,
    pub description: String,
    pub enabled: bool,
    /// Deny action (`drop` or `reject`). Endpoint policies never create protocol findings.
    pub action: Action,
    pub dst_cidrs: Vec<String>,
    /// Empty means every destination port on the enrolled endpoint.
    pub dst_ports: Vec<u16>,
    /// Optional transport scope (`tcp`, `udp`); empty means any transport.
    /// Added backwards-compatibly in 2.1; older configs without this key
    /// continue to mean any transport.
    #[serde(default)]
    pub transports: Vec<String>,
    /// Optional source scope; empty means any client.
    pub src_cidrs: Vec<String>,
    /// Enrollment provenance (who/what created this policy).
    pub source: String,
    pub owner: String,
    pub scope: String,
    pub created_ms: u64,
    /// Absolute expiry in Unix milliseconds (capture clock during replay).
    pub expires_ms: Option<u64>,
    pub reason: String,
}

impl Default for EndpointPolicyConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            enabled: true,
            action: Action::Drop,
            dst_cidrs: Vec::new(),
            dst_ports: Vec::new(),
            transports: Vec::new(),
            src_cidrs: Vec::new(),
            source: "operator".to_string(),
            owner: "operator".to_string(),
            scope: "dedicated-endpoint".to_string(),
            created_ms: 0,
            expires_ms: None,
            reason: "operator-supplied endpoint policy".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    pub mode: Mode,
    pub dry_run: bool,
    /// Zero means "one worker per available CPU, capped at 8".
    pub worker_threads: usize,
    pub max_flows: usize,
    pub flow_idle_timeout_seconds: u64,
    pub fragment_timeout_seconds: u64,
    pub max_fragment_sets: usize,
    pub max_fragment_bytes: usize,
    pub max_reassembly_bytes: usize,
    pub event_capacity: usize,
    pub auto_block_confidence: f32,
    pub monitor_confidence: f32,
    pub log_level: String,
    /// First-run setup mode: the console shows the setup wizard and the API
    /// exposes the bounded setup endpoints until it has been completed. Set by
    /// the bootstrap configuration installed on a fresh deployment.
    pub setup_wizard: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Monitor,
            dry_run: false,
            worker_threads: 0,
            max_flows: 100_000,
            flow_idle_timeout_seconds: 120,
            fragment_timeout_seconds: 30,
            max_fragment_sets: 4096,
            max_fragment_bytes: 16 * 1024 * 1024,
            max_reassembly_bytes: 256 * 1024,
            event_capacity: 4096,
            auto_block_confidence: 0.92,
            monitor_confidence: 0.50,
            log_level: "info".to_string(),
            setup_wizard: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBackend {
    /// Probe for a usable backend: AF_PACKET first, then libpcap.
    Auto,
    /// Native Linux AF_PACKET socket (no libpcap dependency).
    AfPacket,
    /// Dynamically loaded libpcap (pcap_open_live). Requires libpcap.so at runtime.
    Libpcap,
    /// Do not capture. Useful for API-only deployments and some tests.
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    pub backend: CaptureBackend,
    pub interface: String,
    /// When set, `start` replays this capture instead of opening a live source.
    pub pcap_file: Option<PathBuf>,
    pub snaplen: usize,
    pub buffer_bytes: usize,
    pub batch_size: usize,
    /// Bounded capture-to-worker queue. Full queues drop frames and increment
    /// the capture_drops counter rather than growing memory.
    pub queue_capacity: usize,
    pub promiscuous: bool,
    /// AF_PACKET also delivers locally originated frames. Keep this enabled
    /// when monitoring egress; the kernel reports them as PACKET_OUTGOING.
    pub include_outgoing: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            backend: CaptureBackend::Auto,
            interface: "eth0".to_string(),
            pcap_file: None,
            snaplen: 2048,
            buffer_bytes: 8 * 1024 * 1024,
            batch_size: 64,
            queue_capacity: 2048,
            promiscuous: true,
            include_outgoing: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
    /// Optional bearer token. If unset and `bind` is not loopback, Axion
    /// refuses to start unless `allow_insecure_remote` is true.
    pub token: Option<String>,
    pub allow_insecure_remote: bool,
    pub request_body_limit: usize,
    /// Extra Host header values accepted for cookie-authenticated requests
    /// (for example a reverse-proxy domain). Loopback and the bind IP are
    /// always accepted.
    pub allowed_hosts: Vec<String>,
    /// Mark the session cookie Secure when the console is served through TLS.
    pub cookie_secure: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1:8787"
                .parse()
                .expect("valid default socket address"),
            token: None,
            allow_insecure_remote: false,
            request_body_limit: 64 * 1024,
            allowed_hosts: Vec::new(),
            cookie_secure: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub sample_interval_ms: u64,
    pub history_seconds: usize,
    pub log_detections: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            sample_interval_ms: 1000,
            history_seconds: 120,
            log_detections: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    pub queue_num: u16,
    /// Contiguous NFQUEUE count starting at `queue_num` (1 preserves the
    /// existing single-queue behavior; max 64 and bounded memory).
    pub queue_count: u16,
    pub queue_max_len: u32,
    /// Packets processed per NFQUEUE receive iteration. Verdicts are batched.
    pub batch_size: usize,
    /// Kernel queue fail-open flag (NFQA_CFG_F_FAIL_OPEN) when userspace dies
    /// or the queue is full. Independent of the nftables `bypass` flag and the
    /// parser-error policy below.
    pub fail_open: bool,
    /// Axion parser-error decision for malformed/unsupported L3 payloads.
    /// `None` inherits `fail_open` for backwards compatibility.
    pub parser_fail_open: Option<bool>,
    /// Management/services that must never be blocked by Axion.
    pub bypass_tcp_ports: Vec<u16>,
    pub bypass_cidrs: Vec<String>,
    /// NFQUEUE supports ACCEPT and DROP. REJECT rules are enforced as DROP;
    /// operators may use a firewall reject rule for ICMP/TCP reset semantics.
    pub reject_emulation: String,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            queue_num: 0,
            queue_count: 1,
            queue_max_len: 1024,
            batch_size: 64,
            fail_open: true,
            parser_fail_open: None,
            bypass_tcp_ports: vec![22, 8787],
            bypass_cidrs: vec!["127.0.0.0/8".to_string(), "::1/128".to_string()],
            reject_emulation: "drop".to_string(),
        }
    }
}

impl FirewallConfig {
    pub fn effective_parser_fail_open(&self) -> bool {
        self.parser_fail_open.unwrap_or(self.fail_open)
    }

    /// Last queue number (inclusive) covered by this configuration.
    pub fn queue_end(&self) -> u16 {
        self.queue_num
            .saturating_add(self.queue_count.max(1).saturating_sub(1))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionConfig {
    /// Enables automatic monitoring events and built-in proxy auto-blocking.
    /// Explicit rules still evaluate when this is false.
    pub enabled: bool,
    pub enable_quic_initial: bool,
    pub enable_tls_fingerprint: bool,
    /// Enables low-confidence behavioural detectors (TLS mimicry, opaque
    /// stream scoring). These never auto-block on their own.
    pub enable_heuristics: bool,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            enable_quic_initial: true,
            enable_tls_fingerprint: true,
            enable_heuristics: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub default_action: Action,
    /// Evaluate ALLOW rules before all other rules, regardless of numeric
    /// priority. This makes allowlists a hard override by default.
    pub allow_overrides: bool,
    pub allowlist_cidrs: Vec<String>,
    pub blocklist_cidrs: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_action: Action::Allow,
            allow_overrides: true,
            allowlist_cidrs: Vec::new(),
            blocklist_cidrs: Vec::new(),
        }
    }
}

/// Built-in WireGuard ingress. Axion terminates WireGuard in the Linux kernel
/// and captures the decrypted inner traffic on the WireGuard interface so the
/// existing DPI pipeline sees client traffic. Peer and server private keys are
/// stored separately in the owner-only state directory (`wireguard.json`), not
/// in this file. Disabled by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WireGuardConfig {
    pub enabled: bool,
    /// Kernel WireGuard interface name (max 15 characters).
    pub interface: String,
    /// Server address on the tunnel, e.g. `10.66.0.1/24`. Peers are allocated
    /// from the same subnet.
    pub address: String,
    /// UDP listen port for WireGuard.
    pub listen_port: u16,
    /// Public hostname or IP clients dial. When empty, the console/API uses
    /// the Host header of the request that generated the client config.
    pub endpoint_host: String,
    /// DNS server(s) written to generated client configs. Empty omits DNS.
    pub dns: String,
    pub mtu: u16,
    /// Manage a dedicated nftables NAT table (`inet axion_wireguard`) and
    /// enable IPv4 forwarding so clients can reach the Internet.
    pub nat: bool,
    /// Outbound interface for NAT. Empty auto-detects the default-route
    /// interface.
    pub nat_interface: String,
    /// Capture decrypted packets on the WireGuard interface with the passive
    /// capture pipeline.
    pub capture_traffic: bool,
    /// `PersistentKeepalive` written to generated client configs (0 omits it).
    pub persistent_keepalive_seconds: u16,
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "axion-wg".to_string(),
            address: "10.66.0.1/24".to_string(),
            listen_port: 51820,
            endpoint_host: String::new(),
            dns: "1.1.1.1".to_string(),
            mtu: 1420,
            nat: true,
            nat_interface: String::new(),
            capture_traffic: true,
            persistent_keepalive_seconds: 25,
        }
    }
}

/// Optional external integrations. Disabled by default; integration failures
/// never affect packet processing or NFQUEUE enforcement.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntegrationsConfig {
    pub pihole: PiHoleConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PiHoleConfig {
    pub enabled: bool,
    pub url: String,
    pub poll_interval_seconds: u64,
    pub request_timeout_seconds: u64,
    pub max_cached_queries: usize,
    /// Pi-hole password or application password. Prefer AXION_PIHOLE_PASSWORD
    /// instead of storing it in the file. Redacted from API/config responses
    /// and diagnostics; never returned to the browser.
    pub password: Option<String>,
}

impl Default for PiHoleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: "https://pihole.example.local".to_string(),
            poll_interval_seconds: 10,
            request_timeout_seconds: 5,
            max_cached_queries: 10_000,
            password: None,
        }
    }
}

/// Opt-in release checking. Periodic checks are disabled by default so Axion
/// keeps its no-outbound-calls posture; an operator can always run a one-off
/// check from the console. Applying an update is always a separate, explicit
/// action and is never automatic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesConfig {
    pub auto_check: bool,
    pub check_interval_hours: u64,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            auto_check: false,
            check_interval_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub priority: i32,
    pub action: Action,
    pub log: bool,
    /// Optional wall-clock expiry (Unix ms). Expired rules are skipped, which
    /// supports time-limited exceptions (for example a temporary ALLOW rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(rename = "match")]
    pub matcher: MatchConfig,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            name: "unnamed".to_string(),
            description: None,
            enabled: true,
            priority: 100,
            action: Action::Monitor,
            log: false,
            expires_ms: None,
            matcher: MatchConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectionMatch {
    #[default]
    Either,
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MatchConfig {
    pub src_cidrs: Vec<String>,
    pub dst_cidrs: Vec<String>,
    /// Matches either the source or destination port unless direction is set.
    pub ports: Vec<u16>,
    pub src_ports: Vec<u16>,
    pub transports: Vec<String>,
    /// Classifier labels such as `tls`, `http`, `socks5`, `xray-vless`.
    pub protocols: Vec<String>,
    /// Classifier categories such as `proxy`, `proxy_transport`,
    /// `encrypted`, `dns`, `http`.
    pub categories: Vec<String>,
    /// Glob patterns (`*` and `?`) matched case-insensitively against SNI.
    pub sni: Vec<String>,
    /// Exact TLS or QUIC fingerprint values as emitted in flow reports.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_ja3: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_ja3s: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tls_ja4: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub quic_ja4: Vec<String>,
    /// Glob patterns matched case-insensitively against observed DNS names.
    pub dns: Vec<String>,
    pub direction: DirectionMatch,
    pub min_confidence: f32,
    pub max_confidence: Option<f32>,
    pub min_bytes: Option<u64>,
    pub min_duration_ms: Option<u64>,
}

impl MatchConfig {
    pub(crate) fn fingerprint_selectors(&self) -> [(&'static str, &[String]); 4] {
        [
            ("tls_ja3", &self.tls_ja3),
            ("tls_ja3s", &self.tls_ja3s),
            ("tls_ja4", &self.tls_ja4),
            ("quic_ja4", &self.quic_ja4),
        ]
    }
}

fn valid_fingerprint(field: &str, value: &str) -> bool {
    let lowercase_hex = |bytes: &[u8]| {
        bytes
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    };
    match field {
        "tls_ja3" | "tls_ja3s" => value.len() == 32 && lowercase_hex(value.as_bytes()),
        "tls_ja4" | "quic_ja4" => {
            let expected_protocol = if field == "tls_ja4" { b't' } else { b'q' };
            let bytes = value.as_bytes();
            bytes.len() == 36
                && bytes[0] == expected_protocol
                && bytes[1..3].iter().all(u8::is_ascii_alphanumeric)
                && matches!(bytes[3], b'd' | b'i')
                && bytes[4..8].iter().all(u8::is_ascii_digit)
                && bytes[8..10].iter().all(u8::is_ascii_alphanumeric)
                && bytes[10] == b'_'
                && lowercase_hex(&bytes[11..23])
                && bytes[23] == b'_'
                && lowercase_hex(&bytes[24..])
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub field: String,
    pub message: String,
}

pub(crate) fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

/// Hostname/IPv4/IPv6 address accepted for WireGuard client endpoints.
/// Rejects `host:port` forms because the listen port is configured separately.
pub(crate) fn valid_endpoint_host(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

impl Config {
    fn parse_toml(text: &str) -> Result<Self> {
        toml::from_str(text).map_err(|err| {
            // Parser details can expose credentials. A line number also avoids
            // revealing the width of a credential restored in an inline table.
            if let Some(prefix) = err.span().and_then(|span| text.get(..span.start)) {
                let line = prefix.bytes().filter(|&byte| byte == b'\n').count() + 1;
                anyhow::anyhow!("invalid TOML configuration at line {line}")
            } else {
                anyhow::anyhow!("invalid TOML configuration")
            }
        })
    }

    /// Parse a TOML string and apply environment overrides, validating the
    /// effective configuration. Used for on-disk loading and API candidates.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let mut cfg =
            Self::parse_toml(&text).with_context(|| format!("parse config {}", path.display()))?;
        cfg.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_optional(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            let mut cfg = Self::default();
            cfg.apply_env()?;
            cfg.validate()?;
            Ok(cfg)
        }
    }

    /// Parse a candidate TOML document without reading files or applying
    /// process environment overrides.
    pub fn from_toml(text: &str) -> Result<Self> {
        let cfg = Self::parse_toml(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate an operator-supplied TOML document exactly as it would run,
    /// including process environment overrides, and return every issue.
    pub fn validate_toml(text: &str) -> std::result::Result<Self, Vec<ValidationIssue>> {
        let mut cfg = match Self::parse_toml(text) {
            Ok(cfg) => cfg,
            Err(err) => {
                return Err(vec![ValidationIssue {
                    field: "toml".to_string(),
                    message: err.to_string(),
                }]);
            }
        };
        if let Err(err) = cfg.apply_env() {
            return Err(vec![ValidationIssue {
                field: "environment".to_string(),
                message: format!("{err:#}"),
            }]);
        }
        let issues = cfg.issues();
        if issues.is_empty() {
            Ok(cfg)
        } else {
            Err(issues)
        }
    }

    /// Serialize the default configuration as a commented example is not
    /// possible with serde; callers needing comments use `EXAMPLE_CONFIG`.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serialize configuration")
    }

    fn apply_env(&mut self) -> Result<()> {
        if let Ok(token) = std::env::var("AXION_API_TOKEN") {
            if !token.is_empty() {
                self.api.token = Some(token);
            }
        }
        if let Ok(bind) = std::env::var("AXION_API_BIND") {
            if !bind.is_empty() {
                self.api.bind = bind.parse().with_context(|| {
                    format!("AXION_API_BIND is not a valid socket address: {bind:?}")
                })?;
            }
        }
        if let Ok(iface) = std::env::var("AXION_INTERFACE") {
            if !iface.is_empty() {
                self.capture.interface = iface;
            }
        }
        if let Ok(password) = std::env::var("AXION_PIHOLE_PASSWORD") {
            if !password.is_empty() {
                self.integrations.pihole.password = Some(password);
            }
        }
        Ok(())
    }

    pub fn issues(&self) -> Vec<ValidationIssue> {
        fn push(
            issues: &mut Vec<ValidationIssue>,
            field: impl Into<String>,
            message: impl Into<String>,
        ) {
            issues.push(ValidationIssue {
                field: field.into(),
                message: message.into(),
            });
        }
        let mut issues = Vec::new();
        if !(0.0..=1.0).contains(&self.general.auto_block_confidence) {
            push(
                &mut issues,
                "general.auto_block_confidence",
                "must be in [0, 1]",
            );
        }
        if !(0.0..=1.0).contains(&self.general.monitor_confidence) {
            push(
                &mut issues,
                "general.monitor_confidence",
                "must be in [0, 1]",
            );
        }
        if self.general.max_flows < 16 || self.general.max_flows > 10_000_000 {
            push(
                &mut issues,
                "general.max_flows",
                "must be in [16, 10000000]",
            );
        }
        if self.general.flow_idle_timeout_seconds < 1
            || self.general.flow_idle_timeout_seconds > 7 * 86400
        {
            push(
                &mut issues,
                "general.flow_idle_timeout_seconds",
                "must be in [1, 604800]",
            );
        }
        if self.general.fragment_timeout_seconds < 1 || self.general.fragment_timeout_seconds > 3600
        {
            push(
                &mut issues,
                "general.fragment_timeout_seconds",
                "must be in [1, 3600]",
            );
        }
        if self.general.worker_threads > 256 {
            push(&mut issues, "general.worker_threads", "must be <= 256");
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.general.max_reassembly_bytes) {
            push(
                &mut issues,
                "general.max_reassembly_bytes",
                "must be in [1024, 16777216]",
            );
        }
        if self.general.log_level.trim().is_empty()
            || self.general.log_level.len() > 64
            || self.general.log_level.chars().any(char::is_control)
        {
            push(
                &mut issues,
                "general.log_level",
                "must be a non-empty tracing filter up to 64 printable characters",
            );
        }
        if self.general.max_fragment_bytes < 65535
            || self.general.max_fragment_bytes > 1024 * 1024 * 1024
        {
            push(
                &mut issues,
                "general.max_fragment_bytes",
                "must be in [65535, 1073741824]",
            );
        }
        if self.general.max_fragment_sets < 1 || self.general.max_fragment_sets > 1_000_000 {
            push(
                &mut issues,
                "general.max_fragment_sets",
                "must be in [1, 1000000]",
            );
        }
        if self.general.event_capacity < 16 || self.general.event_capacity > 1_000_000 {
            push(
                &mut issues,
                "general.event_capacity",
                "must be in [16, 1000000]",
            );
        }
        if self.capture.snaplen < 64 || self.capture.snaplen > 65535 {
            push(&mut issues, "capture.snaplen", "must be in [64, 65535]");
        }
        if self.capture.buffer_bytes < 64 * 1024 || self.capture.buffer_bytes > 1024 * 1024 * 1024 {
            push(
                &mut issues,
                "capture.buffer_bytes",
                "must be in [65536, 1073741824]",
            );
        }
        if self.capture.batch_size == 0 || self.capture.batch_size > 1024 {
            push(&mut issues, "capture.batch_size", "must be in [1, 1024]");
        }
        if self.capture.queue_capacity < 64 || self.capture.queue_capacity > 1_000_000 {
            push(
                &mut issues,
                "capture.queue_capacity",
                "must be in [64, 1000000]",
            );
        }
        if self.capture.pcap_file.is_none()
            && self.capture.backend != CaptureBackend::None
            && self.capture.interface.trim().is_empty()
        {
            push(&mut issues, "capture.interface", "must not be empty");
        }
        if self.api.bind.port() == 0 {
            push(&mut issues, "api.bind", "port must not be 0");
        }
        if self.api.token.as_deref().is_some_and(str::is_empty) {
            push(&mut issues, "api.token", "must not be empty when set");
        }
        if let Some(token) = &self.api.token {
            if !token.is_empty() && token.len() < 12 {
                push(
                    &mut issues,
                    "api.token",
                    "must be at least 12 characters (use a long random token)",
                );
            }
            if token.len() > 1024 || token.chars().any(char::is_control) {
                push(
                    &mut issues,
                    "api.token",
                    "must be at most 1024 characters and contain no control characters",
                );
            }
        }
        for host in &self.api.allowed_hosts {
            if host.trim().is_empty()
                || host.len() > 255
                || host
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '/')
            {
                push(
                    &mut issues,
                    "api.allowed_hosts",
                    format!("invalid allowed host {host:?}"),
                );
            }
        }
        if !self.api.bind.ip().is_loopback()
            && self.api.token.as_deref().unwrap_or("").is_empty()
            && !self.api.allow_insecure_remote
        {
            push(
                &mut issues,
                "api.token",
                "api.bind is not loopback and api.token is empty; set a token or api.allow_insecure_remote = true explicitly",
            );
        }
        if self.api.request_body_limit < 1024 || self.api.request_body_limit > 16 * 1024 * 1024 {
            push(
                &mut issues,
                "api.request_body_limit",
                "must be in [1024, 16777216]",
            );
        }
        if !(1..=720).contains(&self.updates.check_interval_hours) {
            push(
                &mut issues,
                "updates.check_interval_hours",
                "must be in [1, 720]",
            );
        }
        if self.telemetry.sample_interval_ms < 100 || self.telemetry.sample_interval_ms > 60_000 {
            push(
                &mut issues,
                "telemetry.sample_interval_ms",
                "must be in [100, 60000]",
            );
        }
        if self.telemetry.history_seconds < 10 || self.telemetry.history_seconds > 86_400 {
            push(
                &mut issues,
                "telemetry.history_seconds",
                "must be in [10, 86400]",
            );
        }
        let pihole = &self.integrations.pihole;
        if pihole.enabled && pihole.url.trim().is_empty() {
            push(
                &mut issues,
                "integrations.pihole.url",
                "must not be empty when Pi-hole integration is enabled",
            );
        } else if !pihole.url.trim().is_empty() {
            if let Err(err) = crate::integrations::parse_base_url(&pihole.url) {
                push(&mut issues, "integrations.pihole.url", err);
            }
        }
        if !(2..=3600).contains(&pihole.poll_interval_seconds) {
            push(
                &mut issues,
                "integrations.pihole.poll_interval_seconds",
                "must be in [2, 3600]",
            );
        }
        if !(1..=60).contains(&pihole.request_timeout_seconds) {
            push(
                &mut issues,
                "integrations.pihole.request_timeout_seconds",
                "must be in [1, 60]",
            );
        }
        if !(100..=100_000).contains(&pihole.max_cached_queries) {
            push(
                &mut issues,
                "integrations.pihole.max_cached_queries",
                "must be in [100, 100000]",
            );
        }
        if let Some(password) = &pihole.password {
            if password.len() > 1024 || password.chars().any(char::is_control) {
                push(
                    &mut issues,
                    "integrations.pihole.password",
                    "must be at most 1024 characters and contain no control characters",
                );
            }
        }
        let wg = &self.wireguard;
        if !valid_interface_name(&wg.interface) {
            push(
                &mut issues,
                "wireguard.interface",
                "must be 1-15 ASCII letters, digits, '.', '_' or '-'",
            );
        }
        match wg.address.parse::<ipnet::Ipv4Net>() {
            Ok(net) => {
                let prefix = net.prefix_len();
                if !(8..=30).contains(&prefix) {
                    push(
                        &mut issues,
                        "wireguard.address",
                        "must be an IPv4 CIDR with prefix length in [8, 30]",
                    );
                }
                let ip = net.addr();
                let ip_u = u32::from(ip);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = ip_u & mask;
                let broadcast = network | !mask;
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip_u == network
                    || ip_u == broadcast
                {
                    push(
                        &mut issues,
                        "wireguard.address",
                        "must be a usable non-loopback unicast IPv4 host address inside its subnet",
                    );
                }
            }
            Err(err) => push(
                &mut issues,
                "wireguard.address",
                format!("invalid IPv4 CIDR: {err}"),
            ),
        }
        if wg.listen_port == 0 {
            push(
                &mut issues,
                "wireguard.listen_port",
                "must be in [1, 65535]",
            );
        }
        if !wg.endpoint_host.trim().is_empty() && !valid_endpoint_host(wg.endpoint_host.trim()) {
            push(
                &mut issues,
                "wireguard.endpoint_host",
                "must be a hostname or IP address (optional brackets for IPv6; no port or scheme)",
            );
        }
        if wg.dns.len() > 256 || wg.dns.chars().any(char::is_control) {
            push(
                &mut issues,
                "wireguard.dns",
                "must be at most 256 characters with no control characters",
            );
        }
        if !(576..=65_535).contains(&wg.mtu) {
            push(&mut issues, "wireguard.mtu", "must be in [576, 65535]");
        }
        if !wg.nat_interface.trim().is_empty() && !valid_interface_name(&wg.nat_interface) {
            push(
                &mut issues,
                "wireguard.nat_interface",
                "must be empty or 1-15 ASCII letters, digits, '.', '_' or '-'",
            );
        }
        if wg.nat && !wg.nat_interface.trim().is_empty() && wg.nat_interface == wg.interface {
            push(
                &mut issues,
                "wireguard.nat_interface",
                "must differ from wireguard.interface",
            );
        }
        if self.general.mode == Mode::Enforce && self.capture.pcap_file.is_some() {
            push(
                &mut issues,
                "general.mode",
                "enforce mode cannot replay a pcap file",
            );
        }
        if self.firewall.reject_emulation != "drop" {
            push(
                &mut issues,
                "firewall.reject_emulation",
                "currently only supports \"drop\"",
            );
        }
        if self.firewall.batch_size == 0 || self.firewall.batch_size > 1024 {
            push(&mut issues, "firewall.batch_size", "must be in [1, 1024]");
        }
        if self.firewall.queue_max_len < 1 || self.firewall.queue_max_len > 1_000_000 {
            push(
                &mut issues,
                "firewall.queue_max_len",
                "must be in [1, 1000000]",
            );
        }
        if self.firewall.queue_count < 1 || self.firewall.queue_count > 64 {
            push(
                &mut issues,
                "firewall.queue_count",
                "must be in [1, 64] (contiguous queues starting at queue_num)",
            );
        } else {
            let end = self.firewall.queue_num as u32 + self.firewall.queue_count as u32 - 1;
            if end > 65_535 {
                push(
                    &mut issues,
                    "firewall.queue_count",
                    "queue_num + queue_count - 1 must not exceed 65535",
                );
            }
            let slots = self.firewall.queue_count as u64 * self.firewall.queue_max_len as u64;
            if slots > gateway::MAX_TOTAL_QUEUE_SLOTS {
                push(
                    &mut issues,
                    "firewall.queue_count",
                    format!(
                        "queue_count * queue_max_len ({slots}) exceeds the bounded queue slot budget ({})",
                        gateway::MAX_TOTAL_QUEUE_SLOTS
                    ),
                );
            }
        }
        self.gateway
            .validate_into(&self.firewall.bypass_tcp_ports, &mut issues);
        self.history.validate_into(&mut issues);
        self.devices.validate_into(&mut issues);
        for (field, cidrs) in [
            ("policy.allowlist_cidrs", &self.policy.allowlist_cidrs),
            ("policy.blocklist_cidrs", &self.policy.blocklist_cidrs),
            ("firewall.bypass_cidrs", &self.firewall.bypass_cidrs),
        ] {
            for cidr in cidrs {
                if let Err(err) = cidr.parse::<ipnet::IpNet>() {
                    push(&mut issues, field, format!("invalid CIDR {cidr:?}: {err}"));
                }
            }
        }
        let mut endpoint_ids = std::collections::HashSet::new();
        for (index, policy) in self.endpoint_policies.iter().enumerate() {
            let base = format!("endpoint_policies[{index}]");
            if policy.id.trim().is_empty()
                || policy.id.len() > 64
                || !policy
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                push(
                    &mut issues,
                    format!("{base}.id"),
                    "must be 1-64 ASCII letters, digits, '-', '_' or '.'",
                );
            } else if !endpoint_ids.insert(policy.id.clone()) {
                push(
                    &mut issues,
                    format!("{base}.id"),
                    format!("duplicate endpoint policy id {:?}", policy.id),
                );
            }
            if policy.dst_cidrs.is_empty() {
                push(
                    &mut issues,
                    format!("{base}.dst_cidrs"),
                    "at least one destination CIDR is required",
                );
            }
            for (field, values) in [
                ("dst_cidrs", &policy.dst_cidrs),
                ("src_cidrs", &policy.src_cidrs),
            ] {
                for cidr in values {
                    if cidr.parse::<ipnet::IpNet>().is_err()
                        && cidr.parse::<std::net::IpAddr>().is_err()
                    {
                        push(
                            &mut issues,
                            format!("{base}.{field}"),
                            format!(
                                "invalid address/CIDR {cidr:?}: expected an IPv4/IPv6 address or CIDR"
                            ),
                        );
                    }
                }
            }
            for field in ["source", "owner", "scope"] {
                let value = match field {
                    "source" => &policy.source,
                    "owner" => &policy.owner,
                    _ => &policy.scope,
                };
                if value.trim().is_empty() || value.len() > 128 {
                    push(
                        &mut issues,
                        format!("{base}.{field}"),
                        "must be 1-128 non-empty characters",
                    );
                }
            }
            if !matches!(policy.action, Action::Drop | Action::Reject) {
                push(
                    &mut issues,
                    format!("{base}.action"),
                    "endpoint policies may only drop or reject",
                );
            }
            if policy.dst_ports.contains(&0) {
                push(
                    &mut issues,
                    format!("{base}.dst_ports"),
                    "ports must be in [1, 65535]",
                );
            }
            for transport in &policy.transports {
                let normalized = transport.trim().to_ascii_lowercase();
                if !matches!(normalized.as_str(), "tcp" | "udp") {
                    push(
                        &mut issues,
                        format!("{base}.transports"),
                        format!(
                            "unsupported endpoint-policy transport {transport:?}; expected tcp or udp"
                        ),
                    );
                }
            }
        }
        let mut names = std::collections::HashSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let base = format!("rules[{index}]");
            if rule.name.trim().is_empty() {
                push(
                    &mut issues,
                    format!("{base}.name"),
                    "rule name must not be empty",
                );
            } else if rule.name.len() > 128 || rule.name.chars().any(char::is_control) {
                push(
                    &mut issues,
                    format!("{base}.name"),
                    "rule name must be at most 128 characters and contain no control characters",
                );
            }
            if !names.insert(rule.name.clone()) {
                push(
                    &mut issues,
                    format!("{base}.name"),
                    format!("duplicate rule name {:?}", rule.name),
                );
            }
            if !(0.0..=1.0).contains(&rule.matcher.min_confidence) {
                push(
                    &mut issues,
                    format!("{base}.match.min_confidence"),
                    "must be in [0, 1]",
                );
            }
            if let Some(max) = rule.matcher.max_confidence {
                if !(0.0..=1.0).contains(&max) || max < rule.matcher.min_confidence {
                    push(
                        &mut issues,
                        format!("{base}.match.max_confidence"),
                        "must be in [min_confidence, 1]",
                    );
                }
            }
            for (field, values) in rule.matcher.fingerprint_selectors() {
                if values.iter().any(|value| !valid_fingerprint(field, value)) {
                    push(
                        &mut issues,
                        format!("{base}.match.{field}"),
                        "must use the exact fingerprint format emitted in flow reports",
                    );
                }
            }
            for cidr in rule
                .matcher
                .src_cidrs
                .iter()
                .chain(rule.matcher.dst_cidrs.iter())
            {
                if let Err(err) = cidr.parse::<ipnet::IpNet>() {
                    push(
                        &mut issues,
                        format!("{base}.match"),
                        format!("invalid CIDR {cidr:?}: {err}"),
                    );
                }
            }
            for transport in &rule.matcher.transports {
                if !matches!(transport.as_str(), "tcp" | "udp" | "icmp" | "icmpv6") {
                    push(
                        &mut issues,
                        format!("{base}.match.transports"),
                        format!("unsupported transport {transport:?}"),
                    );
                }
            }
        }
        issues
    }

    pub fn validate(&self) -> Result<()> {
        let issues = self.issues();
        if !issues.is_empty() {
            let details = issues
                .iter()
                .map(|issue| format!("{}: {}", issue.field, issue.message))
                .collect::<Vec<_>>()
                .join("\n  - ");
            anyhow::bail!("configuration is invalid:\n  - {details}");
        }
        Ok(())
    }

    pub fn effective_worker_threads(&self) -> usize {
        if self.general.worker_threads > 0 {
            self.general.worker_threads
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 8)
        }
    }
}

/// Default sample configuration written to `config/axion.toml` and embedded in
/// the binary for `axion config example`.
pub const EXAMPLE_CONFIG: &str = include_str!("../../config/axion.example.toml");

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;

    #[test]
    fn defaults_validate() {
        Config::default().validate().expect("defaults are valid");
        assert!(!Config::default().general.setup_wizard);
    }

    #[test]
    fn setup_wizard_flag_round_trips() {
        let cfg: Config = toml::from_str("[general]\nsetup_wizard = true\n").unwrap();
        assert!(cfg.general.setup_wizard);
        let text = cfg.to_toml().unwrap();
        let reparsed: Config = toml::from_str(&text).unwrap();
        assert!(reparsed.general.setup_wizard);
    }

    #[test]
    fn remote_api_requires_token() {
        let mut cfg = Config::default();
        cfg.api.bind = "0.0.0.0:8787".parse().unwrap();
        assert!(cfg.validate().is_err());
        cfg.api.token = Some("secret".into());
        assert!(
            cfg.validate().is_err(),
            "trivial short api tokens must be rejected"
        );
        cfg.api.token = Some("secret-token-123".into());
        cfg.validate().unwrap();
    }

    #[test]
    fn duplicate_rules_rejected() {
        let mut cfg = Config::default();
        cfg.rules = vec![
            RuleConfig {
                name: "same".into(),
                ..Default::default()
            },
            RuleConfig {
                name: "same".into(),
                ..Default::default()
            },
        ];
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("duplicate rule"));
    }

    #[test]
    fn parse_minimal_toml() {
        let cfg: Config = toml::from_str(
            r#"
            [general]
            mode = "monitor"
            [capture]
            interface = "lo"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.capture.interface, "lo");
    }

    #[test]
    fn pihole_section_defaults_disabled_and_validates() {
        let cfg: Config = toml::from_str(
            r#"
            [integrations.pihole]
            enabled = true
            url = "https://pihole.example.local"
            poll_interval_seconds = 10
            request_timeout_seconds = 5
            max_cached_queries = 10000
            "#,
        )
        .unwrap();
        assert!(cfg.integrations.pihole.enabled);
        assert_eq!(cfg.integrations.pihole.url, "https://pihole.example.local");
        assert_eq!(cfg.integrations.pihole.max_cached_queries, 10_000);
        assert!(cfg.integrations.pihole.password.is_none());
        cfg.validate().unwrap();
        assert!(!Config::default().integrations.pihole.enabled);
    }

    #[test]
    fn pihole_configuration_validation_rejects_unsafe_values() {
        let base = r#"
            [integrations.pihole]
            enabled = true
            url = "https://pihole.example.local"
            poll_interval_seconds = 10
            request_timeout_seconds = 5
            max_cached_queries = 10000
            password = "secret"
        "#;
        assert!(Config::validate_toml(base).is_ok());
        for (needle, replacement) in [
            ("https://pihole.example.local", "ftp://pihole.example.local"),
            (
                "https://pihole.example.local",
                "https://user:pass@pihole.example.local",
            ),
            (
                "https://pihole.example.local",
                "https://pihole.example.local/?x=1",
            ),
            ("poll_interval_seconds = 10", "poll_interval_seconds = 1"),
            ("request_timeout_seconds = 5", "request_timeout_seconds = 0"),
            ("max_cached_queries = 10000", "max_cached_queries = 5"),
        ] {
            let candidate = base.replace(needle, replacement);
            assert!(
                Config::validate_toml(&candidate).is_err(),
                "expected invalid for {replacement}"
            );
        }
    }

    #[test]
    fn wireguard_section_defaults_and_validates() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(!cfg.wireguard.enabled);
        assert_eq!(cfg.wireguard.interface, "axion-wg");
        assert_eq!(cfg.wireguard.listen_port, 51820);
        cfg.validate().unwrap();

        let configured: Config = toml::from_str(
            r#"
            [wireguard]
            enabled = true
            address = "10.77.0.1/24"
            listen_port = 51821
            endpoint_host = "vpn.example.com"
            nat = false
            "#,
        )
        .unwrap();
        assert!(configured.wireguard.enabled);
        assert_eq!(configured.wireguard.address, "10.77.0.1/24");
        assert!(!configured.wireguard.nat);
        configured.validate().unwrap();

        for (needle, replacement) in [
            ("listen_port = 51821", "listen_port = 0"),
            ("10.77.0.1/24", "10.77.0.0/24"),
            ("10.77.0.1/24", "127.0.0.1/24"),
            ("10.77.0.1/24", "10.77.0.1/33"),
            ("vpn.example.com", "bad host"),
            ("vpn.example.com", "https://vpn.example.com"),
            ("vpn.example.com", "vpn.example.com:51820"),
            ("nat = false", "nat = true\nnat_interface = \"axion-wg\""),
        ] {
            let candidate = configured.to_toml().unwrap().replace(needle, replacement);
            assert!(
                Config::validate_toml(&candidate).is_err(),
                "expected invalid for {replacement}"
            );
        }
    }

    #[test]
    fn reject_unknown_fields() {
        let result: Result<Config, _> = toml::from_str("[general]\nnot_a_real_key = 1\n");
        assert!(result.is_err());
    }

    #[test]
    fn endpoint_policy_transports_are_backwards_compatible_and_validated() {
        let legacy = r#"
            [[endpoint_policies]]
            id = "legacy-endpoint"
            dst_cidrs = ["198.51.100.40/32"]
            dst_ports = [443]
        "#;
        let cfg = Config::validate_toml(legacy).expect("legacy config without transports parses");
        assert!(cfg.endpoint_policies[0].transports.is_empty());

        let scoped = r#"
            [[endpoint_policies]]
            id = "udp-endpoint"
            dst_cidrs = ["2001:db8::1"]
            src_cidrs = ["192.0.2.10"]
            dst_ports = [8388]
            transports = ["udp"]
        "#;
        let cfg = Config::validate_toml(scoped).expect("scoped transport/address config parses");
        assert_eq!(cfg.endpoint_policies[0].transports, vec!["udp"]);

        for bad in [
            r#"[[endpoint_policies]]
id = "bad"
dst_cidrs = ["198.51.100.40/32"]
transports = ["icmp"]"#,
            r#"[[endpoint_policies]]
id = "bad"
dst_cidrs = ["198.51.100.40/32"]
transports = [""]"#,
        ] {
            let err = Config::validate_toml(bad).unwrap_err();
            assert!(err.iter().any(|issue| issue.field.ends_with(".transports")));
        }
    }

    #[test]
    fn updates_config_defaults_off_and_validates_interval() {
        let default = Config::from_toml("").unwrap();
        assert!(!default.updates.auto_check);
        assert_eq!(default.updates.check_interval_hours, 24);

        let configured =
            Config::from_toml("[updates]\nauto_check = true\ncheck_interval_hours = 72\n").unwrap();
        assert!(configured.updates.auto_check);
        assert_eq!(configured.updates.check_interval_hours, 72);

        for bad in [
            "[updates]\ncheck_interval_hours = 0\n",
            "[updates]\ncheck_interval_hours = 721\n",
        ] {
            let err = Config::validate_toml(bad).unwrap_err();
            assert!(err
                .iter()
                .any(|issue| issue.field == "updates.check_interval_hours"));
        }
        assert!(Config::validate_toml("[updates]\nunknown = true\n").is_err());
    }

    #[test]
    fn multi_queue_config_validation_bounds_contiguous_range_and_memory() {
        assert_eq!(Config::default().firewall.queue_count, 1);
        assert_eq!(Config::default().firewall.queue_end(), 0);
        assert!(Config::validate_toml("[firewall]\nqueue_num = 10\nqueue_count = 4\n").is_ok());
        let cfg = Config::validate_toml("[firewall]\nqueue_num = 10\nqueue_count = 4\n").unwrap();
        assert_eq!(cfg.firewall.queue_end(), 13);
        for bad in [
            "[firewall]\nqueue_count = 0\n",
            "[firewall]\nqueue_count = 65\n",
            "[firewall]\nqueue_num = 65535\nqueue_count = 2\n",
            "[firewall]\nqueue_count = 64\nqueue_max_len = 100000\n",
        ] {
            let err = Config::validate_toml(bad).unwrap_err();
            assert!(
                err.iter()
                    .any(|issue| issue.field == "firewall.queue_count"),
                "expected queue_count error for {bad}: {err:?}"
            );
        }
        let parser =
            Config::validate_toml("[firewall]\nparser_fail_open = false\nfail_open = true\n")
                .unwrap();
        assert!(!parser.firewall.effective_parser_fail_open());
        assert!(parser.firewall.fail_open);
    }

    #[test]
    fn gateway_configuration_validates_zones_bindings_rules_nat_and_groups() {
        let good = r#"
            [gateway]
            enabled = true
            [[gateway.interfaces]]
            name = "lan0"
            zone = "lan"
            addresses = ["192.168.10.1/24"]
            [[gateway.interfaces]]
            name = "wan0"
            zone = "wan"
            addresses = ["198.51.100.2/24"]
            [[gateway.zone_policies]]
            from = "lan"
            to = "wan"
            action = "allow"
            [[gateway.rules]]
            id = "web"
            action = "allow"
            direction = "forward"
            src_zones = ["lan"]
            dst_zones = ["wan"]
            protocols = ["tcp"]
            dst_ports = ["@web"]
            [gateway.groups.ports]
            web = ["80", "443", "8000-8100"]
            [gateway.nat]
            enabled = true
            [[gateway.nat.port_forwards]]
            id = "fwd"
            protocol = "tcp"
            external_interface = "wan0"
            external_port = "8080-8081"
            internal_address = "192.168.10.20"
            internal_port = "8080-8081"
        "#;
        assert!(Config::validate_toml(good).is_ok());

        let duplicate_interface = r#"
            [[gateway.interfaces]]
            name = "lan0"
            zone = "lan"
            [[gateway.interfaces]]
            name = "lan0"
            zone = "guest"
        "#;
        let err = Config::validate_toml(duplicate_interface).unwrap_err();
        assert!(err
            .iter()
            .any(|i| i.message.contains("assigned more than once")));

        let overlapping = r#"
            [[gateway.interfaces]]
            name = "lan0"
            zone = "lan"
            addresses = ["192.168.1.1/24"]
            [[gateway.interfaces]]
            name = "guest0"
            zone = "guest"
            addresses = ["192.168.1.2/24"]
        "#;
        let err = Config::validate_toml(overlapping).unwrap_err();
        assert!(err
            .iter()
            .any(|i| i.message.contains("overlapping networks")));

        let bad_zone_ref = r#"
            [[gateway.zone_policies]]
            from = "lan"
            to = "does-not-exist"
            action = "allow"
        "#;
        assert!(Config::validate_toml(bad_zone_ref).is_err());

        let bad_group = r#"
            [[gateway.rules]]
            id = "bad"
            action = "drop"
            src_addresses = ["@missing"]
        "#;
        assert!(Config::validate_toml(bad_group).is_err());

        let bad_nat = r#"
            [gateway.nat]
            enabled = true
            [[gateway.nat.port_forwards]]
            id = "fwd"
            protocol = "tcp"
            external_interface = "wan0"
            external_port = "8080"
            internal_address = "192.168.10.20"
            internal_port = "80-81"
        "#;
        let err = Config::validate_toml(bad_nat).unwrap_err();
        assert!(err
            .iter()
            .any(|i| i.message.contains("must match internal range length")));

        let mgmt_conflict = r#"
            [gateway.nat]
            enabled = true
            [[gateway.nat.port_forwards]]
            id = "ssh"
            protocol = "tcp"
            external_interface = "wan0"
            external_port = "22"
            internal_address = "192.168.10.20"
        "#;
        assert!(Config::validate_toml(mgmt_conflict).is_err());

        let overlap_listener = r#"
            [gateway.nat]
            enabled = true
            [[gateway.nat.port_forwards]]
            id = "a"
            protocol = "tcp"
            external_interface = "wan0"
            external_port = "8000-8010"
            internal_address = "192.168.10.20"
            [[gateway.nat.port_forwards]]
            id = "b"
            protocol = "tcp"
            external_interface = "wan0"
            external_port = "8005"
            internal_address = "192.168.10.21"
        "#;
        assert!(Config::validate_toml(overlap_listener).is_err());

        let v6_nat = r#"
            [gateway.nat]
            enabled = true
            [[gateway.nat.snat]]
            id = "v6"
            source_cidrs = ["2001:db8::/64"]
            out_zone = "wan"
            to_address = "2001:db8::1"
        "#;
        let err = Config::validate_toml(v6_nat).unwrap_err();
        assert!(err.iter().any(|i| i.message.contains("IPv4 only")));
    }

    #[test]
    fn history_devices_and_queue_gateway_defaults_are_opt_in() {
        let default = Config::from_toml("").unwrap();
        assert!(!default.history.enabled);
        assert!(!default.devices.enabled);
        assert!(!default.gateway.enabled);
        assert_eq!(default.history.path, "traffic-history.sqlite3");
        for bad in [
            "[history]\npath = \"../escape.sqlite\"\n",
            "[history]\nmax_age_days = 0\n",
            "[history]\nchannel_capacity = 1\n",
            "[devices]\nmax_devices = 1\n",
            "[devices]\nstale_after_seconds = 5\n",
            "[gateway]\nconfirm_timeout_seconds = 1\n",
            "[gateway]\ntable = \"axion_dpi\"\n",
        ] {
            assert!(
                Config::validate_toml(bad).is_err(),
                "expected invalid: {bad}"
            );
        }
    }
}
