//! Configuration schema, defaults, loading and validation.
//!
//! The on-disk format is TOML. Unknown fields are rejected so operators get
//! immediate feedback for typos instead of silently running with defaults.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/axion/axion.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Suppress detection logging for matching traffic.
    Allow,
    /// Emit a detection event for matching traffic.
    Log,
    /// Surface matching traffic for monitoring and triage.
    Monitor,
}

impl std::fmt::Display for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Action::Allow => f.write_str("allow"),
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
    pub detection: DetectionConfig,
    pub policy: PolicyConfig,
    pub rules: Vec<RuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// Zero means "one worker per available CPU, capped at 8".
    pub worker_threads: usize,
    pub max_flows: usize,
    pub flow_idle_timeout_seconds: u64,
    pub fragment_timeout_seconds: u64,
    pub max_fragment_sets: usize,
    pub max_fragment_bytes: usize,
    pub max_reassembly_bytes: usize,
    pub event_capacity: usize,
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
            worker_threads: 0,
            max_flows: 100_000,
            flow_idle_timeout_seconds: 120,
            fragment_timeout_seconds: 30,
            max_fragment_sets: 4096,
            max_fragment_bytes: 16 * 1024 * 1024,
            max_reassembly_bytes: 256 * 1024,
            event_capacity: 4096,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionConfig {
    /// Enables automatic monitoring events. Explicit rules still evaluate when
    /// this is false.
    pub enabled: bool,
    pub enable_quic_initial: bool,
    pub enable_tls_fingerprint: bool,
    /// Enables low-confidence behavioural detectors (TLS mimicry, opaque
    /// stream scoring).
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
    /// Evaluate ALLOW rules before all other rules, regardless of numeric
    /// priority. This makes allowlists a hard override by default.
    pub allow_overrides: bool,
    pub allowlist_cidrs: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allow_overrides: true,
            allowlist_cidrs: Vec::new(),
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
        for (field, cidrs) in [("policy.allowlist_cidrs", &self.policy.allowlist_cidrs)] {
            for cidr in cidrs {
                if let Err(err) = cidr.parse::<ipnet::IpNet>() {
                    push(&mut issues, field, format!("invalid CIDR {cidr:?}: {err}"));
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
            [capture]
            interface = "lo"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.capture.interface, "lo");
    }

    #[test]
    fn removed_sections_are_rejected() {
        for bad in [
            "[general]\nmode = \"monitor\"\n",
            "[firewall]\nqueue_num = 0\n",
            "[wireguard]\nenabled = false\n",
            "[integrations]\nenabled = false\n",
            "[updates]\nauto_check = false\n",
            "[history]\nenabled = false\n",
            "[[endpoint_policies]]\nid = \"x\"\n",
            "[policy]\nblocklist_cidrs = [\"192.0.2.0/24\"]\n",
        ] {
            assert!(
                Config::validate_toml(bad).is_err(),
                "expected removed configuration to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn blocking_rule_actions_are_rejected() {
        for action in ["drop", "reject"] {
            let text = format!("[[rules]]\nname = \"x\"\naction = \"{action}\"\n");
            assert!(
                Config::validate_toml(&text).is_err(),
                "expected blocking action {action} to be rejected"
            );
        }
        for action in ["allow", "log", "monitor"] {
            let text = format!("[[rules]]\nname = \"x\"\naction = \"{action}\"\n");
            assert!(Config::validate_toml(&text).is_ok());
        }
    }

    #[test]
    fn reject_unknown_fields() {
        let result: Result<Config, _> = toml::from_str("[general]\nnot_a_real_key = 1\n");
        assert!(result.is_err());
    }
}
