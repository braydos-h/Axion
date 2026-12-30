//! Typed configuration for the opt-in Axion gateway: zones, interface
//! bindings, stateful firewall policy, IPv4 NAT/port forwarding, DPI queue
//! integration, traffic history persistence and passive device inventory.
//!
//! Every field is validated strictly; unknown keys are rejected. Defaults keep
//! all gateway, persistence and device collection features disabled so
//! existing passive/Quick Monitor deployments are unchanged.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{valid_interface_name, Action, ValidationIssue};

pub const DEFAULT_GATEWAY_TABLE: &str = "axion_gateway";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZoneKind {
    Wan,
    Lan,
    Guest,
    Iot,
    Vpn,
    Custom,
}

impl std::fmt::Display for ZoneKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            ZoneKind::Wan => "wan",
            ZoneKind::Lan => "lan",
            ZoneKind::Guest => "guest",
            ZoneKind::Iot => "iot",
            ZoneKind::Vpn => "vpn",
            ZoneKind::Custom => "custom",
        };
        f.write_str(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ZoneConfig {
    pub name: String,
    pub kind: ZoneKind,
    pub description: String,
}

impl Default for ZoneConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: ZoneKind::Custom,
            description: String::new(),
        }
    }
}

/// Interface membership in a zone. Operational link state and addresses are
/// observed from Linux; `addresses` is an optional expected/declared set used
/// for overlap validation and readiness reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InterfaceBindingConfig {
    pub name: String,
    pub zone: String,
    pub description: String,
    /// Optional expected CIDRs. Empty means use addresses observed on the live
    /// Linux interface.
    pub addresses: Vec<String>,
    /// True when this interface is the WireGuard tunnel managed by Axion or an
    /// existing tunnel device assigned to the VPN zone.
    pub wireguard: bool,
}

impl Default for InterfaceBindingConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            zone: "lan".to_string(),
            description: String::new(),
            addresses: Vec::new(),
            wireguard: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ZonePolicyConfig {
    pub from: String,
    pub to: String,
    /// `allow`, `drop` or `reject`.
    pub action: Action,
    pub log: bool,
    pub description: String,
}

impl Default for ZonePolicyConfig {
    fn default() -> Self {
        Self {
            from: String::new(),
            to: String::new(),
            action: Action::Drop,
            log: false,
            description: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostPolicyConfig {
    /// Default action for host-destined traffic (gateway input chain).
    pub default_input: Action,
    /// Default action for host-originated traffic (gateway output chain).
    pub default_output: Action,
    /// Keep configured management ports reachable from assigned interfaces.
    pub allow_management: bool,
    /// Zones from which management ports (firewall.bypass_tcp_ports) remain
    /// reachable on host input. Loopback is always allowed separately. WAN,
    /// Guest and IoT are not included by default.
    pub management_zones: Vec<String>,
    /// Allow loopback traffic on host input/output.
    pub allow_loopback: bool,
    /// Allow return traffic for established/related conntrack entries.
    pub allow_established: bool,
    /// Allow IPv6 neighbor discovery and router advertisements required for
    /// IPv6 on-link operation.
    pub allow_icmpv6_nd: bool,
    /// Allow ICMPv6 Packet Too Big and IPv4 fragmentation-needed messages so
    /// path MTU discovery continues to work through the gateway.
    pub allow_pmtu: bool,
}

impl Default for HostPolicyConfig {
    fn default() -> Self {
        Self {
            default_input: Action::Drop,
            default_output: Action::Allow,
            allow_management: true,
            management_zones: vec!["lan".to_string(), "vpn".to_string()],
            allow_loopback: true,
            allow_established: true,
            allow_icmpv6_nd: true,
            allow_pmtu: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayGroupsConfig {
    /// Named address groups: values are IPv4/IPv6 addresses or CIDRs.
    pub addresses: BTreeMap<String, Vec<String>>,
    /// Named port groups: values are port numbers or `lo-hi` ranges.
    pub ports: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDirection {
    Input,
    Output,
    Forward,
}

impl std::fmt::Display for RuleDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleDirection::Input => f.write_str("input"),
            RuleDirection::Output => f.write_str("output"),
            RuleDirection::Forward => f.write_str("forward"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum RejectKind {
    /// `tcp reset` for TCP, `icmpx type admin-prohibited` otherwise.
    #[default]
    Auto,
    TcpReset,
    IcmpPortUnreachable,
    IcmpAdminProhibited,
    IcmpNetUnreachable,
    IcmpHostUnreachable,
    IcmpxAdminProhibited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained packet rate per second.
    pub rate_per_second: u32,
    /// Token-bucket burst in packets.
    pub burst: u32,
    /// Action taken for packets exceeding the limit.
    pub over: Action,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            rate_per_second: 10,
            burst: 20,
            over: Action::Drop,
        }
    }
}

/// One ordered stateful firewall rule. Explicit stable `id` values are
/// required so counters, logs and previews remain comparable across edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallRuleConfig {
    pub id: String,
    pub description: String,
    pub enabled: bool,
    pub priority: i32,
    pub action: Action,
    pub direction: RuleDirection,
    /// Ingress interface match (input/forward). Empty matches any.
    pub in_interface: String,
    /// Egress interface match (output/forward). Empty matches any.
    pub out_interface: String,
    pub src_zones: Vec<String>,
    pub dst_zones: Vec<String>,
    /// CIDR/address or `@group` references.
    pub src_addresses: Vec<String>,
    pub dst_addresses: Vec<String>,
    /// tcp, udp, icmp, icmpv6 or any. Empty means any.
    pub protocols: Vec<String>,
    /// Ports, `lo-hi` ranges or `@group` references.
    pub src_ports: Vec<String>,
    pub dst_ports: Vec<String>,
    /// Conntrack states: new, established, related, invalid, untracked.
    pub states: Vec<String>,
    pub log: bool,
    pub counter: bool,
    pub rate_limit: Option<RateLimitConfig>,
    pub reject_with: RejectKind,
}

impl Default for FirewallRuleConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            enabled: true,
            priority: 100,
            action: Action::Allow,
            direction: RuleDirection::Forward,
            in_interface: String::new(),
            out_interface: String::new(),
            src_zones: Vec::new(),
            dst_zones: Vec::new(),
            src_addresses: Vec::new(),
            dst_addresses: Vec::new(),
            protocols: Vec::new(),
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            states: Vec::new(),
            log: false,
            counter: true,
            rate_limit: None,
            reject_with: RejectKind::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MasqueradeConfig {
    pub id: String,
    pub description: String,
    pub enabled: bool,
    /// IPv4 source CIDRs allowed to masquerade. Empty matches any IPv4 source
    /// on the selected outbound interface/zone.
    pub source_cidrs: Vec<String>,
    /// Outbound interface name. Mutually exclusive with `out_zone`.
    pub out_interface: String,
    /// Outbound zone; compiles one rule per interface bound to that zone.
    pub out_zone: String,
}

impl Default for MasqueradeConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            enabled: true,
            source_cidrs: Vec::new(),
            out_interface: String::new(),
            out_zone: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnatConfig {
    pub id: String,
    pub description: String,
    pub enabled: bool,
    pub source_cidrs: Vec<String>,
    pub out_interface: String,
    pub out_zone: String,
    /// IPv4 source address written into translated packets.
    pub to_address: String,
}

impl Default for SnatConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            enabled: true,
            source_cidrs: Vec::new(),
            out_interface: String::new(),
            out_zone: String::new(),
            to_address: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortForwardConfig {
    pub id: String,
    pub description: String,
    pub enabled: bool,
    /// tcp or udp.
    pub protocol: String,
    /// External interface on which the public listener exists. Mutually
    /// exclusive with `external_zone`.
    pub external_interface: String,
    /// External zone; compiles one rule per interface bound to that zone.
    pub external_zone: String,
    /// Optional external IPv4 address; empty matches any local destination on
    /// the external interface (use an address to avoid overlapping listeners on
    /// multiple public addresses).
    pub external_address: String,
    /// Public port or `lo-hi` range.
    pub external_port: String,
    /// Internal IPv4 target address.
    pub internal_address: String,
    /// Translated port or `lo-hi` range with the same length as the external
    /// range.
    pub internal_port: String,
    /// Optional source scope; empty means any source reaching the external
    /// interface.
    pub source_cidrs: Vec<String>,
    /// Generate hairpin (same-interface) masquerade so internal clients can
    /// reach the internal service through its public mapping.
    pub hairpin: bool,
}

impl Default for PortForwardConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            description: String::new(),
            enabled: true,
            protocol: "tcp".to_string(),
            external_interface: String::new(),
            external_zone: String::new(),
            external_address: String::new(),
            external_port: String::new(),
            internal_address: String::new(),
            internal_port: String::new(),
            source_cidrs: Vec::new(),
            hairpin: false,
        }
    }
}

/// NAT is explicitly IPv4-only. IPv6 filtering and routing remain active and
/// independent in the inet firewall chains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NatConfig {
    pub enabled: bool,
    pub masquerade: Vec<MasqueradeConfig>,
    pub snat: Vec<SnatConfig>,
    pub port_forwards: Vec<PortForwardConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayDpiConfig {
    /// Install the gateway DPI queue chain after the filter chains. DPI still
    /// uses the existing Axion engine/rules and general.mode.
    pub enabled: bool,
    pub queue_forward: bool,
    pub queue_input: bool,
    pub queue_output: bool,
    pub queue_tcp: bool,
    pub queue_udp: bool,
    /// Add the nftables `bypass` flag to queue statements (no listener means
    /// accept). This is independent of firewall.fail_open (kernel queue
    /// fail-open flag) and firewall.parser_fail_open (Axion parser policy).
    pub nft_bypass: bool,
}

impl Default for GatewayDpiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_forward: true,
            queue_input: false,
            queue_output: false,
            queue_tcp: true,
            queue_udp: true,
            nft_bypass: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayConfig {
    pub enabled: bool,
    /// Owned nftables table name. Must start with `axion` and differ from the
    /// legacy helper/WireGuard tables.
    pub table: String,
    /// Confirmation window for timed rollback of a new gateway transaction.
    pub confirm_timeout_seconds: u32,
    /// Opt-in forwarding sysctl management. When false Axion never writes
    /// net.ipv4.ip_forward or net.ipv6.conf.all.forwarding and reports
    /// forwarding readiness instead.
    pub manage_forwarding: bool,
    pub forward_ipv4: bool,
    pub forward_ipv6: bool,
    pub zones: Vec<ZoneConfig>,
    pub interfaces: Vec<InterfaceBindingConfig>,
    pub zone_policies: Vec<ZonePolicyConfig>,
    pub host: HostPolicyConfig,
    pub groups: GatewayGroupsConfig,
    pub rules: Vec<FirewallRuleConfig>,
    pub nat: NatConfig,
    pub dpi: GatewayDpiConfig,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            table: DEFAULT_GATEWAY_TABLE.to_string(),
            confirm_timeout_seconds: 120,
            manage_forwarding: false,
            forward_ipv4: false,
            forward_ipv6: false,
            zones: default_zones(),
            interfaces: Vec::new(),
            zone_policies: Vec::new(),
            host: HostPolicyConfig::default(),
            groups: GatewayGroupsConfig::default(),
            rules: Vec::new(),
            nat: NatConfig::default(),
            dpi: GatewayDpiConfig::default(),
        }
    }
}

pub fn default_zones() -> Vec<ZoneConfig> {
    vec![
        ZoneConfig {
            name: "wan".to_string(),
            kind: ZoneKind::Wan,
            description: "Untrusted WAN/uplink zone".to_string(),
        },
        ZoneConfig {
            name: "lan".to_string(),
            kind: ZoneKind::Lan,
            description: "Trusted LAN zone".to_string(),
        },
        ZoneConfig {
            name: "guest".to_string(),
            kind: ZoneKind::Guest,
            description: "Isolated guest zone".to_string(),
        },
        ZoneConfig {
            name: "iot".to_string(),
            kind: ZoneKind::Iot,
            description: "Isolated IoT zone".to_string(),
        },
        ZoneConfig {
            name: "vpn".to_string(),
            kind: ZoneKind::Vpn,
            description: "WireGuard/VPN client zone".to_string(),
        },
    ]
}

impl GatewayConfig {
    pub fn zone_names(&self) -> BTreeSet<&str> {
        self.zones.iter().map(|zone| zone.name.as_str()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    pub enabled: bool,
    /// Relative SQLite file name stored inside the service state directory.
    pub path: String,
    pub max_age_days: u64,
    pub max_bytes_mb: u64,
    pub channel_capacity: usize,
    pub batch_size: usize,
    /// Retain observed SNI/DNS hostnames explicitly. Disabled by default so
    /// sensitive hostnames are never persisted unless the operator opts in.
    pub retain_hostnames: bool,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "traffic-history.sqlite3".to_string(),
            max_age_days: 30,
            max_bytes_mb: 256,
            channel_capacity: 8_192,
            batch_size: 128,
            retain_hostnames: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DevicesConfig {
    pub enabled: bool,
    /// Devices unseen for longer than this are reported stale rather than
    /// online (when not part of an active flow).
    pub stale_after_seconds: u64,
    pub max_devices: usize,
    pub max_observations_per_device: usize,
    pub neighbor_refresh_seconds: u64,
}

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stale_after_seconds: 300,
            max_devices: 4_096,
            max_observations_per_device: 64,
            neighbor_refresh_seconds: 15,
        }
    }
}

pub const MAX_QUEUE_COUNT: u16 = 64;
pub const MAX_TOTAL_QUEUE_SLOTS: u64 = 1_048_576;

pub fn valid_table_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.starts_with("axion")
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        && name != "axion_dpi"
        && name != "axion_wireguard"
}

pub fn parse_port_range(text: &str) -> Result<(u16, u16), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("port range is empty".to_string());
    }
    if let Some((lo, hi)) = text.split_once('-') {
        let lo: u16 = lo
            .parse()
            .map_err(|_| format!("invalid port range {text:?}"))?;
        let hi: u16 = hi
            .parse()
            .map_err(|_| format!("invalid port range {text:?}"))?;
        if lo == 0 || hi == 0 || lo > hi {
            return Err(format!("invalid port range {text:?}"));
        }
        Ok((lo, hi))
    } else {
        let port: u16 = text.parse().map_err(|_| format!("invalid port {text:?}"))?;
        if port == 0 {
            return Err("port must be in [1, 65535]".to_string());
        }
        Ok((port, port))
    }
}

fn validate_port_spec(
    base: &str,
    field: &str,
    specs: &[String],
    groups: &GatewayGroupsConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    for spec in specs {
        if let Some(name) = spec.strip_prefix('@') {
            if !groups.ports.contains_key(name) {
                issues.push(ValidationIssue {
                    field: format!("{base}.{field}"),
                    message: format!("unknown port group @{name}"),
                });
            }
        } else if let Err(err) = parse_port_range(spec) {
            issues.push(ValidationIssue {
                field: format!("{base}.{field}"),
                message: err,
            });
        }
    }
}

fn validate_cidr_spec(
    base: &str,
    field: &str,
    specs: &[String],
    groups: &GatewayGroupsConfig,
    issues: &mut Vec<ValidationIssue>,
) {
    for spec in specs {
        if let Some(name) = spec.strip_prefix('@') {
            if !groups.addresses.contains_key(name) {
                issues.push(ValidationIssue {
                    field: format!("{base}.{field}"),
                    message: format!("unknown address group @{name}"),
                });
            }
        } else if spec.parse::<ipnet::IpNet>().is_err() && spec.parse::<std::net::IpAddr>().is_err()
        {
            issues.push(ValidationIssue {
                field: format!("{base}.{field}"),
                message: format!("invalid address or CIDR {spec:?}"),
            });
        }
    }
}

fn valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn validate_ipv4_cidrs(
    base: &str,
    field: &str,
    values: &[String],
    issues: &mut Vec<ValidationIssue>,
) {
    for value in values {
        match value.parse::<ipnet::IpNet>() {
            Ok(ipnet::IpNet::V4(_)) => {}
            Ok(ipnet::IpNet::V6(_)) => issues.push(ValidationIssue {
                field: format!("{base}.{field}"),
                message: format!(
                    "NAT supports IPv4 only (IPv6 filtering/routing is independent): {value:?} is IPv6"
                ),
            }),
            Err(err) => issues.push(ValidationIssue {
                field: format!("{base}.{field}"),
                message: format!("invalid IPv4 CIDR {value:?}: {err}"),
            }),
        }
    }
}

fn validate_ipv4_target(field: &str, value: &str, issues: &mut Vec<ValidationIssue>) {
    match value.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() {
                issues.push(ValidationIssue {
                    field: field.to_string(),
                    message: format!(
                        "must be a unicast non-loopback IPv4 target address (got {ip})"
                    ),
                });
            }
        }
        Err(err) => {
            if value.parse::<std::net::Ipv6Addr>().is_ok() {
                issues.push(ValidationIssue {
                    field: field.to_string(),
                    message: format!(
                        "NAT supports IPv4 only; IPv6 target {value:?} is not supported (IPv6 filtering/routing remains independent)"
                    ),
                });
            } else {
                issues.push(ValidationIssue {
                    field: field.to_string(),
                    message: format!("invalid IPv4 address {value:?}: {err}"),
                });
            }
        }
    }
}

impl GatewayConfig {
    /// Append validation issues using the `gateway.` prefix. Cross-section
    /// validation (management ports) is handled by `Config::issues`.
    pub fn validate_into(&self, management_ports: &[u16], issues: &mut Vec<ValidationIssue>) {
        let push = |issues: &mut Vec<ValidationIssue>, field: &str, message: String| {
            issues.push(ValidationIssue {
                field: field.to_string(),
                message,
            });
        };
        if !valid_table_name(&self.table) {
            push(
                issues,
                "gateway.table",
                "must start with 'axion', contain only letters/digits/underscore, be at most 32 characters and not reuse axion_dpi/axion_wireguard".to_string(),
            );
        }
        if !(10..=900).contains(&self.confirm_timeout_seconds) {
            push(
                issues,
                "gateway.confirm_timeout_seconds",
                "must be in [10, 900]".to_string(),
            );
        }
        // zones
        let mut zone_names = BTreeSet::new();
        for (index, zone) in self.zones.iter().enumerate() {
            let base = format!("gateway.zones[{index}]");
            if !valid_identifier(&zone.name) {
                push(
                    issues,
                    &format!("{base}.name"),
                    "must be 1-48 ASCII letters, digits, '-', '_' or '.'".to_string(),
                );
            } else if !zone_names.insert(zone.name.as_str()) {
                push(
                    issues,
                    &format!("{base}.name"),
                    format!("duplicate zone name {:?}", zone.name),
                );
            }
            if zone.description.len() > 256 || zone.description.chars().any(char::is_control) {
                push(
                    issues,
                    &format!("{base}.description"),
                    "must be at most 256 characters with no control characters".to_string(),
                );
            }
        }
        for builtin in ["wan", "lan", "guest", "iot", "vpn"] {
            if !zone_names.contains(builtin) {
                push(
                    issues,
                    "gateway.zones",
                    format!("required built-in zone {builtin:?} is missing"),
                );
            }
        }
        // Interface bindings
        let mut interface_names = BTreeSet::new();
        let mut zone_networks: BTreeMap<&str, Vec<(ipnet::IpNet, String)>> = BTreeMap::new();
        for (index, binding) in self.interfaces.iter().enumerate() {
            let base = format!("gateway.interfaces[{index}]");
            if !valid_interface_name(&binding.name) {
                push(
                    issues,
                    &format!("{base}.name"),
                    "must be 1-15 ASCII letters, digits, '.', '_' or '-'".to_string(),
                );
            } else if !interface_names.insert(binding.name.as_str()) {
                push(
                    issues,
                    &format!("{base}.name"),
                    format!(
                        "interface {:?} is assigned more than once; ambiguous zone assignment refused",
                        binding.name
                    ),
                );
            }
            if !zone_names.contains(binding.zone.as_str()) {
                push(
                    issues,
                    &format!("{base}.zone"),
                    format!("unknown zone {:?}", binding.zone),
                );
            }
            if binding.description.len() > 256 || binding.description.chars().any(char::is_control)
            {
                push(
                    issues,
                    &format!("{base}.description"),
                    "must be at most 256 characters with no control characters".to_string(),
                );
            }
            for address in &binding.addresses {
                match address.parse::<ipnet::IpNet>() {
                    Ok(net) => {
                        zone_networks
                            .entry(binding.zone.as_str())
                            .or_default()
                            .push((net, binding.name.clone()));
                    }
                    Err(err) => push(
                        issues,
                        &format!("{base}.addresses"),
                        format!("invalid address/CIDR {address:?}: {err}"),
                    ),
                }
            }
        }
        // Refuse overlapping networks across different zones (configured
        // addresses; live overlapping addresses are also checked by the
        // compiler/preview).
        let zones_with_nets: Vec<(&str, &Vec<(ipnet::IpNet, String)>)> =
            zone_networks.iter().map(|(k, v)| (*k, v)).collect();
        for (i, (za, nets_a)) in zones_with_nets.iter().enumerate() {
            for (zb, nets_b) in zones_with_nets.iter().skip(i + 1) {
                if za == zb {
                    continue;
                }
                for (net_a, if_a) in nets_a.iter() {
                    for (net_b, if_b) in nets_b.iter() {
                        if net_a.contains(&net_b.network()) || net_b.contains(&net_a.network()) {
                            push(
                                issues,
                                "gateway.interfaces",
                                format!(
                                    "overlapping networks across zones {za:?} ({if_a} {net_a}) and {zb:?} ({if_b} {net_b}) are ambiguous"
                                ),
                            );
                        }
                    }
                }
            }
        }
        // Zone policies
        let mut policy_pairs = BTreeSet::new();
        for (index, policy) in self.zone_policies.iter().enumerate() {
            let base = format!("gateway.zone_policies[{index}]");
            for (field, zone) in [("from", &policy.from), ("to", &policy.to)] {
                if !zone_names.contains(zone.as_str()) {
                    push(
                        issues,
                        &format!("{base}.{field}"),
                        format!("unknown zone {zone:?}"),
                    );
                }
            }
            if !matches!(policy.action, Action::Allow | Action::Drop | Action::Reject) {
                push(
                    issues,
                    &format!("{base}.action"),
                    "zone policies support allow, drop or reject".to_string(),
                );
            }
            if !policy_pairs.insert((policy.from.as_str(), policy.to.as_str())) {
                push(
                    issues,
                    &base.to_string(),
                    format!("duplicate zone policy for {} -> {}", policy.from, policy.to),
                );
            }
        }
        for (field, action) in [
            ("default_input", &self.host.default_input),
            ("default_output", &self.host.default_output),
        ] {
            if !matches!(action, Action::Allow | Action::Drop | Action::Reject) {
                push(
                    issues,
                    &format!("gateway.host.{field}"),
                    "must be allow, drop or reject".to_string(),
                );
            }
        }
        for zone in &self.host.management_zones {
            if !zone_names.contains(zone.as_str()) {
                push(
                    issues,
                    "gateway.host.management_zones",
                    format!("unknown management zone {zone:?}"),
                );
            }
        }
        if self.host.allow_management && management_ports.is_empty() {
            // Loopback still works; no TCP management ports to protect.
        }
        // Groups
        for (name, values) in &self.groups.addresses {
            if !valid_identifier(name) || name.starts_with('@') {
                push(
                    issues,
                    "gateway.groups.addresses",
                    format!("invalid address group name {name:?}"),
                );
            }
            for value in values {
                if value.parse::<ipnet::IpNet>().is_err()
                    && value.parse::<std::net::IpAddr>().is_err()
                {
                    push(
                        issues,
                        "gateway.groups.addresses",
                        format!("group {name:?} has invalid address/CIDR {value:?}"),
                    );
                }
            }
        }
        for (name, values) in &self.groups.ports {
            if !valid_identifier(name) || name.starts_with('@') {
                push(
                    issues,
                    "gateway.groups.ports",
                    format!("invalid port group name {name:?}"),
                );
            }
            for value in values {
                if let Err(err) = parse_port_range(value) {
                    push(
                        issues,
                        "gateway.groups.ports",
                        format!("group {name:?}: {err}"),
                    );
                }
            }
        }
        // Rules
        let mut rule_ids = BTreeSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let base = format!("gateway.rules[{index}]");
            if !valid_identifier(&rule.id) {
                push(
                    issues,
                    &format!("{base}.id"),
                    "a stable 1-48 character id with ASCII letters/digits/-/_/. is required"
                        .to_string(),
                );
            } else if !rule_ids.insert(rule.id.as_str()) {
                push(
                    issues,
                    &format!("{base}.id"),
                    format!("duplicate rule id {:?}", rule.id),
                );
            }
            if rule.description.len() > 256 || rule.description.chars().any(char::is_control) {
                push(
                    issues,
                    &format!("{base}.description"),
                    "must be at most 256 characters with no control characters".to_string(),
                );
            }
            if !matches!(rule.action, Action::Allow | Action::Drop | Action::Reject) {
                push(
                    issues,
                    &format!("{base}.action"),
                    "firewall rules support allow, drop or reject".to_string(),
                );
            }
            for (field, value) in [
                ("in_interface", &rule.in_interface),
                ("out_interface", &rule.out_interface),
            ] {
                if !value.is_empty() && !valid_interface_name(value) {
                    push(
                        issues,
                        &format!("{base}.{field}"),
                        "must be empty or a valid Linux interface name".to_string(),
                    );
                }
            }
            if matches!(rule.direction, RuleDirection::Input) && !rule.out_interface.is_empty() {
                push(
                    issues,
                    &format!("{base}.out_interface"),
                    "input rules cannot match an outbound interface".to_string(),
                );
            }
            if matches!(rule.direction, RuleDirection::Output) && !rule.in_interface.is_empty() {
                push(
                    issues,
                    &format!("{base}.in_interface"),
                    "output rules cannot match an inbound interface".to_string(),
                );
            }
            if matches!(rule.direction, RuleDirection::Input) && !rule.dst_zones.is_empty() {
                push(
                    issues,
                    &format!("{base}.dst_zones"),
                    "input rules match src_zones only (host is not a zone)".to_string(),
                );
            }
            if matches!(rule.direction, RuleDirection::Output) && !rule.src_zones.is_empty() {
                push(
                    issues,
                    &format!("{base}.src_zones"),
                    "output rules match dst_zones only (host is not a zone)".to_string(),
                );
            }
            for zone in rule.src_zones.iter().chain(rule.dst_zones.iter()) {
                if !zone_names.contains(zone.as_str()) {
                    push(
                        issues,
                        &format!("{base}.zones"),
                        format!("unknown zone {zone:?}"),
                    );
                }
            }
            validate_cidr_spec(
                &base,
                "src_addresses",
                &rule.src_addresses,
                &self.groups,
                issues,
            );
            validate_cidr_spec(
                &base,
                "dst_addresses",
                &rule.dst_addresses,
                &self.groups,
                issues,
            );
            validate_port_spec(&base, "src_ports", &rule.src_ports, &self.groups, issues);
            validate_port_spec(&base, "dst_ports", &rule.dst_ports, &self.groups, issues);
            for protocol in &rule.protocols {
                if !matches!(protocol.as_str(), "tcp" | "udp" | "icmp" | "icmpv6" | "any") {
                    push(
                        issues,
                        &format!("{base}.protocols"),
                        format!(
                            "unsupported protocol {protocol:?}; expected tcp, udp, icmp, icmpv6 or any"
                        ),
                    );
                }
            }
            let has_icmp = rule
                .protocols
                .iter()
                .any(|p| matches!(p.as_str(), "icmp" | "icmpv6"));
            if has_icmp
                && !rule
                    .protocols
                    .iter()
                    .any(|p| matches!(p.as_str(), "tcp" | "udp"))
                && (!rule.dst_ports.is_empty() || !rule.src_ports.is_empty())
            {
                push(
                    issues,
                    &format!("{base}.dst_ports"),
                    "port selectors require tcp/udp (not plain icmp/icmpv6)".to_string(),
                );
            }
            for state in &rule.states {
                if !matches!(
                    state.as_str(),
                    "new" | "established" | "related" | "invalid" | "untracked"
                ) {
                    push(
                        issues,
                        &format!("{base}.states"),
                        format!("unsupported conntrack state {state:?}"),
                    );
                }
            }
            if let Some(limit) = &rule.rate_limit {
                if limit.rate_per_second == 0 || limit.rate_per_second > 1_000_000 {
                    push(
                        issues,
                        &format!("{base}.rate_limit.rate_per_second"),
                        "must be in [1, 1000000]".to_string(),
                    );
                }
                if limit.burst == 0 || limit.burst > 1_000_000 {
                    push(
                        issues,
                        &format!("{base}.rate_limit.burst"),
                        "must be in [1, 1000000]".to_string(),
                    );
                }
                if !matches!(limit.over, Action::Allow | Action::Drop | Action::Reject) {
                    push(
                        issues,
                        &format!("{base}.rate_limit.over"),
                        "must be allow, drop or reject".to_string(),
                    );
                }
            }
        }
        // NAT
        if !self.nat.enabled
            && (!self.nat.masquerade.is_empty()
                || !self.nat.snat.is_empty()
                || !self.nat.port_forwards.is_empty())
        {
            // Disabled NAT entries are allowed to remain in configuration (for
            // staged rollouts) and are shown as configured-but-disabled.
        }
        let mut nat_ids = BTreeSet::new();
        let mut check_nat_id = |id: &str, base: &str, issues: &mut Vec<ValidationIssue>| {
            if !valid_identifier(id) {
                issues.push(ValidationIssue {
                    field: format!("{base}.id"),
                    message: "a stable 1-48 character id is required".to_string(),
                });
            } else if !nat_ids.insert(id.to_string()) {
                issues.push(ValidationIssue {
                    field: format!("{base}.id"),
                    message: format!("duplicate NAT id {id:?}"),
                });
            }
        };
        let out_binding = |item_out_if: &str,
                           item_out_zone: &str,
                           base: &str,
                           issues: &mut Vec<ValidationIssue>| {
            if item_out_if.is_empty() == item_out_zone.is_empty() {
                issues.push(ValidationIssue {
                    field: format!("{base}.out_interface"),
                    message: "set exactly one of out_interface or out_zone".to_string(),
                });
            }
            if !item_out_if.is_empty() && !valid_interface_name(item_out_if) {
                issues.push(ValidationIssue {
                    field: format!("{base}.out_interface"),
                    message: "invalid interface name".to_string(),
                });
            }
            if !item_out_zone.is_empty() && !zone_names.contains(item_out_zone) {
                issues.push(ValidationIssue {
                    field: format!("{base}.out_zone"),
                    message: format!("unknown zone {item_out_zone:?}"),
                });
            }
        };
        for (index, item) in self.nat.masquerade.iter().enumerate() {
            let base = format!("gateway.nat.masquerade[{index}]");
            check_nat_id(&item.id, &base, issues);
            out_binding(&item.out_interface, &item.out_zone, &base, issues);
            validate_ipv4_cidrs(&base, "source_cidrs", &item.source_cidrs, issues);
        }
        for (index, item) in self.nat.snat.iter().enumerate() {
            let base = format!("gateway.nat.snat[{index}]");
            check_nat_id(&item.id, &base, issues);
            out_binding(&item.out_interface, &item.out_zone, &base, issues);
            validate_ipv4_cidrs(&base, "source_cidrs", &item.source_cidrs, issues);
            if item.source_cidrs.is_empty() {
                push(
                    issues,
                    &format!("{base}.source_cidrs"),
                    "at least one IPv4 source CIDR is required".to_string(),
                );
            }
            validate_ipv4_target(&format!("{base}.to_address"), &item.to_address, issues);
        }
        let mut listeners: Vec<Listener> = Vec::new();
        for (index, item) in self.nat.port_forwards.iter().enumerate() {
            let base = format!("gateway.nat.port_forwards[{index}]");
            check_nat_id(&item.id, &base, issues);
            let proto = item.protocol.trim().to_ascii_lowercase();
            if !matches!(proto.as_str(), "tcp" | "udp") {
                push(
                    issues,
                    &format!("{base}.protocol"),
                    "must be tcp or udp".to_string(),
                );
            }
            if item.external_interface.is_empty() == item.external_zone.is_empty() {
                push(
                    issues,
                    &format!("{base}.external_interface"),
                    "set exactly one of external_interface or external_zone".to_string(),
                );
            }
            if !item.external_interface.is_empty()
                && !valid_interface_name(&item.external_interface)
            {
                push(
                    issues,
                    &format!("{base}.external_interface"),
                    "invalid interface name".to_string(),
                );
            }
            if !item.external_zone.is_empty() && !zone_names.contains(item.external_zone.as_str()) {
                push(
                    issues,
                    &format!("{base}.external_zone"),
                    format!("unknown zone {:?}", item.external_zone),
                );
            }
            let ext_addr = if item.external_address.trim().is_empty() {
                None
            } else {
                match item.external_address.parse::<std::net::Ipv4Addr>() {
                    Ok(ip)
                        if !ip.is_unspecified()
                            && !ip.is_multicast()
                            && !ip.is_broadcast()
                            && !ip.is_loopback() =>
                    {
                        Some(ip)
                    }
                    Ok(_) => {
                        push(
                            issues,
                            &format!("{base}.external_address"),
                            "must be a unicast IPv4 address".to_string(),
                        );
                        None
                    }
                    Err(err) => {
                        push(
                            issues,
                            &format!("{base}.external_address"),
                            format!(
                                "NAT supports IPv4 only; invalid external IPv4 address {:?}: {err}",
                                item.external_address
                            ),
                        );
                        None
                    }
                }
            };
            validate_ipv4_target(
                &format!("{base}.internal_address"),
                &item.internal_address,
                issues,
            );
            validate_ipv4_cidrs(&base, "source_cidrs", &item.source_cidrs, issues);
            let ext_range = match parse_port_range(&item.external_port) {
                Ok(range) => Some(range),
                Err(err) => {
                    push(issues, &format!("{base}.external_port"), err);
                    None
                }
            };
            let int_range = if item.internal_port.trim().is_empty() {
                ext_range
            } else {
                match parse_port_range(&item.internal_port) {
                    Ok(range) => Some(range),
                    Err(err) => {
                        push(issues, &format!("{base}.internal_port"), err);
                        None
                    }
                }
            };
            if let (Some(ext), Some(target)) = (ext_range, int_range) {
                let ext_len = ext.1 as u32 - ext.0 as u32 + 1;
                let int_len = target.1 as u32 - target.0 as u32 + 1;
                if ext_len != int_len {
                    push(
                        issues,
                        &format!("{base}.internal_port"),
                        format!(
                            "external port range length ({ext_len}) must match internal range length ({int_len})"
                        ),
                    );
                }
                if item.enabled {
                    for port in management_ports {
                        if (*port >= ext.0) && (*port <= ext.1) {
                            push(
                                issues,
                                &format!("{base}.external_port"),
                                format!("port forward conflicts with management port {port}"),
                            );
                        }
                    }
                }
                if let Ok(target_addr) = item.internal_address.parse::<std::net::Ipv4Addr>() {
                    if let Some(ext_addr) = ext_addr {
                        if ext_addr == target_addr {
                            push(
                                issues,
                                &format!("{base}.internal_address"),
                                "internal target must differ from the external address".to_string(),
                            );
                        }
                    }
                }
                if item.enabled && !item.external_interface.is_empty() {
                    let candidate = Listener {
                        id: item.id.clone(),
                        proto: proto.clone(),
                        iface: item.external_interface.clone(),
                        zone: String::new(),
                        address: ext_addr,
                        range: ext,
                    };
                    check_listener_conflict(&listeners, &candidate, &base, issues);
                    listeners.push(candidate);
                } else if item.enabled && !item.external_zone.is_empty() {
                    let candidate = Listener {
                        id: item.id.clone(),
                        proto: proto.clone(),
                        iface: String::new(),
                        zone: item.external_zone.clone(),
                        address: ext_addr,
                        range: ext,
                    };
                    check_listener_conflict(&listeners, &candidate, &base, issues);
                    listeners.push(candidate);
                }
            }
        }
        // DPI
        if self.dpi.enabled
            && !self.dpi.queue_forward
            && !self.dpi.queue_input
            && !self.dpi.queue_output
        {
            push(
                issues,
                "gateway.dpi",
                "enabled DPI queue chain must select at least one of queue_forward, queue_input or queue_output".to_string(),
            );
        }
        if self.dpi.enabled && !self.dpi.queue_tcp && !self.dpi.queue_udp {
            push(
                issues,
                "gateway.dpi",
                "enabled DPI queue chain must select tcp and/or udp".to_string(),
            );
        }
        if self.manage_forwarding && !self.forward_ipv4 && !self.forward_ipv6 {
            push(
                issues,
                "gateway.manage_forwarding",
                "manage_forwarding is enabled but neither forward_ipv4 nor forward_ipv6 is true"
                    .to_string(),
            );
        }
    }
}

struct Listener {
    id: String,
    proto: String,
    iface: String,
    zone: String,
    address: Option<std::net::Ipv4Addr>,
    range: (u16, u16),
}

impl Listener {
    fn overlaps(&self, other: &Self) -> bool {
        if self.proto != other.proto || self.range.0 > other.range.1 || other.range.0 > self.range.1
        {
            return false;
        }
        let same_scope = if !self.iface.is_empty() {
            self.iface == other.iface && other.zone.is_empty()
        } else {
            self.zone == other.zone && other.iface.is_empty()
        };
        if !same_scope {
            return false;
        }
        // An empty address matches every local destination on the interface,
        // so it conflicts with any other listener sharing the scope/ports.
        self.address.is_none() || other.address.is_none() || self.address == other.address
    }
}

fn check_listener_conflict(
    existing: &[Listener],
    candidate: &Listener,
    base: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(other) = existing.iter().find(|other| other.overlaps(candidate)) {
        issues.push(ValidationIssue {
            field: format!("{base}.external_port"),
            message: format!(
                "overlapping external listener with port forward {:?}",
                other.id
            ),
        });
    }
}

impl HistoryConfig {
    pub fn validate_into(&self, issues: &mut Vec<ValidationIssue>) {
        let push = |issues: &mut Vec<ValidationIssue>, field: &str, message: String| {
            issues.push(ValidationIssue {
                field: field.to_string(),
                message,
            });
        };
        let path = self.path.trim();
        if path.is_empty()
            || path.len() > 128
            || path.contains('/')
            || path.contains('\\')
            || path.contains("..")
            || !path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            push(
                issues,
                "history.path",
                "must be a simple SQLite file name inside the service state directory".to_string(),
            );
        }
        if !(1..=3650).contains(&self.max_age_days) {
            push(
                issues,
                "history.max_age_days",
                "must be in [1, 3650]".to_string(),
            );
        }
        if !(1..=1_048_576).contains(&self.max_bytes_mb) {
            push(
                issues,
                "history.max_bytes_mb",
                "must be in [1, 1048576]".to_string(),
            );
        }
        if !(64..=1_000_000).contains(&self.channel_capacity) {
            push(
                issues,
                "history.channel_capacity",
                "must be in [64, 1000000]".to_string(),
            );
        }
        if !(1..=4096).contains(&self.batch_size) {
            push(
                issues,
                "history.batch_size",
                "must be in [1, 4096]".to_string(),
            );
        }
    }
}

impl DevicesConfig {
    pub fn validate_into(&self, issues: &mut Vec<ValidationIssue>) {
        let push = |issues: &mut Vec<ValidationIssue>, field: &str, message: String| {
            issues.push(ValidationIssue {
                field: field.to_string(),
                message,
            });
        };
        if !(30..=86_400).contains(&self.stale_after_seconds) {
            push(
                issues,
                "devices.stale_after_seconds",
                "must be in [30, 86400]".to_string(),
            );
        }
        if !(16..=100_000).contains(&self.max_devices) {
            push(
                issues,
                "devices.max_devices",
                "must be in [16, 100000]".to_string(),
            );
        }
        if !(1..=1024).contains(&self.max_observations_per_device) {
            push(
                issues,
                "devices.max_observations_per_device",
                "must be in [1, 1024]".to_string(),
            );
        }
        if !(1..=3600).contains(&self.neighbor_refresh_seconds) {
            push(
                issues,
                "devices.neighbor_refresh_seconds",
                "must be in [1, 3600]".to_string(),
            );
        }
    }
}
