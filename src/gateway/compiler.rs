//! Deterministic nftables compiler for the managed gateway.
//!
//! The compiler is pure: it takes a validated `GatewaySpec` plus a read-only
//! live snapshot and returns a complete nftables script, stable rule metadata
//! and a human/machine-readable preview. It never invokes commands or mutates
//! host state; the privileged helper validates the compiled batch with
//! `nft -c -f` and applies it as one nftables transaction.
//!
//! Hook/priority order (documented in docs/GATEWAY.md):
//!   PREROUTING  nat    -100   DNAT / port forwarding (IPv4 only)
//!   INPUT       filter    0   host input policy
//!   FORWARD     filter    0   zone policies, ordered rules, generated PNAT filters
//!   OUTPUT      filter    0   host output policy
//!   DPI_*       filter   10   queue to Axion NFQUEUE after filtering
//!   POSTROUTING nat     100   masquerade / SNAT / hairpin NAT (IPv4 only)
//!
//! Filtering never happens after the queue in the same chain. An accept in an
//! earlier base chain resumes at the next base chain, so a DPI allow verdict
//! can never override an earlier firewall drop; an established shortcut in
//! the filter chain still traverses the later DPI base chain.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::{
    Action, FirewallConfig, GatewayConfig, HostPolicyConfig, RejectKind, RuleDirection,
    ValidationIssue,
};

use super::interfaces::{evaluate_zones, LiveState, ZoneSnapshot};

pub const FILTER_PRIORITY: i32 = 0;
pub const DPI_PRIORITY: i32 = 10;
pub const DNAT_PRIORITY: i32 = -100;
pub const SNAT_PRIORITY: i32 = 100;
pub const BOUNDED_LOG_RATE: u32 = 20;
pub const BOUNDED_LOG_BURST: u32 = 40;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewaySpec {
    pub gateway: GatewayConfig,
    pub firewall: FirewallConfig,
    /// WireGuard interface managed by Axion, if configured, so it can be
    /// recognized even before the device exists.
    #[serde(default)]
    pub wireguard_interface: Option<String>,
    /// Monotonic configuration revision this spec belongs to.
    #[serde(default)]
    pub revision: u64,
}

impl GatewaySpec {
    pub fn new(
        gateway: GatewayConfig,
        firewall: FirewallConfig,
        wireguard_interface: Option<String>,
    ) -> Self {
        Self {
            gateway,
            firewall,
            wireguard_interface,
            revision: 0,
        }
    }

    pub fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: String,
    pub chain: String,
    pub action: String,
    pub summary: String,
    /// compiled nft rule variants sharing the counter comment
    pub variants: usize,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainPlan {
    pub name: String,
    pub family: String,
    pub hook: String,
    pub priority: i32,
    pub policy: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagementAccessPreview {
    pub preserved: bool,
    pub management_ports: Vec<u16>,
    pub management_zones: Vec<String>,
    pub loopback_allowed: bool,
    pub rules: Vec<String>,
    pub effect: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueuePlan {
    pub enabled: bool,
    pub queue_num: u16,
    pub queue_count: u16,
    pub queue_end: u16,
    pub nft_bypass: bool,
    pub kernel_fail_open: bool,
    pub parser_fail_open: bool,
    pub chains: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConntrackImpact {
    pub tracked_connections: usize,
    pub established_or_assigned: usize,
    pub explicit_established_rule_changes: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GatewayPreview {
    pub table: String,
    pub configured_enabled: bool,
    pub chains: Vec<ChainPlan>,
    pub rules: Vec<RuleMeta>,
    pub zones: ZoneSnapshot,
    pub management: Option<ManagementAccessPreview>,
    pub queue: Option<QueuePlan>,
    pub nft_script: String,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub conntrack_impact: Option<ConntrackImpact>,
}

#[derive(Debug, Clone)]
pub struct CompiledGateway {
    pub table: String,
    pub script: String,
    pub replacement_script: String,
    pub preview: GatewayPreview,
}

fn nft_string(value: &str) -> String {
    // Identifiers/names are validated upstream; still defensively strip
    // quotes/control characters so no validated value can break out.
    let safe: String = value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\' && *ch != '\n' && *ch != '\r')
        .take(128)
        .collect();
    format!("\"{safe}\"")
}

fn nft_set(values: &[String]) -> String {
    if values.len() == 1 {
        values[0].clone()
    } else {
        format!("{{ {} }}", values.join(", "))
    }
}

fn ifname_set(values: &[String]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| nft_string(v)).collect();
    if quoted.len() == 1 {
        quoted[0].clone()
    } else {
        format!("{{ {} }}", quoted.join(", "))
    }
}

fn safe_comment_id(id: &str) -> String {
    id.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') {
                ch
            } else {
                '_'
            }
        })
        .take(96)
        .collect()
}

fn sanitize_log_prefix(id: &str) -> String {
    let safe: String = id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        .take(64)
        .collect();
    format!("axion-gw {safe} ")
}

#[derive(Clone)]
struct InterfaceIndex {
    by_name: BTreeMap<String, super::interfaces::LinkInterface>,
}

impl InterfaceIndex {
    fn new(live: &LiveState) -> Self {
        Self {
            by_name: live
                .interfaces
                .iter()
                .map(|iface| (iface.name.clone(), iface.clone()))
                .collect(),
        }
    }

    fn present(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }
}

/// Resolved zone -> bound live interface names.
struct ZoneIfaces {
    by_zone: BTreeMap<String, Vec<String>>,
    unresolved_zones: Vec<String>,
}

fn resolve_zone_ifaces(
    gateway: &GatewayConfig,
    live: &LiveState,
    index: &InterfaceIndex,
) -> ZoneIfaces {
    let mut by_zone: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unresolved_zones = Vec::new();
    for binding in &gateway.interfaces {
        if index.present(&binding.name) {
            by_zone
                .entry(binding.zone.clone())
                .or_default()
                .push(binding.name.clone());
        } else if !unresolved_zones.contains(&binding.zone) {
            // Only mark a zone unresolved when none of its bindings resolve.
            unresolved_zones.push(binding.zone.clone());
        }
    }
    for names in by_zone.values_mut() {
        names.sort();
        names.dedup();
    }
    for zone in gateway.zones.iter() {
        let has_any = by_zone.contains_key(&zone.name);
        if has_any {
            unresolved_zones.retain(|z| z != &zone.name);
        }
    }
    let _ = live;
    ZoneIfaces {
        by_zone,
        unresolved_zones,
    }
}

fn zone_interfaces(zone_ifaces: &ZoneIfaces, zone: &str) -> Vec<String> {
    zone_ifaces.by_zone.get(zone).cloned().unwrap_or_default()
}

fn expand_cidrs(specs: &[String], groups: &crate::config::GatewayGroupsConfig) -> Vec<String> {
    let mut out = Vec::new();
    for spec in specs {
        if let Some(name) = spec.strip_prefix('@') {
            if let Some(values) = groups.addresses.get(name) {
                for value in values {
                    let normalized = normalize_cidr(value);
                    if !out.contains(&normalized) {
                        out.push(normalized);
                    }
                }
            }
        } else {
            let normalized = normalize_cidr(spec);
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    }
    out
}

fn normalize_cidr(value: &str) -> String {
    if let Ok(net) = value.parse::<ipnet::IpNet>() {
        return net.to_string();
    }
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => format!("{ip}/32"),
        Ok(std::net::IpAddr::V6(ip)) => format!("{ip}/128"),
        Err(_) => value.to_string(),
    }
}

fn split_by_family(cidrs: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for cidr in cidrs {
        match cidr.parse::<ipnet::IpNet>() {
            Ok(ipnet::IpNet::V4(net)) => v4.push(net.to_string()),
            Ok(ipnet::IpNet::V6(net)) => v6.push(net.to_string()),
            Err(_) => {}
        }
    }
    (v4, v6)
}

fn expand_ports(specs: &[String], groups: &crate::config::GatewayGroupsConfig) -> Vec<String> {
    let mut out = Vec::new();
    for spec in specs {
        if let Some(name) = spec.strip_prefix('@') {
            if let Some(values) = groups.ports.get(name) {
                for value in values {
                    if !out.contains(value) {
                        out.push(value.clone());
                    }
                }
            }
        } else if !out.contains(spec) {
            out.push(spec.clone());
        }
    }
    out
}

#[derive(Debug, Clone)]
struct Variant {
    family: Family,
    protocol: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Any,
    V4,
    V6,
}

fn rule_variants(
    rule: &crate::config::FirewallRuleConfig,
    src_v4: &[String],
    src_v6: &[String],
    dst_v4: &[String],
    dst_v6: &[String],
) -> Vec<Variant> {
    let has_src = !rule.src_addresses.is_empty();
    let has_dst = !rule.dst_addresses.is_empty();
    let both_v4 = !src_v4.is_empty() || !dst_v4.is_empty();
    let both_v6 = !src_v6.is_empty() || !dst_v6.is_empty();
    let families: Vec<Family> = if has_src || has_dst {
        let mut f = Vec::new();
        if both_v4 {
            f.push(Family::V4);
        }
        if both_v6 {
            f.push(Family::V6);
        }
        // A selector that expands to nothing (unknown group handled by
        // validation) must not silently match everything.
        if f.is_empty() {
            Vec::new()
        } else {
            f
        }
    } else {
        vec![Family::Any]
    };

    let explicit_protocols: Vec<String> = rule
        .protocols
        .iter()
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| p != "any" && !p.is_empty())
        .collect();
    let has_ports = !rule.src_ports.is_empty() || !rule.dst_ports.is_empty();
    let protocols: Vec<Option<String>> = if explicit_protocols.is_empty() {
        if has_ports {
            vec![Some("tcp".to_string()), Some("udp".to_string())]
        } else {
            vec![None]
        }
    } else {
        let mut p: Vec<Option<String>> = Vec::new();
        for proto in explicit_protocols {
            if matches!(proto.as_str(), "tcp" | "udp") {
                p.push(Some(proto));
            } else if matches!(proto.as_str(), "icmp" | "icmpv6") {
                if has_ports {
                    // Mixed protocols with ports: ports apply to tcp/udp
                    // variants; icmp/icmpv6 variants stay portless.
                    p.push(Some(proto));
                } else {
                    p.push(Some(proto));
                }
            }
        }
        p
    };

    let mut out = Vec::new();
    for family in &families {
        for proto in &protocols {
            // An icmp variant cannot use L4 ports; skip the port constraint for
            // that variant if mixed with tcp/udp (validation keeps pure icmp
            // rules portless).
            if matches!(proto.as_deref(), Some("icmp") | Some("icmpv6")) && has_ports {
                // Mixed tcp+icmp rule with ports: still match icmp traffic
                // without port constraint? That would be surprising. Skip the
                // ICMP variant to avoid matching unintended traffic.
                continue;
            }
            out.push(Variant {
                family: *family,
                protocol: proto.clone(),
            });
        }
    }
    out
}

fn verdict(action: &Action, reject_with: &RejectKind, variant: &Variant) -> String {
    match action {
        Action::Allow => "accept".to_string(),
        Action::Drop | Action::Log | Action::Monitor => "drop".to_string(),
        Action::Reject => match reject_with {
            RejectKind::Auto => "reject".to_string(),
            RejectKind::TcpReset => {
                if matches!(variant.protocol.as_deref(), Some("tcp")) || variant.protocol.is_none()
                {
                    "reject with tcp reset".to_string()
                } else {
                    "reject with icmpx type admin-prohibited".to_string()
                }
            }
            RejectKind::IcmpPortUnreachable => {
                if variant.family == Family::V6 {
                    "reject with icmpx type port-unreachable".to_string()
                } else {
                    "reject with icmp type port-unreachable".to_string()
                }
            }
            RejectKind::IcmpAdminProhibited | RejectKind::IcmpxAdminProhibited => {
                if variant.family == Family::V6
                    || matches!(reject_with, RejectKind::IcmpxAdminProhibited)
                    || variant.family == Family::Any
                {
                    "reject with icmpx type admin-prohibited".to_string()
                } else {
                    "reject with icmp type admin-prohibited".to_string()
                }
            }
            RejectKind::IcmpNetUnreachable => {
                if variant.family == Family::V6 {
                    "reject with icmpx type no-route".to_string()
                } else {
                    "reject with icmp type net-unreachable".to_string()
                }
            }
            RejectKind::IcmpHostUnreachable => {
                if variant.family == Family::V6 {
                    "reject with icmpx type host-unreachable".to_string()
                } else {
                    "reject with icmp type host-unreachable".to_string()
                }
            }
        },
    }
}

struct ScriptBuilder {
    table: String,
    script: String,
    chains: Vec<ChainPlan>,
    rules: Vec<RuleMeta>,
    log_chains: Vec<(String, String)>,
    warnings: Vec<String>,
}

impl ScriptBuilder {
    fn new(table: &str) -> Self {
        Self {
            table: table.to_string(),
            script: String::new(),
            chains: Vec::new(),
            rules: Vec::new(),
            log_chains: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn add_base_chain(
        &mut self,
        name: &str,
        chain_type: &str,
        hook: &str,
        priority: i32,
        policy: &str,
        role: &str,
    ) {
        let _ = writeln!(
            self.script,
            "add chain inet {} {} {{ type {} hook {} priority {}; policy {}; }}",
            self.table, name, chain_type, hook, priority, policy
        );
        self.chains.push(ChainPlan {
            name: name.to_string(),
            family: "inet".to_string(),
            hook: hook.to_string(),
            priority,
            policy: policy.to_string(),
            role: role.to_string(),
        });
    }

    fn ensure_log_chain(&mut self, id: &str) {
        let chain_name = format!("log_{}", safe_comment_id(id).replace(':', "_"));
        if self.log_chains.iter().any(|(_, name)| name == &chain_name) {
            return;
        }
        let prefix = sanitize_log_prefix(id);
        let _ = writeln!(
            self.script,
            "add chain inet {} {} {{ }}",
            self.table, chain_name
        );
        self.log_chains.push((chain_name.clone(), prefix.clone()));
        // Log chain rules are counted under the owning rule comment; the
        // explicit limit bounds log output to BOUNDED_LOG_RATE/burst.
        let _ = writeln!(
            self.script,
            "add rule inet {} {} limit rate {}/second burst {} packets counter log prefix {} level info return comment {}",
            self.table,
            chain_name,
            BOUNDED_LOG_RATE,
            BOUNDED_LOG_BURST,
            nft_string(&prefix),
            nft_string(&format!("axion-log:{}", safe_comment_id(id)))
        );
    }

    fn add_rule(&mut self, chain: &str, rule: String) {
        let _ = writeln!(
            self.script,
            "add rule inet {} {} {}",
            self.table, chain, rule
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn render_cunnt_rule(
        match_tokens: &[String],
        action: &Action,
        reject_with: &RejectKind,
        variant: &Variant,
        counter: bool,
        log_chain: Option<&str>,
        comment: &str,
        extra_limit: Option<&crate::config::RateLimitConfig>,
    ) -> (Option<String>, Vec<String>) {
        let mut lines = Vec::new();
        let match_text = match_tokens.join(" ");
        let prefix = if match_text.is_empty() {
            String::new()
        } else {
            format!("{match_text} ")
        };
        if let Some(log_chain) = log_chain {
            lines.push(format!(
                "{prefix}jump {log_chain} comment {}",
                nft_string(&format!("axion-logjump:{comment}"))
            ));
        }
        if let Some(limit) = extra_limit {
            let limited = format!(
                "{prefix}{}limit rate {}/second burst {} packets {} comment {}",
                if counter { "counter " } else { "" },
                limit.rate_per_second,
                limit.burst,
                verdict(action, reject_with, variant),
                nft_string(comment)
            );
            lines.push(limited);
            let over = format!(
                "{prefix}{}limit rate over {}/second burst {} packets {} comment {}",
                if counter { "counter " } else { "" },
                limit.rate_per_second,
                limit.burst,
                verdict(&limit.over, reject_with, variant),
                nft_string(&format!("{comment}.over"))
            );
            lines.push(over);
        } else {
            let base = format!(
                "{prefix}{}{} comment {}",
                if counter { "counter " } else { "" },
                verdict(action, reject_with, variant),
                nft_string(comment)
            );
            lines.push(base);
        }
        (None, lines)
    }

    /// Compile one configured firewall rule. Returns number of nft rule
    /// variants emitted.
    #[allow(clippy::too_many_arguments)]
    fn compile_firewall_rule(
        &mut self,
        rule: &crate::config::FirewallRuleConfig,
        groups: &crate::config::GatewayGroupsConfig,
        zone_ifaces: &ZoneIfaces,
        chain: &str,
    ) -> usize {
        if !rule.enabled {
            return 0;
        }
        let mut match_tokens: Vec<String> = Vec::new();
        // Interface/zone matches.
        let mut iif_names: Vec<String> = Vec::new();
        let mut oif_names: Vec<String> = Vec::new();
        if matches!(
            rule.direction,
            RuleDirection::Input | RuleDirection::Forward
        ) {
            if !rule.in_interface.is_empty() {
                iif_names.push(rule.in_interface.clone());
            }
            if !rule.src_zones.is_empty() {
                for zone in &rule.src_zones {
                    let names = zone_interfaces(zone_ifaces, zone);
                    if names.is_empty() {
                        self.warnings.push(format!(
                            "rule {:?} references zone {zone:?} which has no bound interface; the rule cannot match until it is resolved",
                            rule.id
                        ));
                    }
                    for name in names {
                        if !iif_names.contains(&name) {
                            iif_names.push(name);
                        }
                    }
                }
            }
        }
        if matches!(
            rule.direction,
            RuleDirection::Output | RuleDirection::Forward
        ) {
            if !rule.out_interface.is_empty() {
                oif_names.push(rule.out_interface.clone());
            }
            if !rule.dst_zones.is_empty() {
                for zone in &rule.dst_zones {
                    let names = zone_interfaces(zone_ifaces, zone);
                    if names.is_empty() {
                        self.warnings.push(format!(
                            "rule {:?} references zone {zone:?} which has no bound interface; the rule cannot match until it is resolved",
                            rule.id
                        ));
                    }
                    for name in names {
                        if !oif_names.contains(&name) {
                            oif_names.push(name);
                        }
                    }
                }
            }
        }
        // If any referenced zone produced no interfaces and no explicit
        // interface match exists, the rule can never match: skip safely.
        if (!rule.src_zones.is_empty() && iif_names.is_empty() && rule.in_interface.is_empty())
            || (!rule.dst_zones.is_empty() && oif_names.is_empty() && rule.out_interface.is_empty())
        {
            return 0;
        }
        iif_names.sort();
        oif_names.sort();
        if !iif_names.is_empty() {
            match_tokens.push(format!("iifname {}", ifname_set(&iif_names)));
        }
        if !oif_names.is_empty() {
            match_tokens.push(format!("oifname {}", ifname_set(&oif_names)));
        }
        if !rule.states.is_empty() {
            match_tokens.push(format!("ct state {}", nft_set(&rule.states.to_vec())));
        }
        let src_all = expand_cidrs(&rule.src_addresses, groups);
        let dst_all = expand_cidrs(&rule.dst_addresses, groups);
        let (src_v4, src_v6) = split_by_family(&src_all);
        let (dst_v4, dst_v6) = split_by_family(&dst_all);
        let variants = rule_variants(rule, &src_v4, &src_v6, &dst_v4, &dst_v6);
        if variants.is_empty() {
            self.warnings.push(format!(
                "rule {:?} has no resolvable address/protocol variant and was not compiled",
                rule.id
            ));
            return 0;
        }
        let src_ports = expand_ports(&rule.src_ports, groups);
        let dst_ports = expand_ports(&rule.dst_ports, groups);
        let log_chain = if rule.log {
            self.ensure_log_chain(&rule.id);
            Some(format!(
                "log_{}",
                safe_comment_id(&rule.id).replace(':', "_")
            ))
        } else {
            None
        };
        let comment = format!("axion:{}", safe_comment_id(&rule.id));
        let mut emitted = 0usize;
        for variant in &variants {
            let mut tokens = match_tokens.clone();
            match variant.family {
                Family::V4 => {
                    if !src_v4.is_empty() {
                        tokens.push(format!("ip saddr {}", nft_set(&src_v4)));
                    }
                    if !dst_v4.is_empty() {
                        tokens.push(format!("ip daddr {}", nft_set(&dst_v4)));
                    }
                }
                Family::V6 => {
                    if !src_v6.is_empty() {
                        tokens.push(format!("ip6 saddr {}", nft_set(&src_v6)));
                    }
                    if !dst_v6.is_empty() {
                        tokens.push(format!("ip6 daddr {}", nft_set(&dst_v6)));
                    }
                }
                Family::Any => {
                    if !src_v4.is_empty() {
                        tokens.push(format!("ip saddr {}", nft_set(&src_v4)));
                    }
                    if !src_v6.is_empty() {
                        tokens.push(format!("ip6 saddr {}", nft_set(&src_v6)));
                    }
                    if !dst_v4.is_empty() {
                        tokens.push(format!("ip daddr {}", nft_set(&dst_v4)));
                    }
                    if !dst_v6.is_empty() {
                        tokens.push(format!("ip6 daddr {}", nft_set(&dst_v6)));
                    }
                }
            }
            match variant.protocol.as_deref() {
                Some("tcp") | Some("udp") => {
                    let proto = variant.protocol.as_deref().unwrap_or("tcp");
                    if !src_ports.is_empty() {
                        tokens.push(format!("{proto} sport {}", nft_set(&src_ports)));
                    }
                    if !dst_ports.is_empty() {
                        tokens.push(format!("{proto} dport {}", nft_set(&dst_ports)));
                    } else if src_ports.is_empty() {
                        tokens.push(format!("meta l4proto {proto}"));
                    }
                }
                Some("icmp") => {
                    tokens.push("ip protocol icmp".to_string());
                }
                Some("icmpv6") => {
                    tokens.push("meta nfproto ipv6 meta l4proto ipv6-icmp".to_string());
                }
                _ => {}
            }
            if tokens.is_empty() {
                // No match expressions: matches every packet.
            }
            let (_, lines) = Self::render_cunnt_rule(
                &tokens,
                &rule.action,
                &rule.reject_with,
                variant,
                rule.counter,
                log_chain.as_deref(),
                &comment,
                rule.rate_limit.as_ref(),
            );
            for line in lines {
                self.add_rule(chain, line);
            }
            emitted += 1;
        }
        self.rules.push(RuleMeta {
            id: rule.id.clone(),
            chain: chain.to_string(),
            action: rule.action.to_string(),
            summary: format!(
                "{} {} rule priority {} ({} variant{})",
                rule.direction,
                rule.action,
                rule.priority,
                rule.id,
                if emitted == 1 { "" } else { "s" }
            ),
            variants: emitted,
            source: "firewall".to_string(),
        });
        emitted
    }

    #[allow(clippy::too_many_arguments)]
    fn add_generated_rule(
        &mut self,
        meta_id: &str,
        chain: &str,
        action: &str,
        summary: &str,
        source: &str,
        match_tokens: Vec<String>,
        verdict: &str,
        log: bool,
    ) {
        let log_chain = if log {
            self.ensure_log_chain(meta_id);
            Some(format!(
                "log_{}",
                safe_comment_id(meta_id).replace(':', "_")
            ))
        } else {
            None
        };
        let comment = format!("axion:{}", safe_comment_id(meta_id));
        let match_text = match_tokens.join(" ");
        let prefix = if match_text.is_empty() {
            String::new()
        } else {
            format!("{match_text} ")
        };
        if let Some(log_chain) = log_chain {
            self.add_rule(
                chain,
                format!(
                    "{prefix}jump {log_chain} comment {}",
                    nft_string(&format!("axion-logjump:{comment}"))
                ),
            );
        }
        self.add_rule(
            chain,
            format!("{prefix}counter {verdict} comment {}", nft_string(&comment)),
        );
        self.rules.push(RuleMeta {
            id: meta_id.to_string(),
            chain: chain.to_string(),
            action: action.to_string(),
            summary: summary.to_string(),
            variants: 1,
            source: source.to_string(),
        });
    }
}

fn action_verdict_simple(action: &Action) -> &'static str {
    match action {
        Action::Allow => "accept",
        Action::Drop | Action::Log | Action::Monitor => "drop",
        Action::Reject => "reject with icmpx type admin-prohibited",
    }
}

fn validate_spec_issues(spec: &GatewaySpec) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    spec.gateway
        .validate_into(&spec.firewall.bypass_tcp_ports, &mut issues);
    // Queue range sanity (defense in depth: helper never trusts API).
    if spec.firewall.queue_count == 0 || spec.firewall.queue_count > 64 {
        issues.push(ValidationIssue {
            field: "firewall.queue_count".to_string(),
            message: "must be in [1, 64]".to_string(),
        });
    }
    let end = spec.firewall.queue_num as u32 + spec.firewall.queue_count.max(1) as u32 - 1;
    if end > 65_535 {
        issues.push(ValidationIssue {
            field: "firewall.queue_count".to_string(),
            message: "queue range overflows 65535".to_string(),
        });
    }
    issues
}

fn enabled_port_forwards(gateway: &GatewayConfig) -> Vec<&crate::config::PortForwardConfig> {
    if !gateway.nat.enabled {
        return Vec::new();
    }
    gateway
        .nat
        .port_forwards
        .iter()
        .filter(|pf| pf.enabled)
        .collect()
}

fn resolve_target_zone(
    gateway: &GatewayConfig,
    zone_ifaces: &ZoneIfaces,
    live: &LiveState,
    target: &str,
) -> Option<String> {
    let target_net = match target.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => return None,
    };
    for binding in &gateway.interfaces {
        let Some(names) = zone_ifaces.by_zone.get(&binding.zone) else {
            continue;
        };
        if !names.contains(&binding.name) {
            continue;
        }
        // Declared networks or live address on this interface.
        let mut nets: Vec<String> = binding.addresses.clone();
        if let Some(iface) = live.interfaces.iter().find(|i| i.name == binding.name) {
            nets.extend(iface.addresses.iter().cloned());
        }
        for net in nets {
            if let Ok(ipnet::IpNet::V4(v4)) = net.parse::<ipnet::IpNet>() {
                if v4.contains(&target_net) {
                    return Some(binding.zone.clone());
                }
            }
        }
    }
    None
}

fn resolve_out_ifaces(
    item_out_if: &str,
    item_out_zone: &str,
    zone_ifaces: &ZoneIfaces,
    index: &InterfaceIndex,
) -> Result<Vec<String>, String> {
    if !item_out_if.is_empty() {
        if !index.present(item_out_if) {
            return Err(format!("outbound interface {item_out_if:?} is not present"));
        }
        Ok(vec![item_out_if.to_string()])
    } else if !item_out_zone.is_empty() {
        let names = zone_interfaces(zone_ifaces, item_out_zone);
        if names.is_empty() {
            return Err(format!(
                "outbound zone {item_out_zone:?} has no resolved bound interface"
            ));
        }
        Ok(names)
    } else {
        Err("no outbound interface or zone configured".to_string())
    }
}

fn resolve_ext_ifaces(
    external_interface: &str,
    external_zone: &str,
    zone_ifaces: &ZoneIfaces,
    index: &InterfaceIndex,
) -> Result<Vec<String>, String> {
    if !external_interface.is_empty() {
        if !index.present(external_interface) {
            return Err(format!(
                "external interface {external_interface:?} is not present"
            ));
        }
        Ok(vec![external_interface.to_string()])
    } else if !external_zone.is_empty() {
        let names = zone_interfaces(zone_ifaces, external_zone);
        if names.is_empty() {
            return Err(format!(
                "external zone {external_zone:?} has no resolved bound interface"
            ));
        }
        Ok(names)
    } else {
        Err("no external interface or zone configured".to_string())
    }
}

fn port_range_text(lo: u16, hi: u16) -> String {
    if lo == hi {
        lo.to_string()
    } else {
        format!("{lo}-{hi}")
    }
}

/// Compile a validated gateway spec into an nftables script and preview.
pub fn compile(spec: &GatewaySpec, live: &LiveState) -> CompiledGateway {
    let gateway = &spec.gateway;
    let table = gateway.table.clone();
    let issues = validate_spec_issues(spec);
    let mut blockers: Vec<String> = issues
        .iter()
        .map(|issue| format!("{}: {}", issue.field, issue.message))
        .collect();
    if !gateway.enabled {
        blockers.push("gateway.enabled is false; enable the gateway to apply rules".to_string());
    }
    let snapshot = evaluate_zones(gateway, live);
    if !snapshot.overlapping_networks.is_empty() {
        for item in &snapshot.overlapping_networks {
            blockers.push(item.clone());
        }
    }
    for unresolved in &snapshot.unresolved_bindings {
        blockers.push(format!(
            "interface binding {:?} in zone {:?} is unresolved (interface not present)",
            unresolved.name, unresolved.zone
        ));
    }
    if gateway.dpi.enabled && live.legacy_dpi_table_present {
        blockers.push(
            "legacy inet axion_dpi NFQUEUE table is present; remove it before enabling gateway DPI to prevent duplicate queueing"
                .to_string(),
        );
    }
    if gateway.forward_ipv4 && !live.live_ipv4_forward && !gateway.manage_forwarding {
        blockers.push(
            "IPv4 forwarding is disabled and gateway.manage_forwarding is false; enable net.ipv4.ip_forward or opt in to managed forwarding"
                .to_string(),
        );
    }
    if gateway.forward_ipv6 && !live.live_ipv6_forward && !gateway.manage_forwarding {
        blockers.push(
            "IPv6 forwarding is disabled and gateway.manage_forwarding is false; enable net.ipv6.conf.all.forwarding or opt in to managed forwarding"
                .to_string(),
        );
    }
    let index = InterfaceIndex::new(live);
    let zone_ifaces = resolve_zone_ifaces(gateway, live, &index);
    let mut warnings = snapshot.warnings.clone();

    if gateway.forward_ipv4
        && zone_ifaces
            .unresolved_zones
            .iter()
            .any(|z| z == "lan" || z == "wan")
    {
        warnings.push(
            "forwarding is configured but a WAN/LAN binding is unresolved; traffic on unassigned interfaces is denied".to_string(),
        );
    }
    if !gateway.nat.enabled
        && (!gateway.nat.masquerade.is_empty()
            || !gateway.nat.snat.is_empty()
            || !gateway.nat.port_forwards.is_empty())
    {
        warnings.push(
            "gateway NAT rules are configured but gateway.nat.enabled is false; no NAT rules are compiled"
                .to_string(),
        );
    }
    warnings.push(
        "NAT supports IPv4 only; IPv6 filtering and routing are independent and no IPv6 NAT is generated"
            .to_string(),
    );

    let mut builder = ScriptBuilder::new(&table);
    // Table declaration first; base chains follow.
    let _ = writeln!(builder.script, "add table inet {}", table);

    // Determine NAT needs first so empty chains are not created needlessly.
    let pfs = enabled_port_forwards(gateway);
    let has_dnat = !pfs.is_empty();
    let masq_enabled: Vec<&crate::config::MasqueradeConfig> = if gateway.nat.enabled {
        gateway
            .nat
            .masquerade
            .iter()
            .filter(|m| m.enabled)
            .collect()
    } else {
        Vec::new()
    };
    let snat_enabled: Vec<&crate::config::SnatConfig> = if gateway.nat.enabled {
        gateway.nat.snat.iter().filter(|s| s.enabled).collect()
    } else {
        Vec::new()
    };
    let hairpin_enabled: Vec<&crate::config::PortForwardConfig> =
        pfs.iter().copied().filter(|pf| pf.hairpin).collect();
    let has_snat =
        !masq_enabled.is_empty() || !snat_enabled.is_empty() || !hairpin_enabled.is_empty();

    // Base chains.
    if has_dnat {
        builder.add_base_chain(
            "prerouting",
            "nat",
            "prerouting",
            DNAT_PRIORITY,
            "accept",
            "DNAT / IPv4 port forwarding",
        );
    }
    builder.add_base_chain(
        "input",
        "filter",
        "input",
        FILTER_PRIORITY,
        "drop",
        "host input policy",
    );
    builder.add_base_chain(
        "forward",
        "filter",
        "forward",
        FILTER_PRIORITY,
        "drop",
        "zone policies, ordered rules and port-forward authorization",
    );
    builder.add_base_chain(
        "output",
        "filter",
        "output",
        FILTER_PRIORITY,
        "drop",
        "host output policy",
    );
    let mut dpi_chains = Vec::new();
    if gateway.dpi.enabled {
        if gateway.dpi.queue_forward {
            builder.add_base_chain(
                "dpi_forward",
                "filter",
                "forward",
                DPI_PRIORITY,
                "accept",
                "DPI queue after forward filtering",
            );
            dpi_chains.push("dpi_forward".to_string());
        }
        if gateway.dpi.queue_input {
            builder.add_base_chain(
                "dpi_input",
                "filter",
                "input",
                DPI_PRIORITY,
                "accept",
                "DPI queue after input filtering",
            );
            dpi_chains.push("dpi_input".to_string());
        }
        if gateway.dpi.queue_output {
            builder.add_base_chain(
                "dpi_output",
                "filter",
                "output",
                DPI_PRIORITY,
                "accept",
                "DPI queue after output filtering",
            );
            dpi_chains.push("dpi_output".to_string());
        }
    }
    if has_snat {
        builder.add_base_chain(
            "postrouting",
            "nat",
            "postrouting",
            SNAT_PRIORITY,
            "accept",
            "masquerade, SNAT and hairpin NAT (IPv4)",
        );
    }

    // Pre-register bounded log chains used by generated rules before main
    // chain rules reference them.
    // --- INPUT chain -------------------------------------------------------
    let host: &HostPolicyConfig = &gateway.host;
    if host.allow_loopback {
        builder.add_generated_rule(
            "auto-loopback-input",
            "input",
            "allow",
            "allow loopback input",
            "generated",
            vec!["iifname \"lo\"".to_string()],
            "accept",
            false,
        );
    }
    if host.allow_management && !spec.firewall.bypass_tcp_ports.is_empty() {
        let mut mgmt_ifaces: Vec<String> = Vec::new();
        for zone in &host.management_zones {
            for name in zone_interfaces(&zone_ifaces, zone) {
                if !mgmt_ifaces.contains(&name) {
                    mgmt_ifaces.push(name);
                }
            }
        }
        mgmt_ifaces.sort();
        let ports: Vec<String> = spec
            .firewall
            .bypass_tcp_ports
            .iter()
            .map(|p| p.to_string())
            .collect();
        if !mgmt_ifaces.is_empty() {
            let mut tokens = vec![
                format!("iifname {}", ifname_set(&mgmt_ifaces)),
                "meta l4proto tcp".to_string(),
                format!("tcp dport {}", nft_set(&ports)),
            ];
            tokens.push("ct state { new, established }".to_string());
            builder.add_generated_rule(
                "auto-management-input",
                "input",
                "allow",
                &format!(
                    "preserve management TCP ports {:?} from zones {:?} on interfaces {:?}",
                    spec.firewall.bypass_tcp_ports, host.management_zones, mgmt_ifaces
                ),
                "generated",
                tokens,
                "accept",
                false,
            );
        } else {
            warnings.push(format!(
                "management ports {:?} have no resolved management-zone interfaces; only loopback management access is active",
                spec.firewall.bypass_tcp_ports
            ));
        }
        for cidr in &spec.firewall.bypass_cidrs {
            let normalized = normalize_cidr(cidr);
            let (v4, v6) = split_by_family(&[normalized]);
            if !v4.is_empty() {
                builder.add_generated_rule(
                    &format!("auto-bypass-{}", safe_comment_id(&v4[0])),
                    "input",
                    "allow",
                    &format!("allow configured management bypass source {}", v4[0]),
                    "generated",
                    vec![format!("ip saddr {}", nft_set(&v4))],
                    "accept",
                    false,
                );
            }
            if !v6.is_empty() {
                builder.add_generated_rule(
                    &format!("auto-bypass-{}", safe_comment_id(&v6[0])),
                    "input",
                    "allow",
                    &format!("allow configured management bypass source {}", v6[0]),
                    "generated",
                    vec![format!("ip6 saddr {}", nft_set(&v6))],
                    "accept",
                    false,
                );
            }
        }
    }
    if host.allow_icmpv6_nd {
        builder.add_generated_rule(
            "auto-icmpv6-nd",
            "input",
            "allow",
            "allow IPv6 neighbor discovery and router advertisements (required for on-link IPv6)",
            "mandatory",
            vec![
                "meta nfproto ipv6 meta l4proto ipv6-icmp".to_string(),
                "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }".to_string(),
            ],
            "accept",
            false,
        );
    }
    if host.allow_pmtu {
        builder.add_generated_rule(
            "auto-pmtu-v4-input",
            "input",
            "allow",
            "allow IPv4 ICMP error/PMTU messages on host input",
            "mandatory",
            vec![
                "meta l4proto icmp".to_string(),
                "icmp type { destination-unreachable, time-exceeded }".to_string(),
            ],
            "accept",
            false,
        );
        builder.add_generated_rule(
            "auto-pmtu-v6-input",
            "input",
            "allow",
            "allow IPv6 ICMPv6 Packet Too Big/errors on host input",
            "mandatory",
            vec![
                "meta nfproto ipv6 meta l4proto ipv6-icmp".to_string(),
                "icmpv6 type { packet-too-big, destination-unreachable, time-exceeded }"
                    .to_string(),
            ],
            "accept",
            false,
        );
    }
    builder.add_generated_rule(
        "auto-invalid-input",
        "input",
        "drop",
        "drop invalid conntrack state on host input",
        "mandatory",
        vec!["ct state invalid".to_string()],
        "drop",
        false,
    );

    // --- FORWARD chain mandatory PTU/ND/invalid ---------------------------
    if host.allow_loopback {
        builder.add_generated_rule(
            "auto-loopback-output",
            "output",
            "allow",
            "allow loopback output",
            "generated",
            vec!["oifname \"lo\"".to_string()],
            "accept",
            false,
        );
    }
    if host.allow_pmtu {
        builder.add_generated_rule(
            "auto-pmtu-v4-forward",
            "forward",
            "allow",
            "allow IPv4 fragmentation-needed and ICMP errors for path MTU discovery",
            "mandatory",
            vec![
                "meta l4proto icmp".to_string(),
                "icmp type { destination-unreachable, time-exceeded }".to_string(),
            ],
            "accept",
            false,
        );
        builder.add_generated_rule(
            "auto-pmtu-v6-forward",
            "forward",
            "allow",
            "allow IPv6 Packet Too Big and ICMPv6 errors for path MTU discovery",
            "mandatory",
            vec![
                "meta nfproto ipv6 meta l4proto ipv6-icmp".to_string(),
                "icmpv6 type { packet-too-big, destination-unreachable, time-exceeded }"
                    .to_string(),
            ],
            "accept",
            false,
        );
    }
    builder.add_generated_rule(
        "auto-invalid-forward",
        "forward",
        "drop",
        "drop invalid conntrack state on forward",
        "mandatory",
        vec!["ct state invalid".to_string()],
        "drop",
        false,
    );

    // --- Ordered configured firewall rules --------------------------------
    let mut rules_sorted: Vec<&crate::config::FirewallRuleConfig> =
        gateway.rules.iter().filter(|r| r.enabled).collect();
    rules_sorted.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    for rule in &rules_sorted {
        let chain = match rule.direction {
            RuleDirection::Input => "input",
            RuleDirection::Output => "output",
            RuleDirection::Forward => "forward",
        };
        builder.compile_firewall_rule(rule, &gateway.groups, &zone_ifaces, chain);
    }

    // --- Generated port-forward forward authorization ---------------------
    for pf in &pfs {
        let ext_ifaces = match resolve_ext_ifaces(
            &pf.external_interface,
            &pf.external_zone,
            &zone_ifaces,
            &index,
        ) {
            Ok(names) => names,
            Err(err) => {
                blockers.push(format!(
                    "port forward {:?} external interface/zone unresolved: {err}",
                    pf.id
                ));
                continue;
            }
        };
        let internal_ip = match pf.internal_address.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => ip,
            Err(err) => {
                blockers.push(format!(
                    "port forward {:?} invalid internal target {:?}: {err}",
                    pf.id, pf.internal_address
                ));
                continue;
            }
        };
        let target_zone =
            match resolve_target_zone(gateway, &zone_ifaces, live, &pf.internal_address) {
                Some(zone) => zone,
                None => {
                    blockers.push(format!(
                    "port forward {:?} internal target {} is not inside any resolved zone network",
                    pf.id, pf.internal_address
                ));
                    continue;
                }
            };
        let proto = pf.protocol.trim().to_ascii_lowercase();
        let ext_range = match crate::config::gateway::parse_port_range(&pf.external_port) {
            Ok(range) => range,
            Err(err) => {
                blockers.push(format!("port forward {:?}: {err}", pf.id));
                continue;
            }
        };
        let internal_range = if pf.internal_port.trim().is_empty() {
            ext_range
        } else {
            match crate::config::gateway::parse_port_range(&pf.internal_port) {
                Ok(range) => range,
                Err(err) => {
                    blockers.push(format!("port forward {:?}: {err}", pf.id));
                    continue;
                }
            }
        };
        let internal_ifaces = zone_interfaces(&zone_ifaces, &target_zone);
        if internal_ifaces.is_empty() {
            blockers.push(format!(
                "port forward {:?} target zone {target_zone:?} has no resolved interface",
                pf.id
            ));
            continue;
        }
        // External forward authorization: iifname external, translated
        // endpoint/service, source scope, conntrack DNAT status and original
        // public mapping. Match both external and (for hairpin) internal
        // ingress interface sets.
        let mut ingress_sets: Vec<Vec<String>> = vec![ext_ifaces.clone()];
        if pf.hairpin {
            ingress_sets.push(internal_ifaces.clone());
        }
        let src_all = expand_cidrs(&pf.source_cidrs, &gateway.groups);
        let (src_v4, _) = split_by_family(&src_all);
        for (idx, ifaces) in ingress_sets.iter().enumerate() {
            let mut tokens = vec![
                format!("iifname {}", ifname_set(ifaces)),
                format!("meta nfproto ipv4 meta l4proto {proto}"),
            ];
            if !src_v4.is_empty() {
                tokens.push(format!("ip saddr {}", nft_set(&src_v4)));
            }
            tokens.push(format!("ip daddr {}", internal_ip));
            tokens.push(format!(
                "{proto} dport {}",
                port_range_text(internal_range.0, internal_range.1)
            ));
            tokens.push("ct status dnat".to_string());
            if !pf.external_address.is_empty() {
                tokens.push(format!("ct original ip daddr {}", pf.external_address));
            }
            tokens.push(format!(
                "ct original proto-dst {}",
                port_range_text(ext_range.0, ext_range.1)
            ));
            let label = if idx == 0 { "external" } else { "hairpin" };
            builder.add_generated_rule(
                &format!("auto-pf-{}-{label}", safe_comment_id(&pf.id)),
                "forward",
                "allow",
                &format!(
                    "authorize port forward {:?} {}:{} -> {}:{} ({label}, original dst port {}{})",
                    pf.id,
                    proto,
                    port_range_text(ext_range.0, ext_range.1),
                    internal_ip,
                    port_range_text(internal_range.0, internal_range.1),
                    port_range_text(ext_range.0, ext_range.1),
                    if src_v4.is_empty() {
                        String::new()
                    } else {
                        format!(", source {}", src_v4.join(","))
                    }
                ),
                "generated-port-forward",
                tokens,
                "accept",
                false,
            );
        }
    }

    // Establish/related return traffic shortcut (before default policies).
    if host.allow_established {
        builder.add_generated_rule(
            "auto-established-input",
            "input",
            "allow",
            "allow established/related return traffic on host input",
            "generated",
            vec!["ct state { established, related }".to_string()],
            "accept",
            false,
        );
        builder.add_generated_rule(
            "auto-established-output",
            "output",
            "allow",
            "allow established/related traffic on host output",
            "generated",
            vec!["ct state { established, related }".to_string()],
            "accept",
            false,
        );
        builder.add_generated_rule(
            "auto-established-forward",
            "forward",
            "allow",
            "allow established/related return traffic on forward",
            "generated",
            vec!["ct state { established, related }".to_string()],
            "accept",
            false,
        );
    }

    // Zone policies (forward) in configuration order.
    for policy in gateway.zone_policies.iter() {
        let from_ifaces = zone_interfaces(&zone_ifaces, &policy.from);
        let to_ifaces = zone_interfaces(&zone_ifaces, &policy.to);
        if from_ifaces.is_empty() || to_ifaces.is_empty() {
            warnings.push(format!(
                "zone policy {} -> {} has unresolved interfaces and was not compiled",
                policy.from, policy.to
            ));
            continue;
        }
        let log = policy.log;
        let verdict = action_verdict_simple(&policy.action);
        if log {
            builder.ensure_log_chain(&format!("zone-{}-{}", policy.from, policy.to));
        }
        let comment_id = format!("zone-{}-{}", policy.from, policy.to);
        let log_chain = if log {
            Some(format!(
                "log_{}",
                safe_comment_id(&comment_id).replace(':', "_")
            ))
        } else {
            None
        };
        let tokens = [
            format!("iifname {}", ifname_set(&from_ifaces)),
            format!("oifname {}", ifname_set(&to_ifaces)),
        ];
        let match_text = tokens.join(" ");
        if let Some(chain) = &log_chain {
            builder.add_rule(
                "forward",
                format!(
                    "{match_text} jump {chain} comment {}",
                    nft_string(&format!("axion-logjump:axion:{comment_id}"))
                ),
            );
        }
        builder.add_rule(
            "forward",
            format!(
                "{match_text} counter {verdict} comment {}",
                nft_string(&format!("axion:{comment_id}"))
            ),
        );
        builder.rules.push(RuleMeta {
            id: comment_id.clone(),
            chain: "forward".to_string(),
            action: policy.action.to_string(),
            summary: format!(
                "zone policy {} -> {} {}",
                policy.from, policy.to, policy.action
            ),
            variants: 1,
            source: "zone-policy".to_string(),
        });
    }

    // Default policies as explicit counter-bearing rules.
    let input_verdict = action_verdict_simple(&host.default_input);
    builder.add_generated_rule(
        "auto-default-input",
        "input",
        &host.default_input.to_string(),
        &format!("default host input policy {}", host.default_input),
        "generated",
        Vec::new(),
        input_verdict,
        false,
    );
    let output_verdict = action_verdict_simple(&host.default_output);
    builder.add_generated_rule(
        "auto-default-output",
        "output",
        &host.default_output.to_string(),
        &format!("default host output policy {}", host.default_output),
        "generated",
        Vec::new(),
        output_verdict,
        false,
    );
    builder.add_generated_rule(
        "auto-default-forward",
        "forward",
        "drop",
        "default forward policy drop (unassigned interfaces and unpermitted zones never inherit LAN trust)",
        "generated",
        Vec::new(),
        "drop",
        false,
    );

    // --- DPI queue chains ---------------------------------------------------
    let mut queue_plan = None;
    if gateway.dpi.enabled {
        let protocols: Vec<&str> = [
            gateway.dpi.queue_tcp.then_some("tcp"),
            gateway.dpi.queue_udp.then_some("udp"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let queue_range = if spec.firewall.queue_count <= 1 {
            format!("{}", spec.firewall.queue_num)
        } else {
            format!(
                "{}-{}",
                spec.firewall.queue_num,
                spec.firewall.queue_num + spec.firewall.queue_count - 1
            )
        };
        let bypass = if gateway.dpi.nft_bypass {
            " bypass"
        } else {
            ""
        };
        for chain in &dpi_chains {
            for proto in &protocols {
                let mut tokens = vec![format!("meta l4proto {proto}")];
                if chain != "dpi_forward" {
                    // Exclude loopback and management ports from host DPI
                    // queueing to preserve management reachability.
                    tokens.push("iifname != \"lo\"".to_string());
                    tokens.push("oifname != \"lo\"".to_string());
                    if !spec.firewall.bypass_tcp_ports.is_empty() && *proto == "tcp" {
                        let ports: Vec<String> = spec
                            .firewall
                            .bypass_tcp_ports
                            .iter()
                            .map(|p| p.to_string())
                            .collect();
                        tokens.push(format!("tcp dport != {}", nft_set(&ports)));
                    }
                }
                let comment = format!("axion:auto-dpi-{chain}-{proto}");
                builder.add_rule(
                    chain,
                    format!(
                        "{} counter queue num {}{} comment {}",
                        tokens.join(" "),
                        queue_range,
                        bypass,
                        nft_string(&comment)
                    ),
                );
                builder.rules.push(RuleMeta {
                    id: format!("auto-dpi-{chain}-{proto}"),
                    chain: chain.clone(),
                    action: "queue".to_string(),
                    summary: format!("DPI queue {} to queues {queue_range} ({proto})", chain),
                    variants: 1,
                    source: "dpi-queue".to_string(),
                });
            }
        }
        queue_plan = Some(QueuePlan {
            enabled: true,
            queue_num: spec.firewall.queue_num,
            queue_count: spec.firewall.queue_count,
            queue_end: spec.firewall.queue_num + spec.firewall.queue_count.saturating_sub(1),
            nft_bypass: gateway.dpi.nft_bypass,
            kernel_fail_open: spec.firewall.fail_open,
            parser_fail_open: spec.firewall.effective_parser_fail_open(),
            chains: dpi_chains.clone(),
            note: format!(
                "nftables queue range {queue_range}{} (no-listener bypass={}); kernel queue fail-open={}; Axion parser policy={}",
                if gateway.dpi.nft_bypass { " with bypass flag" } else { "" },
                gateway.dpi.nft_bypass,
                spec.firewall.fail_open,
                if spec.firewall.effective_parser_fail_open() { "fail-open" } else { "fail-closed" }
            ),
        });
    }

    // --- NAT chains ---------------------------------------------------------
    if has_dnat {
        for pf in &pfs {
            let ext_ifaces = match resolve_ext_ifaces(
                &pf.external_interface,
                &pf.external_zone,
                &zone_ifaces,
                &index,
            ) {
                Ok(names) => names,
                Err(_) => continue,
            };
            let ext_range = match crate::config::gateway::parse_port_range(&pf.external_port) {
                Ok(range) => range,
                Err(_) => continue,
            };
            let internal_range = if pf.internal_port.trim().is_empty() {
                ext_range
            } else {
                match crate::config::gateway::parse_port_range(&pf.internal_port) {
                    Ok(range) => range,
                    Err(_) => continue,
                }
            };
            let internal_ip = match pf.internal_address.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => continue,
            };
            let proto = pf.protocol.trim().to_ascii_lowercase();
            let src_all = expand_cidrs(&pf.source_cidrs, &gateway.groups);
            let (src_v4, _) = split_by_family(&src_all);
            let target = format!(
                "{internal_ip}:{}",
                port_range_text(internal_range.0, internal_range.1)
            );
            let mut ingress_sets: Vec<(Vec<String>, String)> =
                vec![(ext_ifaces.clone(), "external".to_string())];
            if pf.hairpin {
                if let Some(target_zone) =
                    resolve_target_zone(gateway, &zone_ifaces, live, &pf.internal_address)
                {
                    let internal_ifaces = zone_interfaces(&zone_ifaces, &target_zone);
                    if !internal_ifaces.is_empty() {
                        ingress_sets.push((internal_ifaces, "hairpin".to_string()));
                    }
                }
            }
            for (ifaces, label) in ingress_sets {
                let mut tokens = vec![
                    format!("iifname {}", ifname_set(&ifaces)),
                    format!("meta nfproto ipv4 meta l4proto {proto}"),
                ];
                if !pf.external_address.is_empty() {
                    tokens.push(format!("ip daddr {}", pf.external_address));
                }
                tokens.push(format!(
                    "{proto} dport {}",
                    port_range_text(ext_range.0, ext_range.1)
                ));
                if !src_v4.is_empty() {
                    tokens.push(format!("ip saddr {}", nft_set(&src_v4)));
                }
                let meta_id = if label == "external" {
                    format!("auto-nat-pf-{}", safe_comment_id(&pf.id))
                } else {
                    format!("auto-nat-pf-{}-hairpin", safe_comment_id(&pf.id))
                };
                builder.add_rule(
                    "prerouting",
                    format!(
                        "{} counter dnat to {} comment {}",
                        tokens.join(" "),
                        target,
                        nft_string(&format!("axion:{meta_id}"))
                    ),
                );
                builder.rules.push(RuleMeta {
                    id: meta_id,
                    chain: "prerouting".to_string(),
                    action: format!("dnat to {target}"),
                    summary: format!(
                        "DNAT {} public {} -> {} ({label} ingress {ifaces:?}, source scope {})",
                        proto,
                        port_range_text(ext_range.0, ext_range.1),
                        target,
                        if src_v4.is_empty() {
                            "any".to_string()
                        } else {
                            src_v4.join(",")
                        }
                    ),
                    variants: 1,
                    source: "nat-port-forward".to_string(),
                });
            }
        }
    }
    if has_snat {
        for pf in &hairpin_enabled {
            let internal_ip = match pf.internal_address.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => ip,
                Err(_) => continue,
            };
            let target_zone =
                match resolve_target_zone(gateway, &zone_ifaces, live, &pf.internal_address) {
                    Some(zone) => zone,
                    None => continue,
                };
            let internal_ifaces = zone_interfaces(&zone_ifaces, &target_zone);
            if internal_ifaces.is_empty() {
                continue;
            }
            let internal_range = if pf.internal_port.trim().is_empty() {
                match crate::config::gateway::parse_port_range(&pf.external_port) {
                    Ok(r) => r,
                    Err(_) => continue,
                }
            } else {
                match crate::config::gateway::parse_port_range(&pf.internal_port) {
                    Ok(r) => r,
                    Err(_) => continue,
                }
            };
            let proto = pf.protocol.trim().to_ascii_lowercase();
            // Hairpin clients originate inside the internal target zone's
            // networks. iifname is not reliable in the postrouting hook, so
            // match the outgoing internal interface(s), DNAT status, target
            // endpoint/service and the target zone's observed/declared IPv4
            // networks instead. This masquerades hairpin flows while leaving
            // external DNAT clients' source addresses intact.
            let mut hairpin_sources: BTreeSet<String> = BTreeSet::new();
            for binding in &gateway.interfaces {
                if binding.zone != target_zone {
                    continue;
                }
                let mut addrs = binding.addresses.clone();
                if let Some(iface) = live.interfaces.iter().find(|i| i.name == binding.name) {
                    addrs.extend(iface.addresses.iter().cloned());
                }
                for addr in addrs {
                    if let Ok(ipnet::IpNet::V4(net)) = addr.parse::<ipnet::IpNet>() {
                        if !net.addr().is_link_local() && !net.addr().is_loopback() {
                            hairpin_sources.insert(net.trunc().to_string());
                        }
                    }
                }
            }
            let mut tokens = vec![
                format!("oifname {}", ifname_set(&internal_ifaces)),
                "meta nfproto ipv4 ct status dnat".to_string(),
                format!("ip daddr {internal_ip}"),
                format!(
                    "{proto} dport {}",
                    port_range_text(internal_range.0, internal_range.1)
                ),
            ];
            if !hairpin_sources.is_empty() {
                tokens.push(format!(
                    "ip saddr {}",
                    nft_set(&hairpin_sources.iter().cloned().collect::<Vec<_>>())
                ));
            }
            builder.add_rule(
                "postrouting",
                format!(
                    "{} counter masquerade comment {}",
                    tokens.join(" "),
                    nft_string(&format!(
                        "axion:auto-nat-hairpin-{}",
                        safe_comment_id(&pf.id)
                    ))
                ),
            );
            builder.rules.push(RuleMeta {
                id: format!("auto-nat-hairpin-{}", safe_comment_id(&pf.id)),
                chain: "postrouting".to_string(),
                action: "masquerade (hairpin)".to_string(),
                summary: format!(
                    "hairpin masquerade for port forward {:?} on internal interfaces {}",
                    pf.id,
                    internal_ifaces.join(",")
                ),
                variants: 1,
                source: "nat-hairpin".to_string(),
            });
        }
        for item in &masq_enabled {
            let ifaces =
                match resolve_out_ifaces(&item.out_interface, &item.out_zone, &zone_ifaces, &index)
                {
                    Ok(names) => names,
                    Err(err) => {
                        blockers.push(format!(
                            "masquerade {:?} outbound interface/zone unresolved: {err}",
                            item.id
                        ));
                        continue;
                    }
                };
            let src_all = expand_cidrs(&item.source_cidrs, &gateway.groups);
            let (src_v4, _) = split_by_family(&src_all);
            let mut tokens = vec![
                "meta nfproto ipv4".to_string(),
                format!("oifname {}", ifname_set(&ifaces)),
            ];
            if !src_v4.is_empty() {
                tokens.push(format!("ip saddr {}", nft_set(&src_v4)));
            }
            builder.add_rule(
                "postrouting",
                format!(
                    "{} counter masquerade comment {}",
                    tokens.join(" "),
                    nft_string(&format!(
                        "axion:auto-nat-masq-{}",
                        safe_comment_id(&item.id)
                    ))
                ),
            );
            builder.rules.push(RuleMeta {
                id: format!("auto-nat-masq-{}", safe_comment_id(&item.id)),
                chain: "postrouting".to_string(),
                action: "masquerade".to_string(),
                summary: format!(
                    "IPv4 masquerade from {} out {}",
                    if src_v4.is_empty() {
                        "any".to_string()
                    } else {
                        src_v4.join(",")
                    },
                    ifaces.join(",")
                ),
                variants: 1,
                source: "nat-masquerade".to_string(),
            });
        }
        for item in &snat_enabled {
            let ifaces =
                match resolve_out_ifaces(&item.out_interface, &item.out_zone, &zone_ifaces, &index)
                {
                    Ok(names) => names,
                    Err(err) => {
                        blockers.push(format!(
                            "snat {:?} outbound interface/zone unresolved: {err}",
                            item.id
                        ));
                        continue;
                    }
                };
            let src_all = expand_cidrs(&item.source_cidrs, &gateway.groups);
            let (src_v4, _) = split_by_family(&src_all);
            builder.add_rule(
                "postrouting",
                format!(
                    "meta nfproto ipv4 ip saddr {} oifname {} counter snat to {} comment {}",
                    nft_set(&src_v4),
                    ifname_set(&ifaces),
                    item.to_address,
                    nft_string(&format!(
                        "axion:auto-nat-snat-{}",
                        safe_comment_id(&item.id)
                    ))
                ),
            );
            builder.rules.push(RuleMeta {
                id: format!("auto-nat-snat-{}", safe_comment_id(&item.id)),
                chain: "postrouting".to_string(),
                action: format!("snat to {}", item.to_address),
                summary: format!(
                    "IPv4 SNAT {} -> {} out {}",
                    src_v4.join(","),
                    item.to_address,
                    ifaces.join(",")
                ),
                variants: 1,
                source: "nat-snat".to_string(),
            });
        }
    }

    // Management access preview.
    let mgmt_ifaces: Vec<String> = host
        .management_zones
        .iter()
        .flat_map(|zone| zone_interfaces(&zone_ifaces, zone))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let management = ManagementAccessPreview {
        preserved: host.allow_loopback || (host.allow_management && !mgmt_ifaces.is_empty()),
        management_ports: spec.firewall.bypass_tcp_ports.clone(),
        management_zones: host.management_zones.clone(),
        loopback_allowed: host.allow_loopback,
        rules: vec![
            if host.allow_loopback {
                "iifname \"lo\" accept (input/output loopback)".to_string()
            } else {
                "loopback host input/output is not exempted".to_string()
            },
            if host.allow_management {
                format!(
                    "tcp dport {:?} accept from zones {:?} on interfaces {:?}",
                    spec.firewall.bypass_tcp_ports, host.management_zones, mgmt_ifaces
                )
            } else {
                "management-port exemption disabled in gateway.host.allow_management".to_string()
            },
            format!(
                "output default policy {} (host-originated management/API traffic)",
                host.default_output
            ),
        ],
        effect: if host.allow_loopback && host.allow_management {
            format!(
                "management preserved: loopback always allowed; ports {:?} allowed from zones {:?}; all other host input defaults to {}",
                spec.firewall.bypass_tcp_ports, host.management_zones, host.default_input
            )
        } else {
            "management exemptions are partially or fully disabled in configuration; verify an out-of-band rescue path before applying".to_string()
        },
    };

    // Warnings from builder and duplicate zone names.
    warnings.extend(builder.warnings.clone());
    // Ensure deterministic dedup of warnings/blockers.
    let mut seen = BTreeSet::new();
    warnings.retain(|w| seen.insert(w.clone()));
    let mut seen_b = BTreeSet::new();
    blockers.retain(|b| seen_b.insert(b.clone()));
    // Stop warning about IPv6 NAT when NAT disabled? Keep explicit docs.
    let table_name = table.clone();
    let script = builder.script;
    let replacement_script = format!("delete table inet {table_name}\n{script}");
    let preview = GatewayPreview {
        table: table_name.clone(),
        configured_enabled: gateway.enabled,
        chains: builder.chains,
        rules: builder.rules,
        zones: snapshot,
        management: Some(management),
        queue: queue_plan,
        nft_script: script.clone(),
        blockers,
        warnings,
        conntrack_impact: None,
    };
    CompiledGateway {
        table: table_name,
        script,
        replacement_script,
        preview,
    }
}

/// Parse `nft -j list table inet <table>` output and aggregate per-rule hit
/// counts by `axion:<id>` comment. Returns map id -> (packets, bytes).
pub fn parse_nft_counters(json_text: &str) -> BTreeMap<String, (u64, u64)> {
    let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return out;
    };
    let Some(items) = value.get("nftables").and_then(|v| v.as_array()) else {
        return out;
    };
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let Some(comment) = rule.get("comment").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(id) = comment.strip_prefix("axion:") else {
            continue;
        };
        let mut packets = 0u64;
        let mut bytes = 0u64;
        if let Some(exprs) = rule.get("expr").and_then(|v| v.as_array()) {
            for expr in exprs {
                if let Some(counter) = expr.get("counter") {
                    packets += counter.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
                    bytes += counter.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                }
            }
        }
        let base_id = id.split_once(".over").map(|(base, _)| base).unwrap_or(id);
        let entry = out.entry(base_id.to_string()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(packets);
        entry.1 = entry.1.saturating_add(bytes);
    }
    out
}

/// Structural hash of an nftables table listing, normalizing volatile counter
/// values while preserving chain/rule/comment structure.
pub fn normalized_table_hash(listing: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut normalized = String::new();
    for line in listing.lines() {
        let line = line.trim();
        if line == "} " || line == "}" || line.ends_with('{') || line.ends_with('}') {
            normalized.push_str(line);
            normalized.push('\n');
            continue;
        }
        let mut out = String::new();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut i = 0;
        while i < tokens.len() {
            if tokens[i] == "counter"
                && i + 3 < tokens.len()
                && tokens[i + 1] == "packets"
                && tokens[i + 3] == "bytes"
            {
                out.push_str("counter packets N bytes N");
                i += 5;
            } else {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(tokens[i]);
                i += 1;
            }
        }
        normalized.push_str(&out);
        normalized.push('\n');
    }
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Summarize what changes between two specs for preview/diff/audit.
pub fn diff_specs(old: &GatewaySpec, new: &GatewaySpec) -> Vec<String> {
    let mut diff = Vec::new();
    if old.gateway.enabled != new.gateway.enabled {
        diff.push(format!(
            "gateway.enabled: {} -> {}",
            old.gateway.enabled, new.gateway.enabled
        ));
    }
    if old.gateway.table != new.gateway.table {
        diff.push(format!(
            "gateway.table: {} -> {}",
            old.gateway.table, new.gateway.table
        ));
    }
    let zone_names =
        |g: &GatewayConfig| -> Vec<String> { g.zones.iter().map(|z| z.name.clone()).collect() };
    if zone_names(&old.gateway) != zone_names(&new.gateway) {
        diff.push(format!(
            "zones: {:?} -> {:?}",
            zone_names(&old.gateway),
            zone_names(&new.gateway)
        ));
    }
    let bindings = |g: &GatewayConfig| -> Vec<String> {
        g.interfaces
            .iter()
            .map(|i| format!("{}:{}", i.name, i.zone))
            .collect()
    };
    if bindings(&old.gateway) != bindings(&new.gateway) {
        diff.push(format!(
            "interface zones: {:?} -> {:?}",
            bindings(&old.gateway),
            bindings(&new.gateway)
        ));
    }
    if old.gateway.zone_policies != new.gateway.zone_policies {
        diff.push(format!(
            "zone policies: {} -> {} entries",
            old.gateway.zone_policies.len(),
            new.gateway.zone_policies.len()
        ));
    }
    let rule_map = |g: &GatewayConfig| -> BTreeMap<String, crate::config::FirewallRuleConfig> {
        g.rules.iter().map(|r| (r.id.clone(), r.clone())).collect()
    };
    let old_rules = rule_map(&old.gateway);
    let new_rules = rule_map(&new.gateway);
    for (id, rule) in &new_rules {
        match old_rules.get(id) {
            None => diff.push(format!("rule added: {id}")),
            Some(old_rule) if old_rule != rule => diff.push(format!("rule changed: {id}")),
            _ => {}
        }
    }
    for id in old_rules.keys() {
        if !new_rules.contains_key(id) {
            diff.push(format!("rule removed: {id}"));
        }
    }
    if old.gateway.nat != new.gateway.nat {
        diff.push(format!(
            "nat: enabled {} -> {}; masquerade {} -> {}, snat {} -> {}, port_forwards {} -> {}",
            old.gateway.nat.enabled,
            new.gateway.nat.enabled,
            old.gateway.nat.masquerade.len(),
            new.gateway.nat.masquerade.len(),
            old.gateway.nat.snat.len(),
            new.gateway.nat.snat.len(),
            old.gateway.nat.port_forwards.len(),
            new.gateway.nat.port_forwards.len(),
        ));
    }
    if old.gateway.dpi != new.gateway.dpi {
        diff.push(format!(
            "dpi queue: enabled {} -> {}, nft_bypass {} -> {}",
            old.gateway.dpi.enabled,
            new.gateway.dpi.enabled,
            old.gateway.dpi.nft_bypass,
            new.gateway.dpi.nft_bypass
        ));
    }
    if old.firewall.queue_num != new.firewall.queue_num
        || old.firewall.queue_count != new.firewall.queue_count
        || old.firewall.queue_max_len != new.firewall.queue_max_len
        || old.firewall.batch_size != new.firewall.batch_size
        || old.firewall.fail_open != new.firewall.fail_open
        || old.firewall.effective_parser_fail_open() != new.firewall.effective_parser_fail_open()
    {
        diff.push(format!(
            "queue settings: num {} count {} max_len {} batch {} kernel_fail_open {} parser_fail_open {} -> num {} count {} max_len {} batch {} kernel_fail_open {} parser_fail_open {}",
            old.firewall.queue_num,
            old.firewall.queue_count,
            old.firewall.queue_max_len,
            old.firewall.batch_size,
            old.firewall.fail_open,
            old.firewall.effective_parser_fail_open(),
            new.firewall.queue_num,
            new.firewall.queue_count,
            new.firewall.queue_max_len,
            new.firewall.batch_size,
            new.firewall.fail_open,
            new.firewall.effective_parser_fail_open(),
        ));
    }
    if old.gateway.forward_ipv4 != new.gateway.forward_ipv4
        || old.gateway.forward_ipv6 != new.gateway.forward_ipv6
        || old.gateway.manage_forwarding != new.gateway.manage_forwarding
    {
        diff.push(format!(
            "forwarding: ipv4 {} -> {}, ipv6 {} -> {}, managed {} -> {}",
            old.gateway.forward_ipv4,
            new.gateway.forward_ipv4,
            old.gateway.forward_ipv6,
            new.gateway.forward_ipv6,
            old.gateway.manage_forwarding,
            new.gateway.manage_forwarding
        ));
    }
    if old.gateway.host != new.gateway.host {
        diff.push("host input/output policy changed".to_string());
    }
    if old.gateway.groups != new.gateway.groups {
        diff.push("address/port groups changed".to_string());
    }
    if diff.is_empty() {
        diff.push("no effective gateway policy changes".to_string());
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::gateway::*;
    use crate::config::{Action, FirewallConfig, GatewayConfig};

    fn live() -> LiveState {
        LiveState {
            interfaces: vec![
                crate::gateway::interfaces::LinkInterface {
                    name: "wan0".into(),
                    index: 2,
                    mac: "02:00:00:00:00:01".into(),
                    mtu: 1500,
                    operstate: "up".into(),
                    up: true,
                    carrier: Some(true),
                    addresses: vec!["198.51.100.2/24".into()],
                    wireguard: false,
                },
                crate::gateway::interfaces::LinkInterface {
                    name: "lan0".into(),
                    index: 3,
                    mac: "02:00:00:00:00:02".into(),
                    mtu: 1500,
                    operstate: "up".into(),
                    up: true,
                    carrier: Some(true),
                    addresses: vec!["192.168.10.1/24".into()],
                    wireguard: false,
                },
                crate::gateway::interfaces::LinkInterface {
                    name: "guest0".into(),
                    index: 4,
                    mac: "02:00:00:00:00:03".into(),
                    mtu: 1500,
                    operstate: "up".into(),
                    up: true,
                    carrier: Some(true),
                    addresses: vec!["192.168.20.1/24".into()],
                    wireguard: false,
                },
                crate::gateway::interfaces::LinkInterface {
                    name: "iot0".into(),
                    index: 5,
                    mac: "02:00:00:00:00:04".into(),
                    mtu: 1500,
                    operstate: "up".into(),
                    up: true,
                    carrier: Some(true),
                    addresses: vec!["192.168.30.1/24".into()],
                    wireguard: false,
                },
            ],
            live_ipv4_forward: true,
            live_ipv6_forward: false,
            legacy_dpi_table_present: false,
        }
    }

    #[allow(clippy::field_reassign_with_default)]
    fn sample_spec() -> GatewaySpec {
        let mut gateway = GatewayConfig::default();
        gateway.enabled = true;
        gateway.interfaces = vec![
            InterfaceBindingConfig {
                name: "wan0".into(),
                zone: "wan".into(),
                ..Default::default()
            },
            InterfaceBindingConfig {
                name: "lan0".into(),
                zone: "lan".into(),
                ..Default::default()
            },
            InterfaceBindingConfig {
                name: "guest0".into(),
                zone: "guest".into(),
                ..Default::default()
            },
            InterfaceBindingConfig {
                name: "iot0".into(),
                zone: "iot".into(),
                ..Default::default()
            },
        ];
        gateway.zone_policies = vec![ZonePolicyConfig {
            from: "lan".into(),
            to: "wan".into(),
            action: Action::Allow,
            ..Default::default()
        }];
        gateway.rules = vec![FirewallRuleConfig {
            id: "allow-web".into(),
            description: "allow LAN web".into(),
            priority: 100,
            action: Action::Allow,
            direction: RuleDirection::Forward,
            src_zones: vec!["lan".into()],
            dst_zones: vec!["wan".into()],
            protocols: vec!["tcp".into()],
            dst_ports: vec!["80".into(), "443".into()],
            counter: true,
            ..Default::default()
        }];
        GatewaySpec::new(gateway, FirewallConfig::default(), None)
    }

    #[test]
    fn compile_is_deterministic_and_orders_chains() {
        let spec = sample_spec();
        let live = live();
        let a = compile(&spec, &live);
        let b = compile(&spec, &live);
        assert_eq!(a.script, b.script);
        assert!(a.preview.blockers.is_empty(), "{:?}", a.preview.blockers);
        let text = a.script;
        assert!(text.contains("add table inet axion_gateway"));
        assert!(text.find("add chain inet axion_gateway forward").is_some());
        assert!(text.contains("policy drop;"));
        assert!(text.contains(
            "iifname \"lan0\" oifname \"wan0\" counter accept comment \"axion:zone-lan-wan\""
        ));
        assert!(text.contains("tcp dport { 80, 443 }"));
        // Default forward drop and management preservation present.
        assert!(text.contains("comment \"axion:auto-default-forward\""));
        assert!(text.contains("tcp dport { 22, 8787 }"));
        // WAN->LAN isolation: no generated accept for wan->lan.
        assert!(!text.contains("iifname \"wan0\" oifname \"lan0\""));
    }

    #[test]
    fn unassigned_interface_has_no_zone_accept() {
        let spec = sample_spec();
        let mut live = live();
        live.interfaces
            .push(crate::gateway::interfaces::LinkInterface {
                name: "eth9".into(),
                index: 9,
                mac: "02:00:00:00:00:09".into(),
                mtu: 1500,
                operstate: "up".into(),
                up: true,
                carrier: Some(true),
                addresses: vec!["192.168.99.1/24".into()],
                wireguard: false,
            });
        let compiled = compile(&spec, &live);
        assert!(!compiled.script.contains("eth9"));
        assert_eq!(compiled.preview.zones.unassigned_interfaces.len(), 1);
    }

    #[test]
    fn guest_iot_vpn_isolated_by_default() {
        let spec = sample_spec();
        let compiled = compile(&spec, &live());
        let script = compiled.script;
        // Only lan->wan zone policy accepted; no guest/iot->lan/wan accepts.
        assert!(script.contains("zone-lan-wan"));
        assert!(!script.contains("iifname \"guest0\" oifname \"lan0\" counter accept"));
        assert!(!script.contains("iifname \"iot0\" oifname \"lan0\" counter accept"));
        assert!(script.contains("auto-default-forward"));
    }

    #[test]
    fn management_preview_reports_preserved_access() {
        let spec = sample_spec();
        let compiled = compile(&spec, &live());
        let mgmt = compiled.preview.management.unwrap();
        assert!(mgmt.preserved);
        assert!(mgmt.rules.iter().any(|r| r.contains("8787")));
        assert!(mgmt.effect.contains("management preserved"));
        assert!(compiled
            .script
            .contains("iifname \"lan0\" meta l4proto tcp tcp dport { 22, 8787 }"));
    }

    #[test]
    fn icmpv6_neighbor_discovery_and_pmtu_are_allowed() {
        let spec = sample_spec();
        let compiled = compile(&spec, &live());
        assert!(compiled.script.contains("nd-neighbor-solicit"));
        assert!(compiled.script.contains("packet-too-big"));
        assert!(compiled.script.contains("auto-pmtu-v4-forward"));
        assert!(!compiled.script.contains("ip saddr 192.168.20.1/24"));
    }

    #[test]
    fn dpi_queue_chain_uses_priority_after_filter_and_range() {
        let mut spec = sample_spec();
        spec.gateway.dpi.enabled = true;
        spec.firewall.queue_count = 4;
        spec.firewall.queue_num = 10;
        let compiled = compile(&spec, &live());
        assert!(
            compiled.preview.blockers.is_empty(),
            "{:?}",
            compiled.preview.blockers
        );
        let script = compiled.script;
        assert!(script.contains("add chain inet axion_gateway dpi_forward { type filter hook forward priority 10; policy accept; }"));
        assert!(
            script
                .find("forward { type filter hook forward priority 0")
                .unwrap()
                < script
                    .find("dpi_forward { type filter hook forward priority 10")
                    .unwrap()
        );
        assert!(script.contains("queue num 10-13 bypass"));
        let queue = compiled.preview.queue.unwrap();
        assert_eq!(queue.queue_end, 13);
        assert!(queue.nft_bypass);
        assert!(queue.kernel_fail_open);
        assert!(queue.parser_fail_open);
    }

    #[test]
    fn legacy_axion_dpi_table_blocks_duplicate_queueing() {
        let mut spec = sample_spec();
        spec.gateway.dpi.enabled = true;
        let mut live = live();
        live.legacy_dpi_table_present = true;
        let compiled = compile(&spec, &live);
        assert!(compiled
            .preview
            .blockers
            .iter()
            .any(|b| b.contains("duplicate queueing")));
    }

    #[test]
    fn nat_port_forward_compiles_dnat_authorized_forward_and_hairpin() {
        let mut spec = sample_spec();
        spec.gateway.nat.enabled = true;
        spec.gateway.nat.port_forwards = vec![PortForwardConfig {
            id: "web".into(),
            protocol: "tcp".into(),
            external_interface: "wan0".into(),
            external_address: "198.51.100.2".into(),
            external_port: "8080-8081".into(),
            internal_address: "192.168.10.10".into(),
            internal_port: "8080-8081".into(),
            source_cidrs: vec!["0.0.0.0/0".into()],
            hairpin: true,
            ..Default::default()
        }];
        spec.gateway.nat.masquerade.push(MasqueradeConfig {
            id: "lan-wan".into(),
            out_zone: "wan".into(),
            source_cidrs: vec!["192.168.10.0/24".into()],
            ..Default::default()
        });
        let compiled = compile(&spec, &live());
        assert!(
            compiled.preview.blockers.is_empty(),
            "{:?}",
            compiled.preview.blockers
        );
        let script = compiled.script;
        assert!(script.contains("add chain inet axion_gateway prerouting { type nat hook prerouting priority -100; policy accept; }"));
        assert!(script.contains("add chain inet axion_gateway postrouting { type nat hook postrouting priority 100; policy accept; }"));
        assert!(!script.contains("total dnat to 192.168.10.10:8080-8081"));
        assert!(script.contains("dnat to 192.168.10.10:8080-8081"));
        assert!(script.contains("ct status dnat"));
        assert!(script.contains("ct original ip daddr 198.51.100.2"));
        assert!(script.contains("ct original proto-dst 8080-8081"));
        assert!(script.contains("auto-pf-web-external"));
        assert!(script.contains("auto-pf-web-hairpin"));
        assert!(script.contains("auto-nat-hairpin-web"));
        assert!(!script.contains("snat to"));
        assert!(script.contains("oifname \"wan0\"") && script.contains("masquerade"));
    }

    #[test]
    fn nat_rejects_management_port_and_v6_and_conflicts() {
        let mut spec = sample_spec();
        spec.gateway.nat.enabled = true;
        spec.gateway.nat.port_forwards = vec![
            PortForwardConfig {
                id: "ssh".into(),
                protocol: "tcp".into(),
                external_interface: "wan0".into(),
                external_port: "22".into(),
                internal_address: "192.168.10.10".into(),
                ..Default::default()
            },
            PortForwardConfig {
                id: "v6".into(),
                protocol: "tcp".into(),
                external_interface: "wan0".into(),
                external_port: "8080".into(),
                internal_address: "2001:db8::10".into(),
                ..Default::default()
            },
            PortForwardConfig {
                id: "a".into(),
                protocol: "tcp".into(),
                external_interface: "wan0".into(),
                external_port: "8000-8010".into(),
                internal_address: "192.168.10.10".into(),
                ..Default::default()
            },
            PortForwardConfig {
                id: "b".into(),
                protocol: "tcp".into(),
                external_interface: "wan0".into(),
                external_port: "8005".into(),
                internal_address: "192.168.10.11".into(),
                ..Default::default()
            },
        ];
        let compiled = compile(&spec, &live());
        let blockers = compiled.preview.blockers.join("\n");
        assert!(blockers.contains("management port 22"), "{blockers}");
        assert!(blockers.contains("IPv4 only"), "{blockers}");
        assert!(
            blockers.contains("overlapping external listener"),
            "{blockers}"
        );
    }

    #[test]
    fn conntrack_counter_parser_aggregates_rate_limit_variants() {
        let json = r#"{"nftables":[
          {"metainfo":{"version":"1.0.9"}},
          {"rule":{"family":"inet","table":"axion_gateway","chain":"forward","handle":4,"comment":"axion:allow-web",
            "expr":[{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}},
                    {"counter":{"packets":7,"bytes":900}},{"accept":null}]}},
          {"rule":{"family":"inet","table":"axion_gateway","chain":"forward","handle":5,"comment":"axion:allow-web.over",
            "expr":[{"counter":{"packets":3,"bytes":400}},{"drop":null}]}}
        ]}"#;
        let counters = parse_nft_counters(json);
        assert_eq!(counters.get("allow-web"), Some(&(10, 1300)));
    }

    #[test]
    fn normalized_hash_ignores_counter_values() {
        let a = "table inet axion_gateway {\n chain forward {\n  ip saddr 10.0.0.0/24 counter packets 1 bytes 60 accept comment \"axion:r\"\n }\n}\n";
        let b = "table inet axion_gateway {\n chain forward {\n  ip saddr 10.0.0.0/24 counter packets 999 bytes 8888 accept comment \"axion:r\"\n }\n}\n";
        let c = "table inet axion_gateway {\n chain forward {\n  ip saddr 10.0.0.0/24 counter packets 1 bytes 60 drop comment \"axion:r\"\n }\n}\n";
        assert_eq!(normalized_table_hash(a), normalized_table_hash(b));
        assert_ne!(normalized_table_hash(a), normalized_table_hash(c));
    }

    #[test]
    fn diff_reports_rule_nat_queue_changes() {
        let old = sample_spec();
        let mut new = sample_spec();
        new.gateway.rules[0].action = Action::Drop;
        new.gateway.nat.enabled = true;
        new.firewall.queue_count = 2;
        let diff = diff_specs(&old, &new);
        assert!(diff.iter().any(|d| d.contains("rule changed: allow-web")));
        assert!(diff
            .iter()
            .any(|d| d.contains("nat: enabled false -> true")));
        assert!(diff.iter().any(|d| d.contains("queue settings")));
    }
}
