//! Axion's policy rule engine: compiled CIDR/port/protocol/SNI matching with
//! priorities, allowlist overrides, and confidence-driven auto-blocking.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use parking_lot::Mutex;
use serde::Serialize;

use crate::config::{Action, Config, DirectionMatch, EndpointPolicyConfig, RuleConfig};
use crate::dpi::{Finding, CAT_OBFUSCATION, CAT_PROXY, CAT_PROXY_TRANSPORT};
use crate::flow::Direction;
use crate::packet::IpProtocol;

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub action: Action,
    pub matched_rule: Option<String>,
    pub reason: String,
    pub log: bool,
    /// Protocol of the specific finding that satisfied the matched rule/builtin.
    #[serde(default)]
    pub matched_protocol: Option<String>,
    /// Confidence of that same finding (never an unrelated flow maximum).
    #[serde(default)]
    pub matched_confidence: Option<f32>,
    #[serde(default)]
    pub reason_codes: Vec<String>,
}

impl Decision {
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            matched_rule: None,
            reason: "default allow".to_string(),
            log: false,
            matched_protocol: None,
            matched_confidence: None,
            reason_codes: Vec::new(),
        }
    }

    pub fn action(&self) -> Action {
        self.action
    }
}

#[derive(Debug, Clone)]
struct CompiledMatch {
    src_cidrs: Vec<IpNet>,
    dst_cidrs: Vec<IpNet>,
    ports: Vec<u16>,
    src_ports: Vec<u16>,
    transports: Vec<String>,
    protocols: Vec<String>,
    categories: Vec<String>,
    sni: Vec<String>,
    tls_ja3: Vec<String>,
    tls_ja3s: Vec<String>,
    tls_ja4: Vec<String>,
    quic_ja4: Vec<String>,
    dns: Vec<String>,
    direction: DirectionMatch,
    min_confidence: f32,
    max_confidence: Option<f32>,
    min_bytes: Option<u64>,
    min_duration_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct RuleStats {
    hits: AtomicU64,
    last_hit_ms: AtomicU64,
}

impl RuleStats {
    fn hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.last_hit_ms
            .store(crate::flow::unix_ms(), Ordering::Relaxed);
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    priority: i32,
    action: Action,
    log: bool,
    expires_ms: Option<u64>,
    matcher: CompiledMatch,
    stats: Arc<RuleStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleStatView {
    pub name: String,
    pub priority: i32,
    pub action: Action,
    pub hits: u64,
    pub last_hit_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct EndpointPolicyStats {
    /// Matched packets (evaluation hits).
    hits: AtomicU64,
    /// Flow instances whose decision transitioned to this endpoint policy.
    matched_flows: AtomicU64,
    /// Flow instances where a drop/reject verdict was actually enforced.
    blocked_flows: AtomicU64,
    /// Flow instances where policy evaluated drop/reject but enforcement was
    /// inactive (monitor or dry-run): simulated/dry-run drops, never counted as
    /// actual enforced drops.
    would_block_flows: AtomicU64,
    last_hit_ms: AtomicU64,
}

impl EndpointPolicyStats {
    fn hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.last_hit_ms
            .store(crate::flow::unix_ms(), Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointPolicyStatView {
    pub id: String,
    pub hits: u64,
    pub matched_flows: u64,
    pub blocked_flows: u64,
    pub would_block_flows: u64,
    pub last_hit_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleTraceStep {
    pub rule: String,
    pub priority: i32,
    pub action: Action,
    pub matched: bool,
    pub reason: String,
    pub source: String,
    /// Specific evidence behind a match or the reason a stronger claim failed.
    #[serde(default)]
    pub finding_protocol: Option<String>,
    #[serde(default)]
    pub finding_confidence: Option<f32>,
    #[serde(default)]
    pub finding_stage: Option<String>,
    #[serde(default)]
    pub finding_direction: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub limitation: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionTrace {
    pub decision: Decision,
    pub steps: Vec<RuleTraceStep>,
}

#[allow(clippy::too_many_arguments)]
fn trace_step_finding(
    trace: &mut Option<&mut Vec<RuleTraceStep>>,
    rule: &str,
    priority: i32,
    action: Action,
    matched: bool,
    reason: &str,
    source: &str,
    finding: Option<&Finding>,
) {
    if let Some(steps) = trace.as_deref_mut() {
        steps.push(RuleTraceStep {
            rule: rule.to_string(),
            priority,
            action,
            matched,
            reason: reason.to_string(),
            source: source.to_string(),
            finding_protocol: finding.map(|f| f.protocol.clone()),
            finding_confidence: finding.map(|f| f.confidence),
            finding_stage: finding.map(|f| f.handshake_stage.clone()),
            finding_direction: finding.map(|f| f.direction.clone()),
            evidence: finding.map(|f| f.evidence.clone()).unwrap_or_default(),
            limitation: finding.map(|f| f.limitation.clone()),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_step(
    trace: &mut Option<&mut Vec<RuleTraceStep>>,
    rule: &str,
    priority: i32,
    action: Action,
    matched: bool,
    reason: &str,
    source: &str,
) {
    trace_step_finding(trace, rule, priority, action, matched, reason, source, None);
}

#[derive(Debug, Clone)]
struct CompiledEndpointPolicy {
    id: String,
    action: Action,
    dst_cidrs: Vec<IpNet>,
    dst_ports: Vec<u16>,
    src_cidrs: Vec<IpNet>,
    /// Empty means any transport; otherwise normalized lowercase `tcp`/`udp`.
    transports: Vec<String>,
    source: String,
    owner: String,
    scope: String,
    expires_ms: Option<u64>,
    reason: String,
    enabled: bool,
    stats: Arc<EndpointPolicyStats>,
}

#[derive(Debug, Clone)]
pub struct Rules {
    rules: Vec<CompiledRule>,
    views: Vec<RuleConfig>,
    endpoint_policies: Vec<CompiledEndpointPolicy>,
    allow_rules_first: bool,
    default_action: Action,
    allowlist: Vec<IpNet>,
    blocklist: Vec<IpNet>,
    auto_block_confidence: f32,
    monitor_confidence: f32,
    detection_enabled: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ObservedFingerprints<'a> {
    pub tls_ja3: Option<&'a str>,
    pub tls_ja3s: Option<&'a str>,
    pub tls_ja4: Option<&'a str>,
    pub quic_ja4: Option<&'a str>,
}

pub struct RuleContext<'a> {
    pub src: std::net::IpAddr,
    pub dst: std::net::IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: IpProtocol,
    pub direction: Direction,
    pub protocols: &'a [String],
    pub categories: &'a std::collections::BTreeMap<String, f32>,
    pub confidence: f32,
    pub sni: Option<&'a str>,
    pub fingerprints: ObservedFingerprints<'a>,
    pub dns_names: &'a [String],
    pub total_bytes: u64,
    pub duration_ms: u64,
    pub proxy_score: f32,
    pub proxy_transport_score: f32,
    pub obfuscation_score: f32,
    /// Structured findings for this flow. Protocol/category/confidence rule
    /// matching is evaluated against a single finding from this slice.
    pub findings: &'a [Finding],
    /// Flow/capture clock in Unix milliseconds for time-bound policies.
    pub now_ms: u64,
}

/// Result of matching a compiled rule against a flow context.
enum RuleMatch<'a> {
    No,
    /// Matched using legacy flow-level semantics (rule has no protocol or
    /// category selector).
    Legacy,
    /// Matched a specific finding which supplied protocol/category/confidence.
    Finding(&'a Finding),
}

impl Rules {
    pub fn from_config(config: &Config) -> Result<Self> {
        let allowlist = parse_nets(&config.policy.allowlist_cidrs, "policy.allowlist_cidrs")?;
        let blocklist = parse_nets(&config.policy.blocklist_cidrs, "policy.blocklist_cidrs")?;
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            if !rule.enabled {
                continue;
            }
            rules.push(compile_rule(rule)?);
        }
        rules.sort_by_key(|a| std::cmp::Reverse(a.priority));
        let mut endpoint_policies = Vec::with_capacity(config.endpoint_policies.len());
        for policy in &config.endpoint_policies {
            endpoint_policies.push(compile_endpoint_policy(policy)?);
        }
        Ok(Self {
            rules,
            views: config.rules.clone(),
            endpoint_policies,
            allow_rules_first: config.policy.allow_overrides,
            default_action: config.policy.default_action,
            allowlist,
            blocklist,
            auto_block_confidence: config.general.auto_block_confidence,
            monitor_confidence: config.general.monitor_confidence,
            detection_enabled: config.detection.enabled,
        })
    }

    pub fn evaluate(&self, ctx: &RuleContext<'_>) -> Decision {
        self.evaluate_internal(ctx, None, true)
    }

    /// Return the decision plus every rule/global/builtin step considered, in
    /// evaluation order. Pure: does not mutate per-rule hit counters. Used by
    /// the console's Decision Trace, Policy Studio and simulator.
    pub fn evaluate_with_trace(&self, ctx: &RuleContext<'_>) -> DecisionTrace {
        let mut steps = Vec::new();
        let decision = self.evaluate_internal(ctx, Some(&mut steps), false);
        DecisionTrace { decision, steps }
    }

    fn evaluate_internal(
        &self,
        ctx: &RuleContext<'_>,
        mut trace: Option<&mut Vec<RuleTraceStep>>,
        record_hits: bool,
    ) -> Decision {
        let allowlist_hit = self.matches_any(&self.allowlist, ctx.src, ctx.dst);
        trace_step(
            &mut trace,
            "global:allowlist",
            i32::MAX,
            Action::Allow,
            allowlist_hit,
            "address matched policy.allowlist_cidrs",
            "global",
        );
        if allowlist_hit {
            return Decision {
                action: Action::Allow,
                matched_rule: Some("global:allowlist".to_string()),
                reason: "address matched policy.allowlist_cidrs".to_string(),
                log: true,
                matched_protocol: None,
                matched_confidence: None,
                reason_codes: vec!["global_allowlist".to_string()],
            };
        }
        let blocklist_hit = self.matches_any(&self.blocklist, ctx.src, ctx.dst);
        trace_step(
            &mut trace,
            "global:blocklist",
            i32::MAX,
            Action::Drop,
            blocklist_hit,
            "address matched policy.blocklist_cidrs",
            "global",
        );
        if blocklist_hit {
            return Decision {
                action: Action::Drop,
                matched_rule: Some("global:blocklist".to_string()),
                reason: "address matched policy.blocklist_cidrs".to_string(),
                log: true,
                matched_protocol: None,
                matched_confidence: None,
                reason_codes: vec!["global_blocklist".to_string()],
            };
        }

        if self.allow_rules_first {
            for rule in self.rules.iter().filter(|r| r.action == Action::Allow) {
                if let Some(decision) =
                    evaluate_rule(rule, ctx, &mut trace, record_hits, "ALLOW rule matched")
                {
                    return decision;
                }
            }
        }
        // Operator-supplied endpoint policies (explicit deny of enrolled
        // endpoints, with expiry). These are separate from protocol findings.
        for policy in &self.endpoint_policies {
            let expired = policy
                .expires_ms
                .is_some_and(|expires| ctx.now_ms > expires);
            let src_ok = policy.src_cidrs.is_empty()
                || policy.src_cidrs.iter().any(|net| net.contains(&ctx.src));
            let dst_ok = policy.dst_cidrs.iter().any(|net| net.contains(&ctx.dst));
            let port_ok = policy.dst_ports.is_empty() || policy.dst_ports.contains(&ctx.dst_port);
            let transport_ok = policy.transports.is_empty()
                || policy
                    .transports
                    .iter()
                    .any(|transport| transport.eq_ignore_ascii_case(ctx.transport.as_str()));
            let matched = policy.enabled && !expired && src_ok && dst_ok && port_ok && transport_ok;
            let trace_reason = if !policy.enabled {
                "endpoint policy disabled"
            } else if expired {
                "endpoint policy expired"
            } else if matched {
                "enrolled endpoint matched"
            } else {
                "destination/source/port/transport did not match enrolled endpoint"
            };
            if let Some(steps) = trace.as_deref_mut() {
                steps.push(RuleTraceStep {
                    rule: format!("endpoint:{}", policy.id),
                    priority: i32::MAX - 1,
                    action: policy.action,
                    matched,
                    reason: format!(
                        "{trace_reason}; scope={} owner={} source={} transports={}",
                        policy.scope,
                        policy.owner,
                        policy.source,
                        if policy.transports.is_empty() {
                            "any".to_string()
                        } else {
                            policy.transports.join(",")
                        }
                    ),
                    source: "endpoint_policy".to_string(),
                    finding_protocol: None,
                    finding_confidence: None,
                    finding_stage: None,
                    finding_direction: None,
                    evidence: vec![policy.reason.clone()],
                    limitation: Some(
                        "Endpoint policy denies an explicitly enrolled address; it is not protocol detection."
                            .to_string(),
                    ),
                });
            }
            if matched {
                if record_hits {
                    policy.stats.hit();
                }
                return Decision {
                    action: policy.action,
                    matched_rule: Some(format!("endpoint:{}", policy.id)),
                    reason: format!(
                        "enrolled endpoint policy {} ({}) denied {}:{}; transport={} scope={} owner={} source={}",
                        policy.id,
                        policy.reason,
                        ctx.dst,
                        ctx.dst_port,
                        ctx.transport,
                        policy.scope,
                        policy.owner,
                        policy.source
                    ),
                    log: true,
                    matched_protocol: None,
                    matched_confidence: None,
                    reason_codes: vec![
                        "endpoint_policy".to_string(),
                        "no_protocol_detection_credit".to_string(),
                    ],
                };
            }
        }
        for rule in self
            .rules
            .iter()
            .filter(|r| !self.allow_rules_first || r.action != Action::Allow)
        {
            if let Some(decision) =
                evaluate_rule(rule, ctx, &mut trace, record_hits, "rule matched")
            {
                return decision;
            }
        }

        if self.detection_enabled {
            // Default automatic action requires positive, eligible direct-proxy
            // evidence from one finding. Weak heuristics and noisy-OR category
            // aggregation can never trigger it, and threshold 0 with no
            // evidence does not match.
            let strongest_auto = ctx
                .findings
                .iter()
                .filter(|f| f.is_auto_action_eligible())
                .max_by(|a, b| {
                    a.confidence
                        .partial_cmp(&b.confidence)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            let auto_hit = strongest_auto
                .is_some_and(|f| f.confidence > 0.0 && f.confidence >= self.auto_block_confidence);
            let auto_reason = match strongest_auto {
                Some(f) if auto_hit => format!(
                    "eligible {} finding {:.2} >= auto-block threshold {:.2}",
                    f.protocol, f.confidence, self.auto_block_confidence
                ),
                _ => {
                    "no positive eligible direct proxy finding vs auto-block threshold".to_string()
                }
            };
            trace_step_finding(
                &mut trace,
                "builtin:auto-block-proxy",
                -1000,
                Action::Drop,
                auto_hit,
                &auto_reason,
                "builtin",
                if auto_hit { strongest_auto } else { None },
            );
            if auto_hit {
                let f = strongest_auto.expect("auto_hit requires finding");
                return Decision {
                    action: Action::Drop,
                    matched_rule: Some("builtin:auto-block-proxy".to_string()),
                    reason: format!(
                        "eligible {} evidence {:.2} >= auto-block threshold {:.2}",
                        f.protocol, f.confidence, self.auto_block_confidence
                    ),
                    log: true,
                    matched_protocol: Some(f.protocol.clone()),
                    matched_confidence: Some(f.confidence),
                    reason_codes: vec![
                        "builtin_auto_block".to_string(),
                        "auto_action_eligible".to_string(),
                    ],
                };
            }
            let strongest = ctx
                .findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.category.as_str(),
                        CAT_PROXY | CAT_PROXY_TRANSPORT | CAT_OBFUSCATION
                    )
                })
                .max_by(|a, b| {
                    a.confidence
                        .partial_cmp(&b.confidence)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            let monitor_hit = strongest
                .is_some_and(|f| f.confidence > 0.0 && f.confidence >= self.monitor_confidence);
            let monitor_reason = match strongest {
                Some(f) if monitor_hit => format!(
                    "{} finding {:.2} >= monitor threshold {:.2}",
                    f.protocol, f.confidence, self.monitor_confidence
                ),
                _ => "no security finding above monitor threshold".to_string(),
            };
            trace_step_finding(
                &mut trace,
                "builtin:monitor-suspicion",
                -1000,
                Action::Monitor,
                monitor_hit,
                &monitor_reason,
                "builtin",
                if monitor_hit { strongest } else { None },
            );
            if monitor_hit {
                let f = strongest.expect("monitor_hit requires finding");
                return Decision {
                    action: Action::Monitor,
                    matched_rule: Some("builtin:monitor-suspicion".to_string()),
                    reason: format!(
                        "{} finding {:.2} >= monitor threshold {:.2}",
                        f.protocol, f.confidence, self.monitor_confidence
                    ),
                    log: true,
                    matched_protocol: Some(f.protocol.clone()),
                    matched_confidence: Some(f.confidence),
                    reason_codes: vec![
                        "builtin_monitor".to_string(),
                        "not_auto_action_eligible".to_string(),
                    ],
                };
            }
        }

        trace_step(
            &mut trace,
            "policy default",
            i32::MIN,
            self.default_action,
            true,
            "no rule matched; policy default applies",
            "default",
        );
        Decision {
            action: self.default_action,
            matched_rule: None,
            reason: "policy default".to_string(),
            log: false,
            matched_protocol: None,
            matched_confidence: None,
            reason_codes: vec!["default_action".to_string()],
        }
    }

    pub fn stats(&self) -> Vec<RuleStatView> {
        self.rules
            .iter()
            .map(|rule| {
                let last = rule.stats.last_hit_ms.load(Ordering::Relaxed);
                RuleStatView {
                    name: rule.name.clone(),
                    priority: rule.priority,
                    action: rule.action,
                    hits: rule.stats.hits.load(Ordering::Relaxed),
                    last_hit_ms: (last > 0).then_some(last),
                }
            })
            .collect()
    }

    pub fn views(&self) -> &[RuleConfig] {
        &self.views
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn endpoint_policy_stats(&self) -> Vec<EndpointPolicyStatView> {
        self.endpoint_policies
            .iter()
            .map(|policy| {
                let last = policy.stats.last_hit_ms.load(Ordering::Relaxed);
                EndpointPolicyStatView {
                    id: policy.id.clone(),
                    hits: policy.stats.hits.load(Ordering::Relaxed),
                    matched_flows: policy.stats.matched_flows.load(Ordering::Relaxed),
                    blocked_flows: policy.stats.blocked_flows.load(Ordering::Relaxed),
                    would_block_flows: policy.stats.would_block_flows.load(Ordering::Relaxed),
                    last_hit_ms: (last > 0).then_some(last),
                }
            })
            .collect()
    }

    /// Record a flow-level transition to an endpoint policy. `blocked` is true
    /// only when a drop/reject verdict was actually enforced (enforce mode,
    /// not dry-run); monitor and dry-run outcomes increment `would_block_flows`.
    pub fn record_endpoint_policy_flow(&self, id: &str, blocked: bool, action_blocking: bool) {
        let Some(policy) = self.endpoint_policies.iter().find(|policy| policy.id == id) else {
            return;
        };
        policy.stats.matched_flows.fetch_add(1, Ordering::Relaxed);
        if blocked {
            policy.stats.blocked_flows.fetch_add(1, Ordering::Relaxed);
        } else if action_blocking {
            policy
                .stats
                .would_block_flows
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn detection_enabled(&self) -> bool {
        self.detection_enabled
    }

    pub fn allowlist_len(&self) -> usize {
        self.allowlist.len()
    }

    pub fn blocklist_len(&self) -> usize {
        self.blocklist.len()
    }

    fn matches_any(&self, nets: &[IpNet], src: std::net::IpAddr, dst: std::net::IpAddr) -> bool {
        nets.iter()
            .any(|net| net.contains(&src) || net.contains(&dst))
    }
}

fn evaluate_rule(
    rule: &CompiledRule,
    ctx: &RuleContext<'_>,
    trace: &mut Option<&mut Vec<RuleTraceStep>>,
    record_hits: bool,
    reason: &str,
) -> Option<Decision> {
    if rule.expires_ms.is_some_and(|expires| ctx.now_ms > expires) {
        trace_step_finding(
            trace,
            &rule.name,
            rule.priority,
            rule.action,
            false,
            "rule expired (expires_ms passed)",
            "rule",
            None,
        );
        return None;
    }
    let matched = rule.matches(ctx);
    let matched_finding = match &matched {
        RuleMatch::Finding(finding) => Some(*finding),
        RuleMatch::Legacy | RuleMatch::No => None,
    };
    let matched_bool = !matches!(matched, RuleMatch::No);
    trace_step_finding(
        trace,
        &rule.name,
        rule.priority,
        rule.action,
        matched_bool,
        reason,
        "rule",
        matched_finding,
    );
    if matched_bool {
        if record_hits {
            rule.stats.hit();
        }
        Some(decision_for(rule, reason, matched_finding))
    } else {
        None
    }
}

fn decision_for(rule: &CompiledRule, reason: &str, finding: Option<&Finding>) -> Decision {
    let mut reason_codes = vec!["rule_match".to_string()];
    if let Some(finding) = finding {
        reason_codes.push("finding_scoped_match".to_string());
        reason_codes.extend(finding.reason_codes.iter().cloned());
    } else {
        reason_codes.push("legacy_flow_level_match".to_string());
    }
    Decision {
        action: rule.action,
        matched_rule: Some(rule.name.clone()),
        reason: format!("{reason}: {}", rule.name),
        log: rule.log,
        matched_protocol: finding.map(|f| f.protocol.clone()),
        matched_confidence: finding.map(|f| f.confidence),
        reason_codes,
    }
}

impl CompiledRule {
    fn matches<'a>(&self, ctx: &'a RuleContext<'_>) -> RuleMatch<'a> {
        let m = &self.matcher;
        let src_ok = m.src_cidrs.is_empty() || m.src_cidrs.iter().any(|n| n.contains(&ctx.src));
        let dst_ok = m.dst_cidrs.is_empty() || m.dst_cidrs.iter().any(|n| n.contains(&ctx.dst));
        if !src_ok || !dst_ok {
            return RuleMatch::No;
        }
        if !m.ports.is_empty()
            && !m.ports.contains(&ctx.src_port)
            && !m.ports.contains(&ctx.dst_port)
        {
            return RuleMatch::No;
        }
        if !m.src_ports.is_empty() && !m.src_ports.contains(&ctx.src_port) {
            return RuleMatch::No;
        }
        if !m.transports.is_empty()
            && !m
                .transports
                .iter()
                .any(|t| t.eq_ignore_ascii_case(ctx.transport.as_str()))
        {
            return RuleMatch::No;
        }
        if !m.sni.is_empty() {
            let Some(sni) = ctx.sni else {
                return RuleMatch::No;
            };
            if !m.sni.iter().any(|pattern| wildcard_match(pattern, sni)) {
                return RuleMatch::No;
            }
        }
        let fingerprints = ctx.fingerprints;
        if [
            (&m.tls_ja3, fingerprints.tls_ja3),
            (&m.tls_ja3s, fingerprints.tls_ja3s),
            (&m.tls_ja4, fingerprints.tls_ja4),
            (&m.quic_ja4, fingerprints.quic_ja4),
        ]
        .into_iter()
        .any(|(patterns, observed)| {
            !patterns.is_empty()
                && observed.is_none_or(|value| !patterns.iter().any(|p| p == value))
        }) {
            return RuleMatch::No;
        }
        if !m.dns.is_empty()
            && !ctx
                .dns_names
                .iter()
                .any(|name| m.dns.iter().any(|pattern| wildcard_match(pattern, name)))
        {
            return RuleMatch::No;
        }
        match m.direction {
            DirectionMatch::Either => {}
            DirectionMatch::ClientToServer => {
                if ctx.direction != Direction::ClientToServer {
                    return RuleMatch::No;
                }
            }
            DirectionMatch::ServerToClient => {
                if ctx.direction != Direction::ServerToClient {
                    return RuleMatch::No;
                }
            }
        }
        if let Some(min) = m.min_bytes {
            if ctx.total_bytes < min {
                return RuleMatch::No;
            }
        }
        if let Some(min) = m.min_duration_ms {
            if ctx.duration_ms < min {
                return RuleMatch::No;
            }
        }

        let has_protocol = !m.protocols.is_empty();
        let has_category = !m.categories.is_empty();
        if has_protocol || has_category {
            // Protocol, category and min/max confidence must all be satisfied
            // by the *same* finding: a weak finding cannot borrow the
            // confidence of an unrelated strong finding on the flow.
            for finding in ctx.findings {
                if has_protocol
                    && !m
                        .protocols
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&finding.protocol))
                {
                    continue;
                }
                if has_category
                    && !m
                        .categories
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&finding.category))
                {
                    continue;
                }
                if finding.confidence < m.min_confidence {
                    continue;
                }
                if let Some(max) = m.max_confidence {
                    if finding.confidence > max {
                        continue;
                    }
                }
                return RuleMatch::Finding(finding);
            }
            return RuleMatch::No;
        }

        // Legacy rules without protocol/category selectors keep their
        // documented flow-level confidence semantics.
        if ctx.confidence < m.min_confidence {
            return RuleMatch::No;
        }
        if let Some(max) = m.max_confidence {
            if ctx.confidence > max {
                return RuleMatch::No;
            }
        }
        RuleMatch::Legacy
    }
}

fn compile_rule(rule: &RuleConfig) -> Result<CompiledRule> {
    let m = &rule.matcher;
    Ok(CompiledRule {
        name: rule.name.clone(),
        priority: rule.priority,
        action: rule.action,
        log: rule.log,
        expires_ms: rule.expires_ms,
        matcher: CompiledMatch {
            src_cidrs: parse_nets(&m.src_cidrs, &format!("rule {} src_cidrs", rule.name))?,
            dst_cidrs: parse_nets(&m.dst_cidrs, &format!("rule {} dst_cidrs", rule.name))?,
            ports: m.ports.clone(),
            src_ports: m.src_ports.clone(),
            transports: m.transports.iter().map(|s| s.to_lowercase()).collect(),
            protocols: m
                .protocols
                .iter()
                .map(|s| crate::protocols::registry::canonical_id(s.trim()).to_ascii_lowercase())
                .collect(),
            categories: m.categories.iter().map(|s| s.to_lowercase()).collect(),
            sni: m.sni.iter().map(|s| s.to_ascii_lowercase()).collect(),
            tls_ja3: m.tls_ja3.clone(),
            tls_ja3s: m.tls_ja3s.clone(),
            tls_ja4: m.tls_ja4.clone(),
            quic_ja4: m.quic_ja4.clone(),
            dns: m.dns.iter().map(|s| s.to_ascii_lowercase()).collect(),
            direction: m.direction,
            min_confidence: m.min_confidence,
            max_confidence: m.max_confidence,
            min_bytes: m.min_bytes,
            min_duration_ms: m.min_duration_ms,
        },
        stats: Arc::new(RuleStats::default()),
    })
}

fn parse_endpoint_nets(values: &[String], field: &str) -> Result<Vec<IpNet>> {
    values
        .iter()
        .map(|value| {
            if let Ok(net) = value.parse::<IpNet>() {
                return Ok(net);
            }
            // Accept bare IPv4/IPv6 addresses as single-host endpoints/prefixes.
            if let Ok(ip) = value.parse::<std::net::IpAddr>() {
                return Ok(match ip {
                    std::net::IpAddr::V4(v4) => IpNet::from(ipnet::Ipv4Net::new(v4, 32)?),
                    std::net::IpAddr::V6(v6) => IpNet::from(ipnet::Ipv6Net::new(v6, 128)?),
                });
            }
            anyhow::bail!("invalid address/CIDR {value:?} in {field}")
        })
        .collect()
}

fn compile_endpoint_policy(policy: &EndpointPolicyConfig) -> Result<CompiledEndpointPolicy> {
    Ok(CompiledEndpointPolicy {
        id: policy.id.clone(),
        action: policy.action,
        dst_cidrs: parse_endpoint_nets(
            &policy.dst_cidrs,
            &format!("endpoint policy {} dst_cidrs", policy.id),
        )?,
        dst_ports: policy.dst_ports.clone(),
        src_cidrs: parse_endpoint_nets(
            &policy.src_cidrs,
            &format!("endpoint policy {} src_cidrs", policy.id),
        )?,
        transports: policy
            .transports
            .iter()
            .map(|transport| transport.trim().to_ascii_lowercase())
            .collect(),
        source: policy.source.clone(),
        owner: policy.owner.clone(),
        scope: policy.scope.clone(),
        expires_ms: policy.expires_ms,
        reason: policy.reason.clone(),
        enabled: policy.enabled,
        stats: Arc::new(EndpointPolicyStats::default()),
    })
}

fn parse_nets(values: &[String], field: &str) -> Result<Vec<IpNet>> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpNet>()
                .with_context(|| format!("invalid CIDR {value:?} in {field}"))
        })
        .collect()
}

/// Wildcard matching supporting `*` and `?`, case-insensitive. Intended for
/// hostnames; it is deliberately not a regex engine.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = None;
    let mut matched = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            matched = ti;
            pi += 1;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            matched += 1;
            ti = matched;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Thread-safe, hot-swappable compiled rule set.
/// One immutable view of everything that must change together when policy is
/// reloaded: the full config, compiled rules and management bypass sets.
#[derive(Debug)]
pub struct PolicySnapshot {
    pub config: Arc<Config>,
    pub rules: Arc<Rules>,
    pub version: u64,
    pub bypass_cidrs: Vec<IpNet>,
    pub bypass_ports: HashSet<u16>,
}

pub struct RuleStore {
    path: PathBuf,
    current: ArcSwap<PolicySnapshot>,
    version: AtomicU64,
    reload_lock: Mutex<()>,
}

impl RuleStore {
    pub fn new(path: PathBuf, config: &Config) -> Result<Arc<Self>> {
        let snapshot = build_snapshot(Arc::new(config.clone()), 1)?;
        Ok(Arc::new(Self {
            path,
            current: ArcSwap::from_pointee(snapshot),
            version: AtomicU64::new(1),
            reload_lock: Mutex::new(()),
        }))
    }

    pub fn snapshot(&self) -> Arc<PolicySnapshot> {
        self.current.load_full()
    }

    pub fn current(&self) -> Arc<Rules> {
        Arc::clone(&self.snapshot().rules)
    }

    /// Monotonic policy generation, bumped after every successful swap.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Compile a candidate config and atomically swap config + rules + bypass
    /// sets without touching the on-disk file. Used after an API write.
    pub fn replace_config(&self, config: Arc<Config>) -> Result<usize> {
        let _guard = self.reload_lock.lock();
        let version = self.version.load(Ordering::Acquire).saturating_add(1);
        let snapshot = build_snapshot(config, version)?;
        let count = snapshot.rules.rule_count();
        self.current.store(Arc::new(snapshot));
        self.version.store(version, Ordering::Release);
        Ok(count)
    }

    /// Re-read the complete configuration and atomically swap policy,
    /// thresholds, allow/block lists, bypasses and compiled rules together.
    /// Invalid files leave the existing snapshot untouched.
    pub fn reload(&self) -> Result<usize> {
        let _guard = self.reload_lock.lock();
        let config =
            Config::load(&self.path).with_context(|| format!("reload {}", self.path.display()))?;
        let version = self.version.load(Ordering::Acquire).saturating_add(1);
        let snapshot = build_snapshot(Arc::new(config), version)?;
        let count = snapshot.rules.rule_count();
        self.current.store(Arc::new(snapshot));
        self.version.store(version, Ordering::Release);
        Ok(count)
    }
}

fn build_snapshot(config: Arc<Config>, version: u64) -> Result<PolicySnapshot> {
    let rules = Arc::new(Rules::from_config(&config)?);
    let bypass_cidrs = config
        .firewall
        .bypass_cidrs
        .iter()
        .filter_map(|cidr| cidr.parse::<IpNet>().ok())
        .collect();
    let mut bypass_ports: HashSet<u16> = config.firewall.bypass_tcp_ports.iter().copied().collect();
    if config.api.enabled {
        bypass_ports.insert(config.api.bind.port());
    }
    Ok(PolicySnapshot {
        config,
        rules,
        version,
        bypass_cidrs,
        bypass_ports,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::*;
    use crate::config::{DirectionMatch, MatchConfig, RuleConfig};

    fn config_with_rules(rules: Vec<RuleConfig>) -> Config {
        let mut cfg = Config::default();
        cfg.rules = rules;
        cfg
    }

    fn ctx<'a>(
        protocols: &'a [String],
        categories: &'a std::collections::BTreeMap<String, f32>,
        sni: Option<&'a str>,
    ) -> RuleContext<'a> {
        RuleContext {
            src: "192.0.2.10".parse().unwrap(),
            dst: "198.51.100.20".parse().unwrap(),
            src_port: 50000,
            dst_port: 443,
            transport: IpProtocol::TCP,
            direction: Direction::ClientToServer,
            protocols,
            categories,
            confidence: 0.95,
            sni,
            fingerprints: ObservedFingerprints::default(),
            dns_names: &[],
            total_bytes: 1000,
            duration_ms: 100,
            proxy_score: 0.0,
            proxy_transport_score: 0.0,
            obfuscation_score: 0.0,
            findings: &[],
            now_ms: 1_700_000_000_000,
        }
    }

    fn rule(name: &str, priority: i32, action: Action, matcher: MatchConfig) -> RuleConfig {
        RuleConfig {
            name: name.to_string(),
            priority,
            action,
            enabled: true,
            matcher,
            ..Default::default()
        }
    }

    #[test]
    fn higher_priority_wins() {
        let mut cfg = config_with_rules(Vec::new());
        cfg.policy.allow_overrides = false;
        let mut low = MatchConfig::default();
        low.ports = vec![443];
        let mut high = MatchConfig::default();
        high.ports = vec![443];
        cfg.rules = vec![
            rule("low", 10, Action::Allow, low),
            rule("high", 100, Action::Drop, high),
        ];
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let d = rules.evaluate(&ctx(&protocols, &categories, None));
        assert_eq!(d.action, Action::Drop);
        assert_eq!(d.matched_rule.as_deref(), Some("high"));
    }

    #[test]
    fn allow_override_wins_even_with_low_priority() {
        let mut allow = MatchConfig::default();
        allow.sni = vec!["*.trusted.example".to_string()];
        let mut drop = MatchConfig::default();
        drop.ports = vec![443];
        let rules = Rules::from_config(&config_with_rules(vec![
            rule("drop-all", 1000, Action::Drop, drop),
            rule("allow-trusted", 1, Action::Allow, allow),
        ]))
        .unwrap();
        let protocols = vec!["tls".to_string()];
        let categories = std::collections::BTreeMap::new();
        let d = rules.evaluate(&ctx(&protocols, &categories, Some("api.trusted.example")));
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.matched_rule.as_deref(), Some("allow-trusted"));
    }

    #[test]
    fn rule_expiry_supports_time_limited_allow_exceptions() {
        let mut allow = MatchConfig::default();
        allow.sni = vec!["*.trusted.example".to_string()];
        let mut drop = MatchConfig::default();
        drop.ports = vec![443];
        let mut allow_rule = rule("temporary-allow", 1000, Action::Allow, allow);
        allow_rule.expires_ms = Some(1_700_000_100_000);
        let rules = Rules::from_config(&config_with_rules(vec![
            allow_rule,
            rule("drop-all", 10, Action::Drop, drop),
        ]))
        .unwrap();
        let protocols = vec!["tls".to_string()];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, Some("api.trusted.example"));
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
        c.findings = &[];
        c.now_ms = 1_700_000_200_000;
        let decision = rules.evaluate(&c);
        assert_eq!(decision.action, Action::Drop);
        assert_eq!(decision.matched_rule.as_deref(), Some("drop-all"));
    }

    #[test]
    fn sni_wildcards() {
        assert!(wildcard_match("*.example.com", "a.example.com"));
        assert!(wildcard_match("*.example.com", "a.b.example.com"));
        assert!(!wildcard_match("*.example.com", "example.com"));
        assert!(wildcard_match("*example*", "my-example.org"));
        assert!(wildcard_match("a?c", "abc"));
    }

    #[test]
    fn auto_blocks_only_eligible_direct_proxy_finding() {
        let rules = Rules::from_config(&Config::default()).unwrap();
        let protocols = vec!["socks5".to_string()];
        let mut categories = std::collections::BTreeMap::new();
        categories.insert(crate::dpi::CAT_PROXY.to_string(), 0.96f32);
        let findings = vec![Finding::new(
            "socks5",
            crate::dpi::CAT_PROXY,
            0.97,
            vec!["SOCKS5 CONNECT request".into()],
        )];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        c.proxy_score = 0.97;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Drop);
        assert_eq!(d.matched_rule.as_deref(), Some("builtin:auto-block-proxy"));
        assert_eq!(d.matched_protocol.as_deref(), Some("socks5"));
        assert_eq!(d.matched_confidence, Some(0.97));

        // Weak heuristic categories never auto-block.
        let weak = vec![Finding::new(
            "reality-suspected",
            crate::dpi::CAT_OBFUSCATION,
            0.24,
            vec!["TLS mimicry".into()],
        )];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &weak;
        c.proxy_score = 0.0;
        c.obfuscation_score = 0.24;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Allow);
    }

    #[test]
    fn monitor_mode_decision_is_not_blocking() {
        let mut cfg = Config::default();
        cfg.general.auto_block_confidence = 0.9;
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec!["http-connect".to_string()];
        let categories = std::collections::BTreeMap::new();
        // Greeting-stage SOCKS5 is a proxy finding but not eligible for the
        // automatic block; it becomes a monitor decision.
        let findings = vec![Finding::new(
            "socks5",
            crate::dpi::CAT_PROXY,
            0.72,
            vec!["SOCKS5 greeting".into()],
        )
        .with_stage("greeting")];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        c.proxy_score = 0.72;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Monitor);
        assert!(!d.action.is_blocking());
    }

    #[test]
    fn weak_reality_finding_cannot_borrow_tls_confidence() {
        let mut m = MatchConfig::default();
        m.protocols = vec!["reality-suspected".into()];
        m.min_confidence = 0.90;
        let rules = Rules::from_config(&config_with_rules(vec![rule(
            "deny-reality",
            100,
            Action::Drop,
            m,
        )]))
        .unwrap();
        let protocols = vec!["tls".to_string(), "reality-suspected".to_string()];
        let categories = std::collections::BTreeMap::new();
        let findings = vec![
            Finding::new("tls", crate::dpi::CAT_ENCRYPTED, 0.99, vec!["TLS".into()]),
            Finding::new(
                "reality-suspected",
                crate::dpi::CAT_OBFUSCATION,
                0.20,
                vec!["weak hint".into()],
            ),
        ];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        c.confidence = 0.99;
        let d = rules.evaluate(&c);
        assert_eq!(
            d.action,
            Action::Allow,
            "weak REALITY hint must not borrow TLS 0.99"
        );
        let trace = rules.evaluate_with_trace(&c);
        assert!(!trace
            .steps
            .iter()
            .any(|s| s.rule == "deny-reality" && s.matched));

        // The same rule matches when its own finding is strong enough.
        let strong = vec![Finding::new(
            "reality-suspected",
            crate::dpi::CAT_OBFUSCATION,
            0.95,
            vec!["strong".into()],
        )];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &strong;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Drop);
        assert_eq!(d.matched_protocol.as_deref(), Some("reality-suspected"));
        assert_eq!(d.matched_confidence, Some(0.95));
    }

    #[test]
    fn category_and_confidence_must_match_same_finding() {
        let mut m = MatchConfig::default();
        m.categories = vec!["obfuscation".into()];
        m.min_confidence = 0.90;
        let rules = Rules::from_config(&config_with_rules(vec![rule(
            "block-obfuscation-strong",
            10,
            Action::Drop,
            m,
        )]))
        .unwrap();
        let protocols = vec!["tls".into(), "reality-suspected".into()];
        let categories = std::collections::BTreeMap::new();
        let findings = vec![
            Finding::new("tls", crate::dpi::CAT_ENCRYPTED, 0.99, vec![]),
            Finding::new(
                "reality-suspected",
                crate::dpi::CAT_OBFUSCATION,
                0.20,
                vec![],
            ),
        ];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        c.confidence = 0.99;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
    }

    #[test]
    fn zero_threshold_without_evidence_never_auto_blocks() {
        let mut cfg = Config::default();
        cfg.general.auto_block_confidence = 0.0;
        cfg.general.monitor_confidence = 0.0;
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let c = ctx(&protocols, &categories, None);
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.matched_rule, None);

        // TLS alone is not security-relevant, even with zero thresholds.
        let findings = vec![Finding::new("tls", crate::dpi::CAT_ENCRYPTED, 0.99, vec![])];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);

        // A positive eligible finding still matches threshold zero.
        let findings = vec![Finding::new(
            "socks5",
            crate::dpi::CAT_PROXY,
            0.97,
            vec!["request".into()],
        )];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        assert_eq!(rules.evaluate(&c).action, Action::Drop);
    }

    #[test]
    fn simulation_and_live_use_same_trace_semantics() {
        let mut m = MatchConfig::default();
        m.protocols = vec!["socks5".into()];
        m.min_confidence = 0.9;
        let rules =
            Rules::from_config(&config_with_rules(vec![rule("socks", 50, Action::Drop, m)]))
                .unwrap();
        let protocols = vec!["tls".into(), "socks5".into()];
        let categories = std::collections::BTreeMap::new();
        let findings = vec![
            Finding::new("tls", crate::dpi::CAT_ENCRYPTED, 0.99, vec![]),
            Finding::new(
                "socks5",
                crate::dpi::CAT_PROXY,
                0.20,
                vec!["greeting".into()],
            )
            .with_stage("greeting"),
        ];
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        c.confidence = 0.99;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
        let trace = rules.evaluate_with_trace(&c);
        assert_eq!(trace.decision.action, Action::Allow);
        assert!(trace.steps.iter().any(|s| s.rule == "socks" && !s.matched));
    }

    #[test]
    fn global_allowlist_beats_blocklist() {
        let mut cfg = Config::default();
        cfg.policy.allowlist_cidrs = vec!["192.0.2.0/24".into()];
        cfg.policy.blocklist_cidrs = vec!["192.0.2.0/24".into()];
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let d = rules.evaluate(&ctx(&protocols, &categories, None));
        assert_eq!(d.action, Action::Allow);
    }

    #[test]
    fn dns_and_cidr_matching() {
        let mut m = MatchConfig::default();
        m.dns = vec!["*.tracker.example".into()];
        m.dst_cidrs = vec!["198.51.100.0/24".into()];
        let rules =
            Rules::from_config(&config_with_rules(vec![rule("dns", 10, Action::Drop, m)])).unwrap();
        let protocols = vec!["dns".to_string()];
        let categories = std::collections::BTreeMap::new();
        let dns_names = vec!["ads.tracker.example".to_string()];
        let mut c = ctx(&protocols, &categories, None);
        c.dns_names = &dns_names;
        assert_eq!(rules.evaluate(&c).action, Action::Drop);
        let other = vec!["safe.example".to_string()];
        c.dns_names = &other;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
    }

    #[test]
    fn replace_config_swaps_policy_and_thresholds_together() {
        let mut cfg = Config::default();
        cfg.general.auto_block_confidence = 0.95;
        cfg.rules = vec![rule(
            "monitor-all",
            10,
            Action::Monitor,
            MatchConfig::default(),
        )];
        let store = RuleStore::new("in-memory-test.toml".into(), &cfg).unwrap();
        assert_eq!(store.version(), 1);
        assert_eq!(store.snapshot().config.general.auto_block_confidence, 0.95);

        let mut next = cfg.clone();
        next.general.auto_block_confidence = 0.80;
        next.rules[0].action = Action::Drop;
        let count = store.replace_config(Arc::new(next)).unwrap();
        assert_eq!(count, 1);
        let snapshot = store.snapshot();
        assert_eq!(snapshot.version, 2);
        assert_eq!(snapshot.config.general.auto_block_confidence, 0.80);
        assert_eq!(snapshot.rules.views()[0].action, Action::Drop);
    }

    #[test]
    fn decision_trace_reports_precedence_and_hits() {
        let rules = Rules::from_config(&config_with_rules(vec![
            rule("low", 10, Action::Monitor, MatchConfig::default()),
            rule("high", 50, Action::Drop, MatchConfig::default()),
        ]))
        .unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let ctx = self::tests::ctx(&protocols, &categories, None);
        let decision = rules.evaluate(&ctx);
        assert_eq!(decision.action, Action::Drop);
        let trace = rules.evaluate_with_trace(&ctx);
        assert_eq!(trace.decision.action, Action::Drop);
        assert_eq!(trace.decision.matched_rule.as_deref(), Some("high"));
        assert!(trace.steps.iter().any(|s| s.rule == "high" && s.matched));
        assert!(trace
            .steps
            .iter()
            .any(|s| s.rule == "global:allowlist" && !s.matched));
        let stats = rules.stats();
        let high = stats.iter().find(|s| s.name == "high").unwrap();
        assert_eq!(high.hits, 1);
        let low = stats.iter().find(|s| s.name == "low").unwrap();
        assert_eq!(low.hits, 0);
    }

    #[test]
    fn endpoint_policy_denies_enrolled_endpoint_and_expires() {
        let cfg = Config {
            endpoint_policies: vec![EndpointPolicyConfig {
                id: "lab-endpoint-1".into(),
                description: "lab verified endpoint".into(),
                action: Action::Drop,
                dst_cidrs: vec!["198.51.100.77/32".into()],
                dst_ports: vec![443],
                src_cidrs: vec!["192.0.2.0/24".into()],
                source: "lab-enrollment".into(),
                owner: "lab-owner".into(),
                scope: "private-lab".into(),
                created_ms: 1_700_000_000_000,
                expires_ms: Some(1_700_000_100_000),
                reason: "dedicated-lab-endpoint".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, None);
        c.dst = "198.51.100.77".parse().unwrap();
        c.dst_port = 443;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Drop);
        assert_eq!(d.matched_rule.as_deref(), Some("endpoint:lab-endpoint-1"));
        assert!(d
            .reason_codes
            .contains(&"no_protocol_detection_credit".to_string()));
        assert_eq!(d.matched_protocol, None);
        // Expired policy no longer denies (and does not trigger builtin).
        c.now_ms = 1_700_000_200_000;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
        // Other port / other source unaffected.
        c.now_ms = 1_700_000_050_000;
        c.dst_port = 8443;
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
        c.dst_port = 443;
        c.src = "203.0.113.10".parse().unwrap();
        assert_eq!(rules.evaluate(&c).action, Action::Allow);
        // Explicit allow rule still wins.
        let mut allow = MatchConfig::default();
        allow.dst_cidrs = vec!["198.51.100.77/32".into()];
        let mut cfg2 = cfg.clone();
        cfg2.rules = vec![rule("allow-endpoint-owner", 1, Action::Allow, allow)];
        let rules2 = Rules::from_config(&cfg2).unwrap();
        c.src = "192.0.2.10".parse().unwrap();
        let d = rules2.evaluate(&c);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.matched_rule.as_deref(), Some("allow-endpoint-owner"));
        let trace = rules2.evaluate_with_trace(&c);
        assert!(trace
            .steps
            .iter()
            .any(|s| s.rule == "allow-endpoint-owner" && s.matched));
    }

    #[test]
    fn endpoint_policy_transport_ipv6_and_per_flow_counters() {
        let cfg = Config {
            endpoint_policies: vec![EndpointPolicyConfig {
                id: "udp-v6-endpoint".into(),
                description: "IPv6 UDP proxy endpoint".into(),
                action: Action::Drop,
                dst_cidrs: vec!["2001:db8::42/128".into()],
                dst_ports: vec![8388],
                transports: vec!["udp".into()],
                src_cidrs: vec!["2001:db8:1::/48".into()],
                source: "operator".into(),
                owner: "lab".into(),
                scope: "ipv6-udp".into(),
                created_ms: 1_700_000_000_000,
                expires_ms: None,
                reason: "verified shadowsocks udp endpoint".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, None);
        c.src = "2001:db8:1::10".parse().unwrap();
        c.dst = "2001:db8::42".parse().unwrap();
        c.dst_port = 8388;
        c.transport = IpProtocol::UDP;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Drop);
        assert_eq!(d.matched_rule.as_deref(), Some("endpoint:udp-v6-endpoint"));
        assert_eq!(d.matched_protocol, None);
        assert!(d
            .reason_codes
            .contains(&"no_protocol_detection_credit".to_string()));

        // TCP to the same IPv6 endpoint is outside the UDP transport scope.
        let mut tcp = ctx(&protocols, &categories, None);
        tcp.src = c.src;
        tcp.dst = c.dst;
        tcp.dst_port = 8388;
        tcp.transport = IpProtocol::TCP;
        assert_eq!(rules.evaluate(&tcp).action, Action::Allow);

        // Wrong source CIDR is out of scope.
        let mut other_src = ctx(&protocols, &categories, None);
        other_src.src = "2001:db8:2::10".parse().unwrap();
        other_src.dst = c.dst;
        other_src.dst_port = 8388;
        other_src.transport = IpProtocol::UDP;
        assert_eq!(rules.evaluate(&other_src).action, Action::Allow);

        // Packet hits are recorded on evaluation, not on trace/simulation.
        let stats = rules.endpoint_policy_stats();
        assert_eq!(stats[0].id, "udp-v6-endpoint");
        assert_eq!(stats[0].hits, 1);
        // Flow-level enforcement counters are distinct from packet hits.
        rules.record_endpoint_policy_flow("udp-v6-endpoint", true, true);
        rules.record_endpoint_policy_flow("udp-v6-endpoint", false, true);
        let stats = rules.endpoint_policy_stats();
        assert_eq!(stats[0].matched_flows, 2);
        assert_eq!(stats[0].blocked_flows, 1);
        assert_eq!(stats[0].would_block_flows, 1);
        let _ = rules.evaluate_with_trace(&c);
        assert_eq!(rules.endpoint_policy_stats()[0].hits, 1);
    }

    #[test]
    fn endpoint_policy_accepts_bare_addresses_as_host_endpoints() {
        let cfg = Config {
            endpoint_policies: vec![EndpointPolicyConfig {
                id: "bare-address".into(),
                action: Action::Drop,
                dst_cidrs: vec!["198.51.100.90".into(), "2001:db8::99".into()],
                dst_ports: vec![443],
                transports: vec!["tcp".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, None);
        c.dst = "198.51.100.90".parse().unwrap();
        assert_eq!(rules.evaluate(&c).action, Action::Drop);
        c.dst = "2001:db8::99".parse().unwrap();
        assert_eq!(rules.evaluate(&c).action, Action::Drop);
    }

    #[test]
    fn allowlist_precedes_endpoint_policy_even_without_allow_overrides() {
        let mut cfg = Config {
            endpoint_policies: vec![EndpointPolicyConfig {
                id: "deny-endpoint".into(),
                action: Action::Drop,
                dst_cidrs: vec!["198.51.100.77/32".into()],
                dst_ports: vec![443],
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.policy.allowlist_cidrs = vec!["198.51.100.77/32".into()];
        cfg.policy.allow_overrides = false;
        let rules = Rules::from_config(&cfg).unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, None);
        c.dst = "198.51.100.77".parse().unwrap();
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.matched_rule.as_deref(), Some("global:allowlist"));
    }

    #[test]
    fn legacy_vmess_suspected_rule_matches_opaque_encrypted_stream() {
        let mut m = MatchConfig::default();
        m.protocols = vec!["vmess-suspected".into()];
        m.min_confidence = 0.1;
        let rules = Rules::from_config(&config_with_rules(vec![rule(
            "legacy-vmess-rule",
            10,
            Action::Monitor,
            m,
        )]))
        .unwrap();
        let finding = Finding::new(
            "opaque-encrypted-stream",
            crate::dpi::CAT_OBFUSCATION,
            0.16,
            vec!["bounded opaque stream".into()],
        );
        let findings = [finding];
        let protocols = vec!["opaque-encrypted-stream".to_string()];
        let categories = std::collections::BTreeMap::new();
        let mut c = ctx(&protocols, &categories, None);
        c.findings = &findings;
        let d = rules.evaluate(&c);
        assert_eq!(d.action, Action::Monitor);
        assert_eq!(d.matched_rule.as_deref(), Some("legacy-vmess-rule"));
        assert_eq!(
            d.matched_protocol.as_deref(),
            Some("opaque-encrypted-stream")
        );
    }

    #[test]
    fn direction_filter() {
        let mut m = MatchConfig::default();
        m.direction = DirectionMatch::ServerToClient;
        let rules = Rules::from_config(&config_with_rules(vec![rule(
            "reverse",
            10,
            Action::Drop,
            m,
        )]))
        .unwrap();
        let protocols = vec![];
        let categories = std::collections::BTreeMap::new();
        let d = rules.evaluate(&ctx(&protocols, &categories, None));
        assert_eq!(d.action, Action::Allow);
    }
}
