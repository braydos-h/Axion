//! The analysis pipeline shared by passive capture, NFQUEUE inline mode and
//! offline pcap inspection.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use parking_lot::{Mutex, RwLock};

use crate::config::{Action, Config, Mode};
use crate::detection;
use crate::dpi::{AnalysisInput, Classifier};
use crate::flow::{unix_ms, Endpoint, FlowContext, FlowTable};
use crate::packet::{self, FragmentCache, IpProtocol, LinkType, PacketView, ParseOutcome};
use crate::rules::{PolicySnapshot, RuleContext, RuleStore};
use crate::telemetry::{DetectionEvent, Telemetry};

#[derive(Debug, Clone)]
pub struct ProcessingResult {
    pub action: Action,
    pub blocked: bool,
    pub matched_rule: Option<String>,
    pub flow_id: Option<u64>,
    pub reason: String,
    /// Set when the packet could not be parsed as a supported L3 frame. The
    /// enforcement loop uses this to honor fail-closed mode instead of
    /// accepting parser-rejected traffic by default.
    pub malformed: bool,
}

impl ProcessingResult {
    fn allow(reason: impl Into<String>) -> Self {
        Self {
            action: Action::Allow,
            blocked: false,
            matched_rule: None,
            flow_id: None,
            reason: reason.into(),
            malformed: false,
        }
    }

    fn malformed(reason: impl Into<String>) -> Self {
        Self {
            malformed: true,
            ..Self::allow(reason)
        }
    }
}

pub struct Engine {
    flows: Arc<FlowTable>,
    fragments: Mutex<FragmentCache>,
    rules: Arc<RuleStore>,
    telemetry: Arc<Telemetry>,
    classifier: Classifier,
    mode: AtomicU8,
    dry_run: AtomicBool,
    can_enforce: AtomicBool,
    backend: RwLock<String>,
    capture_source: RwLock<String>,
    capture_workers: AtomicU64,
    // Clock: live uses a monotonic Instant anchored to wall time at startup;
    // replay uses capture timestamps (clamped monotonic; missing inherits the
    // previous capture time). Results therefore do not depend on replay speed.
    replay_clock: AtomicBool,
    replay_seen: AtomicBool,
    replay_last_ms: AtomicU64,
    replay_first_ms: AtomicU64,
    replay_base: Instant,
    live_started: Instant,
    live_started_ms: u64,
    traffic_source: RwLock<String>,
    default_interface: RwLock<Option<String>>,
    interface_zones: RwLock<BTreeMap<String, String>>,
}

impl Engine {
    pub fn new(
        config: Arc<Config>,
        rules: Arc<RuleStore>,
        telemetry: Arc<Telemetry>,
        can_enforce: bool,
        backend: impl Into<String>,
    ) -> Result<Arc<Self>> {
        Self::new_with_classifier(
            config,
            rules,
            telemetry,
            can_enforce,
            backend,
            Classifier::new(),
        )
    }

    pub fn new_with_classifier(
        config: Arc<Config>,
        rules: Arc<RuleStore>,
        telemetry: Arc<Telemetry>,
        can_enforce: bool,
        backend: impl Into<String>,
        classifier: Classifier,
    ) -> Result<Arc<Self>> {
        if config.general.mode == Mode::Enforce && !can_enforce {
            bail!("enforce mode requires the inline NFQUEUE backend");
        }
        let mode = match config.general.mode {
            Mode::Monitor => 0,
            Mode::Enforce => 1,
        };
        Ok(Arc::new(Self {
            flows: Arc::new(FlowTable::new(
                config.general.max_flows,
                config.general.max_reassembly_bytes,
            )),
            fragments: Mutex::new(FragmentCache::new(
                config.general.max_fragment_sets,
                config.general.max_fragment_bytes,
                std::time::Duration::from_secs(config.general.fragment_timeout_seconds),
            )),
            telemetry,
            rules,
            classifier,
            dry_run: AtomicBool::new(config.general.dry_run),
            can_enforce: AtomicBool::new(can_enforce),
            backend: RwLock::new(backend.into()),
            capture_source: RwLock::new("none".to_string()),
            capture_workers: AtomicU64::new(0),
            mode: AtomicU8::new(mode),
            replay_clock: AtomicBool::new(false),
            replay_seen: AtomicBool::new(false),
            replay_last_ms: AtomicU64::new(0),
            replay_first_ms: AtomicU64::new(0),
            replay_base: Instant::now(),
            live_started: Instant::now(),
            live_started_ms: unix_ms(),
            traffic_source: RwLock::new("live".to_string()),
            default_interface: RwLock::new(None),
            interface_zones: RwLock::new(BTreeMap::new()),
        }))
    }

    pub fn set_traffic_source(&self, source: &str) {
        let source = source.trim();
        *self.traffic_source.write() = if source.is_empty() {
            "live".to_string()
        } else {
            source.to_string()
        };
    }

    pub fn traffic_source(&self) -> String {
        self.traffic_source.read().clone()
    }

    pub fn set_default_interface(&self, interface: Option<String>) {
        *self.default_interface.write() = interface;
    }

    pub fn set_interface_zones(&self, zones: BTreeMap<String, String>) {
        *self.interface_zones.write() = zones;
    }

    pub fn zone_for_interface(&self, interface: &str) -> Option<String> {
        self.interface_zones.read().get(interface).cloned()
    }

    fn resolve_context(&self, mut context: FlowContext) -> FlowContext {
        if context.traffic_source.trim().is_empty() {
            context.traffic_source = self.traffic_source();
        }
        if context.interface.is_none() {
            context.interface = self.default_interface.read().clone();
        }
        if context.zone.is_none() {
            if let Some(interface) = context.interface.as_deref() {
                context.zone = self.zone_for_interface(interface);
            }
        }
        context
    }

    /// Use capture timestamps as the engine clock. Called by offline replay
    /// (`inspect`, PCAP Lab, policy simulation) before processing records.
    pub fn set_replay_clock(&self, enabled: bool) {
        self.replay_clock.store(enabled, Ordering::Relaxed);
    }

    pub fn replay_clock_enabled(&self) -> bool {
        self.replay_clock.load(Ordering::Relaxed)
    }

    /// Monotonic wall-anchored time in the live pipeline; capture time in replay.
    pub fn now_ms(&self) -> u64 {
        if self.replay_clock.load(Ordering::Relaxed) {
            self.replay_last_ms.load(Ordering::Relaxed)
        } else {
            self.live_started_ms
                .saturating_add(self.live_started.elapsed().as_millis() as u64)
        }
    }

    fn packet_now_ms(&self, timestamp: Option<SystemTime>) -> u64 {
        if !self.replay_clock.load(Ordering::Relaxed) {
            return self.now_ms();
        }
        let raw = timestamp.and_then(system_time_to_ms);
        if raw.is_none() && !self.replay_seen.load(Ordering::Relaxed) {
            return 0;
        }
        let last = self.replay_last_ms.load(Ordering::Relaxed);
        let mut now = match raw {
            // Missing timestamp inherits the previous capture time.
            None => last,
            // Backwards timestamps are clamped so durations never go negative
            // and replay order stays reproducible. Identical timestamps are valid.
            Some(ts) if self.replay_seen.load(Ordering::Relaxed) => ts.max(last),
            Some(ts) => ts,
        };
        if now == 0 && self.replay_seen.load(Ordering::Relaxed) {
            now = last;
        }
        if !self.replay_seen.swap(true, Ordering::Relaxed) {
            self.replay_first_ms.store(now, Ordering::Relaxed);
            self.replay_last_ms.store(now, Ordering::Relaxed);
        } else if now > last {
            self.replay_last_ms.store(now, Ordering::Relaxed);
        }
        now
    }

    fn instant_for_ms(&self, now_ms: u64) -> Instant {
        if self.replay_clock.load(Ordering::Relaxed) {
            let first = self.replay_first_ms.load(Ordering::Relaxed);
            self.replay_base + Duration::from_millis(now_ms.saturating_sub(first))
        } else {
            Instant::now()
        }
    }

    pub fn config(&self) -> Arc<Config> {
        self.rules.snapshot().config.clone()
    }

    pub fn flows(&self) -> &Arc<FlowTable> {
        &self.flows
    }

    pub fn rules(&self) -> &Arc<RuleStore> {
        &self.rules
    }

    pub fn telemetry(&self) -> &Arc<Telemetry> {
        &self.telemetry
    }

    pub fn mode(&self) -> Mode {
        if self.mode.load(Ordering::Relaxed) == 1 {
            Mode::Enforce
        } else {
            Mode::Monitor
        }
    }

    pub fn set_mode(&self, mode: Mode) -> Result<()> {
        if mode == Mode::Enforce && !self.can_enforce() {
            bail!("cannot enable enforcement: NFQUEUE backend is not active");
        }
        self.mode.store(
            match mode {
                Mode::Monitor => 0,
                Mode::Enforce => 1,
            },
            Ordering::Relaxed,
        );
        Ok(())
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run.load(Ordering::Relaxed)
    }

    pub fn set_dry_run(&self, value: bool) {
        self.dry_run.store(value, Ordering::Relaxed);
    }

    pub fn can_enforce(&self) -> bool {
        self.can_enforce.load(Ordering::Relaxed)
    }

    /// Called by the runtime when the inline NFQUEUE backend is attached or
    /// detached. Passive capture can never flip this to true.
    pub fn set_can_enforce(&self, value: bool) {
        self.can_enforce.store(value, Ordering::Relaxed);
    }

    pub fn backend(&self) -> String {
        self.backend.read().clone()
    }

    pub fn set_backend(&self, backend: impl Into<String>) {
        *self.backend.write() = backend.into();
    }

    pub fn set_capture_info(&self, source: impl Into<String>, workers: usize) {
        *self.capture_source.write() = source.into();
        self.capture_workers
            .store(workers as u64, Ordering::Relaxed);
    }

    pub fn capture_source(&self) -> String {
        self.capture_source.read().clone()
    }

    pub fn capture_workers(&self) -> usize {
        self.capture_workers.load(Ordering::Relaxed) as usize
    }

    pub fn enforcement_active(&self) -> bool {
        self.can_enforce() && self.mode() == Mode::Enforce && !self.dry_run()
    }

    /// Process an Ethernet (or other pcap link-type) frame.
    pub fn process_link_frame(
        &self,
        link_type: LinkType,
        data: &[u8],
        timestamp: Option<SystemTime>,
    ) -> ProcessingResult {
        self.process_link_frame_with_context(link_type, data, timestamp, FlowContext::default())
    }

    pub fn process_link_frame_with_context(
        &self,
        link_type: LinkType,
        data: &[u8],
        timestamp: Option<SystemTime>,
        context: FlowContext,
    ) -> ProcessingResult {
        let now = self.packet_now_ms(timestamp);
        self.telemetry.metrics.record_packet_at(data.len(), now);
        let outcome = packet::parse_link_frame(link_type, data, timestamp);
        let context = self.resolve_context(context);
        let (result, event) = self.handle_outcome(outcome, data.len(), now, &context);
        self.finish(result, event)
    }

    /// Process a raw L3 packet, as delivered by NFQUEUE.
    pub fn process_l3_frame(&self, data: &[u8], timestamp: Option<SystemTime>) -> ProcessingResult {
        self.process_l3_frame_with_context(data, timestamp, FlowContext::default())
    }

    pub fn process_l3_frame_with_context(
        &self,
        data: &[u8],
        timestamp: Option<SystemTime>,
        context: FlowContext,
    ) -> ProcessingResult {
        let now = self.packet_now_ms(timestamp);
        self.telemetry.metrics.record_packet_at(data.len(), now);
        let outcome = packet::parse_l3(data, timestamp);
        let context = self.resolve_context(context);
        let (result, event) = self.handle_outcome(outcome, data.len(), now, &context);
        self.finish(result, event)
    }

    fn finish(&self, result: ProcessingResult, event: Option<DetectionEvent>) -> ProcessingResult {
        self.telemetry.metrics.record_verdict(result.blocked);
        if let Some(event) = event {
            self.telemetry.metrics.record_detection();
            let log_detections = self.rules.snapshot().config.telemetry.log_detections;
            if log_detections {
                if event.blocked {
                    tracing::warn!(
                        flow_id = event.flow_id,
                        src = %event.src,
                        dst = %event.dst,
                        protocols = ?event.protocols,
                        confidence = event.confidence,
                        rule = ?event.matched_rule,
                        "blocked traffic"
                    );
                } else {
                    tracing::info!(
                        flow_id = event.flow_id,
                        src = %event.src,
                        dst = %event.dst,
                        protocols = ?event.protocols,
                        confidence = event.confidence,
                        action = %event.action,
                        sni = ?event.sni,
                        "detection event"
                    );
                }
            }
            self.telemetry.events.push(event);
        }
        result
    }

    fn handle_outcome(
        &self,
        outcome: ParseOutcome<'_>,
        wire_len: usize,
        now: u64,
        context: &FlowContext,
    ) -> (ProcessingResult, Option<DetectionEvent>) {
        match outcome {
            ParseOutcome::Packet(packet) => self.process_packet(&packet, wire_len, now, context),
            ParseOutcome::Fragment(fragment) => {
                let (complete, dropped_delta) = {
                    let mut cache = self.fragments.lock();
                    let before = cache.dropped();
                    let complete = cache.insert(&fragment, self.instant_for_ms(now));
                    (complete, cache.dropped().saturating_sub(before))
                };
                self.telemetry.metrics.record_fragment_drops(dropped_delta);
                if let Some(reassembled) = complete {
                    return self.handle_outcome(
                        packet::parse_reassembled(&reassembled),
                        wire_len,
                        now,
                        context,
                    );
                }
                (ProcessingResult::allow("fragment pending"), None)
            }
            ParseOutcome::Unsupported(_) => {
                self.telemetry.metrics.record_unsupported_frame();
                (ProcessingResult::malformed("unsupported frame"), None)
            }
            ParseOutcome::Malformed(err) => {
                self.telemetry.metrics.record_parse_error();
                (
                    ProcessingResult::malformed(format!("malformed packet: {err}")),
                    None,
                )
            }
        }
    }

    fn process_packet(
        &self,
        packet: &PacketView<'_>,
        wire_len: usize,
        now: u64,
        context: &FlowContext,
    ) -> (ProcessingResult, Option<DetectionEvent>) {
        if packet.truncated {
            self.telemetry.metrics.record_packet_truncation();
        }
        let policy = self.rules.snapshot();
        if self.is_bypassed_cidr(&policy, packet.src, packet.dst) {
            return (ProcessingResult::allow("management/allowlist bypass"), None);
        }

        let (entry, _created) = self
            .flows
            .get_or_create_with_context(packet, now, context.clone());
        let mut state = entry.state.lock();
        entry.touch(now);
        // Management-port bypasses protect traffic to/from the management
        // service (the flow's server port), never an arbitrary client source
        // port chosen by the peer. The flow orientation is derived from TCP
        // handshake flags or the first observed packet.
        if state.key.protocol == IpProtocol::TCP && policy.bypass_ports.contains(&state.server.port)
        {
            return (ProcessingResult::allow("management/allowlist bypass"), None);
        }
        let rules = &policy.rules;
        let config = &policy.config;
        let policy_version = policy.version;
        if state.policy_version != policy_version {
            // A successful hot reload starts a new policy generation. Existing
            // flows are re-evaluated instead of inheriting a stale verdict.
            state.policy_version = policy_version;
            state.blocked = false;
            state.decision = None;
        }
        let previous_fingerprint = state.detection_fingerprint;
        let observation = state.observe(packet, wire_len, now);
        if observation.reassembly_truncated {
            self.telemetry.metrics.record_reassembly_truncation();
        }
        if observation.datagram_dropped || observation.datagram_truncated {
            self.telemetry.metrics.record_budget_exhaustion();
        }
        if state.is_terminated() {
            entry.mark_terminated();
        }
        let mut analysis_changed = false;
        let mut current_fingerprint = previous_fingerprint;

        if observation.should_analyze {
            let client_len = state.client_payload().len();
            let server_len = state.server_payload().len();
            let analysis = {
                let input = AnalysisInput {
                    client_payload: state.client_payload(),
                    server_payload: state.server_payload(),
                    client_port: state.client.port,
                    server_port: state.server.port,
                    transport: state.key.protocol,
                    duration_ms: state.duration_ms(now),
                    client_bytes: state.client_bytes,
                    server_bytes: state.server_bytes,
                    observed_at_ms: now,
                };
                self.classifier.analyze(input, &config.detection)
            };
            current_fingerprint = detection::fingerprint(&analysis);
            if analysis.incomplete {
                self.telemetry.metrics.record_parser_truncation();
            }
            analysis_changed = current_fingerprint != previous_fingerprint;
            state.apply_analysis(analysis, client_len, server_len, now);
        }

        // Assessment/fingerprinting is only needed when classification changed;
        // the per-packet hot path reuses the cached fingerprint.
        let assessment = if analysis_changed {
            state.analysis.as_ref().map(|analysis| {
                detection::assess(
                    analysis,
                    rules.detection_enabled(),
                    config.general.monitor_confidence,
                )
            })
        } else {
            None
        };

        let src_endpoint = Endpoint::new(packet.src, packet.src_port());
        let direction = state.direction(&src_endpoint);
        let empty_protocols: Vec<String> = Vec::new();
        let empty_categories: BTreeMap<String, f32> = BTreeMap::new();
        let empty_names: Vec<String> = Vec::new();
        let (protocols, categories, confidence, sni, dns_names, total_bytes, duration_ms) =
            match state.analysis.as_ref() {
                Some(analysis) => (
                    &analysis.detected_protocols,
                    &analysis.category_scores,
                    analysis.max_confidence,
                    analysis.sni.as_deref(),
                    &analysis.dns_names,
                    state.client_bytes + state.server_bytes,
                    state.duration_ms(now),
                ),
                None => (
                    &empty_protocols,
                    &empty_categories,
                    0.0,
                    None,
                    &empty_names,
                    state.client_bytes + state.server_bytes,
                    state.duration_ms(now),
                ),
            };
        let findings = state
            .analysis
            .as_ref()
            .map(|a| a.findings.as_slice())
            .unwrap_or(&[]);
        let analysis = state.analysis.as_ref();
        let tls = analysis.and_then(|a| a.tls.as_ref());
        let mut decision = rules.evaluate(&RuleContext {
            src: packet.src,
            dst: packet.dst,
            src_port: packet.src_port(),
            dst_port: packet.dst_port(),
            transport: state.key.protocol,
            direction,
            protocols,
            categories,
            confidence,
            sni,
            fingerprints: crate::rules::ObservedFingerprints {
                tls_ja3: tls.and_then(|t| t.ja3_hash.as_deref()),
                tls_ja3s: tls.and_then(|t| t.ja3s_hash.as_deref()),
                tls_ja4: tls.and_then(|t| t.ja4.as_deref()),
                quic_ja4: analysis.and_then(|a| a.quic_ja4.as_deref()),
            },
            dns_names,
            total_bytes,
            duration_ms,
            findings,
            proxy_score: state
                .analysis
                .as_ref()
                .map(|a| a.proxy_score)
                .unwrap_or(0.0),
            proxy_transport_score: state
                .analysis
                .as_ref()
                .map(|a| a.proxy_transport_score)
                .unwrap_or(0.0),
            obfuscation_score: state
                .analysis
                .as_ref()
                .map(|a| a.obfuscation_score)
                .unwrap_or(0.0),
            now_ms: now,
        });

        let enforcement = self.enforcement_active();
        // A flow-level block is sticky in the direction sense: reverse packets
        // must not silently re-open a flow when a direction-scoped rule no
        // longer matches. Explicit ALLOW rules/global allowlists may override.
        let explicit_allow = decision.action == Action::Allow && decision.matched_rule.is_some();
        if enforcement && state.blocked && !explicit_allow && !decision.action.is_blocking() {
            if let Some(previous) = state.decision.clone() {
                decision = previous;
            }
        }
        let effective_blocked = enforcement && decision.action.is_blocking();
        let was_blocked = state.blocked;
        let security_new = assessment
            .as_ref()
            .map(|a| a.should_emit && current_fingerprint != previous_fingerprint)
            .unwrap_or(false);
        let action_wants_event =
            decision.log || matches!(decision.action, Action::Log | Action::Monitor);
        let blocking_decision = decision.action.is_blocking();
        let newly_blocked = effective_blocked && !was_blocked;
        let event_hash = if security_new || action_wants_event || blocking_decision {
            let mut hash = current_fingerprint;
            hash = mix_hash(hash, decision.matched_rule.as_deref().unwrap_or("default"));
            hash = mix_hash(hash, &decision.action.to_string());
            if effective_blocked {
                hash ^= 1;
            }
            hash
        } else {
            state.event_fingerprint
        };
        let rule_log_new = action_wants_event && event_hash != state.event_fingerprint;
        let would_block_new =
            !enforcement && blocking_decision && event_hash != state.event_fingerprint;
        let emit = security_new || rule_log_new || newly_blocked || would_block_new;

        let event = if emit {
            let analysis = state.analysis.as_ref();
            let mut evidence: Vec<String> = analysis
                .map(|a| a.evidence.iter().take(12).cloned().collect())
                .unwrap_or_default();
            if !evidence.iter().any(|e| e == &decision.reason) {
                evidence.push(decision.reason.clone());
            }
            let mut protocols = analysis
                .map(|a| a.detected_protocols.clone())
                .unwrap_or_default();
            if protocols.is_empty() {
                if let Some(primary) = analysis.and_then(|a| a.primary_protocol.clone()) {
                    protocols.push(primary);
                }
            }
            let categories = analysis
                .map(|a| {
                    a.category_scores
                        .iter()
                        .filter(|(_, score)| **score > 0.0)
                        .map(|(name, _)| name.clone())
                        .collect()
                })
                .unwrap_or_default();
            let confidence = assessment
                .as_ref()
                .map(|a| {
                    if a.security_relevant {
                        a.security_confidence
                    } else {
                        analysis.map(|x| x.max_confidence).unwrap_or(0.0)
                    }
                })
                .unwrap_or(0.0);
            Some(DetectionEvent {
                id: 0,
                ts_ms: now,
                flow_id: state.id,
                src: packet.src.to_string(),
                dst: packet.dst.to_string(),
                src_port: packet.src_port(),
                dst_port: packet.dst_port(),
                transport: state.key.protocol.to_string(),
                protocols,
                categories,
                confidence,
                proxy_score: analysis.map(|a| a.proxy_score).unwrap_or(0.0),
                evidence,
                matched_rule: decision.matched_rule.clone(),
                action: decision.action.to_string(),
                blocked: effective_blocked,
                mode: self.mode().to_string(),
                sni: analysis.and_then(|a| a.sni.clone()),
                dns_names: analysis.map(|a| a.dns_names.clone()).unwrap_or_default(),
                findings: analysis.map(|a| a.findings.clone()).unwrap_or_default(),
                matched_protocol: decision.matched_protocol.clone(),
                matched_confidence: decision.matched_confidence,
                reason_codes: decision.reason_codes.clone(),
                dns_correlations: Vec::new(),
            })
        } else {
            None
        };

        if analysis_changed {
            self.telemetry.metrics.record_protocols(protocols);
            state.detection_fingerprint = current_fingerprint;
        }
        if emit {
            state.event_fingerprint = event_hash;
            state.detections_emitted = state.detections_emitted.saturating_add(1);
        }
        if newly_blocked {
            self.telemetry.metrics.record_blocked_flow();
        }
        if analysis_changed
            && state.first_finding_ms.is_none()
            && state
                .analysis
                .as_ref()
                .is_some_and(|analysis| !analysis.findings.is_empty())
        {
            state.first_finding_ms = Some(now);
        }
        if observation.should_analyze {
            if let Some(analysis) = state.analysis.as_mut() {
                analysis.compact();
            }
        }
        // Endpoint-policy per-flow counters: count a flow once when its
        // decision transitions to that policy. Actual enforced drops are kept
        // distinct from monitor/dry-run would-block flows.
        if let Some(policy_id) = decision
            .matched_rule
            .as_deref()
            .and_then(|rule| rule.strip_prefix("endpoint:"))
        {
            if state
                .decision
                .as_ref()
                .and_then(|d| d.matched_rule.as_deref())
                != decision.matched_rule.as_deref()
            {
                rules.record_endpoint_policy_flow(
                    policy_id,
                    effective_blocked,
                    decision.action.is_blocking(),
                );
            }
        }
        state.record_decision(decision.clone(), effective_blocked, now);

        let result = ProcessingResult {
            action: decision.action,
            blocked: effective_blocked,
            matched_rule: decision.matched_rule,
            flow_id: Some(state.id),
            reason: decision.reason,
            malformed: false,
        };
        (result, event)
    }

    fn is_bypassed_cidr(&self, policy: &PolicySnapshot, src: IpAddr, dst: IpAddr) -> bool {
        policy
            .bypass_cidrs
            .iter()
            .any(|net| net.contains(&src) || net.contains(&dst))
    }

    /// Periodic maintenance: flow GC, fragment expiry, rate sampling.
    pub fn maintenance(&self) {
        let now = self.now_ms();
        let idle_timeout_ms = self
            .rules
            .snapshot()
            .config
            .general
            .flow_idle_timeout_seconds
            * 1000;
        self.flows.gc(now, idle_timeout_ms);
        self.telemetry
            .metrics
            .set_flow_lifecycle(self.flows.evictions(), self.flows.tuple_reuses());
        {
            let mut fragments = self.fragments.lock();
            let before = fragments.dropped();
            fragments.expire(self.instant_for_ms(now));
            self.telemetry
                .metrics
                .record_fragment_drops(fragments.dropped().saturating_sub(before));
        }
        let active = self.flows.active_flows();
        self.telemetry.metrics.set_active_flows(active);
        self.telemetry
            .metrics
            .set_finalized_flows(self.flows.finalized_total());
        self.telemetry
            .metrics
            .set_finalized_dropped(self.flows.finalized_dropped());
        self.telemetry
            .metrics
            .set_events_dropped(self.telemetry.events.dropped());
        if !self.replay_clock_enabled() {
            self.telemetry
                .metrics
                .sample_operations(active, self.flows.capacity_evictions());
        }
    }

    /// Finalize active flows at EOF without mutating the bounded active view.
    pub fn finalize_active_flows(&self, reason: &str) -> usize {
        self.flows.finalize_active(self.now_ms(), reason)
    }

    pub fn final_flow_records(&self) -> Vec<crate::flow::FinalFlowRecord> {
        self.flows.final_records()
    }

    pub fn snapshot_flows(&self, limit: usize) -> Vec<crate::flow::FlowSnapshot> {
        self.flows.snapshots(limit)
    }

    pub fn active_flows(&self) -> usize {
        self.flows.active_flows()
    }
}

fn system_time_to_ms(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

fn mix_hash(mut hash: u64, value: &str) -> u64 {
    for byte in value.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::rules::RuleStore;
    use crate::telemetry::Telemetry;

    fn engine(mut config: Config) -> Arc<Engine> {
        config.firewall.bypass_cidrs.clear();
        let telemetry = Arc::new(Telemetry::new(10, 1000, 32));
        let rules = RuleStore::new("test.toml".into(), &config).unwrap();
        Engine::new(Arc::new(config), rules, telemetry, true, "test").unwrap()
    }

    fn tcp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        let tcp = &mut frame[34..54];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn enforce_blocks_plaintext_socks5() {
        let mut config = Config::default();
        config.general.mode = Mode::Enforce;
        let engine = engine(config);
        let mut payload = vec![5, 1, 0, 5, 1, 0, 3, 11];
        payload.extend_from_slice(b"example.com");
        payload.extend_from_slice(&443u16.to_be_bytes());
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 443, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(result.blocked, "direct SOCKS5 evidence should auto-block");
        assert!(result.flow_id.is_some());
    }

    #[test]
    fn monitor_never_blocks() {
        let mut config = Config::default();
        config.general.mode = Mode::Monitor;
        let engine = engine(config);
        let mut payload = vec![5, 1, 0, 5, 1, 0, 3, 11];
        payload.extend_from_slice(b"example.com");
        payload.extend_from_slice(&443u16.to_be_bytes());
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 443, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(!result.blocked);
        assert_eq!(result.action, Action::Drop);
        assert_eq!(engine.telemetry.events.len(), 1);
    }

    #[test]
    fn benign_tls_is_allowed() {
        let config = Config::default();
        let engine = engine(config);
        let hello = crate::protocols::test_utils::client_hello(
            "www.example.com",
            &["h2", "http/1.1"],
            0x0304,
        );
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 443, &hello);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(!result.blocked);
        assert_eq!(engine.telemetry.events.len(), 0);
        let flows = engine.snapshot_flows(10);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].sni.as_deref(), Some("www.example.com"));
    }

    #[test]
    fn monitor_mode_logs_would_block_even_without_log_flag() {
        use crate::config::{MatchConfig, RuleConfig};
        let mut config = Config::default();
        config.general.mode = Mode::Monitor;
        config.rules = vec![RuleConfig {
            name: "drop-443".into(),
            priority: 100,
            action: Action::Drop,
            log: false,
            enabled: true,
            matcher: MatchConfig {
                ports: vec![443],
                ..Default::default()
            },
            ..Default::default()
        }];
        let engine = engine(config);
        let hello = crate::protocols::test_utils::client_hello(
            "www.example.com",
            &["h2", "http/1.1"],
            0x0304,
        );
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 443, &hello);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(!result.blocked);
        assert_eq!(result.action, Action::Drop);
        assert_eq!(engine.telemetry.events.len(), 1);
    }

    #[test]
    fn bypass_accepts_management_ports() {
        let mut config = Config::default();
        config.firewall.bypass_tcp_ports = vec![8787];
        let engine = engine(config);
        let mut payload = vec![5, 1, 0, 5, 1, 0, 3, 11];
        payload.extend_from_slice(b"example.com");
        payload.extend_from_slice(&443u16.to_be_bytes());
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 8787, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(!result.blocked);
        assert!(result.reason.contains("bypass"));
    }

    #[test]
    fn source_port_does_not_bypass_management_port_exemption() {
        let mut config = Config::default();
        config.general.mode = Mode::Enforce;
        config.firewall.bypass_tcp_ports = vec![8787];
        let engine = engine(config);
        let mut payload = vec![5, 1, 0, 5, 1, 0, 3, 11];
        payload.extend_from_slice(b"example.com");
        payload.extend_from_slice(&443u16.to_be_bytes());
        // Client chooses source port 8787 to a blocked proxy destination: this
        // must NOT be treated as management traffic.
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 8787, 443, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(result.blocked, "source port 8787 must not bypass rules");
        assert!(!result.reason.contains("bypass"));

        // Destination management port remains exempt (both directions of an
        // existing flow use the flow server port).
        let frame = tcp_frame([192, 0, 2, 1], [198, 51, 100, 2], 50000, 8787, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &frame, None);
        assert!(!result.blocked);
        assert!(result.reason.contains("bypass"));
        let reply = tcp_frame([198, 51, 100, 2], [192, 0, 2, 1], 8787, 50000, &payload);
        let result = engine.process_link_frame(LinkType::Ethernet, &reply, None);
        assert!(!result.blocked);
        assert!(result.reason.contains("bypass"));
    }

    #[test]
    fn malformed_frames_are_allowed_and_counted() {
        let engine = engine(Config::default());
        let result = engine.process_link_frame(LinkType::Ethernet, &[1, 2, 3], None);
        assert!(!result.blocked);
        assert!(result.malformed);
        let status = engine.telemetry.metrics.snapshot(0);
        assert_eq!(status.parse_errors, 1);
    }

    fn ipv6_udp_l3(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0u8; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src);
        packet[24..40].copy_from_slice(&dst);
        packet[40..42].copy_from_slice(&sport.to_be_bytes());
        packet[42..44].copy_from_slice(&dport.to_be_bytes());
        packet[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    fn endpoint_policy_config(mode: Mode) -> Config {
        use crate::config::EndpointPolicyConfig;
        let mut config = Config::default();
        config.general.mode = mode;
        config.endpoint_policies = vec![EndpointPolicyConfig {
            id: "udp-v6".into(),
            description: "IPv6 UDP enrolled endpoint".into(),
            action: Action::Drop,
            dst_cidrs: vec!["2001:db8::42/128".into()],
            dst_ports: vec![8388],
            transports: vec!["udp".into()],
            source: "test".into(),
            owner: "test".into(),
            scope: "test".into(),
            reason: "verified endpoint".into(),
            ..Default::default()
        }];
        config
    }

    #[test]
    fn endpoint_policy_enforces_ipv6_udp_and_counts_actual_drops() {
        let enforce_engine = engine(endpoint_policy_config(Mode::Enforce));
        let packet = ipv6_udp_l3(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
            ],
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
            ],
            50000,
            8388,
            b"opaque-udp-payload",
        );
        let result = enforce_engine.process_l3_frame(&packet, None);
        assert!(result.blocked, "IPv6 UDP endpoint policy must drop");
        assert_eq!(result.matched_rule.as_deref(), Some("endpoint:udp-v6"));
        let stats = enforce_engine.rules().current().endpoint_policy_stats();
        assert_eq!(stats[0].matched_flows, 1);
        assert_eq!(stats[0].blocked_flows, 1);
        assert_eq!(stats[0].would_block_flows, 0);
        // A TCP flow to the same endpoint is outside the UDP transport scope.
        let mut config = endpoint_policy_config(Mode::Enforce);
        config.endpoint_policies[0].transports = vec!["tcp".into()];
        let tcp_scoped = engine(config);
        let result = tcp_scoped.process_l3_frame(&packet, None);
        assert!(
            !result.blocked,
            "UDP must not match a TCP-scoped endpoint policy"
        );
    }

    #[test]
    fn endpoint_policy_expiry_uses_deterministic_replay_clock() {
        let mut config = endpoint_policy_config(Mode::Enforce);
        config.endpoint_policies[0].expires_ms = Some(1_700_000_000_500);
        let engine = engine(config);
        engine.set_replay_clock(true);
        let before = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_000);
        let after = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_001_000);
        let packet = ipv6_udp_l3(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
            ],
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
            ],
            50000,
            8388,
            b"before-expiry",
        );
        let result = engine.process_l3_frame(&packet, Some(before));
        assert!(result.blocked, "policy must apply before expires_ms");
        let expired_packet = ipv6_udp_l3(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11,
            ],
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
            ],
            50001,
            8388,
            b"after-expiry",
        );
        let result = engine.process_l3_frame(&expired_packet, Some(after));
        assert!(
            !result.blocked,
            "expired policy must be inert using capture clock"
        );
        let stats = engine.rules().current().endpoint_policy_stats();
        assert_eq!(stats[0].matched_flows, 1);
        assert_eq!(stats[0].blocked_flows, 1);
    }

    #[test]
    fn endpoint_policy_monitor_counts_would_block_not_actual_drop() {
        let engine = engine(endpoint_policy_config(Mode::Monitor));
        let packet = ipv6_udp_l3(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
            ],
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
            ],
            50000,
            8388,
            b"opaque-udp-payload",
        );
        let result = engine.process_l3_frame(&packet, None);
        assert!(!result.blocked);
        assert_eq!(result.action, Action::Drop);
        let stats = engine.rules().current().endpoint_policy_stats();
        assert_eq!(stats[0].matched_flows, 1);
        assert_eq!(stats[0].blocked_flows, 0);
        assert_eq!(stats[0].would_block_flows, 1);
    }
}
