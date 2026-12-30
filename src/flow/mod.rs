//! Stateful bidirectional flow tracking with bounded TCP reassembly.

#![forbid(unsafe_code)]

pub mod reassembly;

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::dpi::{Finding, FlowAnalysis};
use crate::packet::{IpProtocol, PacketView, L4};
use crate::rules::Decision;
use reassembly::TcpReassembler;

/// Maximum number of UDP datagrams retained per direction. The flattened
/// payload is separately capped at `protocols::MAX_INSPECT_BYTES`.
pub const MAX_UDP_DATAGRAMS: usize = 16;

pub type FinalFlowListener = Arc<dyn Fn(&FinalFlowRecord) + Send + Sync>;

/// Context attached to a flow from the first packet's capture source. Used by
/// traffic history without adding locks to packet parsing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowContext {
    #[serde(default)]
    pub traffic_source: String,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub low: Endpoint,
    pub high: Endpoint,
    pub protocol: IpProtocol,
}

impl FlowKey {
    pub fn new(src: Endpoint, dst: Endpoint, protocol: IpProtocol) -> Self {
        if src <= dst {
            Self {
                low: src,
                high: dst,
                protocol,
            }
        } else {
            Self {
                low: dst,
                high: src,
                protocol,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub should_analyze: bool,
    pub new_data: bool,
    pub first_packet: bool,
    pub reassembly_truncated: bool,
    pub datagram_dropped: bool,
    pub datagram_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FinalFlowRecord {
    pub snapshot: FlowSnapshot,
    pub reason: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ActionTransition {
    pub ts_ms: u64,
    pub action: String,
    pub matched_rule: Option<String>,
    pub reason: String,
    pub matched_protocol: Option<String>,
    pub matched_confidence: Option<f32>,
    pub blocked: bool,
}

pub struct FlowState {
    pub id: u64,
    pub key: FlowKey,
    pub client: Endpoint,
    pub server: Endpoint,
    pub context: FlowContext,
    pub started_ms: u64,
    pub last_seen_ms: u64,
    pub client_packets: u64,
    pub server_packets: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub packet_sizes: [u64; 8],
    pub tcp_flags_seen: u8,
    pub client_fin: bool,
    pub server_fin: bool,
    pub saw_reset: bool,
    tcp: [TcpReassembler; 2],
    /// Bounded window of the newest datagram payload lengths per direction;
    /// parser input uses the flattened prefix below instead of duplicating
    /// every datagram's bytes.
    datagram_window: [VecDeque<usize>; 2],
    /// Flattened bounded prefix for existing parsers.
    datagram_prefix: [Vec<u8>; 2],
    pub datagrams_dropped: u64,
    pub datagrams_truncated: u64,
    saw_data: bool,
    syn_seq: [Option<u32>; 2],
    pub analysis: Option<FlowAnalysis>,
    analyzed_client_len: usize,
    analyzed_server_len: usize,
    analysis_runs: u32,
    last_analysis_ms: u64,
    pub decision: Option<Decision>,
    pub blocked: bool,
    pub first_finding_ms: Option<u64>,
    pub first_decision_ms: Option<u64>,
    pub action_transitions: Vec<ActionTransition>,
    pub detection_fingerprint: u64,
    pub event_fingerprint: u64,
    pub detections_emitted: u64,
    pub policy_version: u64,
    pub packets: u64,
}

impl FlowState {
    fn new_with_context(
        id: u64,
        key: FlowKey,
        client: Endpoint,
        server: Endpoint,
        now_ms: u64,
        max_reassembly: usize,
        context: FlowContext,
    ) -> Self {
        Self {
            id,
            key,
            client,
            server,
            context,
            started_ms: now_ms,
            last_seen_ms: now_ms,
            client_packets: 0,
            server_packets: 0,
            client_bytes: 0,
            server_bytes: 0,
            packet_sizes: [0; 8],
            tcp_flags_seen: 0,
            client_fin: false,
            server_fin: false,
            saw_reset: false,
            tcp: [
                TcpReassembler::new(max_reassembly),
                TcpReassembler::new(max_reassembly),
            ],
            datagram_window: [VecDeque::new(), VecDeque::new()],
            datagram_prefix: [Vec::new(), Vec::new()],
            datagrams_dropped: 0,
            datagrams_truncated: 0,
            saw_data: false,
            syn_seq: [None, None],
            analysis: None,
            analyzed_client_len: 0,
            analyzed_server_len: 0,
            analysis_runs: 0,
            last_analysis_ms: 0,
            decision: None,
            blocked: false,
            first_finding_ms: None,
            first_decision_ms: None,
            action_transitions: Vec::new(),
            detection_fingerprint: 0,
            event_fingerprint: 0,
            detections_emitted: 0,
            policy_version: 0,
            packets: 0,
        }
    }

    pub fn direction(&self, src: &Endpoint) -> Direction {
        if *src == self.client {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        }
    }

    /// True when this packet starts a new connection on a reused 5-tuple.
    fn is_new_connection_syn(&self, packet: &PacketView<'_>) -> bool {
        if self.packets == 0 {
            return false;
        }
        let L4::Tcp(tcp) = &packet.l4 else {
            return false;
        };
        if !tcp.flags.syn() || tcp.flags.ack() {
            return false;
        }
        let src = Endpoint::new(packet.src, packet.src_port());
        let idx = match self.direction(&src) {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        };
        if self.saw_data || self.saw_reset {
            return true;
        }
        match self.syn_seq[idx] {
            Some(seq) if seq == tcp.seq => false,
            Some(_) => true,
            None => self.packets > 0 && self.tcp_flags_seen != 0,
        }
    }

    pub fn observe(
        &mut self,
        packet: &PacketView<'_>,
        wire_len: usize,
        now_ms: u64,
    ) -> Observation {
        let first_packet = self.packets == 0;
        self.packets = self.packets.saturating_add(1);
        self.last_seen_ms = now_ms;
        let src = Endpoint::new(packet.src, packet.src_port());
        let direction = self.direction(&src);
        let idx = match direction {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        };
        if idx == 0 {
            self.client_packets = self.client_packets.saturating_add(1);
            self.client_bytes = self.client_bytes.saturating_add(wire_len as u64);
        } else {
            self.server_packets = self.server_packets.saturating_add(1);
            self.server_bytes = self.server_bytes.saturating_add(wire_len as u64);
        }
        self.packet_sizes[packet_bucket(wire_len)] += 1;

        let mut new_data = false;
        let mut reassembly_truncated = false;
        let mut datagram_dropped = false;
        let mut datagram_truncated = false;
        if let L4::Tcp(tcp) = &packet.l4 {
            self.tcp_flags_seen |= tcp.flags.0;
            if tcp.flags.fin() {
                if idx == 0 {
                    self.client_fin = true;
                } else {
                    self.server_fin = true;
                }
            }
            if tcp.flags.rst() {
                self.saw_reset = true;
            }
            if tcp.flags.syn() {
                self.syn_seq[idx].get_or_insert(tcp.seq);
                self.tcp[idx].observe_syn(tcp.seq);
            }
            if !tcp.payload.is_empty() {
                self.saw_data = true;
                let seq = if tcp.flags.syn() {
                    tcp.seq.wrapping_add(1)
                } else {
                    tcp.seq
                };
                let was_truncated = self.tcp[idx].is_truncated();
                new_data = self.tcp[idx].push(seq, tcp.payload);
                reassembly_truncated = !was_truncated && self.tcp[idx].is_truncated();
            }
        } else if !matches!(&packet.l4, L4::Icmp(_)) {
            let payload = packet.payload();
            if !payload.is_empty() {
                let window = &mut self.datagram_window[idx];
                if window.len() >= MAX_UDP_DATAGRAMS {
                    window.pop_front();
                    self.datagrams_dropped = self.datagrams_dropped.saturating_add(1);
                    datagram_dropped = true;
                }
                let remaining = crate::protocols::MAX_INSPECT_BYTES
                    .saturating_sub(self.datagram_prefix[idx].len());
                if remaining == 0 {
                    self.datagrams_truncated = self.datagrams_truncated.saturating_add(1);
                    datagram_truncated = true;
                } else {
                    if payload.len() > remaining {
                        self.datagrams_truncated = self.datagrams_truncated.saturating_add(1);
                        datagram_truncated = true;
                    }
                    let take = payload.len().min(remaining);
                    self.datagram_prefix[idx].extend_from_slice(&payload[..take]);
                    window.push_back(take);
                    new_data = true;
                }
            }
        }

        let inspect_cap = crate::protocols::MAX_INSPECT_BYTES;
        let client_len = self.client_payload().len().min(inspect_cap);
        let server_len = self.server_payload().len().min(inspect_cap);
        let should_analyze = self.should_analyze(client_len, server_len, now_ms);
        Observation {
            should_analyze,
            new_data,
            first_packet,
            reassembly_truncated,
            datagram_dropped,
            datagram_truncated,
        }
    }

    fn should_analyze(&self, client_len: usize, server_len: usize, now_ms: u64) -> bool {
        if self.blocked {
            return false;
        }
        if self.key.protocol != IpProtocol::TCP
            && self.key.protocol != IpProtocol::UDP
            && self.key.protocol != IpProtocol(50)
        {
            return false;
        }
        if client_len == 0 && server_len == 0 {
            return false;
        }
        let Some(analysis) = &self.analysis else {
            return true;
        };
        let total = client_len + server_len;
        let analyzed = self.analyzed_client_len + self.analyzed_server_len;
        if total <= analyzed {
            return false;
        }
        let growth = total - analyzed;
        if growth == 0 {
            return false;
        }
        // An incomplete handshake must be re-evaluated on new bytes,
        // including a final one-byte terminator, in either direction. Bound
        // how many times one flow can force full reanalysis on tiny growth
        // so a byte-at-a-time incomplete stream cannot amplify CPU.
        if analysis.incomplete && growth >= 1 && (self.analysis_runs < 256 || growth >= 512) {
            return true;
        }
        // Even a short ServerHello carries new evidence after a large
        // ClientHello has already crossed the incremental prefix budget.
        if self.key.protocol == IpProtocol::TCP
            && ((self.analyzed_client_len == 0 && client_len > 0)
                || (self.analyzed_server_len == 0 && server_len > 0))
            && analysis.detected_protocols.iter().any(|p| p == "tls")
        {
            return true;
        }
        // A DNS response arrives in the reverse direction after the query was
        // already classified at high confidence; re-run analysis so answer
        // records (resolved IPs) become available for DNS-flow correlation.
        if analysis.detected_protocols.iter().any(|p| p == "dns") && growth > 0 {
            return true;
        }
        // Short handshakes (greeting -> request -> reply, split headers) are
        // re-evaluated incrementally for every new byte up to a bounded prefix
        // size and bounded run count. Beyond that, growth gates keep CPU
        // bounded while classification is still unstable.
        if total <= 4_096 && growth >= 1 && self.analysis_runs < 256 {
            return true;
        }
        if analysis.max_confidence < 0.90 && growth >= 32 {
            return true;
        }
        if growth >= 1024 {
            return true;
        }
        now_ms.saturating_sub(self.last_analysis_ms) >= 2_000 && growth > 0
    }

    pub fn client_payload(&self) -> &[u8] {
        match self.key.protocol {
            IpProtocol::TCP => self.tcp[0].data(),
            IpProtocol::UDP => &self.datagram_prefix[0],
            _ => &self.datagram_prefix[0],
        }
    }

    pub fn server_payload(&self) -> &[u8] {
        match self.key.protocol {
            IpProtocol::TCP => self.tcp[1].data(),
            IpProtocol::UDP => &self.datagram_prefix[1],
            _ => &self.datagram_prefix[1],
        }
    }

    pub fn reassembly_stats(&self) -> (bool, bool, usize) {
        (
            self.tcp[0].is_truncated(),
            self.tcp[1].is_truncated(),
            self.tcp[0].pending_bytes() + self.tcp[1].pending_bytes(),
        )
    }

    pub fn apply_analysis(
        &mut self,
        mut analysis: FlowAnalysis,
        client_len: usize,
        server_len: usize,
        now_ms: u64,
    ) {
        let mut first_seen: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(previous) = &self.analysis {
            for finding in &previous.findings {
                if finding.time_first_seen_ms != 0 {
                    first_seen.insert(finding.protocol.clone(), finding.time_first_seen_ms);
                }
            }
        }
        for finding in &mut analysis.findings {
            let prior = first_seen.get(&finding.protocol).copied();
            finding.time_first_seen_ms = match (prior, finding.time_first_seen_ms) {
                (Some(old), 0) => old,
                (Some(old), stamp) => old.min(stamp),
                (None, 0) => now_ms,
                (None, stamp) => stamp,
            };
        }
        let inspect_cap = crate::protocols::MAX_INSPECT_BYTES;
        self.analyzed_client_len = client_len.min(inspect_cap);
        self.analyzed_server_len = server_len.min(inspect_cap);
        self.analysis_runs = self.analysis_runs.saturating_add(1);
        self.last_analysis_ms = now_ms;
        self.analysis = Some(analysis);
    }

    pub fn set_decision(&mut self, decision: Decision) {
        self.blocked = decision.action.is_blocking();
        self.decision = Some(decision);
    }

    /// Record a decision and any action/rule transition, bounded to 32 entries.
    pub fn record_decision(&mut self, decision: Decision, effective_blocked: bool, now_ms: u64) {
        let action = decision.action.to_string();
        let changed = self.decision.as_ref().is_none_or(|previous| {
            previous.action != decision.action
                || previous.matched_rule != decision.matched_rule
                || previous.matched_protocol != decision.matched_protocol
        });
        if changed {
            if self.first_decision_ms.is_none() {
                self.first_decision_ms = Some(now_ms);
            }
            if self.action_transitions.len() >= 32 {
                self.action_transitions.remove(0);
            }
            self.action_transitions.push(ActionTransition {
                ts_ms: now_ms,
                action: action.clone(),
                matched_rule: decision.matched_rule.clone(),
                reason: decision.reason.clone(),
                matched_protocol: decision.matched_protocol.clone(),
                matched_confidence: decision.matched_confidence,
                blocked: effective_blocked,
            });
        }
        self.blocked = effective_blocked;
        self.decision = Some(decision);
    }

    pub fn duration_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.started_ms)
    }

    pub fn is_terminated(&self) -> bool {
        self.saw_reset || (self.client_fin && self.server_fin)
    }

    pub fn snapshot(&self, now_ms: u64) -> FlowSnapshot {
        let analysis = self.analysis.as_ref();
        let decision = self.decision.as_ref();
        let tls = analysis.and_then(|a| a.tls.as_ref());
        FlowSnapshot {
            id: self.id,
            findings: analysis.map(|a| a.findings.clone()).unwrap_or_default(),
            datagrams_retained: self.datagram_window[0].len() + self.datagram_window[1].len(),
            datagrams_dropped: self.datagrams_dropped,
            datagrams_truncated: self.datagrams_truncated,
            client: self.client.to_string(),
            server: self.server.to_string(),
            traffic_source: if self.context.traffic_source.is_empty() {
                "live".to_string()
            } else {
                self.context.traffic_source.clone()
            },
            interface: self.context.interface.clone(),
            zone: self.context.zone.clone(),
            client_ip: self.client.ip.to_string(),
            client_port: self.client.port,
            server_ip: self.server.ip.to_string(),
            server_port: self.server.port,
            protocol: self.key.protocol.to_string(),
            started_ms: self.started_ms,
            last_seen_ms: self.last_seen_ms,
            duration_ms: self.duration_ms(now_ms),
            packets: self.packets,
            client_packets: self.client_packets,
            server_packets: self.server_packets,
            client_bytes: self.client_bytes,
            server_bytes: self.server_bytes,
            total_bytes: self.client_bytes + self.server_bytes,
            packet_sizes: self.packet_sizes,
            detected_protocols: analysis
                .map(|a| a.detected_protocols.clone())
                .unwrap_or_default(),
            primary_protocol: analysis.and_then(|a| a.primary_protocol.clone()),
            confidence: analysis.map(|a| a.max_confidence).unwrap_or(0.0),
            proxy_score: analysis.map(|a| a.proxy_score).unwrap_or(0.0),
            incomplete: analysis.map(|a| a.incomplete).unwrap_or(false),
            sni: analysis.and_then(|a| a.sni.clone()),
            alpn: analysis.map(|a| a.alpn.clone()).unwrap_or_default(),
            dns_names: analysis.map(|a| a.dns_names.clone()).unwrap_or_default(),
            dns_queries: analysis.map(|a| a.dns_queries.clone()).unwrap_or_default(),
            dns_answer_ips: analysis
                .map(|a| a.dns_answer_ips.clone())
                .unwrap_or_default(),
            tls_ja3: tls.and_then(|t| t.ja3_hash.clone()),
            tls_ja3_string: tls.and_then(|t| t.ja3.clone()),
            tls_ja3s: tls.and_then(|t| t.ja3s_hash.clone()),
            tls_ja3s_string: tls.and_then(|t| t.ja3s.clone()),
            tls_ja4: tls.and_then(|t| t.ja4.clone()),
            quic_ja4: analysis.and_then(|a| a.quic_ja4.clone()),
            tls_version: analysis.and_then(|a| a.tls_version.clone()),
            tls_offered_version: analysis.and_then(|a| a.tls_offered_version.clone()),
            tls_negotiated_version: analysis.and_then(|a| a.tls_negotiated_version.clone()),
            tls_cipher_count: analysis.map(|a| a.tls_cipher_count).unwrap_or(0),
            tls_extension_count: analysis.map(|a| a.tls_extension_count).unwrap_or(0),
            tls_grease_count: analysis.map(|a| a.tls_grease_count).unwrap_or(0),
            tls_grease: analysis.and_then(|a| a.tls_grease.clone()),
            tls_ech_present: analysis.map(|a| a.tls_ech_present).unwrap_or(false),
            http_method: analysis.and_then(|a| a.http_method.clone()),
            http_host: analysis.and_then(|a| a.http_host.clone()),
            http_target: analysis.and_then(|a| a.http_target.clone()),
            dns_qtype: analysis.and_then(|a| a.dns_qtype.clone()),
            categories: analysis
                .map(|a| a.category_scores.clone())
                .unwrap_or_default(),
            evidence: analysis.map(|a| a.evidence.clone()).unwrap_or_default(),
            action: decision
                .map(|d| d.action.to_string())
                .unwrap_or_else(|| "allow".to_string()),
            matched_rule: decision.and_then(|d| d.matched_rule.clone()),
            matched_protocol: decision.and_then(|d| d.matched_protocol.clone()),
            matched_confidence: decision.and_then(|d| d.matched_confidence),
            reason_codes: decision.map(|d| d.reason_codes.clone()).unwrap_or_default(),
            blocked: self.blocked,
            closed: self.is_terminated(),
            dns_correlations: Vec::new(),
            first_finding_ms: self.first_finding_ms,
            first_decision_ms: self.first_decision_ms,
            action_transitions: self.action_transitions.clone(),
        }
    }
}

fn packet_bucket(len: usize) -> usize {
    match len {
        0..=63 => 0,
        64..=127 => 1,
        128..=255 => 2,
        256..=511 => 3,
        512..=1023 => 4,
        1024..=1499 => 5,
        1500..=8999 => 6,
        _ => 7,
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct FlowSnapshot {
    pub id: u64,
    /// Structured findings carried through snapshots, policy simulation,
    /// Decision Trace, events, APIs and webhooks.
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub datagrams_retained: usize,
    #[serde(default)]
    pub datagrams_dropped: u64,
    #[serde(default)]
    pub datagrams_truncated: u64,
    pub client: String,
    pub server: String,
    /// Explicit traffic provenance (`live`, `replay`, `synthetic`, ...).
    #[serde(default)]
    pub traffic_source: String,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
    pub protocol: String,
    pub started_ms: u64,
    pub last_seen_ms: u64,
    pub duration_ms: u64,
    pub packets: u64,
    pub client_packets: u64,
    pub server_packets: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub total_bytes: u64,
    pub packet_sizes: [u64; 8],
    pub detected_protocols: Vec<String>,
    pub primary_protocol: Option<String>,
    pub confidence: f32,
    pub proxy_score: f32,
    pub incomplete: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub dns_names: Vec<String>,
    pub dns_queries: Vec<String>,
    pub dns_answer_ips: Vec<String>,
    pub tls_ja3: Option<String>,
    pub tls_ja3_string: Option<String>,
    pub tls_ja3s: Option<String>,
    pub tls_ja3s_string: Option<String>,
    pub tls_ja4: Option<String>,
    pub quic_ja4: Option<String>,
    pub tls_version: Option<String>,
    #[serde(default)]
    pub tls_offered_version: Option<String>,
    #[serde(default)]
    pub tls_negotiated_version: Option<String>,
    pub tls_cipher_count: usize,
    pub tls_extension_count: usize,
    pub tls_grease_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_grease: Option<crate::protocols::tls::GreaseValues>,
    pub tls_ech_present: bool,
    pub http_method: Option<String>,
    pub http_host: Option<String>,
    pub http_target: Option<String>,
    pub dns_qtype: Option<String>,
    pub categories: BTreeMap<String, f32>,
    pub evidence: Vec<String>,
    pub action: String,
    pub matched_rule: Option<String>,
    #[serde(default)]
    pub matched_protocol: Option<String>,
    #[serde(default)]
    pub matched_confidence: Option<f32>,
    #[serde(default)]
    pub reason_codes: Vec<String>,
    pub blocked: bool,
    pub closed: bool,
    #[serde(default)]
    pub dns_correlations: Vec<crate::integrations::correlation::FlowDnsCorrelation>,
    #[serde(default)]
    pub first_finding_ms: Option<u64>,
    #[serde(default)]
    pub first_decision_ms: Option<u64>,
    #[serde(default)]
    pub action_transitions: Vec<ActionTransition>,
}

/// Small reassembly counters, never packet data. A stream base can be unknown.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct TcpInspection {
    pub contiguous_bytes: usize,
    pub pending_bytes: usize,
    pub truncated: bool,
    pub expected_sequence: Option<u32>,
    pub base_sequence: Option<u32>,
}

pub struct FlowEntry {
    pub state: Mutex<FlowState>,
    pub last_seen_ms: AtomicU64,
    terminated: AtomicBool,
}

impl FlowEntry {
    pub fn touch(&self, now_ms: u64) {
        self.last_seen_ms.store(now_ms, Ordering::Relaxed);
    }

    pub fn last_seen(&self) -> u64 {
        self.last_seen_ms.load(Ordering::Relaxed)
    }

    pub fn mark_terminated(&self) {
        self.terminated.store(true, Ordering::Relaxed);
    }

    pub fn terminated(&self) -> bool {
        self.terminated.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FinalizedClassification {
    pub primary_protocols: BTreeMap<String, u64>,
    pub unclassified: u64,
    pub other_classified: u64,
}

pub struct FlowTable {
    flows: DashMap<FlowKey, Arc<FlowEntry>>,
    max_flows: usize,
    max_reassembly: usize,
    next_id: AtomicU64,
    eviction_lock: Mutex<()>,
    evictions: AtomicU64,
    capacity_evictions: AtomicU64,
    tuple_reuses: AtomicU64,
    finalized: Mutex<VecDeque<FinalFlowRecord>>,
    finalized_capacity: usize,
    finalized_total: AtomicU64,
    finalized_dropped: AtomicU64,
    finalized_classification: Mutex<FinalizedClassification>,
    final_listeners: RwLock<Vec<FinalFlowListener>>,
}

impl FlowTable {
    pub fn new(max_flows: usize, max_reassembly: usize) -> Self {
        Self {
            flows: DashMap::with_capacity(max_flows.min(16_384)),
            max_flows: max_flows.max(16),
            max_reassembly,
            next_id: AtomicU64::new(1),
            eviction_lock: Mutex::new(()),
            evictions: AtomicU64::new(0),
            capacity_evictions: AtomicU64::new(0),
            tuple_reuses: AtomicU64::new(0),
            finalized: Mutex::new(VecDeque::new()),
            finalized_capacity: 65_536,
            finalized_total: AtomicU64::new(0),
            finalized_dropped: AtomicU64::new(0),
            finalized_classification: Mutex::new(FinalizedClassification::default()),
            final_listeners: RwLock::new(Vec::new()),
        }
    }

    /// Register a nonblocking finalization listener. Listeners are invoked
    /// exactly once per finalized flow instance from `record_final`, outside
    /// the finalized deque lock; they must not block or re-enter the table.
    pub fn add_final_listener(&self, listener: FinalFlowListener) {
        self.final_listeners.write().push(listener);
    }

    pub fn get_or_create(&self, packet: &PacketView<'_>, now_ms: u64) -> (Arc<FlowEntry>, bool) {
        self.get_or_create_with_context(packet, now_ms, FlowContext::default())
    }

    pub fn get_or_create_with_context(
        &self,
        packet: &PacketView<'_>,
        now_ms: u64,
        context: FlowContext,
    ) -> (Arc<FlowEntry>, bool) {
        let context = FlowContext {
            traffic_source: if context.traffic_source.is_empty() {
                "live".to_string()
            } else {
                context.traffic_source
            },
            interface: context.interface,
            zone: context.zone,
        };
        let src = Endpoint::new(packet.src, packet.src_port());
        let dst = Endpoint::new(packet.dst, packet.dst_port());
        let key = FlowKey::new(src, dst, packet.protocol);
        // Orient the flow from TCP handshake flags when present so captures
        // starting with a SYN-ACK still identify the client correctly.
        let (client, server) = match &packet.l4 {
            L4::Tcp(tcp) if tcp.flags.syn() && !tcp.flags.ack() => (src, dst),
            L4::Tcp(tcp) if tcp.flags.syn() && tcp.flags.ack() => (dst, src),
            _ => (src, dst),
        };
        if let Some(entry) = self.flows.get(&key) {
            let entry = Arc::clone(entry.value());
            // Hold the flow lock across check + snapshot + reset so two
            // concurrent SYNs cannot both reset and emit a bogus final record.
            let mut state = entry.state.lock();
            if state.is_new_connection_syn(packet) {
                let old = state.snapshot(now_ms);
                self.record_final(FinalFlowRecord {
                    findings: old.findings.clone(),
                    snapshot: old,
                    reason: "tuple_reuse".to_string(),
                });
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                *state = FlowState::new_with_context(
                    id,
                    key,
                    client,
                    server,
                    now_ms,
                    self.max_reassembly,
                    context.clone(),
                );
                entry.last_seen_ms.store(now_ms, Ordering::Relaxed);
                entry.terminated.store(false, Ordering::Relaxed);
                self.tuple_reuses.fetch_add(1, Ordering::Relaxed);
                drop(state);
                return (entry, true);
            }
            drop(state);
            return (entry, false);
        }
        if self.flows.len() >= self.max_flows {
            self.evict_to_low_watermark();
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut created = false;
        let state = FlowState::new_with_context(
            id,
            key,
            client,
            server,
            now_ms,
            self.max_reassembly,
            context,
        );
        let entry = self
            .flows
            .entry(key)
            .or_insert_with(|| {
                created = true;
                Arc::new(FlowEntry {
                    state: Mutex::new(state),
                    last_seen_ms: AtomicU64::new(now_ms),
                    terminated: AtomicBool::new(false),
                })
            })
            .value()
            .clone();
        (entry, created)
    }

    fn record_final(&self, record: FinalFlowRecord) {
        {
            let mut classification = self.finalized_classification.lock();
            match record.snapshot.primary_protocol.as_deref() {
                Some(id) if crate::protocols::registry::lookup(id).is_some() => {
                    *classification
                        .primary_protocols
                        .entry(id.to_string())
                        .or_default() += 1;
                }
                Some(_) => classification.other_classified += 1,
                None => classification.unclassified += 1,
            }
        }
        self.finalized_total.fetch_add(1, Ordering::Relaxed);
        // Notify registered sinks (history) with the exact
        // final record exactly once, outside all table locks. Listeners only
        // do bounded/nonblocking handoff.
        let listeners = self.final_listeners.read().clone();
        for listener in &listeners {
            listener(&record);
        }
        let mut finalized = self.finalized.lock();
        if finalized.len() >= self.finalized_capacity {
            finalized.pop_front();
            self.finalized_dropped.fetch_add(1, Ordering::Relaxed);
        }
        finalized.push_back(record);
    }

    pub fn final_records(&self) -> Vec<FinalFlowRecord> {
        self.final_records_up_to(usize::MAX)
    }

    pub(crate) fn final_records_up_to(&self, limit: usize) -> Vec<FinalFlowRecord> {
        self.finalized.lock().iter().take(limit).cloned().collect()
    }

    pub fn finalized_total(&self) -> u64 {
        self.finalized_total.load(Ordering::Relaxed)
    }

    pub fn finalized_dropped(&self) -> u64 {
        self.finalized_dropped.load(Ordering::Relaxed)
    }

    pub fn finalized_classification(&self) -> FinalizedClassification {
        self.finalized_classification.lock().clone()
    }

    /// Emit a final record for every active flow (EOF / shutdown) without
    /// losing the bounded active table view used by the console.
    pub fn finalize_active(&self, now_ms: u64, reason: &str) -> usize {
        // Sort by flow id so replay output is deterministic regardless of
        // DashMap shard/hash iteration order.
        let mut entries: Vec<(u64, Arc<FlowEntry>)> = self
            .flows
            .iter()
            .map(|entry| {
                let id = entry.value().state.lock().id;
                (id, Arc::clone(entry.value()))
            })
            .collect();
        entries.sort_by_key(|(id, _)| *id);
        let count = entries.len();
        for (_, entry) in &entries {
            let snapshot = entry.state.lock().snapshot(now_ms);
            self.record_final(FinalFlowRecord {
                findings: snapshot.findings.clone(),
                snapshot,
                reason: reason.to_string(),
            });
        }
        count
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    pub fn capacity(&self) -> usize {
        self.max_flows
    }

    pub fn capacity_evictions(&self) -> u64 {
        self.capacity_evictions.load(Ordering::Relaxed)
    }

    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    pub fn tuple_reuses(&self) -> u64 {
        self.tuple_reuses.load(Ordering::Relaxed)
    }

    pub fn gc(&self, now_ms: u64, idle_timeout_ms: u64) -> usize {
        let _guard = self.eviction_lock.lock();
        let mut expired: Vec<(u64, FlowKey, u64, bool)> = Vec::new();
        for entry in self.flows.iter() {
            let last_seen = entry.value().last_seen();
            let terminated = entry.value().terminated();
            let timeout = if terminated { 2_000 } else { idle_timeout_ms };
            if now_ms.saturating_sub(last_seen) >= timeout {
                let id = entry.value().state.lock().id;
                expired.push((id, *entry.key(), last_seen, terminated));
            }
        }
        expired.sort_by_key(|(id, _, _, _)| *id);
        let mut removed = 0usize;
        for (_id, key, last_seen_before, terminated) in expired {
            // Re-check freshness under the shard write lock: a packet or
            // tuple reuse may have touched the flow after the scan above.
            let removed_entry = match self.flows.entry(key) {
                dashmap::mapref::entry::Entry::Occupied(occ)
                    if occ.get().last_seen() == last_seen_before
                        && occ.get().terminated() == terminated =>
                {
                    Some(occ.remove())
                }
                _ => None,
            };
            if let Some(entry) = removed_entry {
                let snapshot = entry.state.lock().snapshot(now_ms);
                self.record_final(FinalFlowRecord {
                    findings: snapshot.findings.clone(),
                    snapshot,
                    reason: if terminated {
                        "closed".to_string()
                    } else {
                        "idle_timeout".to_string()
                    },
                });
                removed += 1;
            }
        }
        if removed > 0 {
            self.evictions.fetch_add(removed as u64, Ordering::Relaxed);
        }
        removed
    }

    /// Batch capacity eviction: scan once, remove down to a low watermark,
    /// and re-check freshness under the shard lock before removing each flow.
    fn evict_to_low_watermark(&self) {
        let _guard = self.eviction_lock.lock();
        let len = self.flows.len();
        if len < self.max_flows {
            return;
        }
        let target = (self.max_flows * 9 / 10).max(1);
        let remove_count = len.saturating_sub(target).max(1);
        let mut candidates: Vec<(u64, u64, FlowKey)> = self
            .flows
            .iter()
            .map(|entry| {
                (
                    entry.value().last_seen(),
                    entry.value().state.lock().id,
                    *entry.key(),
                )
            })
            .collect();
        candidates.sort_by_key(|(last_seen, id, _)| (*last_seen, *id));
        let mut evicted = 0u64;
        for (last_seen_before, _id, key) in candidates.into_iter().take(remove_count) {
            let removed_entry = match self.flows.entry(key) {
                dashmap::mapref::entry::Entry::Occupied(occ)
                    if occ.get().last_seen() == last_seen_before =>
                {
                    Some(occ.remove())
                }
                _ => None,
            };
            if let Some(entry) = removed_entry {
                let snapshot = entry.state.lock().snapshot(last_seen_before);
                self.record_final(FinalFlowRecord {
                    findings: snapshot.findings.clone(),
                    snapshot,
                    reason: "eviction".to_string(),
                });
                evicted += 1;
            }
        }
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
            self.capacity_evictions
                .fetch_add(evicted, Ordering::Relaxed);
        }
    }

    pub fn clear(&self) {
        self.flows.clear();
    }

    pub fn snapshots(&self, limit: usize) -> Vec<FlowSnapshot> {
        if limit == 0 {
            return Vec::new();
        }
        let now = unix_ms();
        let mut keys: Vec<(u64, u64, FlowKey)> = self
            .flows
            .iter()
            .map(|entry| {
                (
                    entry.value().last_seen(),
                    entry.value().state.lock().id,
                    *entry.key(),
                )
            })
            .collect();
        keys.sort_by_key(|(last_seen, id, _)| {
            (std::cmp::Reverse(*last_seen), std::cmp::Reverse(*id))
        });
        keys.truncate(limit);
        keys.into_iter()
            .filter_map(|(_, _, key)| {
                self.flows
                    .get(&key)
                    .map(|entry| entry.value().state.lock().snapshot(now))
            })
            .collect()
    }

    pub fn snapshots_all(&self) -> Vec<FlowSnapshot> {
        let now = unix_ms();
        self.flows
            .iter()
            .map(|entry| entry.value().state.lock().snapshot(now))
            .collect()
    }

    /// Offline metadata snapshot of actual per-direction TCP reassembly state.
    /// The caller only uses this for bounded, explicitly opened captures.
    pub(crate) fn inspection_by_id(
        &self,
        id: u64,
    ) -> Option<(FlowSnapshot, Option<[TcpInspection; 2]>)> {
        let now = unix_ms();
        for entry in self.flows.iter() {
            let state = entry.value().state.lock();
            if state.id == id {
                let streams = (state.key.protocol == IpProtocol::TCP).then(|| {
                    std::array::from_fn(|index| TcpInspection {
                        contiguous_bytes: state.tcp[index].len(),
                        pending_bytes: state.tcp[index].pending_bytes(),
                        truncated: state.tcp[index].is_truncated(),
                        expected_sequence: state.tcp[index].expected_sequence(),
                        base_sequence: state.tcp[index].base_sequence(),
                    })
                });
                return Some((state.snapshot(now), streams));
            }
        }
        None
    }

    pub fn snapshot_by_id(&self, id: u64) -> Option<FlowSnapshot> {
        let now = unix_ms();
        for entry in self.flows.iter() {
            let state = entry.value().state.lock();
            if state.id == id {
                return Some(state.snapshot(now));
            }
        }
        None
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::SystemTime;

    fn tcp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &'static [u8],
    ) -> PacketView<'static> {
        let tcp = crate::packet::TcpSegment {
            src_port: sport,
            dst_port: dport,
            seq,
            ack: 0,
            flags: crate::packet::TcpFlags(0x18),
            window: 65535,
            payload,
        };
        PacketView {
            timestamp: Some(SystemTime::now()),
            src: IpAddr::V4(Ipv4Addr::from(src)),
            dst: IpAddr::V4(Ipv4Addr::from(dst)),
            protocol: IpProtocol::TCP,
            ttl: 64,
            vlan: None,
            l4: L4::Tcp(tcp),
            truncated: false,
        }
    }

    #[test]
    fn bidirectional_tracking_and_key_canonicalisation() {
        let table = FlowTable::new(100, 65535);
        let a = tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80, 1, b"hello");
        let b = tcp_packet([10, 0, 0, 2], [10, 0, 0, 1], 80, 1234, 1, b"world");
        let (entry, created) = table.get_or_create(&a, 1);
        assert!(created);
        {
            let mut s = entry.state.lock();
            s.observe(&a, 60, 1);
        }
        let (entry2, created2) = table.get_or_create(&b, 2);
        assert!(!created2);
        {
            let mut s = entry2.state.lock();
            s.observe(&b, 60, 2);
            assert_eq!(s.client_payload(), b"hello");
            assert_eq!(s.server_payload(), b"world");
            assert_eq!(s.client, Endpoint::new(a.src, 1234));
        }
        let id1 = entry.state.lock().id;
        let id2 = entry2.state.lock().id;
        assert_eq!(id1, id2);
        assert_eq!(table.active_flows(), 1);
    }

    #[test]
    fn terminated_flows_are_garbage_collected_early() {
        let table = FlowTable::new(100, 65535);
        let p = tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, 0, b"x");
        let (entry, _) = table.get_or_create(&p, 100);
        {
            let mut s = entry.state.lock();
            s.observe(&p, 40, 100);
            assert!(!s.is_terminated());
        }
        entry.mark_terminated();
        assert_eq!(table.gc(3_500, 60_000), 1);
    }

    #[test]
    fn gc_removes_idle_flows() {
        let table = FlowTable::new(100, 65535);
        let p = tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, 0, b"x");
        table.get_or_create(&p, 100);
        assert_eq!(table.gc(100 + 5000, 1000), 1);
        assert_eq!(table.active_flows(), 0);
    }

    #[test]
    fn table_is_bounded() {
        let table = FlowTable::new(16, 65535);
        for i in 0..100u16 {
            let p = tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1000 + i, 80, 0, b"x");
            table.get_or_create(&p, i as u64);
        }
        assert!(table.active_flows() <= 16);
    }

    #[test]
    fn snapshot_contains_metadata() {
        let table = FlowTable::new(100, 65535);
        let p = tcp_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, 0, b"x");
        let (entry, _) = table.get_or_create(&p, 100);
        {
            let mut s = entry.state.lock();
            s.observe(&p, 40, 100);
        }
        let snap = table.snapshots(10);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].client, "10.0.0.1:1");
    }
}
