//! Reusable offline pcap/pcapng analysis. Shared by `axion inspect`, the
//! console's PCAP Lab and the read-only local workbench.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::{Config, Mode};
use crate::engine::Engine;
use crate::flow::{FinalFlowRecord, FinalizedClassification, FlowSnapshot};
use crate::packet::{self, ParseOutcome, PcapReader, PcapRecord, L4};
use crate::rules::RuleStore;
use crate::telemetry::{DetectionEvent, MetricsSnapshot, Telemetry};

/// Maximum per-packet observations retained for offline playback. Processing
/// continues for the complete capture after this limit is reached.
pub const MAX_PACKET_TIMELINE: usize = 1_000;

/// Metadata-only projection at the time this packet was processed. It never
/// contains packet bytes, HTTP targets, names, or credentials.
#[derive(Debug, Clone, Serialize)]
pub struct PacketObservation {
    pub ordinal: u64,
    pub relative_ms: Option<u64>,
    pub captured_bytes: usize,
    pub original_bytes: u32,
    pub link_type: String,
    pub status: String,
    pub truncated: bool,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub transport: Option<String>,
    pub tcp_flags: Option<u8>,
    /// Decoded header values and capture-relative ranges; no raw bytes.
    pub fields: Vec<packet::PacketField>,
    pub direction: Option<&'static str>,
    pub tcp_reassembly: Option<PacketReassembly>,
    pub flow_id: Option<u64>,
    pub protocols: Vec<String>,
    pub confidence: Option<f32>,
    pub findings: Vec<PacketFinding>,
    pub decision: String,
    pub matched_rule: Option<String>,
    /// The finding actually matched by policy; never a flow-level score.
    pub matched_protocol: Option<String>,
    pub matched_confidence: Option<f32>,
    pub decision_reason_codes: Vec<String>,
}

/// Offline-only, post-packet reassembly counters and a conservative observation.
#[derive(Debug, Clone, Serialize)]
pub struct PacketReassembly {
    pub client: crate::flow::TcpInspection,
    pub server: crate::flow::TcpInspection,
    pub segment_observation: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct PacketFinding {
    pub protocol: String,
    pub evidence_strength: String,
    pub confidence: f32,
    pub handshake_stage: String,
    pub reason_codes: Vec<String>,
    pub limitation: String,
    pub auto_action_eligible: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub pcap: String,
    pub records: u64,
    pub link_types: Vec<String>,
    pub metrics: MetricsSnapshot,
    /// One snapshot per finalized flow instance (close, timeout, eviction,
    /// tuple reuse and EOF), independent of the bounded event ring.
    pub flows: Vec<FlowSnapshot>,
    /// Streaming evaluator records with finalization reason, findings and
    /// action transitions.
    pub flow_records: Vec<FinalFlowRecord>,
    pub finalized_total: u64,
    pub finalized_dropped: u64,
    pub finalized_classification: FinalizedClassification,
    pub processing_ms: u64,
    pub events: Vec<DetectionEvent>,
    /// First bounded capture-order observations, not a complete packet archive.
    pub packet_timeline: Vec<PacketObservation>,
    pub packet_timeline_omitted: u64,
}

/// Inspect a capture path with an isolated, monitor-only engine. `on_record`
/// is invoked after every record; returning `false` cancels the job. `None`
/// means the job was cancelled.
pub fn inspect_with<F>(
    path: &Path,
    config: Config,
    limit: usize,
    on_record: F,
) -> Result<Option<InspectReport>>
where
    F: FnMut(u64) -> bool,
{
    let reader = PcapReader::open(path).with_context(|| format!("open pcap {}", path.display()))?;
    inspect_reader(
        reader,
        &path.display().to_string(),
        config,
        limit,
        on_record,
    )
}

/// Inspect an in-memory capture (embedded fixtures, policy simulation).
pub fn inspect_bytes(
    bytes: &[u8],
    label: &str,
    config: Config,
    limit: usize,
) -> Result<InspectReport> {
    let reader = PcapReader::new(Cursor::new(bytes)).context("open embedded capture")?;
    inspect_reader(reader, label, config, limit, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("inspection ended without a report"))
}

fn inspect_reader<R, F>(
    mut reader: PcapReader<R>,
    label: &str,
    config: Config,
    limit: usize,
    mut on_record: F,
) -> Result<Option<InspectReport>>
where
    R: Read,
    F: FnMut(u64) -> bool,
{
    let mut config = config;
    config.general.mode = Mode::Monitor;
    config.general.dry_run = true;
    config.api.enabled = false;
    config.integrations.pihole.enabled = false;
    config.integrations.pihole.password = None;
    config.wireguard.enabled = false;
    let config = Arc::new(config);
    let telemetry = Arc::new(Telemetry::new(
        config.telemetry.history_seconds,
        config.telemetry.sample_interval_ms,
        config.general.event_capacity,
    ));
    let rules = RuleStore::new(std::path::PathBuf::from("<inspect>"), &config)?;
    let engine = Engine::new(
        Arc::clone(&config),
        rules,
        Arc::clone(&telemetry),
        false,
        "pcap-file",
    )?;
    // Offline replay uses capture timestamps for every time-dependent decision.
    engine.set_replay_clock(true);
    engine.set_traffic_source("replay");
    let started = std::time::Instant::now();
    let mut records = 0u64;
    let mut link_types = BTreeSet::new();
    let mut packet_timeline = Vec::new();
    // At most MAX_PACKET_TIMELINE entries: never retained by the live engine.
    let mut previous_streams: BTreeMap<u64, [crate::flow::TcpInspection; 2]> = BTreeMap::new();
    let mut first_timestamp = None;
    while let Some(record) = reader.next_record()? {
        records += 1;
        link_types.insert(record.link_type.name().to_string());
        let result = engine.process_link_frame(record.link_type, &record.data, record.timestamp);
        if packet_timeline.len() < MAX_PACKET_TIMELINE {
            let first = *first_timestamp.get_or_insert(record.timestamp);
            packet_timeline.push(packet_observation(
                &record,
                records,
                first,
                &result,
                &engine,
                &mut previous_streams,
            ));
        }
        // Periodic maintenance lets idle/closed flows finalize on capture time
        // rather than waiting for wall-clock ticks.
        if records.is_multiple_of(256) {
            engine.maintenance();
        }
        if !on_record(records) {
            return Ok(None);
        }
    }
    engine.maintenance();
    engine.finalize_active_flows("eof");
    let limit = limit.clamp(1, 100_000);
    // Bound both exported representations (used by CLI JSON and PCAP Lab) by
    // the requested limit; finalized_total/finalized_dropped still report the
    // complete streaming totals.
    let flow_records = engine.flows().final_records_up_to(limit);
    let flows: Vec<FlowSnapshot> = flow_records
        .iter()
        .map(|record| record.snapshot.clone())
        .collect();
    let finalized_total = engine.flows().finalized_total();
    let finalized_dropped = engine.flows().finalized_dropped();
    engine
        .telemetry()
        .metrics
        .set_finalized_flows(finalized_total);
    engine
        .telemetry()
        .metrics
        .set_finalized_dropped(finalized_dropped);
    engine
        .telemetry()
        .metrics
        .set_events_dropped(engine.telemetry().events.dropped());
    let metrics = engine.telemetry().metrics.snapshot(engine.active_flows());
    Ok(Some(InspectReport {
        pcap: label.to_string(),
        records,
        link_types: link_types.into_iter().collect(),
        flows,
        flow_records,
        finalized_total,
        finalized_dropped,
        finalized_classification: engine.flows().finalized_classification(),
        processing_ms: started.elapsed().as_millis() as u64,
        events: engine.telemetry().events.recent(limit),
        packet_timeline_omitted: records.saturating_sub(packet_timeline.len() as u64),
        packet_timeline,
        metrics,
    }))
}

fn packet_observation(
    record: &PcapRecord,
    ordinal: u64,
    first: Option<std::time::SystemTime>,
    result: &crate::engine::ProcessingResult,
    engine: &Engine,
    previous_streams: &mut BTreeMap<u64, [crate::flow::TcpInspection; 2]>,
) -> PacketObservation {
    let mut observation = PacketObservation {
        ordinal,
        // A backward timestamp cannot be represented by this unsigned API
        // field. Report it as unavailable rather than inventing zero latency.
        relative_ms: first.zip(record.timestamp).and_then(|(start, timestamp)| {
            timestamp
                .duration_since(start)
                .ok()
                .map(|elapsed| elapsed.as_millis().min(u64::MAX as u128) as u64)
        }),
        captured_bytes: record.data.len(),
        original_bytes: record.original_len,
        link_type: record.link_type.name().to_string(),
        status: "unsupported".to_string(),
        truncated: record.data.len() < record.original_len as usize,
        source: None,
        destination: None,
        transport: None,
        tcp_flags: None,
        fields: Vec::new(),
        direction: None,
        tcp_reassembly: None,
        flow_id: result.flow_id,
        protocols: Vec::new(),
        confidence: None,
        findings: Vec::new(),
        decision: result.action.to_string(),
        matched_rule: result.matched_rule.clone(),
        matched_protocol: None,
        matched_confidence: None,
        decision_reason_codes: Vec::new(),
    };
    let mut packet_source = None;
    let mut tcp_segment = None;
    match packet::parse_link_frame(record.link_type, &record.data, record.timestamp) {
        ParseOutcome::Packet(pkt) => {
            observation.status = "decoded".to_string();
            observation.fields = packet::decoded_fields(record.link_type, &record.data, &pkt);
            observation.truncated |= pkt.truncated;
            observation.source = Some(format!("{}:{}", pkt.src, pkt.src_port()));
            observation.destination = Some(format!("{}:{}", pkt.dst, pkt.dst_port()));
            observation.transport = Some(pkt.protocol.to_string());
            packet_source = Some((pkt.src.to_string(), pkt.src_port()));
            if let L4::Tcp(tcp) = pkt.l4 {
                observation.tcp_flags = Some(tcp.flags.0);
                let sequence = if tcp.flags.syn() {
                    tcp.seq.wrapping_add(1)
                } else {
                    tcp.seq
                };
                tcp_segment = Some((sequence, tcp.payload.len()));
            }
        }
        ParseOutcome::Fragment(fragment) => {
            observation.status = "fragment".to_string();
            observation.source = Some(fragment.src.to_string());
            observation.destination = Some(fragment.dst.to_string());
            observation.transport = Some(fragment.protocol.to_string());
        }
        ParseOutcome::Malformed(err) => {
            observation.status = "malformed".to_string();
            observation.truncated |= matches!(err, packet::ParseError::Truncated(_));
        }
        ParseOutcome::Unsupported(_) => {}
    }
    if let Some(flow) = result
        .flow_id
        .and_then(|id| engine.flows().inspection_by_id(id))
    {
        let (flow, streams) = flow;
        let index = packet_source.as_ref().and_then(|(ip, port)| {
            if ip == &flow.client_ip && *port == flow.client_port {
                Some(0)
            } else if ip == &flow.server_ip && *port == flow.server_port {
                Some(1)
            } else {
                None
            }
        });
        observation.direction = index.map(|index| {
            if index == 0 {
                "client_to_server"
            } else {
                "server_to_client"
            }
        });
        if let (Some(id), Some(index), Some(streams), Some((sequence, length))) =
            (result.flow_id, index, streams, tcp_segment)
        {
            let previous = previous_streams.get(&id).map(|prior| prior[index]);
            let segment_observation = classify_segment(previous, sequence, length);
            observation.tcp_reassembly = Some(PacketReassembly {
                client: streams[0],
                server: streams[1],
                segment_observation,
            });
            previous_streams.insert(id, streams);
        }
        observation.matched_protocol = flow.matched_protocol.clone();
        observation.matched_confidence = flow.matched_confidence;
        observation.decision_reason_codes = flow.reason_codes.iter().take(16).cloned().collect();
        observation.protocols = flow.detected_protocols.into_iter().take(16).collect();
        observation.confidence = (!observation.protocols.is_empty()).then_some(flow.confidence);
        observation.findings = flow
            .findings
            .into_iter()
            .take(16)
            .map(|finding| PacketFinding {
                protocol: finding.protocol,
                evidence_strength: finding.evidence_strength,
                confidence: finding.confidence,
                handshake_stage: finding.handshake_stage,
                reason_codes: finding.reason_codes.into_iter().take(16).collect(),
                limitation: finding.limitation,
                auto_action_eligible: finding.auto_action_eligible,
            })
            .collect();
    }
    observation
}

// This compares only observed TCP sequence ranges. It does not compare payload
// bytes and cannot establish whether repeated ranges were retransmitted on wire.
fn classify_segment(
    previous: Option<crate::flow::TcpInspection>,
    seq: u32,
    len: usize,
) -> &'static str {
    if len == 0 {
        return "no_payload";
    }
    let Some(previous) = previous else {
        return "initial_observation";
    };
    if previous.truncated {
        return "unavailable_truncated";
    }
    let Some(expected) = previous.expected_sequence else {
        return "initial_observation";
    };
    if previous
        .base_sequence
        .is_some_and(|base| (seq.wrapping_sub(base) as i32) < 0)
    {
        return "before_observed_stream";
    }
    let relative = seq.wrapping_sub(expected) as i32;
    if relative > 0 {
        "gap_observed"
    } else if relative < 0 && (-(i64::from(relative))) as u64 >= len as u64 {
        "covered_sequence_range"
    } else if relative < 0 {
        "overlapping_sequence_range"
    } else {
        "contiguous_sequence"
    }
}

pub fn inspect_path(path: &Path, config: Config, limit: usize) -> Result<InspectReport> {
    inspect_with(path, config, limit, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("inspection ended without a report"))
}

/// Stream parser observations in capture order, independently of flow policy.
pub fn write_packet_jsonl(path: &Path, mut writer: impl std::io::Write) -> Result<()> {
    use crate::packet::{self, LinkType, ParseError, ParseOutcome, L4};
    use serde_json::{json, Map, Value};

    let mut reader = PcapReader::open(path).context("open capture for packet inspection")?;
    let mut ordinal = 0u64;
    while let Some(record) = reader.next_record()? {
        ordinal += 1;
        let mut fields = Map::new();
        let mut add = |key: &str, value: Value| {
            fields.insert(key.to_string(), value);
        };
        add("capture.captured_bytes", json!(record.data.len()));
        add("capture.original_bytes", json!(record.original_len));
        add("capture.link_type", json!(record.link_type.name()));
        if let Some(ts) = record
            .timestamp
            .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
        {
            add("capture.timestamp_ms", json!(ts.as_millis() as u64));
        }
        if record.link_type == LinkType::Ethernet {
            if let Some((ethertype, vlan)) = packet::ethernet_metadata(&record.data) {
                add("ethernet.ethertype", json!(ethertype));
                if let Some(vlan) = vlan {
                    add("vlan.innermost_id", json!(vlan));
                }
            }
        }
        let outcome = packet::parse_link_frame(record.link_type, &record.data, record.timestamp);
        let (status, truncated) = match outcome {
            ParseOutcome::Packet(pkt) => {
                add("ip.src", json!(pkt.src));
                add("ip.dst", json!(pkt.dst));
                add("ip.transport_protocol", json!(pkt.protocol.0));
                add("ip.ttl", json!(pkt.ttl));
                match pkt.l4 {
                    L4::Tcp(tcp) => {
                        add("tcp.src_port", json!(tcp.src_port));
                        add("tcp.dst_port", json!(tcp.dst_port));
                        add("tcp.sequence", json!(tcp.seq));
                        add("tcp.acknowledgment", json!(tcp.ack));
                        add("tcp.flags", json!(tcp.flags.0));
                    }
                    L4::Udp(udp) => {
                        add("udp.src_port", json!(udp.src_port));
                        add("udp.dst_port", json!(udp.dst_port));
                    }
                    L4::Icmp(icmp) => {
                        add("icmp.type", json!(icmp.icmp_type));
                        add("icmp.code", json!(icmp.code));
                    }
                    L4::Other { .. } => {}
                }
                ("decoded", pkt.truncated)
            }
            ParseOutcome::Fragment(fragment) => {
                add("ip.src", json!(fragment.src));
                add("ip.dst", json!(fragment.dst));
                add("ip.transport_protocol", json!(fragment.protocol.0));
                add("fragment.id", json!(fragment.id));
                add("fragment.offset_bytes", json!(fragment.offset));
                add("fragment.more", json!(fragment.more_fragments));
                ("fragment", false)
            }
            ParseOutcome::Unsupported(_) | ParseOutcome::Malformed(ParseError::Unsupported(_)) => {
                ("unsupported", false)
            }
            ParseOutcome::Malformed(ParseError::Truncated(_)) => ("malformed", true),
            ParseOutcome::Malformed(ParseError::Malformed(_)) => ("malformed", false),
        };
        serde_json::to_writer(
            &mut writer,
            &json!({
                "ordinal": ordinal, "status": status, "fields": fields,
                "truncated": truncated || record.data.len() < record.original_len as usize,
            }),
        )?;
        writeln!(writer)?;
    }
    Ok(())
}
