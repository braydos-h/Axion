//! Reusable offline pcap/pcapng analysis. Shared by `axion inspect`, the
//! console's PCAP Lab and the read-only local workbench.

use std::collections::BTreeSet;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::{Config, Mode};
use crate::engine::Engine;
use crate::flow::{FinalFlowRecord, FlowSnapshot};
use crate::packet::PcapReader;
use crate::rules::RuleStore;
use crate::telemetry::{DetectionEvent, MetricsSnapshot, Telemetry};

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
    pub processing_ms: u64,
    pub events: Vec<DetectionEvent>,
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
    let started = std::time::Instant::now();
    let mut records = 0u64;
    let mut link_types = BTreeSet::new();
    while let Some(record) = reader.next_record()? {
        records += 1;
        link_types.insert(record.link_type.name().to_string());
        engine.process_link_frame(record.link_type, &record.data, record.timestamp);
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
    let flow_records: Vec<FinalFlowRecord> = engine
        .final_flow_records()
        .into_iter()
        .take(limit)
        .collect();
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
        processing_ms: started.elapsed().as_millis() as u64,
        events: engine.telemetry().events.recent(limit),
        metrics,
    }))
}

pub fn inspect_path(path: &Path, config: Config, limit: usize) -> Result<InspectReport> {
    inspect_with(path, config, limit, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("inspection ended without a report"))
}
