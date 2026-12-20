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
use crate::flow::FlowSnapshot;
use crate::packet::PcapReader;
use crate::rules::RuleStore;
use crate::telemetry::{DetectionEvent, MetricsSnapshot, Telemetry};

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub pcap: String,
    pub records: u64,
    pub link_types: Vec<String>,
    pub metrics: MetricsSnapshot,
    pub flows: Vec<FlowSnapshot>,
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
    let mut records = 0u64;
    let mut link_types = BTreeSet::new();
    while let Some(record) = reader.next_record()? {
        records += 1;
        link_types.insert(record.link_type.name().to_string());
        engine.process_link_frame(record.link_type, &record.data, record.timestamp);
        if !on_record(records) {
            return Ok(None);
        }
    }
    engine.maintenance();
    let limit = limit.clamp(1, 10_000);
    Ok(Some(InspectReport {
        pcap: label.to_string(),
        records,
        link_types: link_types.into_iter().collect(),
        flows: engine.snapshot_flows(limit),
        events: engine.telemetry().events.recent(limit),
        metrics: engine.telemetry().metrics.snapshot(engine.active_flows()),
    }))
}

pub fn inspect_path(path: &Path, config: Config, limit: usize) -> Result<InspectReport> {
    inspect_with(path, config, limit, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("inspection ended without a report"))
}
