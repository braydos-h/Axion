//! Read-only query, detail, streaming and export endpoints for the console.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio_stream::wrappers::ReceiverStream;

use crate::config::Mode;
use crate::flow::{Direction, FlowSnapshot};
use crate::packet::IpProtocol;
use crate::rules::{DecisionTrace, RuleContext};
use crate::telemetry::{DetectionEvent, MetricsSnapshot};

use super::integrations as integration_api;
use super::{ApiError, ApiState};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/flows", get(flows))
        .route("/api/v1/flows/{id}", get(flow_detail))
        .route("/api/v1/events", get(events))
        .route("/api/v1/events/{id}", get(event_detail))
        .route("/api/v1/export/flows", get(export_flows))
        .route("/api/v1/export/events", get(export_events))
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct FlowQuery {
    pub q: Option<String>,
    pub protocol: Option<String>,
    pub category: Option<String>,
    pub action: Option<String>,
    pub blocked: Option<bool>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub min_confidence: Option<f32>,
    pub max_confidence: Option<f32>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub sort: Option<String>,
    pub order: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub format: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct EventQuery {
    pub q: Option<String>,
    pub action: Option<String>,
    pub blocked: Option<bool>,
    pub protocol: Option<String>,
    pub category: Option<String>,
    pub rule: Option<String>,
    pub min_confidence: Option<f32>,
    pub max_confidence: Option<f32>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub format: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListResponse<T> {
    items: Vec<T>,
    total: usize,
    limit: usize,
    offset: usize,
    facets: BTreeMap<String, BTreeMap<String, usize>>,
}

async fn overview(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let engine = state.engine.clone();
    let demo_only = state.demo_only;
    let demo_enabled = state.demo.is_some();
    let runtime = state.runtime.clone();
    let state_for_task = state.clone();
    let value = tokio::task::spawn_blocking(move || {
        let status = status_value(&engine, demo_only, demo_enabled, runtime.as_deref());
        let mut flows = engine.flows().snapshots(2_000);
        integration_api::attach_flow_correlations(&state_for_task, &mut flows, None);
        let mut destinations: BTreeMap<String, (usize, u64)> = BTreeMap::new();
        for flow in &flows {
            let name = flow
                .sni
                .clone()
                .or_else(|| flow.http_host.clone())
                .or_else(|| flow.dns_names.first().cloned())
                .unwrap_or_else(|| flow.server_ip.clone());
            let entry = destinations.entry(name).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += flow.total_bytes;
        }
        let mut top: Vec<_> = destinations
            .into_iter()
            .map(|(name, (flows, bytes))| json!({"name": name, "flows": flows, "bytes": bytes}))
            .collect();
        top.sort_by_key(|v| std::cmp::Reverse(v.get("bytes").and_then(Value::as_u64).unwrap_or(0)));
        top.truncate(8);
        let mut action_counts: BTreeMap<String, usize> = BTreeMap::new();
        for flow in &flows {
            *action_counts.entry(flow.action.clone()).or_insert(0) += 1;
        }
        let mut recent_events = engine.telemetry().events.recent(6);
        integration_api::attach_event_correlations(&state_for_task, &mut recent_events, None);
        let mut body = status;
        body["top_destinations"] = json!(top);
        body["flow_actions"] = json!(action_counts);
        body["recent_flows"] = json!(flows.iter().take(6).collect::<Vec<_>>());
        body["recent_events"] = json!(recent_events);
        body["integrations"] = integration_api::overview_summary(&state_for_task);
        body
    })
    .await
    .map_err(|err| ApiError::internal(format!("overview task failed: {err}")))?;
    Ok(Json(value))
}

pub(crate) fn status_value(
    engine: &crate::engine::Engine,
    demo_only: bool,
    demo_enabled: bool,
    runtime: Option<&crate::runtime::Runtime>,
) -> Value {
    let active = engine.active_flows();
    let metrics: MetricsSnapshot = engine.telemetry().metrics.snapshot(active);
    let policy = engine.rules().snapshot();
    let capture = runtime.map(|rt| rt.capture_state());
    let enforcement = runtime.map(|rt| rt.enforcement_state());
    let configured_mode = policy.config.general.mode.to_string();
    let effective_mode = engine.mode().to_string();
    let configured_dry_run = policy.config.general.dry_run;
    let effective_dry_run = engine.dry_run();
    let mut restart_pending = Vec::new();
    if configured_mode != effective_mode {
        restart_pending.push(format!(
            "configured mode {configured_mode} differs from effective mode {effective_mode}"
        ));
    }
    if configured_dry_run != effective_dry_run {
        restart_pending.push(format!(
            "configured dry_run {configured_dry_run} differs from effective dry_run {effective_dry_run}"
        ));
    }
    if policy.config.general.mode == Mode::Enforce && !engine.can_enforce() {
        restart_pending.push(
            "configured enforce mode requires the inline NFQUEUE backend (restart with enforcement)"
                .to_string(),
        );
    }
    let mut body = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": effective_mode,
        "mode_configured": configured_mode,
        "mode_effective": effective_mode,
        "dry_run": effective_dry_run,
        "dry_run_configured": configured_dry_run,
        "restart_pending": !restart_pending.is_empty(),
        "restart_pending_reasons": restart_pending,
        "enforcement_active": engine.enforcement_active(),
        "can_enforce": engine.can_enforce(),
        "backend": engine.backend(),
        "capture_source": engine.capture_source(),
        "capture_workers": engine.capture_workers(),
        "active_flows": active,
        "event_buffer": engine.telemetry().events.len(),
        "uptime_seconds": engine.telemetry().metrics.uptime_seconds(),
        "policy_version": policy.version,
        "auto_block_confidence": policy.config.general.auto_block_confidence,
        "monitor_confidence": policy.config.general.monitor_confidence,
        "detection_enabled": policy.config.detection.enabled,
        "rules": {
            "compiled": policy.rules.rule_count(),
            "total": policy.config.rules.len(),
            "allowlist": policy.rules.allowlist_len(),
            "blocklist": policy.rules.blocklist_len(),
        },
        "metrics": {
            "uptime_seconds": metrics.uptime_seconds,
            "packets_total": metrics.packets_total,
            "bytes_total": metrics.bytes_total,
            "last_packet_ms": metrics.last_packet_ms,
            "allowed_packets": metrics.allowed_packets,
            "dropped_packets": metrics.dropped_packets,
            "parse_errors": metrics.parse_errors,
            "fragment_drops": metrics.fragment_drops,
            "capture_drops": metrics.capture_drops,
            "queue_drops": metrics.queue_drops,
            "enforcement_errors": metrics.enforcement_errors,
            "detections_total": metrics.detections_total,
            "blocked_flows": metrics.blocked_flows,
            "active_flows": metrics.active_flows,
            "parser_truncations": metrics.parser_truncations,
            "reassembly_truncations": metrics.reassembly_truncations,
            "flow_expirations": metrics.flow_expirations,
            "ambiguities": metrics.ambiguities,
            "budget_exhaustions": metrics.budget_exhaustions,
            "finalized_flows": metrics.finalized_flows,
            "flow_reuses": metrics.flow_reuses,
            "pps": metrics.pps,
            "bps": metrics.bps,
            "cpu_percent": metrics.cpu_percent,
            "memory_bytes": metrics.memory_bytes,
            "protocols": metrics.protocols,
        },
        "history": metrics.history,
        "demo_only": demo_only,
        "demo_enabled": demo_enabled,
        "runtime": {
            "available": runtime.is_some(),
            "config_path": runtime.map(|rt| rt.config_path.display().to_string()),
            "config_writable": runtime.is_some_and(|rt| rt.config_writable),
            "state_dir": runtime.and_then(|rt| rt.state_dir.as_ref().map(|p| p.display().to_string())),
            "boot_id": runtime.map(|rt| rt.boot_id.clone()),
            "logs": runtime.map(|rt| rt.logs.len()),
        },
        "capture": capture,
        "enforcement": enforcement,
        "limitations": [
            "Encrypted payloads are not decrypted; only observable metadata and decoded handshakes are classified.",
            "Inline verdicts are per packet; first payload packets or earlier fragments may already have been accepted.",
            "Incomplete or truncated flows can have lower confidence; check the incomplete flag.",
            "Heuristic categories never auto-block without an explicit rule.",
        ],
    });
    if let Some(capture) = runtime.map(|rt| rt.capture_state()) {
        body["capture"]["last_error"] = json!(capture.last_error);
    }
    body
}

async fn stream(State(state): State<ApiState>) -> Response {
    static ACTIVE_STREAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    const MAX_ACTIVE_STREAMS: usize = 32;
    struct StreamGuard;
    impl Drop for StreamGuard {
        fn drop(&mut self) {
            ACTIVE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    if ACTIVE_STREAMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= MAX_ACTIVE_STREAMS {
        ACTIVE_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "too many live status streams; close another dashboard or use the 3s polling fallback",
                "code": "stream_limit"
            })),
        )
            .into_response();
    }
    let _guard = StreamGuard;
    let engine = state.engine.clone();
    let demo_only = state.demo_only;
    let demo_enabled = state.demo.is_some();
    let runtime = state.runtime.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(8);
    tokio::spawn(async move {
        let _guard = _guard;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let engine = engine.clone();
            let runtime = runtime.clone();
            let value = tokio::task::spawn_blocking(move || {
                status_value(&engine, demo_only, demo_enabled, runtime.as_deref())
            })
            .await
            .unwrap_or_else(|_| json!({"error": "status task failed"}));
            let event = match Event::default().event("status").json_data(value) {
                Ok(event) => event,
                Err(_) => continue,
            };
            if tx.send(Ok(event)).await.is_err() {
                break;
            }
        }
    });
    Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

fn flow_matches(flow: &FlowSnapshot, query: &FlowQuery) -> bool {
    if let Some(q) = &query.q {
        let needle = q.to_ascii_lowercase();
        let haystack = format!(
            "{} {} {} {} {} {} {} {} {}",
            flow.client,
            flow.server,
            flow.sni.as_deref().unwrap_or(""),
            flow.http_host.as_deref().unwrap_or(""),
            flow.http_target.as_deref().unwrap_or(""),
            flow.dns_names.join(" "),
            flow.detected_protocols.join(" "),
            flow.matched_rule.as_deref().unwrap_or(""),
            flow.evidence.join(" ")
        )
        .to_ascii_lowercase();
        if !haystack.contains(&needle) {
            return false;
        }
    }
    if let Some(protocol) = &query.protocol {
        let protocol = protocol.to_ascii_lowercase();
        if !flow.detected_protocols.iter().any(|p| p == &protocol)
            && flow.primary_protocol.as_deref() != Some(protocol.as_str())
            && flow.protocol != protocol
        {
            return false;
        }
    }
    if let Some(category) = &query.category {
        if !flow.categories.contains_key(category) {
            return false;
        }
    }
    if let Some(action) = &query.action {
        if !flow.action.eq_ignore_ascii_case(action) {
            return false;
        }
    }
    if let Some(blocked) = query.blocked {
        if flow.blocked != blocked {
            return false;
        }
    }
    if let Some(ip) = &query.ip {
        let matches = if let Ok(net) = ip.parse::<ipnet::IpNet>() {
            flow.client_ip
                .parse::<std::net::IpAddr>()
                .map(|addr| net.contains(&addr))
                .unwrap_or(false)
                || flow
                    .server_ip
                    .parse::<std::net::IpAddr>()
                    .map(|addr| net.contains(&addr))
                    .unwrap_or(false)
        } else if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
            flow.client_ip == addr.to_string() || flow.server_ip == addr.to_string()
        } else {
            flow.client.contains(ip) || flow.server.contains(ip)
        };
        if !matches {
            return false;
        }
    }
    if let Some(port) = query.port {
        if flow.client_port != port && flow.server_port != port {
            return false;
        }
    }
    if let Some(min) = query.min_confidence {
        if flow.confidence < min {
            return false;
        }
    }
    if let Some(max) = query.max_confidence {
        if flow.confidence > max {
            return false;
        }
    }
    if let Some(since) = query.since_ms {
        if flow.last_seen_ms < since {
            return false;
        }
    }
    if let Some(until) = query.until_ms {
        if flow.last_seen_ms > until {
            return false;
        }
    }
    true
}

fn sort_flows(flows: &mut [FlowSnapshot], key: &str, ascending: bool) {
    match key {
        "bytes" => flows.sort_by_key(|flow| flow.total_bytes),
        "packets" => flows.sort_by_key(|flow| flow.packets),
        "confidence" => flows.sort_by(|a, b| a.confidence.total_cmp(&b.confidence)),
        "proxy" => flows.sort_by(|a, b| a.proxy_score.total_cmp(&b.proxy_score)),
        "duration" => flows.sort_by_key(|flow| flow.duration_ms),
        "started" => flows.sort_by_key(|flow| flow.started_ms),
        "sni" => flows.sort_by(|a, b| a.sni.cmp(&b.sni)),
        _ => flows.sort_by_key(|flow| flow.last_seen_ms),
    }
    if !ascending {
        flows.reverse();
    }
}

fn select_flows(flows: Vec<FlowSnapshot>, query: &FlowQuery) -> ListResponse<FlowSnapshot> {
    select_flows_with(flows, query, 100, 1_000)
}

fn select_flows_with(
    flows: Vec<FlowSnapshot>,
    query: &FlowQuery,
    default_limit: usize,
    max_limit: usize,
) -> ListResponse<FlowSnapshot> {
    let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut filtered: Vec<FlowSnapshot> = Vec::new();
    for flow in flows {
        if flow_matches(&flow, query) {
            for protocol in &flow.detected_protocols {
                *facets
                    .entry("protocol".to_string())
                    .or_default()
                    .entry(protocol.clone())
                    .or_default() += 1;
            }
            *facets
                .entry("action".to_string())
                .or_default()
                .entry(flow.action.clone())
                .or_default() += 1;
            for category in flow.categories.keys() {
                *facets
                    .entry("category".to_string())
                    .or_default()
                    .entry(category.clone())
                    .or_default() += 1;
            }
            filtered.push(flow);
        }
    }
    let sort_key = query.sort.as_deref().unwrap_or("last_seen");
    let ascending = query.order.as_deref() == Some("asc");
    sort_flows(&mut filtered, sort_key, ascending);
    let total = filtered.len();
    let limit = query
        .limit
        .unwrap_or(default_limit)
        .clamp(1, max_limit.max(1));
    let offset = query.offset.unwrap_or(0).min(total);
    let items = filtered.into_iter().skip(offset).take(limit).collect();
    ListResponse {
        items,
        total,
        limit,
        offset,
        facets,
    }
}

async fn flows(
    State(state): State<ApiState>,
    Query(query): Query<FlowQuery>,
) -> Result<Json<ListResponse<FlowSnapshot>>, ApiError> {
    let engine = state.engine.clone();
    let state_for_task = state.clone();
    let response = tokio::task::spawn_blocking(move || {
        let mut flows = engine.flows().snapshots_all();
        integration_api::attach_flow_correlations(&state_for_task, &mut flows, None);
        select_flows(flows, &query)
    })
    .await
    .map_err(|err| ApiError::internal(format!("flow query failed: {err}")))?;
    Ok(Json(response))
}

#[derive(Debug, Serialize)]
struct FlowDetail {
    flow: FlowSnapshot,
    trace: Option<DecisionTrace>,
    provenance: Value,
    thresholds: Value,
    what_this_does_not_prove: Vec<&'static str>,
    rule_context_error: Option<String>,
    dns_correlations: Vec<crate::integrations::correlation::FlowDnsCorrelation>,
    dns_correlation_note: &'static str,
}

pub(crate) fn rule_context_from_flow_direction<'a>(
    flow: &'a FlowSnapshot,
    direction: Direction,
) -> Result<RuleContext<'a>, String> {
    let transport = match flow.protocol.as_str() {
        "tcp" => IpProtocol::TCP,
        "udp" => IpProtocol::UDP,
        "icmp" => IpProtocol::ICMP,
        "icmpv6" => IpProtocol::ICMPV6,
        other => IpProtocol(other.parse().unwrap_or(0)),
    };
    let (src_text, dst_text, src_port, dst_port) = match direction {
        Direction::ClientToServer => (
            &flow.client_ip,
            &flow.server_ip,
            flow.client_port,
            flow.server_port,
        ),
        Direction::ServerToClient => (
            &flow.server_ip,
            &flow.client_ip,
            flow.server_port,
            flow.client_port,
        ),
    };
    let src = src_text
        .parse()
        .map_err(|_| format!("invalid source IP {src_text:?}"))?;
    let dst = dst_text
        .parse()
        .map_err(|_| format!("invalid destination IP {dst_text:?}"))?;
    Ok(RuleContext {
        src,
        dst,
        src_port,
        dst_port,
        transport,
        direction,
        protocols: &flow.detected_protocols,
        categories: &flow.categories,
        confidence: flow.confidence,
        sni: flow.sni.as_deref(),
        fingerprints: crate::rules::ObservedFingerprints {
            tls_ja3: flow.tls_ja3.as_deref(),
            tls_ja3s: flow.tls_ja3s.as_deref(),
            tls_ja4: flow.tls_ja4.as_deref(),
            quic_ja4: flow.quic_ja4.as_deref(),
        },
        dns_names: &flow.dns_names,
        total_bytes: flow.total_bytes,
        duration_ms: flow.duration_ms,
        proxy_score: flow.proxy_score,
        proxy_transport_score: flow
            .categories
            .get(crate::dpi::CAT_PROXY_TRANSPORT)
            .copied()
            .unwrap_or(0.0),
        obfuscation_score: flow
            .categories
            .get(crate::dpi::CAT_OBFUSCATION)
            .copied()
            .unwrap_or(0.0),
        findings: &flow.findings,
        // Use the flow's observed clock (capture timestamp during replay)
        // rather than wall time so expiry/simulation are deterministic.
        now_ms: if flow.last_seen_ms > 0 {
            flow.last_seen_ms
        } else {
            crate::flow::unix_ms()
        },
    })
}

/// Pick the packet direction whose evaluation against the active rules matches
/// the verdict recorded on the flow. This makes directional rules visible in
/// decision traces and policy simulation while preserving the stored verdict
/// as the tie-breaker when policy has changed since the flow was recorded.
pub(crate) fn select_rule_context<'a>(
    flow: &'a FlowSnapshot,
    active: &crate::rules::Rules,
) -> Result<RuleContext<'a>, String> {
    let matches_recorded = |decision: &crate::rules::Decision| {
        decision.action.to_string() == flow.action && decision.matched_rule == flow.matched_rule
    };
    let client_ctx = rule_context_from_flow_direction(flow, Direction::ClientToServer)?;
    if matches_recorded(&active.evaluate_with_trace(&client_ctx).decision) {
        return Ok(client_ctx);
    }
    if let Ok(server_ctx) = rule_context_from_flow_direction(flow, Direction::ServerToClient) {
        if matches_recorded(&active.evaluate_with_trace(&server_ctx).decision) {
            return Ok(server_ctx);
        }
    }
    Ok(client_ctx)
}

async fn flow_detail(
    State(state): State<ApiState>,
    Path(id): Path<u64>,
) -> Result<Json<FlowDetail>, ApiError> {
    let engine = state.engine.clone();
    let state_for_task = state.clone();
    let detail = tokio::task::spawn_blocking(move || {
        let mut flow = engine
            .flows()
            .snapshot_by_id(id)
            .ok_or_else(|| ApiError::not_found(format!("flow {id} is no longer in the recent table")))?;
        integration_api::attach_flow_correlations(&state_for_task, std::slice::from_mut(&mut flow), None);
        let dns_correlations = flow.dns_correlations.clone();
        let policy = engine.rules().snapshot();
        let (trace, error) = match select_rule_context(&flow, &policy.rules) {
            Ok(ctx) => (Some(policy.rules.evaluate_with_trace(&ctx)), None),
            Err(err) => (None, Some(err)),
        };
        Ok::<_, ApiError>(FlowDetail {
            provenance: json!({
                "source": "live",
                "mode": engine.mode().to_string(),
                "dry_run": engine.dry_run(),
                "enforcement_active": engine.enforcement_active(),
            }),
            thresholds: json!({
                "auto_block_confidence": policy.config.general.auto_block_confidence,
                "monitor_confidence": policy.config.general.monitor_confidence,
                "detection_enabled": policy.config.detection.enabled,
                "policy_version": policy.version,
            }),
            what_this_does_not_prove: vec![
                "TLS/QUIC application payloads are encrypted and were not inspected.",
                "An incomplete stream may not have revealed the full handshake.",
                "Inline verdicts are per packet; earlier packets or fragments may already have passed.",
                "A heuristic label is evidence, not proof of an application's identity.",
                "DNS correlation is supporting evidence only; it never triggers automatic blocking.",
            ],
            trace,
            rule_context_error: error,
            flow,
            dns_correlations,
            dns_correlation_note: "DNS correlation links external Pi-hole observations with Axion flow metadata. Confirmed associations require an observed DNS answer plus matching client/destination; inferred associations rely on SNI/host, client IP and timing. Neither changes policy verdicts.",
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("flow detail failed: {err}")))??;
    Ok(Json(detail))
}

fn event_matches(event: &DetectionEvent, query: &EventQuery) -> bool {
    if let Some(q) = &query.q {
        let needle = q.to_ascii_lowercase();
        let haystack = format!(
            "{} {} {} {} {} {} {} {}",
            event.src,
            event.dst,
            event.sni.as_deref().unwrap_or(""),
            event.dns_names.join(" "),
            event.protocols.join(" "),
            event.categories.join(" "),
            event.matched_rule.as_deref().unwrap_or(""),
            event.evidence.join(" ")
        )
        .to_ascii_lowercase();
        if !haystack.contains(&needle) {
            return false;
        }
    }
    if let Some(action) = &query.action {
        if !event.action.eq_ignore_ascii_case(action) {
            return false;
        }
    }
    if let Some(blocked) = query.blocked {
        if event.blocked != blocked {
            return false;
        }
    }
    if let Some(protocol) = &query.protocol {
        if !event
            .protocols
            .iter()
            .any(|p| p.eq_ignore_ascii_case(protocol))
        {
            return false;
        }
    }
    if let Some(category) = &query.category {
        if !event
            .categories
            .iter()
            .any(|c| c.eq_ignore_ascii_case(category))
        {
            return false;
        }
    }
    if let Some(rule) = &query.rule {
        if event.matched_rule.as_deref() != Some(rule.as_str()) {
            return false;
        }
    }
    if let Some(min) = query.min_confidence {
        if event.confidence < min {
            return false;
        }
    }
    if let Some(max) = query.max_confidence {
        if event.confidence > max {
            return false;
        }
    }
    if let Some(since) = query.since_ms {
        if event.ts_ms < since {
            return false;
        }
    }
    if let Some(until) = query.until_ms {
        if event.ts_ms > until {
            return false;
        }
    }
    true
}

fn select_events(events: Vec<DetectionEvent>, query: &EventQuery) -> ListResponse<DetectionEvent> {
    select_events_with(events, query, 200, 1_000)
}

fn select_events_with(
    events: Vec<DetectionEvent>,
    query: &EventQuery,
    default_limit: usize,
    max_limit: usize,
) -> ListResponse<DetectionEvent> {
    let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut filtered: Vec<DetectionEvent> = Vec::new();
    for event in events.into_iter().rev() {
        if !event_matches(&event, query) {
            continue;
        }
        *facets
            .entry("action".to_string())
            .or_default()
            .entry(event.action.clone())
            .or_default() += 1;
        for protocol in &event.protocols {
            *facets
                .entry("protocol".to_string())
                .or_default()
                .entry(protocol.clone())
                .or_default() += 1;
        }
        for category in &event.categories {
            *facets
                .entry("category".to_string())
                .or_default()
                .entry(category.clone())
                .or_default() += 1;
        }
        if let Some(rule) = &event.matched_rule {
            *facets
                .entry("rule".to_string())
                .or_default()
                .entry(rule.clone())
                .or_default() += 1;
        }
        filtered.push(event);
    }
    let total = filtered.len();
    let limit = query
        .limit
        .unwrap_or(default_limit)
        .clamp(1, max_limit.max(1));
    let offset = query.offset.unwrap_or(0).min(total);
    let items = filtered.into_iter().skip(offset).take(limit).collect();
    ListResponse {
        items,
        total,
        limit,
        offset,
        facets,
    }
}

async fn events(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
) -> Result<Json<ListResponse<DetectionEvent>>, ApiError> {
    let engine = state.engine.clone();
    let state_for_task = state.clone();
    let response = tokio::task::spawn_blocking(move || {
        let events = engine.telemetry().events.all();
        let mut response = select_events(events, &query);
        integration_api::attach_event_correlations(&state_for_task, &mut response.items, None);
        response
    })
    .await
    .map_err(|err| ApiError::internal(format!("event query failed: {err}")))?;
    Ok(Json(response))
}

async fn event_detail(
    State(state): State<ApiState>,
    Path(id): Path<u64>,
) -> Result<Json<Value>, ApiError> {
    let engine = state.engine.clone();
    let state_for_task = state.clone();
    let value = tokio::task::spawn_blocking(move || {
        let mut event = engine.telemetry().events.get(id).ok_or_else(|| {
            ApiError::not_found(format!("event {id} is no longer in the recent buffer"))
        })?;
        integration_api::attach_event_correlations(
            &state_for_task,
            std::slice::from_mut(&mut event),
            None,
        );
        let policy = engine.rules().snapshot();
        Ok::<_, ApiError>(json!({
            "event": event,
            "dns_correlations": event.dns_correlations,
            "provenance": {
                "source": "live",
                "mode": engine.mode().to_string(),
                "dry_run": engine.dry_run(),
                "enforcement_active": engine.enforcement_active(),
            },
            "policy_version": policy.version,
            "what_this_does_not_prove": [
                "Encrypted payloads were not decrypted.",
                "This event is derived from bounded metadata and decoded handshakes.",
                "A simulated/dry-run decision did not alter packets.",
            ],
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("event detail failed: {err}")))??;
    Ok(Json(value))
}

fn csv_escape(value: &str) -> String {
    // Neutralise spreadsheet formula injection in exported metadata fields.
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

async fn export_flows(
    State(state): State<ApiState>,
    Query(query): Query<FlowQuery>,
) -> Result<Response, ApiError> {
    let engine = state.engine.clone();
    let (format, body, exported, total) = tokio::task::spawn_blocking(move || {
        let selected = select_flows_with(engine.flows().snapshots_all(), &query, 10_000, 10_000);
        let total = selected.total;
        let flows = selected.items;
        let exported = flows.len();
        let format = query.format.clone().unwrap_or_else(|| "jsonl".to_string());
        let body = if format == "csv" {
            let mut out = String::from(
                "id,client,server,protocol,protocols,sni,http_host,bytes,packets,confidence,proxy_score,action,blocked,matched_rule,last_seen_ms\n",
            );
            for flow in flows {
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{:.3},{:.3},{},{},{},{}\n",
                    flow.id,
                    csv_escape(&flow.client),
                    csv_escape(&flow.server),
                    flow.protocol,
                    csv_escape(&flow.detected_protocols.join("|")),
                    csv_escape(flow.sni.as_deref().unwrap_or("")),
                    csv_escape(flow.http_host.as_deref().unwrap_or("")),
                    flow.total_bytes,
                    flow.packets,
                    flow.confidence,
                    flow.proxy_score,
                    flow.action,
                    flow.blocked,
                    csv_escape(flow.matched_rule.as_deref().unwrap_or("")),
                    flow.last_seen_ms,
                ));
            }
            out
        } else {
            let mut out = String::new();
            for flow in flows {
                if let Ok(line) = serde_json::to_string(&flow) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            out
        };
        (format, body, exported, total)
    })
    .await
    .map_err(|err| ApiError::internal(format!("export failed: {err}")))?;
    let content_type = if format == "csv" {
        "text/csv; charset=utf-8"
    } else {
        "application/x-ndjson; charset=utf-8"
    };
    let extension = if format == "csv" { "csv" } else { "jsonl" };
    let mut headers = vec![
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&format!(
                "attachment; filename=\"axion-flows.{}\"",
                extension
            ))
            .unwrap_or(HeaderValue::from_static("attachment")),
        ),
        (
            header::HeaderName::from_static("x-axion-exported"),
            HeaderValue::from_str(&exported.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0")),
        ),
        (
            header::HeaderName::from_static("x-axion-total"),
            HeaderValue::from_str(&total.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0")),
        ),
        (
            header::HeaderName::from_static("x-axion-truncated"),
            HeaderValue::from_static(if exported < total { "true" } else { "false" }),
        ),
    ];
    if exported < total {
        headers.push((
            header::HeaderName::from_static("x-axion-export-limit"),
            HeaderValue::from_static("10000"),
        ));
    }
    let mut response = (StatusCode::OK, body).into_response();
    for (name, value) in headers {
        response.headers_mut().insert(name, value);
    }
    Ok(response)
}

async fn export_events(
    State(state): State<ApiState>,
    Query(query): Query<EventQuery>,
) -> Result<Response, ApiError> {
    let engine = state.engine.clone();
    let (format, body, exported, total) = tokio::task::spawn_blocking(move || {
        let selected = select_events_with(engine.telemetry().events.all(), &query, 10_000, 10_000);
        let total = selected.total;
        let events = selected.items;
        let exported = events.len();
        let format = query.format.clone().unwrap_or_else(|| "jsonl".to_string());
        let body = if format == "csv" {
            let mut out = String::from(
                "id,ts_ms,flow_id,src,src_port,dst,dst_port,transport,protocols,categories,confidence,proxy_score,action,blocked,matched_rule,sni\n",
            );
            for event in events {
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{:.3},{:.3},{},{},{},{}\n",
                    event.id,
                    event.ts_ms,
                    event.flow_id,
                    csv_escape(&event.src),
                    event.src_port,
                    csv_escape(&event.dst),
                    event.dst_port,
                    event.transport,
                    csv_escape(&event.protocols.join("|")),
                    csv_escape(&event.categories.join("|")),
                    event.confidence,
                    event.proxy_score,
                    event.action,
                    event.blocked,
                    csv_escape(event.matched_rule.as_deref().unwrap_or("")),
                    csv_escape(event.sni.as_deref().unwrap_or("")),
                ));
            }
            out
        } else {
            let mut out = String::new();
            for event in events {
                if let Ok(line) = serde_json::to_string(&event) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            out
        };
        (format, body, exported, total)
    })
    .await
    .map_err(|err| ApiError::internal(format!("export failed: {err}")))?;
    let content_type = if format == "csv" {
        "text/csv; charset=utf-8"
    } else {
        "application/x-ndjson; charset=utf-8"
    };
    let extension = if format == "csv" { "csv" } else { "jsonl" };
    let mut headers = vec![
        (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
        (
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&format!(
                "attachment; filename=\"axion-events.{}\"",
                extension
            ))
            .unwrap_or(HeaderValue::from_static("attachment")),
        ),
        (
            header::HeaderName::from_static("x-axion-exported"),
            HeaderValue::from_str(&exported.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0")),
        ),
        (
            header::HeaderName::from_static("x-axion-total"),
            HeaderValue::from_str(&total.to_string())
                .unwrap_or_else(|_| HeaderValue::from_static("0")),
        ),
        (
            header::HeaderName::from_static("x-axion-truncated"),
            HeaderValue::from_static(if exported < total { "true" } else { "false" }),
        ),
    ];
    if exported < total {
        headers.push((
            header::HeaderName::from_static("x-axion-export-limit"),
            HeaderValue::from_static("10000"),
        ));
    }
    let mut response = (StatusCode::OK, body).into_response();
    for (name, value) in headers {
        response.headers_mut().insert(name, value);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape_neutralises_formula_injection_and_quotes() {
        assert_eq!(csv_escape("example.com"), "example.com");
        assert_eq!(csv_escape("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_escape("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_escape("a,b\"c"), "\"a,b\"\"c\"");
    }
}
