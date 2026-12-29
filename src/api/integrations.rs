//! Optional integration endpoints (Pi-hole v6 API).
//!
//! Pi-hole is strictly read-only. These endpoints never modify Pi-hole
//! configuration/blocklists and never feed correlation data into the packet
//! policy or NFQUEUE enforcement path.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Query, State};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item};

use crate::flow::FlowSnapshot;
use crate::integrations::correlation::{correlate, FlowDnsCorrelation, MAX_CORRELATION_QUERIES};
use crate::integrations::pihole::{self, ConnectionTestResult, PiHoleQuery, PiHoleSnapshot};
use crate::integrations::{simulated_health, PiHoleHealth};
use crate::runtime::Runtime;
use crate::telemetry::DetectionEvent;
use crate::util::now_ms;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/integrations", get(list_integrations))
        .route("/api/v1/integrations/pihole/health", get(pihole_health))
        .route("/api/v1/integrations/pihole/stats", get(pihole_stats))
        .route("/api/v1/integrations/pihole/queries", get(pihole_queries))
        .route("/api/v1/integrations/pihole/history", get(pihole_history))
        .route("/api/v1/integrations/pihole/top", get(pihole_top))
        .route(
            "/api/v1/integrations/pihole/correlations",
            get(pihole_correlations),
        )
        .route("/api/v1/integrations/pihole/test", post(pihole_test))
        .route(
            "/api/v1/integrations/pihole/config",
            put(pihole_update_config),
        )
        .route("/api/v1/integrations/pihole/refresh", post(pihole_refresh))
}

const FIXED_DEMO_BASE_MS: u64 = 1_700_000_000_000;
const CORRELATION_CAVEATS: &[&str] = &[
    "DNS correlation is supporting evidence only and never triggers automatic traffic blocking.",
    "Pi-hole v6 query records do not include resolved IP addresses; resolved IP evidence comes only from DNS answer packets observed by Axion.",
    "Shared IPs, CDN hosting, NAT, DNS caching/TTLs and incomplete observations can make associations ambiguous; inspect the evidence and caveats on each item.",
];

fn current_health(state: &ApiState) -> PiHoleHealth {
    if let Some(runtime) = &state.runtime {
        return runtime.integrations.health();
    }
    if let Some(manager) = &state.demo {
        let base = manager
            .latest_session()
            .map(|session| session.simulated_pihole_context(now_ms()).0)
            .unwrap_or(FIXED_DEMO_BASE_MS);
        let (snapshot, _) = pihole::simulated_snapshot(base);
        return simulated_health(&snapshot, base);
    }
    PiHoleHealth::from_config(&state.engine.config().integrations.pihole)
}

fn current_snapshot(state: &ApiState) -> Option<(PiHoleSnapshot, PiHoleHealth)> {
    if let Some(runtime) = &state.runtime {
        let health = runtime.integrations.health();
        let snapshot = runtime.integrations.snapshot();
        return snapshot.map(|snapshot| (snapshot, health));
    }
    if let Some(manager) = &state.demo {
        let base = manager
            .latest_session()
            .map(|session| session.simulated_pihole_context(now_ms()).0)
            .unwrap_or(FIXED_DEMO_BASE_MS);
        let (snapshot, _) = pihole::simulated_snapshot(base);
        let health = simulated_health(&snapshot, base);
        return Some((snapshot, health));
    }
    None
}

/// Queries used for correlation plus whether they are simulated demo data.
pub(crate) fn correlation_queries(
    state: &ApiState,
    demo_base_ms: Option<u64>,
) -> (Vec<PiHoleQuery>, bool) {
    if let Some(runtime) = &state.runtime {
        if runtime.integrations.snapshot().is_some() {
            (
                runtime.integrations.recent_queries(MAX_CORRELATION_QUERIES),
                false,
            )
        } else {
            (Vec::new(), false)
        }
    } else if let Some(manager) = &state.demo {
        let base = demo_base_ms.unwrap_or_else(|| {
            manager
                .latest_session()
                .map(|session| session.simulated_pihole_context(now_ms()).0)
                .unwrap_or(FIXED_DEMO_BASE_MS)
        });
        let (_, queries) = pihole::simulated_snapshot(base);
        (queries, true)
    } else {
        (Vec::new(), false)
    }
}

pub(crate) fn correlations_for_flows(
    state: &ApiState,
    flows: &[FlowSnapshot],
    demo_base_ms: Option<u64>,
) -> Vec<FlowDnsCorrelation> {
    let (queries, simulated) = correlation_queries(state, demo_base_ms);
    if queries.is_empty() || flows.is_empty() {
        return Vec::new();
    }
    correlate(&queries, flows, simulated)
}

pub(crate) fn attach_flow_correlations(
    state: &ApiState,
    flows: &mut [FlowSnapshot],
    demo_base_ms: Option<u64>,
) {
    let correlations = correlations_for_flows(state, flows, demo_base_ms);
    if correlations.is_empty() {
        return;
    }
    let mut by_flow: HashMap<u64, Vec<FlowDnsCorrelation>> = HashMap::new();
    for correlation in correlations {
        by_flow
            .entry(correlation.flow_id)
            .or_default()
            .push(correlation);
    }
    for flow in flows {
        if let Some(items) = by_flow.remove(&flow.id) {
            flow.dns_correlations = items;
        }
    }
}

pub(crate) fn attach_event_correlations(
    state: &ApiState,
    events: &mut [DetectionEvent],
    demo_base_ms: Option<u64>,
) {
    if events.is_empty() {
        return;
    }
    // Avoid cloning flow snapshots when Pi-hole has no cached queries (for
    // example when the integration is disabled): correlation is impossible.
    if correlation_queries(state, demo_base_ms).0.is_empty() {
        return;
    }
    let mut flows = match &state.runtime {
        Some(runtime) => runtime.engine.flows().snapshots(2_000),
        None => return,
    };
    attach_flow_correlations(state, &mut flows, demo_base_ms);
    let mut by_flow: HashMap<u64, Vec<FlowDnsCorrelation>> = HashMap::new();
    for flow in flows {
        if !flow.dns_correlations.is_empty() {
            by_flow.insert(flow.id, flow.dns_correlations);
        }
    }
    for event in events {
        if let Some(items) = by_flow.get(&event.flow_id) {
            event.dns_correlations = items.clone();
        }
    }
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
}

fn health_payload(state: &ApiState) -> Value {
    let health = current_health(state);
    let snapshot_available = current_snapshot(state).is_some();
    json!({
        "health": health,
        "snapshot_available": snapshot_available,
        "read_only": true,
    })
}

async fn list_integrations(State(state): State<ApiState>) -> Json<Value> {
    let health = current_health(&state);
    Json(json!({
        "integrations": [{
            "id": "pihole",
            "name": "Pi-hole DNS",
            "kind": "dns",
            "description": "Optional read-only Pi-hole v6 DNS analytics and DNS-to-flow correlation.",
            "read_only": true,
            "enabled": health.enabled,
            "configured": health.configured,
            "state": health.state,
            "connected": health.connected,
            "simulated": health.simulated,
            "health": health,
        }],
        "demo_only": state.demo_only,
        "demo_enabled": state.demo.is_some(),
        "available_integrations": ["pihole"],
    }))
}

async fn pihole_health(State(state): State<ApiState>) -> Json<Value> {
    Json(health_payload(&state))
}

async fn pihole_stats(State(state): State<ApiState>) -> Json<Value> {
    let health = current_health(&state);
    let Some((snapshot, _)) = current_snapshot(&state) else {
        return Json(json!({
            "available": false,
            "enabled": health.enabled,
            "state": health.state,
            "source": health.source,
            "simulated": health.simulated,
            "stale": health.stale,
            "health": health,
            "stats": null,
            "query_types": {},
            "status_counts": {},
            "reply_counts": {},
            "top_domains": [],
            "top_blocked_domains": [],
            "top_clients": [],
            "upstreams": {"servers": [], "forwarded_queries": 0, "total_queries": 0},
            "history": [],
            "limitations": ["No Pi-hole snapshot is available. Enable the integration and check connection health."],
        }));
    };
    Json(json!({
        "available": true,
        "enabled": health.enabled,
        "state": health.state,
        "source": snapshot.source,
        "simulated": snapshot.simulated,
        "stale": health.stale,
        "fetched_at_ms": snapshot.fetched_at_ms,
        "poll_duration_ms": snapshot.poll_duration_ms,
        "version": snapshot.version,
        "blocking_enabled": snapshot.blocking_enabled,
        "stats": {
            "total_queries": snapshot.total_queries,
            "blocked_queries": snapshot.blocked_queries,
            "allowed_queries": snapshot.allowed_queries(),
            "percent_blocked": snapshot.percent_blocked,
            "unique_domains": snapshot.unique_domains,
            "forwarded_queries": snapshot.forwarded_queries,
            "cached_queries": snapshot.cached_queries,
            "query_frequency": snapshot.query_frequency,
            "active_clients": snapshot.active_clients,
            "total_clients": snapshot.total_clients,
            "gravity_domains_blocked": snapshot.gravity_domains_blocked,
            "gravity_last_update_ms": snapshot.gravity_last_update_ms,
        },
        "query_types": snapshot.query_types,
        "status_counts": snapshot.status_counts,
        "reply_counts": snapshot.reply_counts,
        "top_domains": snapshot.top_domains,
        "top_blocked_domains": snapshot.top_blocked_domains,
        "top_clients": snapshot.top_clients,
        "upstreams": {
            "servers": snapshot.upstreams,
            "forwarded_queries": snapshot.upstreams_forwarded_queries,
            "total_queries": snapshot.upstreams_total_queries,
        },
        "history": snapshot.history,
        "health": health,
        "limitations": [
            "All values come from the Pi-hole v6 API (or are clearly marked simulated demo data).",
            "Resolved destination IP addresses are not part of Pi-hole query records; those come only from DNS answers observed by Axion.",
            "Pi-hole read-only integration failures never interrupt packet processing or NFQUEUE enforcement.",
        ],
    }))
}

fn query_matches(query: &PiHoleQuery, params: &PiholeQueryParams) -> bool {
    if let Some(q) = &params.q {
        let needle = q.to_ascii_lowercase();
        let haystack = format!(
            "{} {} {} {} {} {}",
            query.domain,
            query.client_ip,
            query.client_name.as_deref().unwrap_or(""),
            query.status,
            query.query_type,
            query.upstream.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        if !haystack.contains(&needle) {
            return false;
        }
    }
    if let Some(domain) = &params.domain {
        if !query.domain.contains(&domain.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(client) = &params.client {
        if !query.client_ip.contains(client)
            && !query
                .client_name
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains(&client.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(kind) = &params.kind {
        if !query.query_type.eq_ignore_ascii_case(kind) {
            return false;
        }
    }
    if let Some(status) = &params.status {
        if !query.status.eq_ignore_ascii_case(status) {
            return false;
        }
    }
    if let Some(blocked) = params.blocked {
        if query.blocked != blocked {
            return false;
        }
    }
    if let Some(since) = params.since_ms {
        if query.time_ms < since {
            return false;
        }
    }
    if let Some(until) = params.until_ms {
        if query.time_ms > until {
            return false;
        }
    }
    true
}

#[derive(Debug, Default, Deserialize)]
struct PiholeQueryParams {
    q: Option<String>,
    domain: Option<String>,
    client: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    status: Option<String>,
    blocked: Option<bool>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn pihole_queries(
    State(state): State<ApiState>,
    Query(params): Query<PiholeQueryParams>,
) -> Json<Value> {
    let health = current_health(&state);
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let offset = params.offset.unwrap_or(0);
    let (source, simulated) = if state.runtime.is_some() {
        ("live".to_string(), false)
    } else if state.demo.is_some() {
        ("demo_simulated".to_string(), true)
    } else {
        ("none".to_string(), false)
    };
    if let Some(runtime) = &state.runtime {
        if runtime.integrations.snapshot().is_none() {
            return Json(json!({
                "items": [],
                "total": 0,
                "limit": limit,
                "offset": 0,
                "facets": {},
                "source": source,
                "simulated": simulated,
                "stale": health.stale,
                "available": false,
                "state": health.state,
                "synced_ms": health.last_success_ms,
            }));
        }
        let page =
            runtime
                .integrations
                .query_page(|query| query_matches(query, &params), offset, limit);
        return Json(json!({
            "items": page.items,
            "total": page.total,
            "limit": limit,
            "offset": offset.min(page.total),
            "facets": page.facets,
            "source": source,
            "simulated": simulated,
            "stale": health.stale,
            "available": true,
            "state": health.state,
            "synced_ms": health.last_success_ms,
        }));
    }
    if let Some(manager) = &state.demo {
        let base = manager
            .latest_session()
            .map(|session| session.simulated_pihole_context(now_ms()).0)
            .unwrap_or(FIXED_DEMO_BASE_MS);
        let (snapshot, queries) = pihole::simulated_snapshot(base);
        let mut facets: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        let mut total = 0usize;
        let mut items = Vec::new();
        for query in queries.iter().rev() {
            if !query_matches(query, &params) {
                continue;
            }
            for (facet, value) in [
                ("type", query.query_type.as_str()),
                ("status", query.status.as_str()),
                ("client", query.client_ip.as_str()),
            ] {
                if !value.is_empty() {
                    *facets
                        .entry(facet.to_string())
                        .or_default()
                        .entry(value.to_string())
                        .or_default() += 1;
                }
            }
            if total >= offset && items.len() < limit {
                items.push(query.clone());
            }
            total += 1;
        }
        let demo_health = simulated_health(&snapshot, base);
        return Json(json!({
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset.min(total),
            "facets": facets,
            "source": "demo_simulated",
            "simulated": true,
            "stale": false,
            "available": true,
            "state": demo_health.state,
            "synced_ms": demo_health.last_success_ms,
        }));
    }
    Json(json!({
        "items": [],
        "total": 0,
        "limit": limit,
        "offset": 0,
        "facets": {},
        "source": source,
        "simulated": simulated,
        "stale": false,
        "available": false,
        "state": health.state,
        "synced_ms": health.last_success_ms,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct HistoryParams {
    limit: Option<usize>,
}

async fn pihole_history(
    State(state): State<ApiState>,
    Query(params): Query<HistoryParams>,
) -> Json<Value> {
    let health = current_health(&state);
    let limit = params.limit.unwrap_or(720).clamp(1, 1440);
    let Some((snapshot, _)) = current_snapshot(&state) else {
        return Json(json!({
            "available": false,
            "enabled": health.enabled,
            "state": health.state,
            "source": health.source,
            "simulated": health.simulated,
            "history": [],
            "synced_ms": health.last_success_ms,
        }));
    };
    let start = snapshot.history.len().saturating_sub(limit);
    Json(json!({
        "available": true,
        "enabled": health.enabled,
        "state": health.state,
        "source": snapshot.source,
        "simulated": snapshot.simulated,
        "stale": health.stale,
        "synced_ms": snapshot.fetched_at_ms,
        "history": snapshot.history[start..],
    }))
}

#[derive(Debug, Default, Deserialize)]
struct TopParams {
    limit: Option<usize>,
}

async fn pihole_top(State(state): State<ApiState>, Query(params): Query<TopParams>) -> Json<Value> {
    let health = current_health(&state);
    let limit = params.limit.unwrap_or(10).clamp(1, 50);
    let Some((snapshot, _)) = current_snapshot(&state) else {
        return Json(json!({
            "available": false,
            "enabled": health.enabled,
            "state": health.state,
            "source": health.source,
            "simulated": health.simulated,
            "top_domains": [],
            "top_blocked_domains": [],
            "top_clients": [],
            "synced_ms": health.last_success_ms,
        }));
    };
    Json(json!({
        "available": true,
        "enabled": health.enabled,
        "state": health.state,
        "source": snapshot.source,
        "simulated": snapshot.simulated,
        "stale": health.stale,
        "synced_ms": snapshot.fetched_at_ms,
        "top_domains": snapshot.top_domains.iter().take(limit).collect::<Vec<_>>(),
        "top_blocked_domains": snapshot.top_blocked_domains.iter().take(limit).collect::<Vec<_>>(),
        "top_clients": snapshot.top_clients.iter().take(limit).collect::<Vec<_>>(),
    }))
}

#[derive(Debug, Default, Deserialize)]
struct CorrelationParams {
    flow_id: Option<u64>,
    domain: Option<String>,
    classification: Option<String>,
    client_ip: Option<String>,
    min_confidence: Option<f32>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn pihole_correlations(
    State(state): State<ApiState>,
    Query(params): Query<CorrelationParams>,
) -> Result<Json<Value>, ApiError> {
    let health = current_health(&state);
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let offset = params.offset.unwrap_or(0);
    let state_for_task = state.clone();
    let (mut correlations, source, simulated) =
        tokio::task::spawn_blocking(move || -> (Vec<FlowDnsCorrelation>, String, bool) {
            if let Some(runtime) = &state_for_task.runtime {
                let flows = runtime.engine.flows().snapshots(2_000);
                let items = correlations_for_flows(&state_for_task, &flows, None);
                (items, "live".to_string(), false)
            } else if let Some(manager) = &state_for_task.demo {
                let (base, _, _, _, flows, correlations) = match manager.latest_session() {
                    Some(session) => session.simulated_pihole_context(now_ms()),
                    None => {
                        let base = FIXED_DEMO_BASE_MS;
                        let (snapshot, queries) = pihole::simulated_snapshot(base);
                        let health = simulated_health(&snapshot, base);
                        let correlations = correlate(&queries, &[], true);
                        (base, health, snapshot, queries, Vec::new(), correlations)
                    }
                };
                let _ = (base, flows);
                (correlations, "demo_simulated".to_string(), true)
            } else {
                (Vec::new(), "none".to_string(), false)
            }
        })
        .await
        .map_err(|err| ApiError::internal(format!("correlation task failed: {err}")))?;
    correlations.retain(|item| {
        if let Some(flow_id) = params.flow_id {
            if item.flow_id != flow_id {
                return false;
            }
        }
        if let Some(domain) = &params.domain {
            if !item.domain.eq_ignore_ascii_case(domain) {
                return false;
            }
        }
        if let Some(classification) = &params.classification {
            if !item.association.eq_ignore_ascii_case(classification) {
                return false;
            }
        }
        if let Some(client_ip) = &params.client_ip {
            if item.client_ip != *client_ip {
                return false;
            }
        }
        if let Some(min) = params.min_confidence {
            if item.confidence < min {
                return false;
            }
        }
        true
    });
    let total = correlations.len();
    let items: Vec<FlowDnsCorrelation> = correlations
        .into_iter()
        .skip(offset.min(total))
        .take(limit)
        .collect();
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset.min(total),
        "source": source,
        "simulated": simulated,
        "stale": health.stale,
        "available": state.runtime.is_some() || state.demo.is_some(),
        "state": health.state,
        "synced_ms": health.last_success_ms,
        "caveats": CORRELATION_CAVEATS,
    })))
}

async fn pihole_test(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config().integrations.pihole.clone();
    let started = Instant::now();
    let result = tokio::task::spawn_blocking(move || pihole::test_connection(&config))
        .await
        .map_err(|err| ApiError::internal(format!("connection test task failed: {err}")))?;
    let response = match result {
        Ok(test) => {
            runtime.audit.record(
                &auth.actor,
                "integrations.pihole.test",
                "pihole",
                format!(
                    "connection test succeeded in {}ms ({})",
                    test.latency_ms,
                    test.version
                        .display()
                        .unwrap_or_else(|| "version unknown".to_string())
                ),
                "ok",
                auth.remote.clone(),
            );
            let ConnectionTestResult {
                ok,
                latency_ms,
                authenticated,
                version,
                blocking_enabled,
                message,
            } = test;
            json!({
                "ok": ok,
                "latency_ms": latency_ms,
                "authenticated": authenticated,
                "version": version,
                "blocking_enabled": blocking_enabled,
                "message": message,
            })
        }
        Err(err) => {
            let message = err.to_string();
            runtime.audit.record(
                &auth.actor,
                "integrations.pihole.test",
                "pihole",
                format!("connection test failed: {message}"),
                "error",
                auth.remote.clone(),
            );
            json!({
                "ok": false,
                "latency_ms": started.elapsed().as_millis() as u64,
                "authenticated": false,
                "version": crate::integrations::pihole::PiHoleVersion::default(),
                "blocking_enabled": null,
                "message": message,
            })
        }
    };
    Ok(Json(response))
}

#[derive(Debug, Default, Deserialize)]
struct PiHoleConfigUpdate {
    enabled: Option<bool>,
    url: Option<String>,
    poll_interval_seconds: Option<u64>,
    request_timeout_seconds: Option<u64>,
    max_cached_queries: Option<usize>,
    /// New password/application password. An empty string keeps the existing
    /// stored password; use `clear_password` to explicitly remove it.
    password: Option<String>,
    #[serde(default)]
    clear_password: bool,
}

async fn pihole_update_config(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<PiHoleConfigUpdate>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut doc: DocumentMut = super::policy::current_document(&runtime)?;
    if doc.get("integrations").is_none() {
        doc["integrations"] = Item::Table(toml_edit::Table::new());
    }
    let integrations = doc["integrations"].as_table_mut().ok_or_else(|| {
        ApiError::bad_request("integrations must be a TOML table to edit from this endpoint")
    })?;
    if integrations.get("pihole").is_none() {
        integrations.insert("pihole", Item::Table(toml_edit::Table::new()));
    }
    let pihole_table = integrations
        .get_mut("pihole")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| {
            ApiError::bad_request(
                "integrations.pihole must be a TOML table; edit the raw config for inline tables",
            )
        })?;
    if let Some(enabled) = request.enabled {
        pihole_table["enabled"] = toml_edit::value(enabled);
    }
    if let Some(url) = request.url {
        pihole_table["url"] = toml_edit::value(url);
    }
    if let Some(interval) = request.poll_interval_seconds {
        pihole_table["poll_interval_seconds"] = toml_edit::value(interval as i64);
    }
    if let Some(timeout) = request.request_timeout_seconds {
        pihole_table["request_timeout_seconds"] = toml_edit::value(timeout as i64);
    }
    if let Some(max) = request.max_cached_queries {
        pihole_table["max_cached_queries"] = toml_edit::value(max as i64);
    }
    if request.clear_password {
        pihole_table.remove("password");
    } else if let Some(ref password) = request.password {
        if !password.is_empty() {
            if password.len() > 1024 || password.chars().any(char::is_control) {
                return Err(ApiError::bad_request(
                    "password must be at most 1024 characters and contain no control characters",
                ));
            }
            pihole_table["password"] = toml_edit::value(password.clone());
        }
    }
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(super::policy::map_apply_error)?;
    runtime.audit.record(
        &auth.actor,
        "integrations.pihole.config",
        "integrations.pihole",
        format!(
            "Pi-hole integration configuration updated; version {}; credential {}",
            outcome.version,
            if request.clear_password {
                "cleared"
            } else if request.password.as_deref().is_some_and(|p| !p.is_empty()) {
                "updated (value redacted)"
            } else {
                "unchanged"
            }
        ),
        "ok",
        auth.remote.clone(),
    );
    let health = runtime.integrations.health();
    Ok(Json(json!({
        "outcome": outcome,
        "health": health,
        "password_configured": health.has_password,
    })))
}

async fn pihole_refresh(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    if !runtime.integrations.trigger_poll() {
        return Err(ApiError::conflict(
            "Pi-hole integration is disabled; enable it before requesting a refresh",
        ));
    }
    runtime.audit.record(
        &auth.actor,
        "integrations.pihole.refresh",
        "pihole",
        "requested manual Pi-hole poll".to_string(),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "queued": true,
        "health": runtime.integrations.health(),
    })))
}

/// Overview summary used by `/api/v1/overview`.
pub(crate) fn overview_summary(state: &ApiState) -> Value {
    let health = current_health(state);
    let snapshot = current_snapshot(state);
    let top_domains: Vec<Value> = snapshot
        .as_ref()
        .map(|(snapshot, _)| {
            snapshot
                .top_domains
                .iter()
                .take(5)
                .map(|item| json!({"name": item.name, "count": item.count}))
                .collect()
        })
        .unwrap_or_default();
    let stats = snapshot.as_ref().map(|(snapshot, _)| {
        json!({
            "total_queries": snapshot.total_queries,
            "blocked_queries": snapshot.blocked_queries,
            "allowed_queries": snapshot.allowed_queries(),
            "percent_blocked": snapshot.percent_blocked,
            "active_clients": snapshot.active_clients,
            "unique_domains": snapshot.unique_domains,
            "cached_queries": snapshot.cached_queries,
            "forwarded_queries": snapshot.forwarded_queries,
        })
    });
    json!({
        "pihole": {
            "enabled": health.enabled,
            "configured": health.configured,
            "state": health.state,
            "connected": health.connected,
            "simulated": health.simulated,
            "source": health.source,
            "stale": health.stale,
            "last_success_ms": health.last_success_ms,
            "last_failure_ms": health.last_failure_ms,
            "last_recovery_ms": health.last_recovery_ms,
            "consecutive_failures": health.consecutive_failures,
            "last_error": health.last_error,
            "version": health.version,
            "demo_label": health.demo_label,
            "stats": stats,
            "top_domains": top_domains,
        },
        "dns_correlation_note": "DNS correlation is supporting evidence only and never triggers automatic traffic blocking.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::api::auth::SessionStore;
    use crate::api::{router, ApiAuthConfig, ApiState};
    use crate::config::Config;
    use crate::engine::Engine;
    use crate::integrations::test_support::MockPiHole;
    use crate::logbuf::LogBuffer;
    use crate::rules::RuleStore;
    use crate::telemetry::Telemetry;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn runtime_state(config: Config) -> (ApiState, Arc<Runtime>, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("axion-pihole-api-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("axion.toml");
        std::fs::write(&path, config.to_toml().unwrap()).unwrap();
        let config = Arc::new(config);
        let telemetry = Arc::new(Telemetry::new(10, 1000, 32));
        let rules = RuleStore::new(path.clone(), &config).unwrap();
        let engine = Engine::new(Arc::clone(&config), rules, telemetry, false, "none").unwrap();
        let runtime = Runtime::new(
            Arc::clone(&engine),
            path,
            None,
            Arc::new(LogBuffer::new(64)),
        )
        .unwrap();
        let state = ApiState {
            engine,
            token: crate::api::ApiToken::new(Some("secret-token-123")),
            demo: None,
            demo_only: false,
            runtime: Some(Arc::clone(&runtime)),
            updates: Arc::new(crate::updates::UpdateService::disabled()),
            auth: Arc::new(SessionStore::new()),
            auth_config: Arc::new(ApiAuthConfig {
                bind: "127.0.0.1:8787".parse().unwrap(),
                allowed_hosts: Vec::new(),
                cookie_secure: false,
            }),
        };
        (state, runtime, dir)
    }

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn live_pihole_api_poll_stats_queries_test_and_redaction() {
        let mock = MockPiHole::start();
        mock.set_password(Some("pihole-secret-value"));
        let mut config = Config::default();
        config.api.token = Some("secret-token-123".to_string());
        config.integrations.pihole = crate::config::PiHoleConfig {
            enabled: true,
            url: mock.url(),
            poll_interval_seconds: 30,
            request_timeout_seconds: 1,
            max_cached_queries: 100,
            password: Some("pihole-secret-value".to_string()),
        };
        let (state, runtime, dir) = runtime_state(config);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline
            && runtime.integrations.health().state != "connected"
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            runtime.integrations.health().state,
            "connected",
            "health: {:?}",
            runtime.integrations.health()
        );
        let app = router(state, 4096);

        let (status, health) = get_json(&app, "/api/v1/integrations/pihole/health").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["health"]["state"], "connected");
        assert_eq!(health["health"]["has_password"], true);
        assert!(!health.to_string().contains("pihole-secret-value"));
        assert!(!health.to_string().contains("mock-sid-123"));

        let (status, stats) = get_json(&app, "/api/v1/integrations/pihole/stats").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(stats["available"], true);
        assert_eq!(stats["simulated"], false);
        assert_eq!(stats["source"], "live");
        assert_eq!(stats["stats"]["total_queries"], 120);
        assert_eq!(stats["stats"]["blocked_queries"], 30);
        assert_eq!(stats["stats"]["allowed_queries"], 90);
        assert_eq!(stats["query_types"]["A"], 100);
        assert_eq!(stats["top_domains"][0]["name"], "www.example.com");
        assert_eq!(
            stats["top_blocked_domains"][0]["name"],
            "ads.example.invalid"
        );

        let (status, queries) = get_json(
            &app,
            "/api/v1/integrations/pihole/queries?blocked=true&limit=10",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(queries["total"], 1);
        assert_eq!(queries["items"][0]["domain"], "ads.example.invalid");
        assert_eq!(queries["simulated"], false);

        let (status, top) = get_json(&app, "/api/v1/integrations/pihole/top?limit=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(top["top_domains"].as_array().unwrap().len(), 1);
        assert_eq!(top["top_clients"][0]["ip"], "192.0.2.10");

        let (status, history) = get_json(&app, "/api/v1/integrations/pihole/history").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(history["history"].as_array().unwrap().len(), 2);

        let (status, correlations) =
            get_json(&app, "/api/v1/integrations/pihole/correlations").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(correlations["simulated"], false);
        assert_eq!(correlations["available"], true);

        // Authenticated connection test.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/integrations/pihole/test")
                    .header("x-axion-token", "secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let test = serde_json::from_slice::<Value>(
            &response.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(test["ok"], true);
        assert_eq!(test["version"]["core"], "v6.1.2");
        assert!(!test.to_string().contains("pihole-secret-value"));

        // Config responses and diagnostics never expose the password.
        let (status, cfg) = get_json(&app, "/api/v1/config").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!cfg.to_string().contains("pihole-secret-value"));
        assert!(cfg["raw"].as_str().unwrap().contains("__AXION_REDACTED__"));
        assert!(cfg["config"]["integrations"]["pihole"]["password"].is_null());
        let (status, diagnostics) = get_json(&app, "/api/v1/system/diagnostics").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!diagnostics.to_string().contains("pihole-secret-value"));
        assert_eq!(
            diagnostics["integrations"]["pihole"]["health"]["state"],
            "connected"
        );

        // Safe runtime config update + redaction placeholder preservation.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/integrations/pihole/config")
                    .header("x-axion-token", "secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"enabled":false,"poll_interval_seconds":15,"password":"pihole-secret-value"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let updated = serde_json::from_slice::<Value>(
            &response.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        assert_eq!(updated["health"]["state"], "disabled");
        assert_eq!(updated["password_configured"], true);
        let (_, cfg) = get_json(&app, "/api/v1/config").await;
        assert!(!cfg.to_string().contains("pihole-secret-value"));
        // Runtime update cleared snapshot and requests; no restart required.
        assert!(runtime.integrations.snapshot().is_none());
        let _ = &mock;
        runtime.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_filter_handles_blocked_and_text() {
        let query = PiHoleQuery {
            id: Some(1),
            time_ms: 1_000,
            query_type: "A".to_string(),
            domain: "www.example.com".to_string(),
            cname: None,
            status: "GRAVITY".to_string(),
            client_ip: "192.0.2.10".to_string(),
            client_name: Some("laptop.lan".to_string()),
            dnssec: None,
            reply_type: Some("IP".to_string()),
            reply_time_seconds: Some(0.01),
            upstream: None,
            blocked: true,
        };
        let mut params = PiholeQueryParams {
            blocked: Some(true),
            q: Some("example".to_string()),
            ..Default::default()
        };
        assert!(query_matches(&query, &params));
        params.blocked = Some(false);
        assert!(!query_matches(&query, &params));
    }
}
