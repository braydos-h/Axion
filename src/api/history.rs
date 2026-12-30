//! Searchable traffic history API: paginated queries, totals, daily summary,
//! retention controls, purge and durability/loss status.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::history::{HistoryLimits, HistoryQuery};
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/history", get(list_history))
        .route("/api/v1/history/stats", get(history_stats))
        .route("/api/v1/history/daily", get(history_daily))
        .route("/api/v1/history/purge", post(history_purge))
        .route("/api/v1/history/retention", post(history_retention))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
}

fn history_error(code: &'static str, message: String) -> ApiError {
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message, code)
}

async fn list_history(
    State(state): State<ApiState>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let service = Arc::clone(&runtime.history);
    let stats = service.stats_snapshot();
    if !stats.enabled {
        return Ok(Json(json!({
            "enabled": false,
            "available": false,
            "records": [],
            "totals": { "flows": 0, "upload_bytes": 0, "download_bytes": 0, "upload_packets": 0, "download_packets": 0 },
            "next_cursor": null,
            "has_more": false,
            "returned": 0,
            "limit": query.limit.unwrap_or(100).clamp(1, 1000),
            "filters": query,
            "error": "history persistence is disabled ([history] enabled = false)",
            "definition_notes": [],
            "stats": stats,
        })));
    }
    let result = tokio::task::spawn_blocking(move || service.query(&query))
        .await
        .map_err(|err| ApiError::internal(format!("history query task failed: {err}")))?
        .map_err(|err| history_error("history_unavailable", err))?;
    Ok(Json(json!({
        "enabled": true,
        "available": true,
        "records": result.records,
        "totals": result.totals,
        "next_cursor": result.next_cursor,
        "has_more": result.has_more,
        "returned": result.returned,
        "limit": result.limit,
        "filters": result.filters,
        "definition_notes": result.definition_notes,
        "stats": service_stats(&runtime),
    })))
}

fn service_stats(runtime: &Runtime) -> Value {
    let snapshot = runtime.history.stats_snapshot();
    json!(snapshot)
}

async fn history_stats(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let snapshot = runtime.history.stats_snapshot();
    Ok(Json(json!({
        "stats": snapshot,
        "enabled": snapshot.enabled,
        "available": snapshot.available,
    })))
}

#[derive(Debug, Deserialize, Default)]
struct DailyQuery {
    from_ms: Option<u64>,
    to_ms: Option<u64>,
}

async fn history_daily(
    State(state): State<ApiState>,
    Query(query): Query<DailyQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let service = Arc::clone(&runtime.history);
    if !service.enabled() {
        return Ok(Json(json!({
            "enabled": false,
            "daily": [],
            "definition": "Daily totals sum finalized flow instances once by ended_ms UTC day; active snapshots are not counted separately.",
        })));
    }
    let daily =
        tokio::task::spawn_blocking(move || service.daily_totals(query.from_ms, query.to_ms))
            .await
            .map_err(|err| ApiError::internal(format!("history daily task failed: {err}")))?
            .map_err(|err| history_error("history_unavailable", err))?;
    Ok(Json(json!({
        "enabled": true,
        "daily": daily,
        "definition": "Daily totals sum finalized flow instances once by ended_ms UTC day. Active flow snapshots are never added separately; a long-lived flow contributes once on the day it finalizes.",
    })))
}

#[derive(Debug, Deserialize)]
struct PurgeRequest {
    #[serde(default)]
    all: bool,
    #[serde(default)]
    before_ms: Option<u64>,
}

async fn history_purge(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<PurgeRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    if !request.all && request.before_ms.is_none() {
        return Err(ApiError::bad_request(
            "purge requires all=true or before_ms",
        ));
    }
    if !request.all && request.before_ms == Some(0) {
        return Err(ApiError::bad_request(
            "before_ms must be a positive Unix millisecond timestamp",
        ));
    }
    let service = Arc::clone(&runtime.history);
    let all = request.all;
    let before_ms = request.before_ms;
    let result = tokio::task::spawn_blocking(move || service.purge(before_ms, all))
        .await
        .map_err(|err| ApiError::internal(format!("history purge task failed: {err}")))?
        .map_err(|err| history_error("history_purge_failed", err))?;
    runtime.audit.record(
        &auth.actor,
        "history.purge",
        &result.scope,
        format!("purged {} traffic history row(s)", result.deleted_rows),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "ok": true,
        "purge": result,
        "stats": runtime.history.stats_snapshot(),
    })))
}

#[derive(Debug, Deserialize)]
struct RetentionRequest {
    max_age_days: u64,
    max_bytes_mb: u64,
}

async fn history_retention(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<RetentionRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let limits = HistoryLimits {
        max_age_days: request.max_age_days,
        max_bytes_mb: request.max_bytes_mb,
    };
    limits
        .validate()
        .map_err(|err| ApiError::unprocessable(err, json!({"field": "retention"})))?;
    let service = Arc::clone(&runtime.history);
    let applied = tokio::task::spawn_blocking(move || service.update_limits(limits))
        .await
        .map_err(|err| ApiError::internal(format!("history retention task failed: {err}")))?
        .map_err(|err| history_error("history_retention_failed", err))?;
    runtime.audit.record(
        &auth.actor,
        "history.retention",
        "history",
        format!(
            "history retention updated: max_age_days={} max_bytes_mb={}",
            applied.max_age_days, applied.max_bytes_mb
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "ok": true,
        "limits": applied,
        "persisted_override": true,
        "note": "Runtime retention override is persisted in the service state directory and applied on restart; config [history] remains the baseline.",
        "stats": runtime.history.stats_snapshot(),
    })))
}
