//! Alert configuration, inbox and delivery endpoints.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};

use crate::alerts::{AlertConfig, AlertConfigUpdate};
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/alerts", get(list_alerts))
        .route("/api/v1/alerts/config", put(update_config))
        .route("/api/v1/alerts/test", post(test_alert))
        .route("/api/v1/alerts/ack-all", post(ack_all))
        .route("/api/v1/alerts/{id}/ack", post(ack_alert))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("alerts require the full runtime (not demo-only mode)"))
}

fn public_config(config: &AlertConfig) -> Value {
    let host = config
        .webhook_url
        .as_deref()
        .and_then(|url| {
            url.strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))
        })
        .map(|rest| rest.split('/').next().unwrap_or(rest).to_string());
    json!({
        "enabled": config.enabled,
        "default_cooldown_seconds": config.default_cooldown_seconds,
        "webhook_configured": config.webhook_url.is_some(),
        "webhook_host": host,
        "webhook_secret_configured": config.webhook_secret.is_some(),
        "rules": config.rules,
    })
}

async fn list_alerts(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let alerts = runtime.alerts.alerts(200);
    let unacknowledged = alerts.iter().filter(|alert| !alert.acknowledged).count();
    Ok(Json(json!({
        "config": public_config(&runtime.alerts.config()),
        "alerts": alerts,
        "deliveries": runtime.alerts.deliveries(50),
        "stats": {
            "unacknowledged": unacknowledged,
            "dropped_events": runtime.alerts.dropped_events(),
        },
    })))
}

async fn update_config(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<AlertConfigUpdate>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime
        .alerts
        .update_config(request)
        .map_err(ApiError::bad_request)?;
    runtime.audit.record(
        &auth.actor,
        "alerts.config",
        "alerts",
        format!(
            "alert configuration updated: enabled={}, rules={}, webhook={}",
            config.enabled,
            config.rules.len(),
            config.webhook_url.is_some()
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({"config": public_config(&config)})))
}

async fn test_alert(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let alert = runtime.alerts.send_test().map_err(ApiError::bad_request)?;
    runtime.audit.record(
        &auth.actor,
        "alerts.test",
        "alert",
        format!(
            "queued synthetic test alert (webhook queued: {})",
            alert.webhook_queued
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "alert": alert,
        "webhook_configured": alert.webhook_queued,
        "message": if alert.webhook_queued { "test alert created and webhook delivery queued" } else { "test alert created in the inbox; no webhook destination is configured" },
    })))
}

async fn ack_alert(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<u64>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let exists = runtime
        .alerts
        .alerts(500)
        .iter()
        .any(|alert| alert.id == id);
    if !exists {
        return Err(ApiError::not_found(format!("alert {id} not found")));
    }
    runtime.alerts.acknowledge(id);
    runtime.audit.record(
        &auth.actor,
        "alerts.ack",
        id.to_string(),
        "acknowledged alert",
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({"acknowledged": true, "id": id})))
}

async fn ack_all(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let count = runtime.alerts.acknowledge_all();
    runtime.audit.record(
        &auth.actor,
        "alerts.ack_all",
        "alerts",
        format!("acknowledged {count} alerts"),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({"acknowledged": count})))
}
