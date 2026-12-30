//! Device inventory API: list/detail, renames, grouping, scoped policy
//! assignment with preview/undo and explicit gateway-gated arming.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::devices::{ActiveDeviceStats, DeviceEditInput, DevicePolicyPreview};
use crate::gateway::helper::HelperRequest;
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/{id}", get(device_detail).put(edit_device))
        .route("/api/v1/devices/{id}/undo", post(undo_device))
        .route("/api/v1/devices/{id}/policy/arm", post(arm_device_policy))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
}

fn refresh_auxiliary(runtime: &Runtime) {
    runtime.devices.refresh_neighbors_if_due(false);
    if runtime.engine.config().integrations.pihole.enabled {
        let queries = runtime.integrations.recent_queries(1024);
        if !queries.is_empty() {
            runtime.devices.apply_pihole_queries(&queries);
        }
    }
}

fn gateway_is_active(runtime: &Runtime) -> bool {
    runtime
        .gateway_request(&HelperRequest::Status)
        .ok()
        .and_then(|response| response.status)
        .map(|status| status.active && status.pending.is_none() && !status.drift)
        .unwrap_or(false)
}

fn active_device_map(runtime: &Runtime) -> BTreeMap<String, ActiveDeviceStats> {
    let mut map: BTreeMap<String, ActiveDeviceStats> = BTreeMap::new();
    for flow in runtime.engine.snapshot_flows(4096) {
        let Some(device_id) = runtime.devices.resolve_device_id(
            &flow.client_ip,
            flow.zone.as_deref(),
            flow.interface.as_deref(),
        ) else {
            continue;
        };
        let entry = map.entry(device_id).or_default();
        entry.active_flows = entry.active_flows.saturating_add(1);
        entry.active_upload_bytes = entry.active_upload_bytes.saturating_add(flow.client_bytes);
        entry.active_download_bytes = entry
            .active_download_bytes
            .saturating_add(flow.server_bytes);
    }
    map
}

fn map_device_error(err: String) -> ApiError {
    if err.contains("not found") {
        ApiError::not_found(err)
    } else if err.contains("gateway is not active") || err.contains("suspended") {
        ApiError::conflict(err)
    } else {
        ApiError::unprocessable(err, json!({"field": "device"}))
    }
}

fn policy_summary(view: &crate::devices::DeviceView) -> Value {
    json!({
        "policy": view.policy,
        "preview": view.policy_preview,
        "enforcement_supported": view.policy_preview.as_ref().map(|p: &DevicePolicyPreview| p.supported).unwrap_or(false),
        "effective": view.policy_preview.as_ref().map(|p| p.effective).unwrap_or(false),
    })
}

#[derive(Debug, Deserialize, Default)]
struct DeviceQuery {
    zone: Option<String>,
    group: Option<String>,
    status: Option<String>,
    q: Option<String>,
}

async fn list_devices(
    State(state): State<ApiState>,
    Query(query): Query<DeviceQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || {
        refresh_auxiliary(&runtime);
        let active = active_device_map(&runtime);
        let gateway_active = gateway_is_active(&runtime);
        let mut result = runtime.devices.list(&active, gateway_active);
        if let Some(zone) = query.zone.as_deref().filter(|v| !v.is_empty()) {
            result
                .devices
                .retain(|device| device.zone.as_deref() == Some(zone));
        }
        if let Some(group) = query.group.as_deref().filter(|v| !v.is_empty()) {
            result
                .devices
                .retain(|device| device.group.as_deref() == Some(group));
        }
        if let Some(status) = query.status.as_deref().filter(|v| !v.is_empty()) {
            result.devices.retain(|device| device.status == status);
        }
        if let Some(q) = query.q.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            let needle = q.to_ascii_lowercase();
            result.devices.retain(|device| {
                device
                    .name
                    .as_deref()
                    .map(|v| v.to_ascii_lowercase().contains(&needle))
                    .unwrap_or(false)
                    || device
                        .group
                        .as_deref()
                        .map(|v| v.to_ascii_lowercase().contains(&needle))
                        .unwrap_or(false)
                    || device.ips.iter().any(|v| v.contains(&needle))
                    || device.macs.iter().any(|v| v.contains(&needle))
                    || device.id.contains(&needle)
            });
        }
        result.total = result.devices.len();
        let mut counts = BTreeMap::new();
        for device in &result.devices {
            *counts.entry(device.status.clone()).or_insert(0usize) += 1;
        }
        result.counts = counts;
        json!({
            "enabled": result.enabled,
            "generated_ms": result.generated_ms,
            "total": result.total,
            "counts": result.counts,
            "devices": result.devices,
            "notes": result.notes,
            "gateway_active": gateway_active,
            "enforcement_supported": gateway_active,
            "filters": {
                "zone": query.zone,
                "group": query.group,
                "status": query.status,
                "q": query.q,
            },
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("device list task failed: {err}")))?;
    Ok(Json(value))
}

async fn device_detail(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        refresh_auxiliary(&runtime);
        let active = active_device_map(&runtime);
        let gateway_active = gateway_is_active(&runtime);
        let detail = runtime
            .devices
            .detail(&id, &active, gateway_active)
            .ok_or_else(|| {
                ApiError::not_found(if runtime.devices.enabled() {
                    "device not found".to_string()
                } else {
                    "device collection is disabled ([devices] enabled = false)".to_string()
                })
            })?;
        Ok(json!({
            "device": detail.device,
            "edit_history_depth": detail.edit_history_depth,
            "current_edit": detail.current_edit,
            "notes": detail.notes,
            "gateway_active": gateway_active,
            "enforcement_supported": gateway_active,
            "policy": policy_summary(&detail.device),
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("device detail task failed: {err}")))??;
    Ok(Json(value))
}

async fn edit_device(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
    Json(input): Json<DeviceEditInput>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let actor = auth.actor.clone();
    let id_for_task = id.clone();
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        refresh_auxiliary(&runtime_for_task);
        let gateway_active = gateway_is_active(&runtime_for_task);
        if input
            .policy
            .as_ref()
            .and_then(|policy| policy.armed)
            == Some(true)
            && !gateway_active
        {
            return Err(ApiError::conflict(
                "armed device policy enforcement is only supported while the managed gateway is active/confirmed",
            ));
        }
        let (view, depth) = runtime_for_task
            .devices
            .edit(&id_for_task, input, gateway_active, &actor)
            .map_err(map_device_error)?;
        Ok(json!({
            "ok": true,
            "device": view,
            "edit_history_depth": depth,
            "gateway_active": gateway_active,
            "policy": policy_summary(&view),
            "gateway_apply_required": view.policy.as_ref().map(|p| p.armed).unwrap_or(false),
            "note": "Operator edits are persisted. Armed policy rules are merged into the next gateway preview/apply+confirm transaction; passive mode never enforces.",
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("device edit task failed: {err}")))??;
    runtime.audit.record(
        &auth.actor,
        "device.edit",
        &id,
        "updated device name/group/policy with preview".to_string(),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(value))
}

async fn undo_device(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let actor = auth.actor.clone();
    let id_for_task = id.clone();
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        refresh_auxiliary(&runtime_for_task);
        let gateway_active = gateway_is_active(&runtime_for_task);
        let (view, depth) = runtime_for_task
            .devices
            .undo(&id_for_task, gateway_active, &actor)
            .map_err(map_device_error)?;
        Ok(json!({
            "ok": true,
            "device": view,
            "edit_history_depth": depth,
            "gateway_active": gateway_active,
            "policy": policy_summary(&view),
            "note": "Undo restored the previous operator edit; run gateway preview/apply+confirm if an armed policy changed.",
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("device undo task failed: {err}")))??;
    runtime.audit.record(
        &auth.actor,
        "device.undo",
        &id,
        "undid previous device operator edit".to_string(),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
struct ArmRequest {
    armed: bool,
}

async fn arm_device_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
    Json(request): Json<ArmRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let actor = auth.actor.clone();
    let id_for_task = id.clone();
    let armed = request.armed;
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        refresh_auxiliary(&runtime_for_task);
        let gateway_active = gateway_is_active(&runtime_for_task);
        if armed && !gateway_active {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "armed device policy enforcement is only supported while the managed gateway is active/confirmed; apply+confirm a gateway revision first",
                "gateway_not_active",
            ));
        }
        let (view, depth) = runtime_for_task
            .devices
            .set_policy_armed(&id_for_task, armed, gateway_active, &actor)
            .map_err(map_device_error)?;
        Ok(json!({
            "ok": true,
            "device": view,
            "edit_history_depth": depth,
            "armed": armed,
            "gateway_active": gateway_active,
            "policy": policy_summary(&view),
            "gateway_apply_required": armed,
            "note": if armed {
                "Device policy is explicitly armed and will be included in the next gateway preview/apply+confirm transaction; it is not enforced until that transaction is confirmed."
            } else {
                "Device policy is disarmed and excluded from new gateway previews/applies; remove it from the active table with a gateway apply+confirm if previously included."
            },
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("device arm task failed: {err}")))??;
    runtime.audit.record(
        &auth.actor,
        "device.policy.arm",
        &id,
        format!("device scoped policy armed={armed}"),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(value))
}
