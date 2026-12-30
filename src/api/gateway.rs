//! Gateway management API: typed preview/diff, locked transactional apply,
//! fresh-connection confirmation, rollback/last-known-good restore, rule
//! counters and live conntrack connection view.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::Config;
use crate::gateway::compiler::{compile, diff_specs, GatewaySpec};
use crate::gateway::helper::{
    spec_for_config, ConntrackEntry, CounterEntry, GatewayHelperStatus, HelperRequest,
    HelperResponse,
};
use crate::gateway::interfaces::discover_live_state;
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/gateway", get(gateway_status))
        .route("/api/v1/gateway/status", get(gateway_status))
        .route("/api/v1/gateway/preview", post(gateway_preview))
        .route("/api/v1/gateway/apply", post(gateway_apply))
        .route("/api/v1/gateway/confirm", post(gateway_confirm))
        .route("/api/v1/gateway/rollback", post(gateway_rollback))
        .route(
            "/api/v1/gateway/restore-last-good",
            post(gateway_restore_last_good),
        )
        .route("/api/v1/gateway/counters", get(gateway_counters))
        .route("/api/v1/gateway/connections", get(gateway_connections))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
}

fn audit(
    runtime: &Runtime,
    auth: &AuthInfo,
    action: &str,
    target: &str,
    summary: String,
    result: &str,
) {
    runtime.audit.record(
        &auth.actor,
        action,
        target,
        summary,
        result,
        auth.remote.clone(),
    );
}

fn configured_spec(runtime: &Runtime) -> GatewaySpec {
    runtime.gateway_spec()
}

fn spec_semantically_matches(a: &GatewaySpec, b: &GatewaySpec) -> bool {
    a.gateway == b.gateway
        && a.firewall == b.firewall
        && a.wireguard_interface == b.wireguard_interface
}

fn local_preview(spec: &GatewaySpec) -> crate::gateway::compiler::GatewayPreview {
    let live = discover_live_state(spec.wireguard_interface.as_deref());
    compile(spec, &live).preview
}

fn map_helper_error(operation: &str, response: HelperResponse) -> ApiError {
    let details = json!({
        "helper_code": response.code,
        "helper_error": response.error,
        "status": response.status,
        "preview": response.preview,
        "message": response.message,
    });
    let code = response.code.as_deref().unwrap_or("gateway_helper_error");
    let message = response
        .error
        .clone()
        .unwrap_or_else(|| format!("gateway helper rejected {operation}"));
    match code {
        "stale_revision" | "pending_exists" | "busy" | "drift_detected" | "foreign_table"
        | "stale_confirmation" | "invalid_token" | "expired" | "no_pending" => {
            ApiError::new(StatusCode::CONFLICT, message, "gateway_conflict").with_details(details)
        }
        "validation_failed"
        | "nft_validation_failed"
        | "gateway_disabled"
        | "invalid_token_format" => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            message,
            "validation_failed",
        )
        .with_details(details),
        "management_check_required" | "management_unreachable" => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            message,
            "management_unreachable",
        )
        .with_details(details),
        "nothing_to_rollback" | "no_last_good" => {
            ApiError::new(StatusCode::CONFLICT, message, "nothing_to_restore").with_details(details)
        }
        _ => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            message,
            "gateway_helper_error",
        )
        .with_details(details),
    }
}

/// Open a brand-new TCP connection to the management listener and require a
/// valid HTTP 200 `/api/health` response. A surviving established connection
/// or the current API request's connection is deliberately not reused.
pub fn verify_new_management_connection(bind: SocketAddr) -> Result<(), String> {
    let target = if bind.ip().is_unspecified() {
        if bind.is_ipv4() {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                bind.port(),
            )
        } else {
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                bind.port(),
            )
        }
    } else {
        bind
    };
    let mut stream =
        TcpStream::connect_timeout(&target, Duration::from_secs(3)).map_err(|err| {
            format!("could not establish a fresh management connection to {target}: {err}")
        })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let host = if target.is_ipv6() {
        format!("[{}]:{}", target.ip(), target.port())
    } else {
        target.to_string()
    };
    let request = format!(
        "GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("fresh management connection write failed: {err}"))?;
    let mut response = Vec::new();
    let mut buf = [0u8; 512];
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while response.len() < 4096 && std::time::Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                if response.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&response);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(200) => Ok(()),
        Some(other) => Err(format!(
            "fresh management connection returned HTTP {other}, not 200"
        )),
        None => Err("fresh management connection did not return a valid HTTP response".to_string()),
    }
}

async fn gateway_status(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || {
        let spec = configured_spec(&runtime_for_task);
        let preview = local_preview(&spec);
        let helper_response = runtime_for_task.gateway_status_sync();
        let (helper_available, helper_error, status) = match helper_response {
            Ok(resp) => {
                let ok = resp.ok;
                (
                    ok,
                    if ok {
                        resp.error.clone()
                    } else {
                        Some(
                            resp.error
                                .clone()
                                .unwrap_or_else(|| "gateway helper status failed".to_string()),
                        )
                    },
                    resp.status.clone(),
                )
            }
            Err(err) => (false, Some(format!("{err:#}")), None),
        };
        let effective_matches = status
            .as_ref()
            .and_then(|s| s.effective_spec.as_ref())
            .map(|effective| spec_semantically_matches(effective, &spec))
            .unwrap_or(false);
        json!({
            "configured": {
                "enabled": spec.gateway.enabled,
                "config_revision": spec.revision,
                "spec": spec,
                "preview": preview,
            },
            "helper": {
                "available": helper_available,
                "error": helper_error.or_else(|| runtime_for_task.gateway_last_error()),
                "status": status,
                "effective_matches_configured": effective_matches,
                "active_revision": status.as_ref().map(|s| s.active_revision),
                "effective_spec": status.as_ref().and_then(|s| s.effective_spec.clone()),
                "pending": status.as_ref().and_then(|s| s.pending.clone()),
                "drift": status.as_ref().map(|s| s.drift).unwrap_or(false),
                "ready": status.as_ref().map(|s| s.ready).unwrap_or(false),
            },
            "configured_vs_effective": {
                "configured_revision": spec.revision,
                "effective_revision": status.as_ref().and_then(|s| s.last_good.as_ref().map(|g| g.configured_revision)),
                "effective_matches_configured": effective_matches,
                "pending": status.as_ref().and_then(|s| s.pending.clone()),
                "configured": spec.gateway.enabled,
                "effective_active": status.as_ref().map(|s| s.active).unwrap_or(false),
            },
            "startup": runtime_for_task.gateway_startup_outcome(),
            "enforcement": runtime_for_task.enforcement_state(),
            "capabilities": crate::diagnostics::capabilities(),
            "management_preview": preview.management,
            "zones": preview.zones,
            "queue": preview.queue,
            "blockers": preview.blockers,
            "warnings": preview.warnings,
            "helper_documentation": {
                "transaction": "preview/diff -> lock+revision -> nft -c validate -> durable snapshot -> arm watchdog -> apply single batch -> verify -> confirm or automatic/manual rollback",
                "emergency_local": "sudo axion gateway-helper --emergency-recover",
                "last_known_good": "sudo axion gateway-helper --restore-last-good",
            },
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway status task failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize, Default)]
struct PreviewRequest {
    spec: Option<GatewaySpec>,
    config_toml: Option<String>,
}

async fn gateway_preview(
    State(state): State<ApiState>,
    Json(request): Json<PreviewRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let candidate = if let Some(toml_text) = request.config_toml {
        let config = Config::validate_toml(&toml_text).map_err(|issues| {
            ApiError::unprocessable("configuration is invalid", json!({"issues": issues}))
        })?;
        let mut spec = spec_for_config(&config);
        spec.revision = runtime.config_revision();
        spec
    } else if let Some(spec) = request.spec {
        spec
    } else {
        configured_spec(&runtime)
    };
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || {
        let mut candidate = candidate;
        runtime_for_task.merge_device_rules(&mut candidate);
        let base_revision = runtime_for_task
            .gateway_request(&HelperRequest::Status)
            .ok()
            .and_then(|resp| resp.status)
            .map(|status| status.active_revision)
            .unwrap_or(0);
        let local = local_preview(&candidate);
        let diff_local = runtime_for_task
            .gateway_effective_spec()
            .map(|old| diff_specs(&old, &candidate))
            .unwrap_or_else(|| vec!["initial gateway apply (no confirmed effective spec)".to_string()]);
        match runtime_for_task.gateway_request(&HelperRequest::Preview {
            spec: candidate.clone(),
            base_revision: Some(base_revision),
        }) {
            Ok(resp) if resp.ok => {
                let preview = resp.preview.clone().unwrap_or(local);
                let diff = resp.diff.clone().unwrap_or(diff_local);
                let blockers = preview.blockers.clone();
                json!({
                    "ok": true,
                    "helper_available": true,
                    "base_revision": base_revision,
                    "spec": candidate,
                    "preview": preview,
                    "diff": diff,
                    "blockers": blockers,
                    "warnings": preview.warnings,
                    "management": preview.management,
                    "zones": preview.zones,
                    "queue": preview.queue,
                    "nft_validated": true,
                })
            }
            Ok(resp) if resp.code.as_deref() == Some("nft_unavailable") => {
                let blockers = local.blockers.clone();
                json!({
                    "ok": true,
                    "helper_available": false,
                    "base_revision": base_revision,
                    "spec": candidate,
                    "preview": local,
                    "diff": diff_local,
                    "blockers": blockers,
                    "warnings": local.warnings,
                    "management": local.management,
                    "zones": local.zones,
                    "queue": local.queue,
                    "nft_validated": false,
                    "helper_error": resp.error,
                })
            }
            Ok(resp) => {
                let preview = resp.preview.clone().unwrap_or(local);
                let diff = resp.diff.clone().unwrap_or(diff_local);
                let blockers = preview.blockers.clone();
                json!({
                    "ok": resp.ok,
                    "helper_available": true,
                    "base_revision": base_revision,
                    "spec": candidate,
                    "preview": preview,
                    "diff": diff,
                    "blockers": blockers,
                    "warnings": preview.warnings,
                    "management": preview.management,
                    "zones": preview.zones,
                    "queue": preview.queue,
                    "nft_validated": true,
                    "helper_error": resp.error,
                    "helper_code": resp.code,
                })
            }
            Err(err) => {
                let blockers = local.blockers.clone();
                json!({
                    "ok": true,
                    "helper_available": false,
                    "base_revision": base_revision,
                    "spec": candidate,
                    "preview": local,
                    "diff": diff_local,
                    "blockers": blockers,
                    "warnings": local.warnings,
                    "management": local.management,
                    "zones": local.zones,
                    "queue": local.queue,
                    "nft_validated": false,
                    "helper_error": format!("gateway helper unavailable for nft validation: {err:#}"),
                })
            }
        }
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway preview task failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
struct ApplyRequest {
    base_revision: u64,
    #[serde(default)]
    timeout_seconds: Option<u32>,
}

async fn gateway_apply(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ApplyRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let spec = configured_spec(&runtime);
    if !spec.gateway.enabled {
        return Err(ApiError::unprocessable(
            "gateway.enabled is false; enable the gateway in configuration before applying",
            json!({"blockers": ["gateway.enabled is false"]}),
        ));
    }
    let runtime_for_task = Arc::clone(&runtime);
    let actor = auth.actor.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<HelperResponse, ApiError> {
        let preview = runtime_for_task
            .gateway_request(&HelperRequest::Preview {
                spec: spec.clone(),
                base_revision: Some(request.base_revision),
            })
            .map_err(|err| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("gateway helper unavailable: {err:#}"),
                    "gateway_helper_unavailable",
                )
            })?;
        if !preview.ok {
            return Err(map_helper_error("preview", preview));
        }
        if let Some(p) = &preview.preview {
            if !p.blockers.is_empty() {
                return Err(ApiError::unprocessable(
                    "gateway preview reported blockers; fix them before applying",
                    json!({"blockers": p.blockers, "preview": p}),
                ));
            }
        }
        // Bind every required NFQUEUE worker before the nftables transaction
        // activates queue rules.
        if spec.gateway.dpi.enabled {
            if let Err(err) = runtime_for_task.switch_enforcement_firewall(&spec.firewall, true) {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "could not bind required NFQUEUE workers before applying gateway rules: {err:#}"
                    ),
                    "queue_bind_failed",
                ));
            }
        }
        let response = runtime_for_task
            .gateway_request(&HelperRequest::Apply {
                spec: spec.clone(),
                base_revision: request.base_revision,
                timeout_seconds: request.timeout_seconds,
                actor: Some(actor.clone()),
            })
            .map_err(|err| {
                // Workers were changed above; resync back to effective state.
                let _ = runtime_for_task.gateway_status_sync();
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("gateway helper unavailable: {err:#}"),
                    "gateway_helper_unavailable",
                )
            })?;
        if !response.ok {
            let _ = runtime_for_task.gateway_status_sync();
            return Ok(response);
        }
        if !spec.gateway.dpi.enabled && runtime_for_task.gateway_owned_enforcement() {
            runtime_for_task.stop_enforcement();
        }
        Ok(response)
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway apply task failed: {err}")))?;
    let response = match result {
        Ok(resp) if resp.ok => resp,
        Ok(resp) => {
            audit(
                &runtime,
                &auth,
                "gateway.apply",
                "gateway",
                format!(
                    "gateway apply rejected: {}",
                    resp.error.clone().unwrap_or_default()
                ),
                "rejected",
            );
            return Err(map_helper_error("apply", resp));
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "gateway.apply",
                "gateway",
                "gateway apply failed".to_string(),
                "failed",
            );
            return Err(err);
        }
    };
    let revision = response.revision.unwrap_or(0);
    let expires = response.expires_at_ms.unwrap_or(0);
    let token = response.token.clone();
    audit(
        &runtime,
        &auth,
        "gateway.apply",
        &format!("gateway:revision:{revision}"),
        format!(
            "gateway transaction applied as revision {revision}; awaiting explicit fresh-connection confirmation before {expires} ms"
        ),
        "pending_confirmation",
    );
    Ok(Json(json!({
        "ok": true,
        "revision": revision,
        "base_revision": request.base_revision,
        "expires_at_ms": expires,
        "confirmation_token": token,
        "preview": response.preview,
        "diff": response.diff,
        "status": response.status,
        "message": response.message,
    })))
}

#[derive(Debug, Deserialize)]
struct ConfirmRequest {
    revision: u64,
    token: String,
}

async fn gateway_confirm(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ConfirmRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    if request.token.trim().is_empty() || request.token.len() > 256 {
        return Err(ApiError::bad_request(
            "confirmation token is missing or malformed",
        ));
    }
    let bind = state.auth_config.bind;
    let runtime_for_task = Arc::clone(&runtime);
    let actor = auth.actor.clone();
    let auth_for_task = auth.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<HelperResponse, ApiError> {
        // Fresh management connection check BEFORE asking the helper to
        // confirm. A failure leaves the pending transaction armed for the
        // watchdog to restore automatically.
        if let Err(err) = verify_new_management_connection(bind) {
            audit(
                &runtime_for_task,
                &auth_for_task,
                "gateway.confirm",
                &format!("gateway:revision:{}", request.revision),
                format!("confirmation refused: {err}"),
                "failed",
            );
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "fresh management connection check failed ({err}); confirmation refused and the watchdog will restore the snapshot if unconfirmed"
                ),
                "management_unreachable",
            ));
        }
        let response = runtime_for_task
            .gateway_request(&HelperRequest::Confirm {
                revision: request.revision,
                token: request.token.clone(),
                management_connection_verified: true,
                actor: Some(actor.clone()),
            })
            .map_err(|err| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("gateway helper unavailable: {err:#}"),
                    "gateway_helper_unavailable",
                )
            })?;
        if response.ok {
            let _ = runtime_for_task.gateway_status_sync();
        }
        Ok(response)
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway confirm task failed: {err}")))?;
    match result {
        Ok(resp) if resp.ok => {
            audit(
                &runtime,
                &auth,
                "gateway.confirm",
                &format!("gateway:revision:{}", request.revision),
                format!(
                    "gateway revision {} confirmed as last-known-good",
                    request.revision
                ),
                "ok",
            );
            Ok(Json(json!({
                "ok": true,
                "revision": resp.revision,
                "status": resp.status,
                "message": resp.message,
                "effective_spec": resp.status.as_ref().and_then(|s| s.effective_spec.clone()),
            })))
        }
        Ok(resp) => {
            let _ = runtime.gateway_status_sync();
            audit(
                &runtime,
                &auth,
                "gateway.confirm",
                &format!("gateway:revision:{}", request.revision),
                format!(
                    "gateway confirmation rejected: {}",
                    resp.error.clone().unwrap_or_default()
                ),
                "rejected",
            );
            Err(map_helper_error("confirm", resp))
        }
        Err(err) => Err(err),
    }
}

async fn gateway_rollback(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    gateway_restore_or_rollback(state, auth, false).await
}

async fn gateway_restore_last_good(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    gateway_restore_or_rollback(state, auth, true).await
}

async fn gateway_restore_or_rollback(
    state: ApiState,
    auth: AuthInfo,
    restore_last_good: bool,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let runtime_for_task = Arc::clone(&runtime);
    let actor = auth.actor.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<HelperResponse, ApiError> {
        let request = if restore_last_good {
            HelperRequest::RestoreLastGood { actor: Some(actor) }
        } else {
            HelperRequest::Rollback { actor: Some(actor) }
        };
        let response = runtime_for_task.gateway_request(&request).map_err(|err| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("gateway helper unavailable: {err:#}"),
                "gateway_helper_unavailable",
            )
        })?;
        // Always resync worker state to the restored effective spec.
        let _ = runtime_for_task.gateway_status_sync();
        Ok(response)
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway rollback task failed: {err}")))?;
    let operation = if restore_last_good {
        "gateway.restore_last_good"
    } else {
        "gateway.rollback"
    };
    match result {
        Ok(resp) if resp.ok => {
            audit(
                &runtime,
                &auth,
                operation,
                "gateway",
                resp.message
                    .clone()
                    .unwrap_or_else(|| "gateway restored".to_string()),
                "ok",
            );
            Ok(Json(json!({
                "ok": true,
                "revision": resp.revision,
                "status": resp.status,
                "message": resp.message,
                "effective_spec": resp.status.as_ref().and_then(|s| s.effective_spec.clone()),
            })))
        }
        Ok(resp) => {
            audit(
                &runtime,
                &auth,
                operation,
                "gateway",
                format!(
                    "gateway restore failed: {}",
                    resp.error.clone().unwrap_or_default()
                ),
                "failed",
            );
            Err(map_helper_error(operation, resp))
        }
        Err(err) => Err(err),
    }
}

async fn gateway_counters(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let runtime_for_task = Arc::clone(&runtime);
    let value = tokio::task::spawn_blocking(move || {
        let spec = configured_spec(&runtime_for_task);
        let preview = local_preview(&spec);
        let mut metadata: BTreeMap<String, crate::gateway::compiler::RuleMeta> = preview
            .rules
            .iter()
            .cloned()
            .map(|rule| (rule.id.clone(), rule))
            .collect();
        if let Some(effective) = runtime_for_task.gateway_effective_spec() {
            let effective_preview = local_preview(&effective);
            for rule in effective_preview.rules {
                metadata.entry(rule.id.clone()).or_insert(rule);
            }
        }
        match runtime_for_task.gateway_request(&HelperRequest::Counters) {
            Ok(resp) if resp.ok => {
                let raw = resp.counters.unwrap_or_default();
                let mut merged: BTreeMap<String, CounterEntry> = BTreeMap::new();
                for entry in raw {
                    let meta = metadata.get(&entry.id);
                    merged.insert(
                        entry.id.clone(),
                        CounterEntry {
                            summary: entry.summary.or_else(|| meta.map(|m| m.summary.clone())),
                            action: entry.action.or_else(|| meta.map(|m| m.action.clone())),
                            chain: entry.chain.or_else(|| meta.map(|m| m.chain.clone())),
                            ..entry
                        },
                    );
                }
                for (id, meta) in metadata {
                    merged.entry(id).or_insert(CounterEntry {
                        id: meta.id.clone(),
                        packets: 0,
                        bytes: 0,
                        chain: Some(meta.chain),
                        action: Some(meta.action),
                        summary: Some(meta.summary),
                    });
                }
                let mut counters: Vec<CounterEntry> = merged.into_values().collect();
                counters.sort_by(|a, b| {
                    a.chain
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.chain.as_deref().unwrap_or(""))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let total_packets: u64 = counters.iter().map(|c| c.packets).sum();
                let total_bytes: u64 = counters.iter().map(|c| c.bytes).sum();
                json!({
                    "available": true,
                    "error": resp.error,
                    "table": preview.table,
                    "counters": counters,
                    "total_packets": total_packets,
                    "total_bytes": total_bytes,
                    "warning": resp.error,
                })
            }
            Ok(resp) => json!({
                "available": false,
                "error": resp.error,
                "helper_code": resp.code,
                "table": preview.table,
                "counters": [],
            }),
            Err(err) => json!({
                "available": false,
                "error": format!("gateway helper unavailable: {err:#}"),
                "table": preview.table,
                "counters": [],
            }),
        }
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway counters task failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize, Default)]
struct ConnectionQuery {
    src: Option<String>,
    dst: Option<String>,
    port: Option<u16>,
    protocol: Option<String>,
    state: Option<String>,
    limit: Option<usize>,
}

fn connection_matches(
    entry: &ConntrackEntry,
    src: Option<&str>,
    dst: Option<&str>,
    port: Option<u16>,
    protocol: Option<&str>,
    state: Option<&str>,
) -> bool {
    if let Some(src) = src {
        let matches = entry.src.contains(src)
            || entry
                .reply_dst
                .as_deref()
                .map(|value| value.contains(src))
                .unwrap_or(false);
        if !matches {
            return false;
        }
    }
    if let Some(dst) = dst {
        let matches = entry.dst.contains(dst)
            || entry
                .reply_src
                .as_deref()
                .map(|value| value.contains(dst))
                .unwrap_or(false);
        if !matches {
            return false;
        }
    }
    if let Some(port) = port {
        if entry.src_port != Some(port)
            && entry.dst_port != Some(port)
            && entry.reply_src_port != Some(port)
            && entry.reply_dst_port != Some(port)
        {
            return false;
        }
    }
    if let Some(protocol) = protocol {
        if !entry.protocol.eq_ignore_ascii_case(protocol) {
            return false;
        }
    }
    if let Some(state) = state {
        if !entry.state.eq_ignore_ascii_case(state) {
            return false;
        }
    }
    true
}

async fn gateway_connections(
    State(state): State<ApiState>,
    Query(query): Query<ConnectionQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let limit = query.limit.unwrap_or(500).clamp(1, 2000);
    let runtime_for_task = Arc::clone(&runtime);
    let src = query.src.clone();
    let dst = query.dst.clone();
    let protocol = query.protocol.clone();
    let state_filter = query.state.clone();
    let port = query.port;
    let value = tokio::task::spawn_blocking(move || {
        match runtime_for_task.gateway_request(&HelperRequest::Connections {
            limit: Some(2000),
        }) {
            Ok(resp) if resp.ok => {
                let raw = resp.connections.unwrap_or_default();
                let total = raw.len();
                let connections: Vec<ConntrackEntry> = raw
                    .into_iter()
                    .filter(|entry| {
                        connection_matches(
                            entry,
                            src.as_deref(),
                            dst.as_deref(),
                            port,
                            protocol.as_deref(),
                            state_filter.as_deref(),
                        )
                    })
                    .take(limit)
                    .collect();
                json!({
                    "available": resp.connections_error.is_none(),
                    "error": resp.connections_error,
                    "connections": connections,
                    "returned": connections.len(),
                    "total_tracked": total,
                    "filters": {
                        "src": src,
                        "dst": dst,
                        "port": port,
                        "protocol": protocol,
                        "state": state_filter,
                        "limit": limit,
                    },
                    "warning": resp.connections_error,
                    "note": "Live conntrack view is read-only; Axion never clears shared conntrack state.",
                })
            }
            Ok(resp) => json!({
                "available": false,
                "error": resp.error,
                "helper_code": resp.code,
                "connections": [],
                "returned": 0,
                "total_tracked": 0,
            }),
            Err(err) => json!({
                "available": false,
                "error": format!("gateway helper unavailable: {err:#}"),
                "connections": [],
                "returned": 0,
                "total_tracked": 0,
            }),
        }
    })
    .await
    .map_err(|err| ApiError::internal(format!("gateway connections task failed: {err}")))?;
    Ok(Json(value))
}

/// Expose status for readiness/diagnostics code without re-entering HTTP.
pub(crate) fn gateway_status_summary(runtime: &Runtime) -> Value {
    let spec = configured_spec(runtime);
    let preview = local_preview(&spec);
    let helper = runtime.gateway_status_sync();
    let status: Option<GatewayHelperStatus> = helper
        .as_ref()
        .ok()
        .and_then(|resp| resp.ok.then(|| resp.status.clone()).flatten());
    let helper_error = match &helper {
        Ok(resp) if !resp.ok => resp.error.clone(),
        Ok(_) => None,
        Err(err) => Some(format!("{err:#}")),
    };
    let effective_matches = status
        .as_ref()
        .and_then(|s| s.effective_spec.as_ref())
        .map(|effective| spec_semantically_matches(effective, &spec))
        .unwrap_or(false);
    json!({
        "configured_enabled": spec.gateway.enabled,
        "configured_revision": spec.revision,
        "helper_available": helper.is_ok(),
        "helper_error": helper_error.or_else(|| runtime.gateway_last_error()),
        "status": status,
        "effective_matches_configured": effective_matches,
        "configured_effective_revision": status.as_ref().and_then(|s| s.last_good.as_ref().map(|g| g.configured_revision)),
        "pending": status.as_ref().and_then(|s| s.pending.clone()),
        "drift": status.as_ref().map(|s| s.drift).unwrap_or(false),
        "drift_reason": status.as_ref().and_then(|s| s.drill_reason.clone()),
        "zones": preview.zones,
        "management": preview.management,
        "queue": preview.queue,
        "blockers": preview.blockers,
        "warnings": preview.warnings,
        "startup": runtime.gateway_startup_outcome(),
    })
}
