//! Built-in WireGuard ingress endpoints.
//!
//! Status and peer listings never include private keys. A client's private
//! configuration is only returned from peer creation and the dedicated
//! per-peer config endpoint, which requires authenticated management access.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item};

use crate::config::{valid_endpoint_host, WireGuardConfig};
use crate::runtime::Runtime;
use crate::wireguard::{format_endpoint_host, runtime_settings_changed, WireGuardError};

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/wireguard", get(wireguard_status))
        .route("/api/v1/wireguard/config", put(wireguard_update_config))
        .route("/api/v1/wireguard/start", post(wireguard_start))
        .route("/api/v1/wireguard/stop", post(wireguard_stop))
        .route("/api/v1/wireguard/restart", post(wireguard_restart))
        .route("/api/v1/wireguard/peers", post(wireguard_add_peer))
        .route(
            "/api/v1/wireguard/peers/{id}",
            delete(wireguard_remove_peer),
        )
        .route(
            "/api/v1/wireguard/peers/{id}/config",
            get(wireguard_peer_config),
        )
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

fn map_wg_error(err: WireGuardError) -> ApiError {
    match err {
        WireGuardError::NotFound(message) => ApiError::not_found(message),
        WireGuardError::Conflict(message) => ApiError::conflict(message),
        WireGuardError::Invalid(message)
        | WireGuardError::Unavailable(message)
        | WireGuardError::Failed(message) => ApiError::bad_request(message),
    }
}

fn host_header_hostname(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::HOST)?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('[') {
        let end = raw.find(']')?;
        let host = &raw[..=end];
        let rest = &raw[end + 1..];
        if !(rest.is_empty()
            || (rest.starts_with(':')
                && !rest[1..].is_empty()
                && rest[1..].chars().all(|ch| ch.is_ascii_digit())))
        {
            return None;
        }
        return Some(host.to_string());
    }
    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(raw.to_string());
    }
    match raw.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) => {
            Some(host.trim().to_string())
        }
        _ => Some(raw.to_string()),
    }
}

fn is_loopback_endpoint_host(host: &str) -> bool {
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        Err(_) => false,
    }
}

/// Resolve the endpoint hostname written into generated client configs.
/// Explicit `wireguard.endpoint_host` wins; otherwise the request Host header
/// is used only if it is a valid non-loopback hostname/IP.
fn resolve_endpoint(
    config: &WireGuardConfig,
    headers: &HeaderMap,
) -> Result<(String, &'static str), String> {
    if !config.endpoint_host.trim().is_empty() {
        let host = config.endpoint_host.trim();
        if !valid_endpoint_host(host) {
            return Err(
                "wireguard.endpoint_host must be a hostname or IP address (no port or scheme)"
                    .to_string(),
            );
        }
        return Ok((host.to_string(), "config"));
    }
    let Some(host) = host_header_hostname(headers) else {
        return Err(
            "wireguard.endpoint_host is not configured and the request Host header is missing or invalid; set wireguard.endpoint_host to the public address clients should dial"
                .to_string(),
        );
    };
    if !valid_endpoint_host(&host) {
        return Err(
            "wireguard.endpoint_host is not configured and the request Host header is not a valid hostname or IP; set wireguard.endpoint_host"
                .to_string(),
        );
    }
    if is_loopback_endpoint_host(&host) {
        return Err(
            "wireguard.endpoint_host is not configured and the console was reached through a loopback address; set wireguard.endpoint_host or open the console via a routable hostname/IP"
                .to_string(),
        );
    }
    Ok((host, "host_header"))
}

fn status_json(runtime: &Runtime, headers: &HeaderMap, include_stats: bool) -> Value {
    let config = runtime.engine.config();
    let wg_config = config.wireguard.clone();
    let snapshot = runtime.wireguard.snapshot(&wg_config, include_stats);
    let (client_endpoint, endpoint_source, endpoint_error) =
        match resolve_endpoint(&wg_config, headers) {
            Ok((host, source)) => (
                Some(format_endpoint_host(&host, wg_config.listen_port)),
                Some(source),
                None,
            ),
            Err(message) => (None, None, Some(message)),
        };
    json!({
        "state": snapshot,
        "config": wg_config,
        "capture": runtime.capture_state(),
        "client_endpoint": client_endpoint,
        "client_endpoint_source": endpoint_source,
        "client_endpoint_error": endpoint_error,
    })
}

async fn status_value(
    runtime: Arc<Runtime>,
    headers: HeaderMap,
    include_stats: bool,
) -> Result<Value, ApiError> {
    tokio::task::spawn_blocking(move || status_json(&runtime, &headers, include_stats))
        .await
        .map_err(|err| ApiError::internal(format!("WireGuard status task failed: {err}")))
}

async fn wireguard_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = status_value(runtime, headers, true).await?;
    Ok(Json(value))
}

fn config_filename(peer_id: &str) -> String {
    let safe: String = peer_id
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(64)
        .collect();
    if safe.is_empty() {
        "axion-wireguard.conf".to_string()
    } else {
        format!("axion-wg-{safe}.conf")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddPeerRequest {
    name: String,
    #[serde(default)]
    address: Option<String>,
}

async fn wireguard_add_peer(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
    Json(request): Json<AddPeerRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config().wireguard.clone();
    let (endpoint_host, endpoint_source) = match resolve_endpoint(&config, &headers) {
        Ok(resolved) => resolved,
        Err(message) => {
            audit(
                &runtime,
                &auth,
                "wireguard.peer.add",
                "peer",
                format!(
                    "peer {request_name:?} rejected: {message}",
                    request_name = request.name
                ),
                "error",
            );
            return Err(ApiError::bad_request(message));
        }
    };
    let manager = Arc::clone(&runtime.wireguard);
    let config_for_task = config.clone();
    let endpoint_for_task = endpoint_host.clone();
    let name_for_log = request.name.clone();
    let result = tokio::task::spawn_blocking(
        move || -> Result<(crate::wireguard::PeerView, String), WireGuardError> {
            let peer =
                manager.add_peer(&config_for_task, &request.name, request.address.as_deref())?;
            match manager.client_config(&config_for_task, &peer.id, &endpoint_for_task) {
                Ok(client_config) => Ok((peer, client_config)),
                Err(err) => {
                    let _ = manager.remove_peer(&peer.id);
                    Err(err)
                }
            }
        },
    )
    .await
    .map_err(|err| ApiError::internal(format!("WireGuard peer task failed: {err}")))?;
    let (peer, client_config) = match result {
        Ok(value) => value,
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "wireguard.peer.add",
                "peer",
                format!("could not add peer {name_for_log:?}: {err}"),
                "error",
            );
            return Err(map_wg_error(err));
        }
    };
    audit(
        &runtime,
        &auth,
        "wireguard.peer.add",
        &peer.id,
        format!(
            "added WireGuard peer {:?} at {} (client private key not logged)",
            peer.name, peer.address
        ),
        "ok",
    );
    let state = status_value(Arc::clone(&runtime), headers, false).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "peer": peer,
            "client_config": client_config,
            "filename": config_filename(&peer.id),
            "endpoint": format_endpoint_host(&endpoint_host, config.listen_port),
            "endpoint_source": endpoint_source,
            "status": state,
        })),
    ))
}

async fn wireguard_remove_peer(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let manager = Arc::clone(&runtime.wireguard);
    let id_for_task = id.clone();
    let result = tokio::task::spawn_blocking(move || manager.remove_peer(&id_for_task))
        .await
        .map_err(|err| ApiError::internal(format!("WireGuard peer task failed: {err}")))?;
    match result {
        Ok(removed) => {
            audit(
                &runtime,
                &auth,
                "wireguard.peer.remove",
                &id,
                format!(
                    "removed WireGuard peer {:?} at {}",
                    removed.name, removed.address
                ),
                "ok",
            );
            let state = status_value(runtime, headers, false).await?;
            Ok(Json(json!({"removed": removed, "status": state})))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "wireguard.peer.remove",
                &id,
                format!("could not remove WireGuard peer: {err}"),
                "error",
            );
            Err(map_wg_error(err))
        }
    }
}

async fn wireguard_peer_config(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let runtime = require_runtime(&state)?;
    if auth.via == "none" {
        return Err(ApiError::forbidden(
            "client WireGuard configs contain private keys and require management authentication; configure api.token",
        ));
    }
    let config = runtime.engine.config().wireguard.clone();
    let (endpoint_host, _) = resolve_endpoint(&config, &headers).map_err(ApiError::bad_request)?;
    let manager = Arc::clone(&runtime.wireguard);
    let id_for_task = id.clone();
    let config_for_task = config.clone();
    let result = tokio::task::spawn_blocking(move || {
        manager.client_config(&config_for_task, &id_for_task, &endpoint_host)
    })
    .await
    .map_err(|err| ApiError::internal(format!("WireGuard config task failed: {err}")))?;
    let config_text = match result {
        Ok(text) => text,
        Err(err) => return Err(map_wg_error(err)),
    };
    runtime.audit.record(
        &auth.actor,
        "wireguard.peer.config",
        &id,
        "generated WireGuard client config (private key not logged)".to_string(),
        "ok",
        auth.remote.clone(),
    );
    let filename = config_filename(&id);
    let disposition = format!("attachment; filename=\"{filename}\"");
    let mut response = (StatusCode::OK, config_text).into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        response_headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn wireguard_start(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = Arc::clone(&runtime);
    let result = tokio::task::spawn_blocking(move || rt.start_wireguard())
        .await
        .map_err(|err| ApiError::internal(format!("WireGuard start task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "wireguard.start",
                "wireguard",
                "started WireGuard ingress".to_string(),
                "ok",
            );
            let state = status_value(runtime, headers, false).await?;
            Ok(Json(state))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "wireguard.start",
                "wireguard",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn wireguard_stop(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = Arc::clone(&runtime);
    let result = tokio::task::spawn_blocking(move || rt.stop_wireguard())
        .await
        .map_err(|err| ApiError::internal(format!("WireGuard stop task failed: {err}")))?;
    match result {
        Ok(stopped) => {
            audit(
                &runtime,
                &auth,
                "wireguard.stop",
                "wireguard",
                if stopped {
                    "stopped WireGuard ingress".to_string()
                } else {
                    "WireGuard ingress was not running".to_string()
                },
                "ok",
            );
            let mut state = status_value(runtime, headers, false).await?;
            state["stopped"] = json!(stopped);
            Ok(Json(state))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "wireguard.stop",
                "wireguard",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn wireguard_restart(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = Arc::clone(&runtime);
    let result = tokio::task::spawn_blocking(move || rt.restart_wireguard())
        .await
        .map_err(|err| ApiError::internal(format!("WireGuard restart task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "wireguard.restart",
                "wireguard",
                "restarted WireGuard ingress".to_string(),
                "ok",
            );
            let state = status_value(runtime, headers, false).await?;
            Ok(Json(state))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "wireguard.restart",
                "wireguard",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGuardConfigUpdate {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    listen_port: Option<u16>,
    #[serde(default)]
    endpoint_host: Option<String>,
    #[serde(default)]
    dns: Option<String>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    nat: Option<bool>,
    #[serde(default)]
    nat_interface: Option<String>,
    #[serde(default)]
    capture_traffic: Option<bool>,
    #[serde(default)]
    persistent_keepalive_seconds: Option<u16>,
    #[serde(default)]
    restart: Option<bool>,
}

async fn wireguard_update_config(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
    Json(request): Json<WireGuardConfigUpdate>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let old_config = runtime.engine.config().wireguard.clone();
    let was_running = runtime.wireguard.is_running();
    let restart_requested = request.restart.unwrap_or(true);
    let mut doc: DocumentMut = super::policy::current_document(&runtime)?;
    if doc.get("wireguard").is_none() {
        doc["wireguard"] = Item::Table(toml_edit::Table::new());
    }
    let table = doc
        .get_mut("wireguard")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| {
            ApiError::bad_request(
                "wireguard must be a TOML table to edit from this endpoint; use the raw config editor for inline tables",
            )
        })?;
    if let Some(enabled) = request.enabled {
        table["enabled"] = toml_edit::value(enabled);
    }
    if let Some(interface) = request.interface {
        table["interface"] = toml_edit::value(interface);
    }
    if let Some(address) = request.address {
        table["address"] = toml_edit::value(address);
    }
    if let Some(listen_port) = request.listen_port {
        table["listen_port"] = toml_edit::value(i64::from(listen_port));
    }
    if let Some(endpoint_host) = request.endpoint_host {
        table["endpoint_host"] = toml_edit::value(endpoint_host);
    }
    if let Some(dns) = request.dns {
        table["dns"] = toml_edit::value(dns);
    }
    if let Some(mtu) = request.mtu {
        table["mtu"] = toml_edit::value(i64::from(mtu));
    }
    if let Some(nat) = request.nat {
        table["nat"] = toml_edit::value(nat);
    }
    if let Some(nat_interface) = request.nat_interface {
        table["nat_interface"] = toml_edit::value(nat_interface);
    }
    if let Some(capture_traffic) = request.capture_traffic {
        table["capture_traffic"] = toml_edit::value(capture_traffic);
    }
    if let Some(keepalive) = request.persistent_keepalive_seconds {
        table["persistent_keepalive_seconds"] = toml_edit::value(i64::from(keepalive));
    }
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(super::policy::map_apply_error)?;
    let new_config = runtime.engine.config().wireguard.clone();
    let restart_needed = was_running && runtime_settings_changed(&old_config, &new_config);
    let mut restart_error = None;
    if restart_requested && restart_needed {
        let rt = Arc::clone(&runtime);
        match tokio::task::spawn_blocking(move || rt.restart_wireguard()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => restart_error = Some(format!("{err:#}")),
            Err(err) => restart_error = Some(format!("restart task failed: {err}")),
        }
    }
    runtime.audit.record(
        &auth.actor,
        "wireguard.config",
        "wireguard",
        format!(
            "WireGuard configuration updated; version {}; running {}; restart {}",
            outcome.version,
            if was_running { "yes" } else { "no" },
            if restart_needed {
                if restart_requested {
                    if restart_error.is_some() {
                        "failed"
                    } else {
                        "applied"
                    }
                } else {
                    "pending"
                }
            } else {
                "not required"
            }
        ),
        if restart_error.is_some() {
            "error"
        } else {
            "ok"
        },
        auth.remote.clone(),
    );
    if let Some(error) = restart_error {
        return Err(ApiError::bad_request(format!(
            "configuration saved, but WireGuard restart failed: {error}"
        )));
    }
    let state = status_value(runtime, headers, false).await?;
    Ok(Json(json!({
        "outcome": outcome,
        "restart_applied": restart_requested && restart_needed,
        "restart_pending": restart_needed && !restart_requested,
        "status": state,
    })))
}
