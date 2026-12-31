//! First-boot setup wizard API.
//!
//! A fresh installation starts with a minimal bootstrap configuration that
//! marks `general.setup_wizard = true` and disables capture. The console shows
//! the setup wizard until this module has written the real configuration and
//! started the selected passive capture path. Mutations are accepted without a
//! token only from loopback while setup is still required.

use std::net::SocketAddr;

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item, Table};

use crate::config::{valid_interface_name, CaptureBackend};
use crate::diagnostics;
use crate::runtime::Runtime;

use super::{setup_required, ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/setup", get(setup_status))
        .route("/api/v1/setup/apply", post(setup_apply))
}

fn require_runtime(state: &ApiState) -> Result<std::sync::Arc<Runtime>, ApiError> {
    state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("this endpoint requires the full runtime"))
}

fn setup_allowed(state: &ApiState, auth: &AuthInfo, headers: &HeaderMap) -> bool {
    if !setup_required(state) {
        return false;
    }
    if state.token.is_some() {
        return auth.via != "none";
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    !super::auth::has_forwarding_headers(headers)
        && super::auth::host_is_loopback(host)
        && auth
            .remote
            .as_deref()
            .and_then(|value| value.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
}

fn backend_name(backend: CaptureBackend) -> &'static str {
    match backend {
        CaptureBackend::Auto => "auto",
        CaptureBackend::AfPacket => "af_packet",
        CaptureBackend::Libpcap => "libpcap",
        CaptureBackend::None => "none",
    }
}

async fn setup_status(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let required = setup_required(&state);
    let allowed = setup_allowed(&state, &auth, &headers);
    let token_configured = state.token.is_some();
    let value = tokio::task::spawn_blocking(move || {
        let config = runtime.engine.config();
        let interfaces = diagnostics::interfaces();
        let capabilities = diagnostics::capabilities();
        json!({
            "required": required,
            "allowed": allowed,
            "config_path": runtime.config_path.display().to_string(),
            "config_writable": runtime.config_writable,
            "state_dir_available": runtime.state_dir.is_some(),
            "version": env!("CARGO_PKG_VERSION"),
            "interfaces": interfaces,
            "capabilities": capabilities,
            "current": {
                "interface": config.capture.interface,
                "backend": backend_name(config.capture.backend),
                "promiscuous": config.capture.promiscuous,
                "api_bind": config.api.bind.to_string(),
                "token_configured": token_configured,
            },
            "capture": runtime.capture_state(),
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("setup status task failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupApplyRequest {
    interface: String,
    #[serde(default)]
    backend: Option<CaptureBackend>,
    #[serde(default)]
    promiscuous: Option<bool>,
    #[serde(default)]
    api_bind: Option<String>,
    /// `null`/omitted keeps the current token; `""` clears it; any other value
    /// installs it.
    #[serde(default)]
    api_token: Option<String>,
}

fn table_mut<'a>(doc: &'a mut DocumentMut, key: &str) -> Result<&'a mut Table, ApiError> {
    if doc.get(key).is_none() {
        doc[key] = Item::Table(Table::new());
    }
    doc[key]
        .as_table_mut()
        .ok_or_else(|| ApiError::bad_request(format!("{key} must be a TOML table")))
}

fn validate_token(token: &str) -> Result<(), ApiError> {
    if token.len() < 12 {
        return Err(ApiError::bad_request(
            "the management token must be at least 12 characters",
        ));
    }
    if token.len() > 1024 || token.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "the management token must be at most 1024 printable characters",
        ));
    }
    Ok(())
}

async fn setup_apply(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    headers: HeaderMap,
    Json(request): Json<SetupApplyRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    if !setup_required(&state) {
        return Err(ApiError::conflict("setup has already been completed"));
    }
    if !setup_allowed(&state, &auth, &headers) {
        return Err(ApiError::forbidden(
            "first-boot setup is only available from a direct loopback connection (loopback Host, no proxy forwarding headers, no token) unless the management token is configured",
        ));
    }

    let interface = request.interface.trim().to_string();
    if !valid_interface_name(&interface) {
        return Err(ApiError::bad_request(
            "interface must be 1-15 ASCII letters, digits, '.', '_' or '-'",
        ));
    }
    let current_backend = state.engine.config().capture.backend;
    // Never inherit the bootstrap "none" backend as an implicit choice: an
    // omitted backend defaults to Auto; API-only must be selected explicitly.
    let backend = request.backend.unwrap_or_else(|| {
        if current_backend == CaptureBackend::None {
            CaptureBackend::Auto
        } else {
            current_backend
        }
    });
    let promiscuous = request.promiscuous.unwrap_or(true);
    let interfaces = tokio::task::spawn_blocking(diagnostics::interfaces)
        .await
        .map_err(|err| ApiError::internal(format!("interface enumeration failed: {err}")))?;
    if backend != CaptureBackend::None && !interfaces.iter().any(|iface| iface.name == interface) {
        return Err(ApiError::bad_request(format!(
            "interface {interface:?} was not found on this host"
        )));
    }

    let current = runtime.engine.config();
    let bind_text = request
        .api_bind
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| current.api.bind.to_string());
    let bind: SocketAddr = bind_text.parse().map_err(|err| {
        ApiError::bad_request(format!("invalid console bind address {bind_text:?}: {err}"))
    })?;
    let token_change: Option<Option<String>> = match request.api_token {
        None => None,
        Some(raw) if raw.trim().is_empty() => Some(None),
        Some(raw) => {
            let token = raw.trim().to_string();
            validate_token(&token)?;
            Some(Some(token))
        }
    };
    let effective_token = match &token_change {
        Some(Some(token)) => Some(token.clone()),
        Some(None) => None,
        None => state.token.get().map(|token| token.to_string()),
    };
    if !bind.ip().is_loopback() && effective_token.is_none() && !current.api.allow_insecure_remote {
        return Err(ApiError::bad_request(
            "a non-loopback console bind requires a management token (or api.allow_insecure_remote = true)",
        ));
    }

    let previous_text = super::policy::current_document(&runtime)?.to_string();
    let mut doc = super::policy::current_document(&runtime)?;
    let general = table_mut(&mut doc, "general")?;
    general["setup_wizard"] = toml_edit::value(true);
    let capture = table_mut(&mut doc, "capture")?;
    capture["interface"] = toml_edit::value(interface.clone());
    capture["backend"] = toml_edit::value(backend_name(backend));
    capture["promiscuous"] = toml_edit::value(promiscuous);
    if capture.get("pcap_file").is_some() {
        capture.remove("pcap_file");
    }

    let initial_text = doc.to_string();
    let actor = if auth.via == "none" {
        "setup"
    } else {
        auth.actor.as_str()
    };
    let initial = runtime
        .apply_config_text(&initial_text, None, actor, auth.remote.clone())
        .map_err(super::policy::map_apply_error)?;

    if backend != CaptureBackend::None {
        if let Err(err) = runtime.start_capture() {
            let _ = runtime.stop_capture();
            if let Err(rollback_err) =
                runtime.apply_config_text(&previous_text, None, "setup-rollback", None)
            {
                tracing::error!(
                    error = %format!("{rollback_err:#}"),
                    "failed to restore previous configuration after setup data-path failure"
                );
            }
            return Err(ApiError::bad_request(format!(
                "the selected capture path could not start: {err:#}; previous configuration was restored — fix the settings and retry"
            )));
        }
    }

    let general = table_mut(&mut doc, "general")?;
    general["setup_wizard"] = toml_edit::value(false);
    let api = table_mut(&mut doc, "api")?;
    api["bind"] = toml_edit::value(bind.to_string());
    match &token_change {
        Some(Some(token)) => api["token"] = toml_edit::value(token.clone()),
        Some(None) => {
            api.remove("token");
        }
        None => {}
    }
    let final_text = doc.to_string();
    let final_outcome =
        match runtime.apply_config_text(&final_text, None, actor, auth.remote.clone()) {
            Ok(outcome) => outcome,
            Err(err) => {
                let _ = runtime.stop_capture();
                let _ = runtime.apply_config_text(&previous_text, None, "setup-rollback", None);
                return Err(super::policy::map_apply_error(err));
            }
        };

    let token_applied = token_change.is_some();
    if let Some(change) = &token_change {
        state.token.set(change.as_deref(), &state.auth);
    }
    runtime.audit.record(
        actor,
        "setup.complete",
        runtime.config_path.display().to_string(),
        format!(
            "first-boot setup completed; interface {}; backend {}; token {}",
            interface,
            backend_name(backend),
            if state.token.is_some() {
                "configured"
            } else {
                "read-only"
            },
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "message": "setup complete",
        "restart_required": final_outcome.restart_required,
        "token_applied": token_applied,
        "capture": runtime.capture_state(),
        "initial_restart_required": initial.restart_required,
    })))
}
