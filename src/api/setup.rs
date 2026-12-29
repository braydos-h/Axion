//! First-boot setup wizard API.
//!
//! A fresh installation starts with a minimal bootstrap configuration that
//! marks `general.setup_wizard = true` and disables capture. The console shows
//! the setup wizard until this module has written the real configuration and
//! started the selected data path. Mutations are accepted without a token only
//! from loopback while setup is still required (see the auth middleware).

use std::net::SocketAddr;

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item, Table};

use crate::config::{valid_interface_name, CaptureBackend, Mode};
use crate::diagnostics;
use crate::runtime::Runtime;

use super::{setup_required, ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/setup", get(setup_status))
        .route("/api/v1/setup/apply", post(setup_apply))
}

fn require_runtime(state: &ApiState) -> Result<std::sync::Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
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

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Monitor => "monitor",
        Mode::Enforce => "enforce",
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
        let wireguard = runtime.wireguard.snapshot(&config.wireguard, false);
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
                "mode": mode_name(config.general.mode),
                "dry_run": config.general.dry_run,
                "interface": config.capture.interface,
                "backend": backend_name(config.capture.backend),
                "promiscuous": config.capture.promiscuous,
                "api_bind": config.api.bind.to_string(),
                "token_configured": token_configured,
                "wireguard_enabled": config.wireguard.enabled,
                "wireguard_running": wireguard.running,
                "pihole_enabled": config.integrations.pihole.enabled,
                "pihole_url": config.integrations.pihole.url,
            },
            "capture": runtime.capture_state(),
            "enforcement": runtime.enforcement_state(),
            "wireguard": wireguard,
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
    mode: Option<Mode>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    api_bind: Option<String>,
    /// `null`/omitted keeps the current token; `""` clears it; any other value
    /// installs it.
    #[serde(default)]
    api_token: Option<String>,
    #[serde(default)]
    wireguard: Option<SetupWireGuard>,
    #[serde(default)]
    pihole: Option<SetupPihole>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupWireGuard {
    enabled: bool,
    #[serde(default)]
    endpoint_host: Option<String>,
    #[serde(default)]
    nat: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupPihole {
    enabled: bool,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

fn table_mut<'a>(doc: &'a mut DocumentMut, key: &str) -> Result<&'a mut Table, ApiError> {
    if doc.get(key).is_none() {
        doc[key] = Item::Table(Table::new());
    }
    doc[key]
        .as_table_mut()
        .ok_or_else(|| ApiError::bad_request(format!("{key} must be a TOML table")))
}

fn nested_table_mut<'a>(parent: &'a mut Table, key: &str) -> Result<&'a mut Table, ApiError> {
    if parent.get(key).is_none() {
        parent[key] = Item::Table(Table::new());
    }
    parent[key]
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
    let mode = request.mode.unwrap_or(Mode::Monitor);
    let dry_run = request.dry_run.unwrap_or(false);
    let wireguard = request.wireguard.unwrap_or(SetupWireGuard {
        enabled: false,
        endpoint_host: None,
        nat: None,
    });
    let pihole = request.pihole.unwrap_or(SetupPihole {
        enabled: false,
        url: None,
        password: None,
    });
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
    if mode == Mode::Enforce {
        let caps = diagnostics::capabilities();
        if !caps.cap_net_admin {
            return Err(ApiError::bad_request(
                "inline enforcement needs CAP_NET_ADMIN (run the packaged service or grant the capability), or choose monitor mode",
            ));
        }
    }

    let previous_text = super::policy::current_document(&runtime)?.to_string();
    let mut doc = super::policy::current_document(&runtime)?;
    let general = table_mut(&mut doc, "general")?;
    general["setup_wizard"] = toml_edit::value(true);
    general["mode"] = toml_edit::value("monitor");
    general["dry_run"] = toml_edit::value(dry_run);
    let capture = table_mut(&mut doc, "capture")?;
    capture["interface"] = toml_edit::value(interface.clone());
    capture["backend"] = toml_edit::value(backend_name(backend));
    capture["promiscuous"] = toml_edit::value(promiscuous);
    if capture.get("pcap_file").is_some() {
        capture.remove("pcap_file");
    }
    let wireguard_table = table_mut(&mut doc, "wireguard")?;
    wireguard_table["enabled"] = toml_edit::value(wireguard.enabled);
    if let Some(host) = wireguard.endpoint_host.as_deref() {
        wireguard_table["endpoint_host"] = toml_edit::value(host.trim().to_string());
    }
    if let Some(nat) = wireguard.nat {
        wireguard_table["nat"] = toml_edit::value(nat);
    }
    let integrations = table_mut(&mut doc, "integrations")?;
    let pihole_table = nested_table_mut(integrations, "pihole")?;
    pihole_table["enabled"] = toml_edit::value(pihole.enabled);
    if let Some(url) = pihole.url.as_deref() {
        pihole_table["url"] = toml_edit::value(url.trim().to_string());
    }
    if let Some(password) = pihole.password.as_deref().map(str::trim) {
        if !password.is_empty() {
            pihole_table["password"] = toml_edit::value(password.to_string());
        }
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

    let wants_capture = backend != CaptureBackend::None;
    let started = (|| -> anyhow::Result<()> {
        if mode == Mode::Enforce {
            runtime.start_enforcement()?;
        }
        if wireguard.enabled {
            runtime.start_wireguard()?;
        } else if mode == Mode::Monitor && wants_capture {
            runtime.start_capture()?;
        }
        Ok(())
    })();
    if let Err(err) = started {
        let _ = runtime.stop_wireguard();
        let _ = runtime.stop_enforcement();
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
            "the selected data path could not start: {err:#}; previous configuration was restored — fix the settings and retry"
        )));
    }

    let general = table_mut(&mut doc, "general")?;
    general["setup_wizard"] = toml_edit::value(false);
    general["mode"] = toml_edit::value(mode_name(mode));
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
                let _ = runtime.stop_wireguard();
                let _ = runtime.stop_enforcement();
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
            "first-boot setup completed; mode {}; interface {}; backend {}; wireguard {}; pihole {}; token {}",
            mode_name(mode),
            interface,
            backend_name(backend),
            if wireguard.enabled { "enabled" } else { "disabled" },
            if pihole.enabled { "enabled" } else { "disabled" },
            if state.token.is_some() { "configured" } else { "read-only" },
        ),
        "ok",
        auth.remote.clone(),
    );
    let wireguard_snapshot = runtime
        .wireguard
        .snapshot(&runtime.engine.config().wireguard, false);
    Ok(Json(json!({
        "message": "setup complete",
        "restart_required": final_outcome.restart_required,
        "token_applied": token_applied,
        "capture": runtime.capture_state(),
        "enforcement": runtime.enforcement_state(),
        "wireguard": wireguard_snapshot,
        "initial_restart_required": initial.restart_required,
    })))
}
