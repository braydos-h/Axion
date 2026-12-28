//! System, diagnostics, logs, audit, capture/enforcement control endpoints.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use toml_edit::{DocumentMut, Item};

use crate::config::{Action, Mode};
use crate::diagnostics::{self, DoctorInputs};
use crate::runtime::Runtime;

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/system/about", get(about))
        .route("/api/v1/system/doctor", get(doctor_endpoint))
        .route("/api/v1/system/interfaces", get(interfaces_endpoint))
        .route("/api/v1/system/logs", get(logs))
        .route("/api/v1/system/audit", get(audit_log))
        .route("/api/v1/system/diagnostics", get(diagnostics_bundle))
        .route("/api/v1/capture", get(capture_endpoint))
        .route("/api/v1/capture/start", post(capture_start))
        .route("/api/v1/capture/stop", post(capture_stop))
        .route("/api/v1/capture/restart", post(capture_restart))
        .route("/api/v1/capture/configure", post(capture_configure))
        .route("/api/v1/enforcement", get(enforcement_endpoint))
        .route("/api/v1/enforcement/start", post(enforcement_start))
        .route("/api/v1/enforcement/stop", post(enforcement_stop))
        .route("/api/v1/enforcement/restart", post(enforcement_restart))
        .route("/api/v1/enforcement/mode", post(set_mode_v1))
        .route("/api/v1/enforcement/dry-run", post(set_dry_run_v1))
        .route("/api/v1/enforcement/disarm", post(disarm))
        .route("/api/v1/enforcement/impact", get(impact))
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

fn about_json() -> Value {
    json!({
        "name": "Axion",
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("AXION_GIT_COMMIT"),
        "target": format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        "license": "GPL-3.0-only",
        "repository": "https://github.com/braydos-h/Axion",
        "releases": "https://github.com/braydos-h/Axion/releases",
        "debug": cfg!(debug_assertions),
        "outbound_update_check": false,
    })
}

async fn about(State(state): State<ApiState>) -> Json<Value> {
    let mut value = about_json();
    value["mode"] = json!(state.engine.mode().to_string());
    value["demo_only"] = json!(state.demo_only);
    Json(value)
}

async fn interfaces_endpoint(State(_state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let interfaces = tokio::task::spawn_blocking(diagnostics::interfaces)
        .await
        .map_err(|err| ApiError::internal(format!("interface enumeration failed: {err}")))?;
    Ok(Json(json!({"interfaces": interfaces})))
}

fn doctor_checks(
    runtime: &Runtime,
) -> (
    Vec<diagnostics::DoctorCheck>,
    Vec<diagnostics::InterfaceInfo>,
    diagnostics::Capabilities,
) {
    let config = runtime.engine.config();
    let interfaces = diagnostics::interfaces();
    let capabilities = diagnostics::capabilities();
    let capture = runtime.capture_state();
    let enforcement = runtime.enforcement_running();
    let checks = diagnostics::doctor(
        &DoctorInputs {
            config: &config,
            capture_running: capture.running,
            capture_error: capture.last_error.as_deref(),
            enforcement_running: enforcement,
            capture_source: Some(capture.source.as_str()),
            config_writable: runtime.config_writable,
            token_configured: config.api.token.is_some(),
            state_dir_writable: runtime.state_dir.is_some(),
            runtime_checked: true,
        },
        &interfaces,
    );
    (checks, interfaces, capabilities)
}

async fn doctor_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let value = tokio::task::spawn_blocking(move || {
        let (checks, interfaces, capabilities) = doctor_checks(&runtime);
        let wireguard = runtime
            .wireguard
            .snapshot(&runtime.engine.config().wireguard, true);
        json!({
            "checks": checks,
            "interfaces": interfaces,
            "capabilities": capabilities,
            "capture": runtime.capture_state(),
            "enforcement": runtime.enforcement_state(),
            "wireguard": wireguard,
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("doctor failed: {err}")))?;
    Ok(Json(value))
}

#[derive(Debug, Default, Deserialize)]
struct LogQuery {
    limit: Option<usize>,
    level: Option<String>,
}

async fn logs(
    State(state): State<ApiState>,
    Query(query): Query<LogQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let entries = runtime
        .logs
        .recent(query.limit.unwrap_or(300), query.level.as_deref());
    Ok(Json(json!({
        "entries": entries,
        "buffer_capacity_used": runtime.logs.len(),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
    action: Option<String>,
}

async fn audit_log(
    State(state): State<ApiState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    Ok(Json(json!({
        "entries": runtime
            .audit
            .recent(query.limit.unwrap_or(200), query.action.as_deref()),
        "dropped_writes": runtime.audit.dropped_writes(),
    })))
}

async fn diagnostics_bundle(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let engine = runtime.engine.clone();
    let bundle = tokio::task::spawn_blocking(move || {
        let config = engine.config();
        let token_configured = config.api.token.is_some();
        let mut redacted = (*config).clone();
        redacted.api.token = None;
        redacted.integrations.pihole.password = None;
        let policy = engine.rules().snapshot();
        let (checks, interfaces, capabilities) = doctor_checks(&runtime);
        json!({
            "generated_ms": crate::util::now_ms(),
            "about": about_json(),
            "boot_id": runtime.boot_id,
            "config": redacted,
            "token_configured": token_configured,
            "config_path": runtime.config_path.display().to_string(),
            "config_writable": runtime.config_writable,
            "pihole_password_configured": config.integrations.pihole.password.is_some(),
            "state_dir": runtime.state_dir.as_ref().map(|p| p.display().to_string()),
            "policy_version": policy.version,
            "rules": policy.config.rules,
            "metrics": engine.telemetry().metrics.snapshot(engine.active_flows()),
            "capture": runtime.capture_state(),
            "enforcement": runtime.enforcement_state(),
            "wireguard": runtime
                .wireguard
                .snapshot(&config.wireguard, false),
            "integrations": {
                "pihole": {
                    "health": runtime.integrations.health(),
                    "snapshot_available": runtime.integrations.snapshot().is_some(),
                }
            },
            "capabilities": capabilities,
            "interfaces": interfaces,
            "doctor": checks,
            "logs": runtime.logs.recent(200, None),
            "audit": runtime.audit.recent(100, None),
            "redacted": true,
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("diagnostics failed: {err}")))?;
    Ok(Json(bundle))
}

async fn capture_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config();
    let wg = &config.wireguard;
    let active_wg_interface = runtime.wireguard.active_interface();
    let capture_state = runtime.capture_state();
    let wg_capture_active =
        active_wg_interface.is_some() && wg.capture_traffic && capture_state.running;
    let effective_interface = if active_wg_interface.is_some() && wg.capture_traffic {
        active_wg_interface.clone()
    } else {
        Some(config.capture.interface.clone())
    };
    Ok(Json(json!({
        "state": capture_state,
        "config": config.capture,
        "backend": runtime.engine.backend(),
        "interfaces": diagnostics::interfaces(),
        "wireguard": {
            "enabled": wg.enabled,
            "running": runtime.wireguard.is_running(),
            "capture_traffic": wg.capture_traffic,
            "interface": effective_interface,
            "capture_active": wg_capture_active,
        },
    })))
}

async fn capture_start(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.start_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "capture.start",
                "capture",
                "started passive capture".into(),
                "ok",
            );
            Ok(Json(json!({
                "state": runtime.capture_state(),
                "message": "capture started",
            })))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "capture.start",
                "capture",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn capture_stop(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let stopped = tokio::task::spawn_blocking(move || rt.stop_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    audit(
        &runtime,
        &auth,
        "capture.stop",
        "capture",
        if stopped {
            "stopped passive capture"
        } else {
            "capture was not running"
        }
        .to_string(),
        "ok",
    );
    Ok(Json(json!({
        "state": runtime.capture_state(),
        "stopped": stopped,
    })))
}

async fn capture_restart(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.restart_capture())
        .await
        .map_err(|err| ApiError::internal(format!("capture task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "capture.restart",
                "capture",
                "restarted passive capture".into(),
                "ok",
            );
            Ok(Json(json!({"state": runtime.capture_state()})))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "capture.restart",
                "capture",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

#[derive(Debug, Deserialize)]
struct CaptureConfigureRequest {
    interface: Option<String>,
    backend: Option<String>,
    promiscuous: Option<bool>,
    #[serde(default = "default_true")]
    restart: bool,
}

fn default_true() -> bool {
    true
}

async fn capture_configure(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<CaptureConfigureRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut doc: DocumentMut = super::policy::current_document(&runtime)?;
    if doc.get("capture").is_none() {
        doc["capture"] = Item::Table(toml_edit::Table::new());
    }
    if let Some(interface) = request.interface {
        let interface = interface.trim();
        if interface.is_empty()
            || interface.len() > 64
            || interface.chars().any(char::is_whitespace)
        {
            return Err(ApiError::bad_request("invalid interface name"));
        }
        doc["capture"]["interface"] = toml_edit::value(interface);
    }
    if let Some(backend) = request.backend {
        if !matches!(backend.as_str(), "auto" | "af_packet" | "libpcap" | "none") {
            return Err(ApiError::bad_request(
                "backend must be auto, af_packet, libpcap or none",
            ));
        }
        doc["capture"]["backend"] = toml_edit::value(backend);
    }
    if let Some(promiscuous) = request.promiscuous {
        doc["capture"]["promiscuous"] = toml_edit::value(promiscuous);
    }
    let was_running = runtime.capture_state().running;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(super::policy::map_apply_error)?;
    let mut restart_error = None;
    if request.restart && was_running {
        let rt = runtime.clone();
        match tokio::task::spawn_blocking(move || rt.restart_capture()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => restart_error = Some(format!("{err:#}")),
            Err(err) => restart_error = Some(format!("restart task failed: {err}")),
        }
    }
    runtime.audit.record(
        &auth.actor,
        "capture.configure",
        "capture",
        format!(
            "capture source updated; restart required: {}",
            outcome.restart_required.join(", ")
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
            "configuration saved, but capture restart failed: {error}"
        )));
    }
    Ok(Json(json!({
        "outcome": outcome,
        "state": runtime.capture_state(),
    })))
}

async fn enforcement_endpoint(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let config = runtime.engine.config();
    let queues = diagnostics::nfqueue_bound_queues();
    Ok(Json(json!({
        "state": runtime.enforcement_state(),
        "queue_bound": queues.as_ref().ok().is_some_and(|q| q.contains(&config.firewall.queue_num)),
        "bound_queues": queues.unwrap_or_default(),
        "firewall": config.firewall,
        "backend": runtime.engine.backend(),
        "capture": runtime.capture_state(),
    })))
}

async fn enforcement_start(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.start_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "enforcement.start",
                "nfqueue",
                "bound NFQUEUE and started verdict loop".into(),
                "ok",
            );
            Ok(Json(
                json!({"state": runtime.enforcement_state(), "capture": runtime.capture_state()}),
            ))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "enforcement.start",
                "nfqueue",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

async fn enforcement_stop(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let stopped = tokio::task::spawn_blocking(move || rt.stop_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    audit(
        &runtime,
        &auth,
        "enforcement.stop",
        "nfqueue",
        if stopped {
            "detached NFQUEUE and stopped verdict loop"
        } else {
            "enforcement was not attached"
        }
        .to_string(),
        "ok",
    );
    Ok(Json(json!({"state": runtime.enforcement_state()})))
}

async fn enforcement_restart(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let rt = runtime.clone();
    let result = tokio::task::spawn_blocking(move || rt.restart_enforcement())
        .await
        .map_err(|err| ApiError::internal(format!("enforcement task failed: {err}")))?;
    match result {
        Ok(()) => {
            audit(
                &runtime,
                &auth,
                "enforcement.restart",
                "nfqueue",
                "restarted NFQUEUE enforcement".into(),
                "ok",
            );
            Ok(Json(json!({"state": runtime.enforcement_state()})))
        }
        Err(err) => {
            audit(
                &runtime,
                &auth,
                "enforcement.restart",
                "nfqueue",
                format!("{err:#}"),
                "error",
            );
            Err(ApiError::bad_request(format!("{err:#}")))
        }
    }
}

#[derive(Debug, Deserialize)]
struct ModeRequestV1 {
    mode: String,
}

async fn set_mode_v1(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ModeRequestV1>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let mode = match request.mode.as_str() {
        "monitor" => Mode::Monitor,
        "enforce" => Mode::Enforce,
        other => return Err(ApiError::bad_request(format!("unknown mode {other:?}"))),
    };
    let before = runtime.engine.mode();
    runtime
        .engine
        .set_mode(mode)
        .map_err(|err| ApiError::conflict(format!("{err:#}")))?;
    audit(
        &runtime,
        &auth,
        "enforcement.mode",
        "mode",
        format!("mode changed from {before} to {mode}"),
        "ok",
    );
    Ok(Json(json!({
        "mode": runtime.engine.mode().to_string(),
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
    })))
}

#[derive(Debug, Deserialize)]
struct DryRunRequestV1 {
    enabled: bool,
}

async fn set_dry_run_v1(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<DryRunRequestV1>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let before = runtime.engine.dry_run();
    runtime.engine.set_dry_run(request.enabled);
    audit(
        &runtime,
        &auth,
        "enforcement.dry_run",
        "dry_run",
        format!("dry-run changed from {before} to {}", request.enabled),
        "ok",
    );
    Ok(Json(json!({
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
    })))
}

async fn disarm(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let before = runtime.engine.mode();
    runtime
        .engine
        .set_mode(Mode::Monitor)
        .map_err(|err| ApiError::internal(format!("{err:#}")))?;
    runtime.engine.set_dry_run(true);
    audit(
        &runtime,
        &auth,
        "enforcement.disarm",
        "mode",
        format!("emergency disarm: mode {before} -> monitor, dry-run enabled"),
        "ok",
    );
    Ok(Json(json!({
        "mode": runtime.engine.mode().to_string(),
        "dry_run": runtime.engine.dry_run(),
        "enforcement_active": runtime.engine.enforcement_active(),
        "message": "enforcement disarmed: monitor mode with dry-run enabled",
    })))
}

async fn impact(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let engine = runtime.engine.clone();
    let value = tokio::task::spawn_blocking(move || {
        let flows = engine.flows().snapshots(2_000);
        let mut top_rules: BTreeMap<String, usize> = BTreeMap::new();
        let mut would_drop = 0usize;
        let mut by_generation = 0usize;
        let mut sampled = 0usize;
        for flow in &flows {
            let action = match flow.action.as_str() {
                "drop" => Some(Action::Drop),
                "reject" => Some(Action::Reject),
                "allow" => Some(Action::Allow),
                "monitor" => Some(Action::Monitor),
                "log" => Some(Action::Log),
                _ => None,
            };
            if let Some(action) = action {
                if action.is_blocking() {
                    would_drop += 1;
                    *top_rules
                        .entry(flow.matched_rule.clone().unwrap_or_else(|| "policy default".into()))
                        .or_insert(0) += 1;
                    if flow.analysis_is_heuristic_generation() {
                        by_generation += 1;
                    }
                }
                sampled += 1;
            }
        }
        json!({
            "window_ms": 300_000,
            "sampled_flows": sampled,
            "would_drop": would_drop,
            "by_rule": top_rules,
            "heuristic_generation": by_generation,
            "mode": engine.mode().to_string(),
            "dry_run": engine.dry_run(),
            "enforcement_active": engine.enforcement_active(),
            "caveat": "This is a windowed estimate over currently retained flows, not a guarantee of future traffic. Early packets or fragments may already pass before classification.",
        })
    })
    .await
    .map_err(|err| ApiError::internal(format!("impact task failed: {err}")))?;
    Ok(Json(value))
}

trait FlowAnalysisExt {
    fn analysis_is_heuristic_generation(&self) -> bool;
}

impl FlowAnalysisExt for crate::flow::FlowSnapshot {
    fn analysis_is_heuristic_generation(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(f.category.as_str(), "proxy_transport" | "obfuscation")
                || f.evidence_strength == "weak_heuristic"
        }) || self
            .categories
            .keys()
            .any(|key| matches!(key.as_str(), "proxy_transport" | "obfuscation"))
    }
}
