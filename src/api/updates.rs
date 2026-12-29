//! Release-check and WebUI update endpoints.
//!
//! Applying an update is deliberately a narrow hand-off: these handlers only
//! write a version request for the root updater helper. They never download or
//! replace binaries themselves.

use std::fs;
use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::UpdatesConfig;
use crate::runtime::Runtime;
use crate::updates::{
    current_version, platform_target, ApplyError, CheckFailure, HelperInfo, UpdateService,
};
use crate::util::{atomic_write_private, now_ms};

use super::{ApiError, ApiState, AuthInfo};

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/updates", get(updates_status))
        .route("/api/v1/updates/check", post(updates_check))
        .route("/api/v1/updates/apply", post(updates_apply))
}

struct UpdatesContext {
    runtime: Arc<Runtime>,
    service: Arc<UpdateService>,
}

fn context(state: &ApiState) -> Result<UpdatesContext, ApiError> {
    if state.demo_only || state.runtime.is_none() || !state.updates.is_enabled() {
        return Err(ApiError::forbidden(
            "updates are not available in this runtime",
        ));
    }
    Ok(UpdatesContext {
        runtime: state
            .runtime
            .clone()
            .expect("checked runtime presence above"),
        service: state.updates.clone(),
    })
}

fn can_manage(state: &ApiState, auth: &AuthInfo) -> bool {
    state.token.is_some() && auth.via != "none" && auth.actor != "anonymous"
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

fn operation_value(helper: &HelperInfo) -> Value {
    if let Some(pending) = &helper.pending_request {
        return json!({
            "schema": 1,
            "operation_id": pending.operation_id,
            "phase": "queued",
            "from_version": current_version(),
            "target_version": pending.version,
            "started_ms": pending.created_ms,
            "updated_ms": pending.created_ms,
            "finished_ms": null,
            "message": "waiting for the privileged updater helper",
            "error": null,
            "active": true,
            "terminal": false,
        });
    }
    match &helper.state {
        Some(state) => json!({
            "schema": state.schema,
            "operation_id": state.operation_id,
            "phase": state.phase,
            "from_version": state.from_version,
            "target_version": state.target_version,
            "started_ms": state.started_ms,
            "updated_ms": state.updated_ms,
            "finished_ms": state.finished_ms,
            "message": state.message,
            "error": state.error,
            "active": state.phase.is_active() && helper.operation_active,
            "terminal": state.phase.is_terminal(),
            "phase_label": crate::updates::phase_label(&state.phase),
        }),
        None => Value::Null,
    }
}

fn status_value(
    state: &ApiState,
    service: &UpdateService,
    config: &UpdatesConfig,
    can_manage: bool,
) -> Value {
    let supported = !state.demo_only && state.runtime.is_some() && service.is_enabled();
    let snapshot = service.snapshot();
    let helper = service.helper_info();
    let latest = snapshot.result.latest.as_ref();
    let installable_update =
        snapshot.result.update_available && latest.is_some_and(|latest| latest.installable);
    let can_check = supported && can_manage;
    let can_apply = supported
        && can_manage
        && helper.available
        && !helper.operation_active
        && installable_update
        && snapshot
            .result
            .rate_limited_until_ms
            .is_none_or(|until| now_ms() >= until);
    let mut helper_reason = helper.reason.clone();
    if helper_reason.is_none() && supported && !installable_update {
        helper_reason = latest.and_then(|latest| {
            if snapshot.result.update_available {
                latest.reason.clone()
            } else {
                None
            }
        });
    }
    let enforcement = state.runtime.as_ref().map(|runtime| {
        json!({
            "configured_mode": runtime.engine.config().general.mode.to_string(),
            "effective_mode": runtime.engine.mode().to_string(),
            "dry_run": runtime.engine.dry_run(),
            "enforcing": runtime.engine.enforcement_active(),
            "restart_pending": runtime.engine.config().general.mode != runtime.engine.mode(),
        })
    });
    json!({
        "supported": supported,
        "current": {
            "version": current_version(),
            "commit": env!("AXION_GIT_COMMIT"),
            "target": platform_target(),
            "debug": cfg!(debug_assertions),
        },
        "settings": {
            "auto_check": config.auto_check,
            "check_interval_hours": config.check_interval_hours,
        },
        "check": {
            "status": if snapshot.checking { "checking" } else if snapshot.result.error.is_some() { "error" } else { "idle" },
            "checking": snapshot.checking,
            "last_checked_ms": snapshot.result.last_checked_ms,
            "last_attempt_ms": snapshot.result.last_attempt_ms,
            "latest": snapshot.result.latest,
            "update_available": snapshot.result.update_available,
            "error": snapshot.result.error,
            "rate_limited_until_ms": snapshot.result.rate_limited_until_ms,
        },
        "updater": {
            "available": supported && helper.available,
            "reason": helper_reason,
            "marker_version": helper.marker_version,
            "operation": if supported { operation_value(&helper) } else { Value::Null },
        },
        "enforcement": enforcement,
        "permissions": {
            "can_manage": can_manage,
            "can_check": can_check,
            "can_apply": can_apply,
        },
    })
}

async fn updates_status(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    // In disabled runtimes (demo/inspect) return a stable status document so
    // the console can explain why updates are unavailable, without exposing
    // any outbound or privileged capability.
    if state.demo_only || state.runtime.is_none() || !state.updates.is_enabled() {
        let config = state.engine.config();
        return Ok(Json(status_value(
            &state,
            &state.updates,
            &config.updates,
            false,
        )));
    }
    let ctx = context(&state)?;
    let config = ctx.runtime.engine.config().updates.clone();
    maybe_audit_terminal(&ctx);
    Ok(Json(status_value(
        &state,
        &ctx.service,
        &config,
        can_manage(&state, &auth),
    )))
}

async fn updates_check(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<Value>, ApiError> {
    let ctx = context(&state)?;
    if !can_manage(&state, &auth) {
        return Err(ApiError::forbidden(
            "unlock management in the console before checking for updates",
        ));
    }
    let result = ctx
        .service
        .check_now()
        .await
        .map_err(|failure| map_check_failure(&ctx, &auth, failure))?;
    let summary = match (&result.latest, result.update_available) {
        (Some(latest), true) if latest.installable => {
            format!("update v{} is available", latest.version)
        }
        (Some(latest), true) => format!(
            "release v{} is available but not installable from the console ({})",
            latest.version,
            latest
                .reason
                .as_deref()
                .unwrap_or("unsigned or incomplete release")
        ),
        (Some(latest), false) => {
            format!("up to date (latest stable release is v{})", latest.version)
        }
        (None, _) => "check completed".to_string(),
    };
    audit(
        &ctx.runtime,
        &auth,
        "updates.check",
        "github-releases",
        summary,
        "ok",
    );
    let config = ctx.runtime.engine.config().updates.clone();
    maybe_audit_terminal(&ctx);
    Ok(Json(status_value(
        &state,
        &ctx.service,
        &config,
        can_manage(&state, &auth),
    )))
}

fn map_check_failure(ctx: &UpdatesContext, auth: &AuthInfo, failure: CheckFailure) -> ApiError {
    audit(
        &ctx.runtime,
        auth,
        "updates.check",
        "github-releases",
        failure.message.clone(),
        "error",
    );
    if failure.rate_limited_until_ms.is_some() {
        ApiError::too_many_requests(failure.message)
    } else if failure.message.contains("already in progress") {
        ApiError::conflict(failure.message)
    } else {
        ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            failure.message,
            "update_check_failed",
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    version: String,
    #[serde(default)]
    confirm_restart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperatorRecord {
    operation_id: String,
    actor: String,
    remote: Option<String>,
    target_version: String,
    outcome_audited: bool,
}

fn operator_record_path(runtime: &Runtime) -> Option<std::path::PathBuf> {
    runtime
        .state_dir
        .as_ref()
        .map(|dir| dir.join("update-operator.json"))
}

fn read_operator_record(runtime: &Runtime) -> Option<OperatorRecord> {
    let raw = fs::read(operator_record_path(runtime)?).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn write_operator_record(runtime: &Runtime, record: &OperatorRecord) {
    let Some(path) = operator_record_path(runtime) else {
        return;
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(record) {
        if let Err(err) = atomic_write_private(&path, &bytes) {
            tracing::warn!(error = %err, "could not persist update operator record");
        }
    }
}

/// Record the terminal outcome once, even if the API restarted while the
/// updater helper was replacing the binary.
fn maybe_audit_terminal(ctx: &UpdatesContext) {
    let Some(mut record) = read_operator_record(&ctx.runtime) else {
        return;
    };
    if record.outcome_audited {
        return;
    }
    let info = ctx.service.helper_info();
    // A pending request means the helper has not picked up this operation yet.
    if info.pending_request.is_some() {
        return;
    }
    let Some(state) = info.state else {
        return;
    };
    if state.operation_id != record.operation_id || !state.phase.is_terminal() {
        return;
    }
    let ok = state.phase == crate::updates::HelperPhase::Succeeded;
    let summary = match (state.phase.clone(), state.error.as_deref()) {
        (crate::updates::HelperPhase::Succeeded, _) => format!(
            "WebUI update to v{} completed; reload the console to run the new version",
            record.target_version
        ),
        (phase, Some(error)) => format!(
            "WebUI update to v{} ended as {}: {}",
            record.target_version,
            crate::updates::phase_label(&phase),
            error
        ),
        (phase, None) => format!(
            "WebUI update to v{} ended as {}",
            record.target_version,
            crate::updates::phase_label(&phase)
        ),
    };
    ctx.runtime.audit.record(
        &record.actor,
        "updates.apply",
        format!("v{}", record.target_version),
        summary,
        if ok { "ok" } else { "error" },
        record.remote.clone(),
    );
    record.outcome_audited = true;
    write_operator_record(&ctx.runtime, &record);
}

async fn updates_apply(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ApplyRequest>,
) -> Result<(axum::http::StatusCode, Json<Value>), ApiError> {
    let ctx = context(&state)?;
    if !can_manage(&state, &auth) {
        return Err(ApiError::forbidden(
            "unlock management in the console before installing an update",
        ));
    }
    if !request.confirm_restart {
        return Err(ApiError::bad_request(
            "confirm_restart must be true: applying an update restarts Axion and briefly interrupts capture/enforcement",
        ));
    }
    if state.updates.is_checking() {
        return Err(ApiError::conflict(
            "an update check is still running; wait for it to finish",
        ));
    }
    let version = request.version.trim().trim_start_matches('v');
    let queued = match ctx.service.request_update(version) {
        Ok(queued) => queued,
        Err(err) => {
            audit(
                &ctx.runtime,
                &auth,
                "updates.apply",
                &format!("v{version}"),
                err.to_string(),
                "error",
            );
            return Err(match err {
                ApplyError::Busy(_) => ApiError::conflict(err.to_string()),
                ApplyError::Conflict(_) => ApiError::conflict(err.to_string()),
                ApplyError::BadRequest(_) => ApiError::bad_request(err.to_string()),
                ApplyError::Unavailable(_) => ApiError::forbidden(err.to_string()),
                ApplyError::Io(_) => ApiError::internal(err.to_string()),
            });
        }
    };
    write_operator_record(
        &ctx.runtime,
        &OperatorRecord {
            operation_id: queued.operation_id.clone(),
            actor: auth.actor.clone(),
            remote: auth.remote.clone(),
            target_version: queued.version.clone(),
            outcome_audited: false,
        },
    );
    audit(
        &ctx.runtime,
        &auth,
        "updates.apply",
        &format!("v{}", queued.version),
        format!(
            "requested WebUI update to v{} (operation {}); restart confirmed",
            queued.version, queued.operation_id
        ),
        "ok",
    );
    let config = ctx.runtime.engine.config().updates.clone();
    Ok((
        axum::http::StatusCode::ACCEPTED,
        Json(json!({
            "accepted": true,
            "operation_id": queued.operation_id,
            "version": queued.version,
            "message": "update queued; the updater helper will download, verify, install and restart Axion",
            "status": status_value(&state, &ctx.service, &config, can_manage(&state, &auth)),
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::auth::SessionStore;
    use crate::api::{ApiAuthConfig, ApiState, ApiToken};
    use crate::config::Config;
    use crate::engine::Engine;
    use crate::logbuf::LogBuffer;
    use crate::rules::RuleStore;
    use crate::telemetry::Telemetry;
    use crate::updates::{
        UpdateOptions, UpdateRequest, HELPER_MARKER_FILE_NAME, HELPER_STATE_SCHEMA, REQUEST_SCHEMA,
    };
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn api_state(
        token: Option<&str>,
        demo_only: bool,
        with_helper: bool,
    ) -> (ApiState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "axion-updates-api-route-{}",
            crate::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = Config::default();
        config.api.enabled = false;
        config.capture.backend = crate::config::CaptureBackend::None;
        let config_path = dir.join("axion.toml");
        std::fs::write(&config_path, config.to_toml().unwrap()).unwrap();
        let config = Arc::new(config);
        let rules = RuleStore::new(config_path.clone(), &config).unwrap();
        let engine = Engine::new(
            Arc::clone(&config),
            rules,
            Arc::new(Telemetry::new(10, 1000, 32)),
            false,
            "none",
        )
        .unwrap();
        let state_dir = dir.join("state");
        let runtime = Runtime::new(
            Arc::clone(&engine),
            config_path,
            Some(state_dir.clone()),
            Arc::new(LogBuffer::new(64)),
        )
        .unwrap();
        let options = UpdateOptions {
            api_url: "http://127.0.0.1:1/unused".into(),
            request_dir: dir.join("updater/requests"),
            helper_state_dir: dir.join("updater/state"),
            installer_path: dir.join("updater/install.sh"),
        };
        std::fs::create_dir_all(&options.request_dir).unwrap();
        std::fs::create_dir_all(&options.helper_state_dir).unwrap();
        std::fs::write(&options.installer_path, "#!/bin/sh\n").unwrap();
        if with_helper {
            std::fs::write(
                options.helper_state_dir.join(HELPER_MARKER_FILE_NAME),
                br#"{"schema":1,"installed_version":"2.1.0","managed":true}"#,
            )
            .unwrap();
            let cache = serde_json::json!({
                "schema": 1,
                "last_checked_ms": crate::util::now_ms(),
                "latest": {
                    "version": "9.9.9",
                    "tag": "v9.9.9",
                    "release_url": "https://github.com/braydos-h/Axion/releases/tag/v9.9.9",
                    "published_at": "2026-12-29T00:00:00Z",
                    "notes": "Test release",
                    "notes_truncated": false,
                    "installable": true,
                    "reason": null
                }
            });
            std::fs::write(state_dir.join("update-check.json"), cache.to_string()).unwrap();
        }
        let state = ApiState {
            engine,
            token: ApiToken::new(token),
            demo: None,
            demo_only,
            runtime: Some(runtime),
            updates: Arc::new(UpdateService::new(Some(&state_dir), options)),
            auth: Arc::new(SessionStore::new()),
            auth_config: Arc::new(ApiAuthConfig {
                bind: "127.0.0.1:8787".parse().unwrap(),
                allowed_hosts: Vec::new(),
                cookie_secure: false,
            }),
        };
        (state, dir)
    }

    async fn call(
        state: ApiState,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "127.0.0.1:8787");
        if let Some(token) = token {
            builder = builder.header("x-axion-token", token);
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(
                body.map(|text| Body::from(text.to_string()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let response = crate::api::router(state, 4096)
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    #[tokio::test]
    async fn updates_apply_queues_only_the_checked_signed_version_and_rejects_duplicates() {
        let token = "secret-token-123";
        let (state, dir) = api_state(Some(token), false, true);
        let (status, value) =
            call(state.clone(), "GET", "/api/v1/updates", Some(token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["supported"], true);
        assert_eq!(value["updater"]["available"], true);
        assert_eq!(value["permissions"]["can_apply"], true);
        assert_eq!(value["check"]["latest"]["version"], "9.9.9");
        assert!(value["updater"]["operation"].is_null());

        let (status, value) = call(
            state.clone(),
            "POST",
            "/api/v1/updates/apply",
            Some(token),
            Some(r#"{"version":"9.9.9"}"#),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

        // A version the checker did not select is refused.
        let (status, _) = call(
            state.clone(),
            "POST",
            "/api/v1/updates/apply",
            Some(token),
            Some(r#"{"version":"9.9.8","confirm_restart":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, value) = call(
            state.clone(),
            "POST",
            "/api/v1/updates/apply",
            Some(token),
            Some(r#"{"version":"9.9.9","confirm_restart":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{value}");
        assert_eq!(value["accepted"], true);
        assert_eq!(value["status"]["updater"]["operation"]["phase"], "queued");
        let request_file = dir.join("updater/requests/request.json");
        let request: UpdateRequest =
            serde_json::from_slice(&std::fs::read(&request_file).unwrap()).unwrap();
        assert_eq!(request.version, "9.9.9");
        assert_eq!(request.schema, REQUEST_SCHEMA);

        // Single-flight: a second apply is rejected while a request is queued.
        let (status, _) = call(
            state.clone(),
            "POST",
            "/api/v1/updates/apply",
            Some(token),
            Some(r#"{"version":"9.9.9","confirm_restart":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, value) = call(state, "GET", "/api/v1/updates", Some(token), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["updater"]["operation"]["phase"], "queued");
        assert_eq!(value["permissions"]["can_apply"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn updates_are_read_only_without_a_token_and_disabled_in_demo_mode() {
        let (state, dir) = api_state(None, false, true);
        let (status, value) = call(state.clone(), "GET", "/api/v1/updates", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["supported"], true);
        assert_eq!(value["permissions"]["can_manage"], false);
        let (status, _) = call(state, "POST", "/api/v1/updates/check", None, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(&dir);

        let (state, dir) = api_state(None, true, true);
        let (status, value) = call(state.clone(), "GET", "/api/v1/updates", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["supported"], false);
        assert!(value["updater"]["operation"].is_null());
        let (status, value) = call(
            state,
            "POST",
            "/api/v1/updates/apply",
            None,
            Some(r#"{"version":"9.9.9","confirm_restart":true}"#),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(value["code"], "demo_read_only");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn operation_value_surfaces_queued_requests_before_the_helper_picks_up() {
        let now = now_ms();
        let helper = HelperInfo {
            available: true,
            reason: None,
            marker_version: Some("2.1.0".into()),
            session: None,
            state: None,
            pending_request: Some(UpdateRequest {
                schema: REQUEST_SCHEMA,
                operation_id: "0123456789abcdef".into(),
                version: "2.2.0".into(),
                created_ms: now,
            }),
            operation_active: true,
        };
        let value = operation_value(&helper);
        assert_eq!(value["phase"], "queued");
        assert_eq!(value["active"], true);
        assert_eq!(value["terminal"], false);
        assert_eq!(value["operation_id"], "0123456789abcdef");
    }

    #[test]
    fn helper_state_is_reported_with_terminal_flags() {
        let helper = HelperInfo {
            available: true,
            reason: None,
            marker_version: Some("2.1.0".into()),
            session: None,
            state: Some(crate::updates::HelperState {
                schema: HELPER_STATE_SCHEMA,
                operation_id: "0123456789abcdef".into(),
                phase: crate::updates::HelperPhase::Succeeded,
                from_version: Some("2.1.0".into()),
                target_version: "2.2.0".into(),
                started_ms: Some(10),
                updated_ms: 20,
                finished_ms: Some(20),
                message: Some("done".into()),
                error: None,
            }),
            pending_request: None,
            operation_active: false,
        };
        let value = operation_value(&helper);
        assert_eq!(value["phase"], "succeeded");
        assert_eq!(value["terminal"], true);
        assert_eq!(value["active"], false);
        assert_eq!(value["phase_label"], "updated");
    }

    #[test]
    fn test_helper_files_are_configurable_without_touching_system_paths() {
        let dir =
            std::env::temp_dir().join(format!("axion-updates-api-{}", crate::util::random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let options = UpdateOptions {
            api_url: "http://127.0.0.1:1/unused".into(),
            request_dir: dir.join("requests"),
            helper_state_dir: dir.join("state"),
            installer_path: dir.join("install.sh"),
        };
        fs::create_dir_all(&options.request_dir).unwrap();
        fs::create_dir_all(&options.helper_state_dir).unwrap();
        fs::write(&options.installer_path, "#!/bin/sh\n").unwrap();
        fs::write(
            options.helper_state_dir.join(HELPER_MARKER_FILE_NAME),
            br#"{"schema":1,"installed_version":"2.1.0","managed":true}"#,
        )
        .unwrap();
        let service = UpdateService::new(Some(&dir), options);
        let info = service.helper_info();
        assert!(info.available, "{:?}", info.reason);
        assert_eq!(info.marker_version.as_deref(), Some("2.1.0"));
        assert!(!service.request_update("2.2.0").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}
