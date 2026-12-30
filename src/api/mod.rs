//! Embedded management API and dashboard. Binds to localhost by default and
//! supports an optional bearer token. There is no external web dependency.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::config::{Action, ApiConfig};
use crate::demo::{
    self, DemoError, DemoManager, DemoScenario, DemoSessionDetail, DemoSessionSummary,
};
use crate::engine::Engine;
use crate::runtime::Runtime;
use crate::updates::{UpdateOptions, UpdateService};

mod alerts;
pub mod auth;
mod devices;
mod gateway;
mod history;
mod integrations;
mod pcap;
mod policy;
mod query;
mod setup;
mod system;
mod updates;
mod wireguard;
use auth::{
    cookie_value, host_is_allowed, is_safe_method, origin_matches_host, session_cookie,
    token_matches, LoginResult, SessionStore, SESSION_COOKIE, SESSION_TTL_MS,
};

#[derive(rust_embed::RustEmbed)]
#[folder = "src/api/web"]
struct WebAssets;

#[derive(Clone)]
pub(crate) struct ApiAuthConfig {
    bind: SocketAddr,
    allowed_hosts: Vec<String>,
    cookie_secure: bool,
}

#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) engine: Arc<Engine>,
    pub(crate) token: ApiToken,
    pub(crate) demo: Option<Arc<DemoManager>>,
    pub(crate) demo_only: bool,
    pub(crate) runtime: Option<Arc<Runtime>>,
    pub(crate) updates: Arc<UpdateService>,
    auth: Arc<SessionStore>,
    auth_config: Arc<ApiAuthConfig>,
}

/// Management token shared by every cloned API state. The first-boot setup
/// endpoint can install a newly configured token without restarting the
/// listener; ordinary config edits still document a restart.
#[derive(Clone)]
pub(crate) struct ApiToken(Arc<parking_lot::RwLock<Option<Arc<str>>>>);

impl ApiToken {
    pub(crate) fn new(token: Option<&str>) -> Self {
        Self(Arc::new(parking_lot::RwLock::new(token.map(Arc::from))))
    }

    pub(crate) fn get(&self) -> Option<Arc<str>> {
        self.0.read().clone()
    }

    pub(crate) fn is_some(&self) -> bool {
        self.0.read().is_some()
    }

    pub(crate) fn is_none(&self) -> bool {
        self.0.read().is_none()
    }

    pub(crate) fn set(&self, token: Option<&str>, auth: &SessionStore) {
        let mut current = self.0.write();
        if current.as_deref() != token {
            *current = token.map(Arc::from);
            auth.clear_sessions();
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AuthInfo {
    pub(crate) actor: String,
    pub(crate) remote: Option<String>,
    pub(crate) via: &'static str,
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    token: String,
}

pub struct ApiHandle {
    pub addr: SocketAddr,
    join: JoinHandle<()>,
    demo_ticker: Option<JoinHandle<()>>,
    updates_task: Option<JoinHandle<()>>,
}

impl ApiHandle {
    pub async fn wait(self) {
        let _ = self.join.await;
        if let Some(ticker) = self.demo_ticker {
            ticker.abort();
        }
        if let Some(task) = self.updates_task {
            task.abort();
        }
    }
}

pub async fn serve(
    engine: Arc<Engine>,
    config: &ApiConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    serve_with_demo(engine, config, Some(DemoManager::new(4)), false, shutdown).await
}

/// Start the management API with an optional demo manager. `demo_only` locks
/// production mutation routes without changing authentication or headers.
pub async fn serve_with_demo(
    engine: Arc<Engine>,
    config: &ApiConfig,
    demo: Option<Arc<DemoManager>>,
    demo_only: bool,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    serve_internal(engine, None, config, demo, demo_only, shutdown).await
}

/// Start the management API attached to a full runtime/control plane.
pub async fn serve_runtime(
    runtime: Arc<Runtime>,
    config: &ApiConfig,
    demo: Option<Arc<DemoManager>>,
    demo_only: bool,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    let engine = Arc::clone(&runtime.engine);
    serve_internal(engine, Some(runtime), config, demo, demo_only, shutdown).await
}

async fn serve_internal(
    engine: Arc<Engine>,
    runtime: Option<Arc<Runtime>>,
    config: &ApiConfig,
    demo: Option<Arc<DemoManager>>,
    demo_only: bool,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    let demo_ticker = demo.as_ref().map(|manager| manager.spawn_ticker());
    let updates = Arc::new(
        match runtime
            .as_ref()
            .filter(|rt| !demo_only && rt.state_dir.is_some())
        {
            Some(runtime) => {
                UpdateService::new(runtime.state_dir.as_deref(), UpdateOptions::default())
            }
            None => UpdateService::disabled(),
        },
    );
    let updates_task = match runtime.as_ref().filter(|_| updates.is_enabled()) {
        Some(runtime) => {
            let service = Arc::clone(&updates);
            let runtime = Arc::clone(runtime);
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    let config = runtime.engine.config().updates.clone();
                    if service.background_check_due(&config) {
                        let service = Arc::clone(&service);
                        let _ = tokio::task::spawn_blocking(move || service.check_blocking()).await;
                    }
                }
            }))
        }
        None => None,
    };
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    let state = ApiState {
        engine,
        token: ApiToken::new(config.token.as_deref()),
        demo,
        demo_only,
        runtime,
        updates,
        auth: Arc::new(SessionStore::new()),
        auth_config: Arc::new(ApiAuthConfig {
            bind: addr,
            allowed_hosts: config.allowed_hosts.clone(),
            cookie_secure: config.cookie_secure,
        }),
    };
    let app = router(state, config.request_body_limit);
    tracing::info!(%addr, demo_only, "management API listening");
    let join = tokio::spawn(async move {
        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown.await;
        });
        if let Err(err) = server.await {
            tracing::error!(error = %err, "management API stopped with an error");
        }
    });
    Ok(ApiHandle {
        addr,
        join,
        demo_ticker,
        updates_task,
    })
}

fn router(state: ApiState, body_limit: usize) -> Router {
    Router::new()
        .route("/", get(index_html))
        .fallback(static_asset)
        .route("/api/health", get(health))
        .merge(query::router())
        .merge(integrations::router())
        .merge(policy::router())
        .merge(pcap::router())
        .merge(system::router())
        .merge(gateway::router())
        .merge(history::router())
        .merge(devices::router())
        .merge(updates::router())
        .merge(alerts::router())
        .merge(wireguard::router())
        .merge(setup::router())
        .route(
            "/api/v1/session",
            get(session_info).post(session_login).delete(session_logout),
        )
        .route("/api/status", get(status))
        .route("/api/flows", get(flows))
        .route("/api/events", get(events))
        .route("/api/rules", get(rules))
        .route("/api/rules/reload", post(reload_rules))
        .route("/api/mode", post(set_mode))
        .route("/api/dry-run", post(set_dry_run))
        .route("/api/demo/scenarios", get(demo_scenarios))
        .route("/api/demo/status", get(demo_overview))
        .route(
            "/api/demo/sessions",
            get(demo_list_sessions).post(demo_start_session),
        )
        .route(
            "/api/demo/sessions/{id}",
            get(demo_session).delete(demo_stop_session),
        )
        .route("/api/demo/sessions/{id}/status", get(demo_session))
        .route("/api/demo/sessions/{id}/flows", get(demo_flows))
        .route("/api/demo/sessions/{id}/events", get(demo_events))
        .route("/api/demo/sessions/{id}/pause", post(demo_pause))
        .route("/api/demo/sessions/{id}/resume", post(demo_resume))
        .route("/api/demo/sessions/{id}/reset", post(demo_reset))
        .route("/api/demo/sessions/{id}/speed", post(demo_speed))
        .route(
            "/api/demo/sessions/{id}/stop",
            post(demo_stop_session).delete(demo_stop_session),
        )
        .layer(DefaultBodyLimit::max(body_limit.max(1024)))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn asset_response(path: &str) -> Option<Response> {
    let asset = WebAssets::get(path)?;
    let content_type = match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "json" => "application/json",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    };
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Some(
        (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
                (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
            ],
            asset.data.into_owned(),
        )
            .into_response(),
    )
}

async fn index_html() -> Response {
    asset_response("index.html").unwrap_or_else(|| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "embedded console assets are missing",
        )
            .into_response()
    })
}

async fn static_asset(request: Request<axum::body::Body>) -> Response {
    let path = request.uri().path().trim_start_matches('/').to_string();
    if path.starts_with("api/") {
        return error_response(StatusCode::NOT_FOUND, "API route not found", "not_found");
    }
    if path.is_empty() {
        return index_html().await;
    }
    if let Some(response) = asset_response(&path) {
        return response;
    }
    // Hashtag routing means real navigation never needs SPA path fallback, but
    // serving the shell for extension-less paths keeps shared links graceful.
    if !path.contains('.') {
        return index_html().await;
    }
    (StatusCode::NOT_FOUND, "not found").into_response()
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "axion",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    version: &'static str,
    mode: String,
    dry_run: bool,
    enforcement_active: bool,
    can_enforce: bool,
    backend: String,
    capture_source: String,
    capture_workers: usize,
    active_flows: usize,
    event_buffer: usize,
    uptime_seconds: u64,
    auto_block_confidence: f32,
    monitor_confidence: f32,
    detection_enabled: bool,
    rules: RuleSummary,
    metrics: crate::telemetry::MetricsSnapshot,
    demo_only: bool,
    demo_enabled: bool,
}

#[derive(Debug, Serialize)]
struct RuleSummary {
    compiled: usize,
    allowlist: usize,
    blocklist: usize,
}

async fn status(State(state): State<ApiState>) -> impl IntoResponse {
    let engine = &state.engine;
    let active = engine.active_flows();
    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        mode: engine.mode().to_string(),
        dry_run: engine.dry_run(),
        enforcement_active: engine.enforcement_active(),
        can_enforce: engine.can_enforce(),
        backend: engine.backend(),
        capture_source: engine.capture_source(),
        capture_workers: engine.capture_workers(),
        active_flows: active,
        event_buffer: engine.telemetry().events.len(),
        uptime_seconds: engine.telemetry().metrics.uptime_seconds(),
        auto_block_confidence: engine.config().general.auto_block_confidence,
        monitor_confidence: engine.config().general.monitor_confidence,
        detection_enabled: engine.config().detection.enabled,
        rules: RuleSummary {
            compiled: engine.rules().current().rule_count(),
            allowlist: engine.rules().current().allowlist_len(),
            blocklist: engine.rules().current().blocklist_len(),
        },
        metrics: engine.telemetry().metrics.snapshot(active),
        demo_only: state.demo_only,
        demo_enabled: state.demo.is_some(),
    })
}

#[derive(Debug, Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

async fn flows(
    State(state): State<ApiState>,
    Query(query): Query<LimitQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    Json(state.engine.snapshot_flows(limit))
}

async fn events(
    State(state): State<ApiState>,
    Query(query): Query<LimitQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    Json(state.engine.telemetry().events.recent(limit))
}

#[derive(Serialize)]
struct RulesResponse {
    rules: Vec<crate::config::RuleConfig>,
    default_action: Action,
    allow_overrides: bool,
    allowlist_cidrs: Vec<String>,
    blocklist_cidrs: Vec<String>,
    auto_block_confidence: f32,
    monitor_confidence: f32,
    compiled_count: usize,
}

async fn rules(State(state): State<ApiState>) -> impl IntoResponse {
    let rules = state.engine.rules().current();
    let config = state.engine.config();
    Json(RulesResponse {
        rules: rules.views().to_vec(),
        default_action: config.policy.default_action,
        allow_overrides: config.policy.allow_overrides,
        allowlist_cidrs: config.policy.allowlist_cidrs.clone(),
        blocklist_cidrs: config.policy.blocklist_cidrs.clone(),
        auto_block_confidence: config.general.auto_block_confidence,
        monitor_confidence: config.general.monitor_confidence,
        compiled_count: rules.rule_count(),
    })
}

async fn reload_rules(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let result = if let Some(runtime) = state.runtime.clone() {
        let runtime_for_task = Arc::clone(&runtime);
        let outcome =
            tokio::task::spawn_blocking(move || runtime_for_task.reload_policy_from_disk())
                .await
                .map_err(|err| ApiError::internal(format!("reload task failed: {err}")))?;
        if let Ok(count) = &outcome {
            runtime.audit.record(
                &auth.actor,
                "rules.reload",
                "config",
                format!("reloaded policy from disk ({count} rules)"),
                "ok",
                auth.remote.clone(),
            );
        }
        outcome.map_err(|err| ApiError::bad_request(format!("{err:#}")))?
    } else {
        let store = Arc::clone(state.engine.rules());
        tokio::task::spawn_blocking(move || store.reload())
            .await
            .map_err(|err| ApiError::internal(format!("reload task failed: {err}")))?
            .map_err(|err| ApiError::bad_request(format!("{err:#}")))?
    };
    tracing::info!(rules = result, "rules hot-reloaded through API");
    Ok(Json(json!({"reloaded": true, "rules": result})))
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: String,
}

async fn set_mode(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ModeRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mode = match request.mode.to_ascii_lowercase().as_str() {
        "monitor" => crate::config::Mode::Monitor,
        "enforce" => crate::config::Mode::Enforce,
        other => return Err(ApiError::bad_request(format!("unknown mode {other:?}"))),
    };
    let before = state.engine.mode();
    state.engine.set_mode(mode).map_err(|err| {
        ApiError::conflict(format!(
            "{err}; start with --inline (NFQUEUE) to enable runtime enforcement"
        ))
    })?;
    if let Some(runtime) = &state.runtime {
        runtime.audit.record(
            &auth.actor,
            "enforcement.mode",
            "mode",
            format!("mode changed from {before} to {mode}"),
            "ok",
            auth.remote.clone(),
        );
    }
    tracing::warn!(mode = %mode, "enforcement mode changed through API");
    Ok(Json(json!({
        "mode": mode.to_string(),
        "enforcement_active": state.engine.enforcement_active()
    })))
}

#[derive(Deserialize)]
struct DryRunRequest {
    enabled: bool,
}

async fn set_dry_run(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<DryRunRequest>,
) -> impl IntoResponse {
    let before = state.engine.dry_run();
    state.engine.set_dry_run(request.enabled);
    if let Some(runtime) = &state.runtime {
        runtime.audit.record(
            &auth.actor,
            "enforcement.dry_run",
            "dry_run",
            format!("dry-run changed from {before} to {}", request.enabled),
            "ok",
            auth.remote.clone(),
        );
    }
    tracing::warn!(dry_run = request.enabled, "dry-run changed through API");
    Json(json!({
        "dry_run": state.engine.dry_run(),
        "enforcement_active": state.engine.enforcement_active()
    }))
}

#[derive(Debug, Serialize)]
struct DemoScenariosResponse {
    scenarios: &'static [DemoScenario],
    max_sessions: usize,
    session_ttl_seconds: u64,
    isolation: &'static demo::DemoIsolation,
    demo_only: bool,
}

#[derive(Debug, Serialize)]
struct DemoSessionListResponse {
    sessions: Vec<DemoSessionSummary>,
    active_sessions: usize,
    max_sessions: usize,
    session_ttl_seconds: u64,
    demo_only: bool,
    isolation: &'static demo::DemoIsolation,
}

#[derive(Debug, Serialize)]
struct DemoOverviewResponse {
    demo_only: bool,
    active_sessions: usize,
    max_sessions: usize,
    session_ttl_seconds: u64,
    sessions: Vec<DemoSessionSummary>,
    isolation: &'static demo::DemoIsolation,
}

#[derive(Debug, Deserialize)]
struct DemoStartRequest {
    scenario_id: String,
    speed: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct DemoSpeedRequest {
    speed: f64,
}

fn demo_manager(state: &ApiState) -> Result<Arc<DemoManager>, ApiError> {
    state
        .demo
        .as_ref()
        .cloned()
        .ok_or_else(|| ApiError::not_found("demo playback is not enabled on this server"))
}

fn demo_error(error: DemoError) -> ApiError {
    match error {
        DemoError::UnknownScenario(message) => {
            ApiError::not_found(format!("unknown demo scenario {message:?}"))
        }
        DemoError::TooManySessions(max) => ApiError::too_many_requests(format!(
            "demo session limit reached ({max}); stop an existing session and retry"
        )),
        DemoError::NotFound(message) => ApiError::not_found(format!("demo session {message:?}")),
        DemoError::InvalidSpeed(_) => ApiError::bad_request(error.to_string()),
        DemoError::InvalidState(_) => ApiError::conflict(error.to_string()),
        DemoError::Internal(message) => {
            tracing::error!(error = %message, "demo playback failed");
            ApiError::internal("demo playback failed")
        }
    }
}

async fn demo_scenarios(
    State(state): State<ApiState>,
) -> Result<Json<DemoScenariosResponse>, ApiError> {
    let manager = demo_manager(&state)?;
    Ok(Json(DemoScenariosResponse {
        scenarios: demo::scenarios(),
        max_sessions: manager.max_sessions(),
        session_ttl_seconds: manager.session_ttl_seconds(),
        isolation: &demo::ISOLATION,
        demo_only: state.demo_only,
    }))
}

async fn demo_overview(
    State(state): State<ApiState>,
) -> Result<Json<DemoOverviewResponse>, ApiError> {
    let manager = demo_manager(&state)?;
    let sessions = manager.sessions();
    Ok(Json(DemoOverviewResponse {
        demo_only: state.demo_only,
        active_sessions: sessions.len(),
        max_sessions: manager.max_sessions(),
        session_ttl_seconds: manager.session_ttl_seconds(),
        sessions,
        isolation: &demo::ISOLATION,
    }))
}

async fn demo_list_sessions(
    State(state): State<ApiState>,
) -> Result<Json<DemoSessionListResponse>, ApiError> {
    let manager = demo_manager(&state)?;
    let sessions = manager.sessions();
    Ok(Json(DemoSessionListResponse {
        active_sessions: sessions.len(),
        max_sessions: manager.max_sessions(),
        session_ttl_seconds: manager.session_ttl_seconds(),
        sessions,
        demo_only: state.demo_only,
        isolation: &demo::ISOLATION,
    }))
}

async fn demo_start_session(
    State(state): State<ApiState>,
    Json(request): Json<DemoStartRequest>,
) -> Result<Response, ApiError> {
    let manager = demo_manager(&state)?;
    if request.scenario_id.is_empty() || request.scenario_id.len() > 64 {
        return Err(ApiError::bad_request("invalid demo scenario id"));
    }
    let session = manager
        .create(&request.scenario_id, request.speed)
        .map_err(demo_error)?;
    let detail = session.detail(100, 200, crate::flow::unix_ms());
    Ok((StatusCode::CREATED, Json(detail)).into_response())
}

async fn demo_session(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<DemoSessionDetail>, ApiError> {
    let manager = demo_manager(&state)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let session = manager.get(&id).map_err(demo_error)?;
    Ok(Json(session.detail(limit, limit, crate::flow::unix_ms())))
}

async fn demo_flows(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<crate::flow::FlowSnapshot>>, ApiError> {
    let manager = demo_manager(&state)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let session = manager.get(&id).map_err(demo_error)?;
    Ok(Json(session.flows(limit, crate::flow::unix_ms())))
}

async fn demo_events(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<crate::telemetry::DetectionEvent>>, ApiError> {
    let manager = demo_manager(&state)?;
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let session = manager.get(&id).map_err(demo_error)?;
    Ok(Json(session.events(limit, crate::flow::unix_ms())))
}

async fn demo_pause(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<DemoSessionDetail>, ApiError> {
    let manager = demo_manager(&state)?;
    let session = manager.get(&id).map_err(demo_error)?;
    let now = crate::flow::unix_ms();
    session.pause(now).map_err(demo_error)?;
    Ok(Json(session.detail(100, 200, now)))
}

async fn demo_resume(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<DemoSessionDetail>, ApiError> {
    let manager = demo_manager(&state)?;
    let session = manager.get(&id).map_err(demo_error)?;
    let now = crate::flow::unix_ms();
    session.resume(now).map_err(demo_error)?;
    Ok(Json(session.detail(100, 200, now)))
}

async fn demo_reset(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<DemoSessionDetail>, ApiError> {
    let manager = demo_manager(&state)?;
    let session = manager.get(&id).map_err(demo_error)?;
    let now = crate::flow::unix_ms();
    session.reset(now).map_err(demo_error)?;
    Ok(Json(session.detail(100, 200, now)))
}

async fn demo_speed(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    Json(request): Json<DemoSpeedRequest>,
) -> Result<Json<DemoSessionDetail>, ApiError> {
    let manager = demo_manager(&state)?;
    let session = manager.get(&id).map_err(demo_error)?;
    let now = crate::flow::unix_ms();
    session.set_speed(request.speed, now).map_err(demo_error)?;
    Ok(Json(session.detail(100, 200, now)))
}

async fn demo_stop_session(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let manager = demo_manager(&state)?;
    manager.stop(&id).map_err(demo_error)?;
    Ok(Json(json!({"stopped": true, "id": id})))
}

struct ResolvedAuth {
    info: AuthInfo,
    via_cookie: bool,
    csrf: Option<String>,
}

fn bearer_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-axion-token")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(|value| value.to_string())
        })
}

fn resolve_auth(
    state: &ApiState,
    headers: &HeaderMap,
    remote: Option<String>,
) -> Option<ResolvedAuth> {
    let token = state.token.0.read();
    let expected = token.as_deref()?;
    if let Some(provided) = bearer_from_headers(headers) {
        if token_matches(&provided, expected) {
            return Some(ResolvedAuth {
                info: AuthInfo {
                    actor: "bearer".to_string(),
                    remote,
                    via: "bearer",
                },
                via_cookie: false,
                csrf: None,
            });
        }
    }
    let cookie = cookie_value(headers, SESSION_COOKIE)?;
    let session = state.auth.get(&cookie)?;
    Some(ResolvedAuth {
        info: AuthInfo {
            actor: "session".to_string(),
            remote,
            via: "session",
        },
        via_cookie: true,
        csrf: Some(session.csrf),
    })
}

async fn auth_middleware(
    State(state): State<ApiState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    // Static dashboard assets contain no data. Health has no sensitive data;
    // the session endpoints must be reachable before login but still get the
    // same Host-header validation as every other API route.
    if path == "/api/v1/session" {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|value| value.to_str().ok());
        if !host_is_allowed(
            host,
            state.auth_config.bind,
            &state.auth_config.allowed_hosts,
        ) {
            return error_response(
                StatusCode::FORBIDDEN,
                "Host header is not allowed for the management API",
                "bad_host",
            );
        }
        return next.run(request).await;
    }
    if !path.starts_with("/api/") || path == "/api/health" {
        return next.run(request).await;
    }
    let remote = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string());
    let headers = request.headers().clone();
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    // Reject foreign Host values on every data/control route, including
    // anonymous GETs in read-only mode, to block browser DNS rebinding.
    if !host_is_allowed(
        host,
        state.auth_config.bind,
        &state.auth_config.allowed_hosts,
    ) {
        return error_response(
            StatusCode::FORBIDDEN,
            "Host header is not allowed for the management API",
            "bad_host",
        );
    }
    let resolved = resolve_auth(&state, &headers, remote.clone());
    if state.token.is_some() && resolved.is_none() {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "management token required",
            "unauthorized",
        );
    }

    // Demo-only deployments expose no production controls. This runs after
    // authentication so invalid tokens still receive 401.
    if state.demo_only && demo_only_mutation(&method, &path) {
        return error_response(
            StatusCode::FORBIDDEN,
            "production management operations are disabled in demo-only mode",
            "demo_read_only",
        );
    }

    let safe = is_safe_method(&method);
    if state.token.is_none()
        && !safe
        && !path.starts_with("/api/demo/")
        && !is_read_only_post(&path)
        && !setup_apply_allowed(&state, &method, &path, remote.as_deref(), &headers)
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "management API is read-only: configure api.token to enable changes",
            "read_only",
        );
    }

    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if !safe && !origin_matches_host(origin, host) {
        return error_response(
            StatusCode::FORBIDDEN,
            "cross-origin management request rejected",
            "bad_origin",
        );
    }

    if let Some(resolved) = &resolved {
        if resolved.via_cookie && !safe {
            let supplied = headers
                .get("x-axion-csrf")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let expected = resolved.csrf.as_deref().unwrap_or("");
            if supplied.is_empty() || !token_matches(supplied, expected) {
                return error_response(
                    StatusCode::FORBIDDEN,
                    "missing or invalid CSRF token",
                    "bad_csrf",
                );
            }
        }
        request.extensions_mut().insert(resolved.info.clone());
    } else {
        request.extensions_mut().insert(AuthInfo {
            actor: "anonymous".to_string(),
            remote,
            via: "none",
        });
    }
    next.run(request).await
}

fn demo_only_mutation(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    !path.starts_with("/api/demo/")
}

/// POST endpoints that only validate or simulate and never mutate runtime or
/// on-disk state. They remain available in tokenless read-only mode.
fn is_read_only_post(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/config/validate"
            | "/api/v1/rules/lint"
            | "/api/v1/rules/simulate"
            | "/api/v1/gateway/preview"
            | "/api/v1/readiness/test"
    )
}

/// The first-boot setup mutation is the one deliberate exception to read-only
/// mode. It is limited to loopback callers and only while the bootstrap config
/// still marks setup as required.
fn setup_apply_allowed(
    state: &ApiState,
    method: &Method,
    path: &str,
    remote: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    *method == Method::POST
        && path == "/api/v1/setup/apply"
        && setup_required(state)
        && auth::host_is_loopback(host)
        && !auth::has_forwarding_headers(headers)
        && remote
            .and_then(|value| value.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
}

pub(crate) fn setup_required(state: &ApiState) -> bool {
    state.runtime.is_some() && !state.demo_only && state.engine.config().general.setup_wizard
}

fn error_response(status: StatusCode, message: &str, code: &str) -> Response {
    (status, Json(json!({"error": message, "code": code}))).into_response()
}

async fn session_info(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let resolved = resolve_auth(&state, &headers, None);
    let authenticated = resolved.is_some();
    Json(json!({
        "authenticated": authenticated,
        "auth_required": state.token.is_some(),
        "read_only": state.token.is_none(),
        "actor": resolved.as_ref().map(|auth| auth.info.actor.as_str()).unwrap_or("anonymous"),
        "csrf_token": resolved.as_ref().and_then(|auth| auth.csrf.clone()),
        "auth_method": resolved.as_ref().map(|auth| auth.info.via).unwrap_or("none"),
        "demo_only": state.demo_only,
        "demo_enabled": state.demo.is_some(),
        "setup_required": setup_required(&state),
        "version": env!("CARGO_PKG_VERSION"),
    }))
    .into_response()
}

async fn session_login(
    State(state): State<ApiState>,
    request: Request<axum::body::Body>,
) -> Response {
    if state.token.is_none() {
        return login_not_configured();
    }
    let remote = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string());
    let key = remote.clone().unwrap_or_else(|| "local".to_string());
    if !state.auth.allow_login_attempt(&key) {
        return login_rate_limited();
    }
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string());
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_string());
    if !host_is_allowed(
        host.as_deref(),
        state.auth_config.bind,
        &state.auth_config.allowed_hosts,
    ) || !origin_matches_host(origin.as_deref(), host.as_deref())
    {
        return error_response(
            StatusCode::FORBIDDEN,
            "request host/origin rejected",
            "bad_host",
        );
    }
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        axum::body::to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "could not read login body",
                "bad_request",
            );
        }
        Err(_) => {
            return error_response(
                StatusCode::REQUEST_TIMEOUT,
                "login request body took too long",
                "login_timeout",
            );
        }
    };
    let login: LoginRequest = match serde_json::from_slice(&body) {
        Ok(login) => login,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid login payload",
                "bad_request",
            )
        }
    };
    let session = {
        // Use the current token after reading the body, and serialize session
        // creation with token rotation and the associated session invalidation.
        let token = state.token.0.read();
        let Some(expected) = token.as_deref() else {
            return login_not_configured();
        };
        match state.auth.authenticate_login(&key, &login.token, expected) {
            LoginResult::Accepted => state.auth.create(),
            LoginResult::Rejected => {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "management token rejected",
                    "unauthorized",
                );
            }
            LoginResult::RateLimited => return login_rate_limited(),
        }
    };
    let cookie = session_cookie(
        &session.id,
        state.auth_config.cookie_secure,
        SESSION_TTL_MS / 1000,
    );
    tracing::info!("management session opened");
    let mut response = Json(json!({
        "authenticated": true,
        "csrf_token": session.csrf,
        "expires_in_seconds": SESSION_TTL_MS / 1000,
        "version": env!("CARGO_PKG_VERSION"),
    }))
    .into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn login_rate_limited() -> Response {
    error_response(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed login attempts; try again shortly",
        "rate_limited",
    )
}

fn login_not_configured() -> Response {
    error_response(
        StatusCode::CONFLICT,
        "management authentication is not configured; console is read-only",
        "read_only",
    )
}

async fn session_logout(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie_value(&headers, SESSION_COOKIE) {
        state.auth.remove(&id);
    }
    let cookie = session_cookie("", state.auth_config.cookie_secure, 0);
    let mut response = Json(json!({"authenticated": false})).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

async fn security_headers(request: Request<axum::body::Body>, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    if is_api {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    response
}

pub(crate) struct ApiError {
    status: StatusCode,
    message: String,
    code: &'static str,
    details: Option<serde_json::Value>,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>, code: &'static str) -> Self {
        Self {
            status,
            message: message.into(),
            code,
            details: None,
        }
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message, "bad_request")
    }

    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message, "forbidden")
    }

    pub(crate) fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message, "conflict")
    }

    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message, "not_found")
    }

    pub(crate) fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, message, "rate_limited")
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message, "internal_error")
    }

    pub(crate) fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, message, "payload_too_large")
    }

    pub(crate) fn unprocessable(message: impl Into<String>, details: serde_json::Value) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: message.into(),
            code: "validation_failed",
            details: Some(details),
        }
    }

    pub(crate) fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub(crate) fn from_anyhow(err: anyhow::Error) -> Self {
        Self::internal(format!("{err:#}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({"error": self.message, "code": self.code});
        if let Some(details) = self.details {
            body["details"] = details;
        }
        (self.status, Json(body)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::rules::RuleStore;
    use crate::telemetry::Telemetry;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn state(token: Option<&str>) -> ApiState {
        let config = Config::default();
        let telemetry = Arc::new(Telemetry::new(10, 1000, 32));
        let rules = RuleStore::new("test.toml".into(), &config).unwrap();
        let engine = Engine::new(Arc::new(config), rules, telemetry, true, "test").unwrap();
        ApiState {
            engine,
            token: ApiToken::new(token),
            demo: None,
            demo_only: false,
            runtime: None,
            updates: Arc::new(UpdateService::disabled()),
            auth: Arc::new(SessionStore::new()),
            auth_config: Arc::new(ApiAuthConfig {
                bind: "127.0.0.1:8787".parse().unwrap(),
                allowed_hosts: Vec::new(),
                cookie_secure: false,
            }),
        }
    }

    fn demo_state(
        token: Option<&str>,
        max_sessions: usize,
        demo_only: bool,
    ) -> (ApiState, Arc<DemoManager>) {
        let mut state = state(token);
        let manager = DemoManager::new(max_sessions);
        state.demo = Some(Arc::clone(&manager));
        state.demo_only = demo_only;
        (state, manager)
    }

    async fn body_json(response: Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    fn post_json(uri: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn from_peer(mut request: Request<Body>, ip: [u8; 4]) -> Request<Body> {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 44444))));
        request
    }

    fn runtime_state(
        mut config: Config,
        token: Option<&str>,
        allowed_hosts: Vec<&str>,
    ) -> (ApiState, Arc<Runtime>, std::path::PathBuf) {
        config.api.enabled = false;
        if config.capture.backend != crate::config::CaptureBackend::None
            && config.capture.pcap_file.is_none()
        {
            config.capture.backend = crate::config::CaptureBackend::None;
        }
        let dir = std::env::temp_dir().join(format!("axion-api-wg-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("axion.toml");
        std::fs::write(&path, config.to_toml().unwrap()).unwrap();
        let config = Arc::new(config);
        let telemetry = Arc::new(Telemetry::new(10, 1000, 32));
        let rules = RuleStore::new(path.clone(), &config).unwrap();
        let engine = Engine::new(Arc::clone(&config), rules, telemetry, false, "none").unwrap();
        let runtime = Runtime::new(
            engine,
            path,
            Some(dir.join("state")),
            Arc::new(crate::logbuf::LogBuffer::new(128)),
        )
        .unwrap();
        let api_state = ApiState {
            engine: Arc::clone(&runtime.engine),
            token: ApiToken::new(token),
            demo: None,
            demo_only: false,
            runtime: Some(Arc::clone(&runtime)),
            updates: Arc::new(UpdateService::disabled()),
            auth: Arc::new(SessionStore::new()),
            auth_config: Arc::new(ApiAuthConfig {
                bind: "127.0.0.1:8787".parse().unwrap(),
                allowed_hosts: allowed_hosts.into_iter().map(str::to_string).collect(),
                cookie_secure: false,
            }),
        };
        (api_state, runtime, dir)
    }

    #[tokio::test]
    async fn token_rotation_revokes_sessions_and_rechecks_in_progress_logins() {
        use std::convert::Infallible;
        use std::future::{poll_fn, Future};
        use std::task::Poll;

        let state = state(Some("previous-token"));
        let session = state.auth.create();
        let app = router(state.clone(), 4096);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={}", session.id)).unwrap(),
        );
        assert!(resolve_auth(&state, &headers, None).is_some());

        let (send_body, receive_body) = tokio::sync::mpsc::channel(1);
        let mut login = post_json("/api/v1/session", "");
        *login.body_mut() =
            Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(receive_body));
        let mut request = Box::pin(app.clone().oneshot(login));
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        state.token.set(Some("replacement-token"), &state.auth);
        assert!(resolve_auth(&state, &headers, None).is_none());
        send_body
            .send(Ok::<_, Infallible>(axum::body::Bytes::from_static(
                br#"{"token":"previous-token"}"#,
            )))
            .await
            .unwrap();
        drop(send_body);
        assert_eq!(request.await.unwrap().status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(post_json(
                "/api/v1/session",
                r#"{"token":"replacement-token"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(header::SET_COOKIE));
    }

    #[tokio::test]
    async fn health_is_public() {
        let app = router(state(Some("secret-token-123")), 4096);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn token_is_required_for_status() {
        let app = router(state(Some("secret-token-123")), 4096);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["mode"], "monitor");
    }

    #[tokio::test]
    async fn dashboard_is_served() {
        let app = router(state(None), 4096);
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("content-security-policy"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("Axion Console"));
        assert!(text.contains("./assets/"));
    }

    #[tokio::test]
    async fn mode_switch_to_enforce() {
        let app = router(state(Some("secret-token-123")), 4096);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mode")
                    .header("content-type", "application/json")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::from(r#"{"mode":"enforce"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unauthenticated_management_is_read_only() {
        let app = router(state(None), 4096);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mode")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"mode":"enforce"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn demo_scenarios_are_listed() {
        let (api_state, _) = demo_state(None, 4, false);
        let app = router(api_state, 4096);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/demo/scenarios")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("content-security-policy"));
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let json = body_json(response).await;
        let scenarios = json["scenarios"].as_array().expect("scenario list");
        assert_eq!(scenarios.len(), 8);
        assert!(scenarios
            .iter()
            .any(|scenario| scenario["id"] == "normal-https"));
        assert_eq!(json["isolation"]["real_capture"], false);
        assert_eq!(json["isolation"]["accepts_paths"], false);
    }

    #[tokio::test]
    async fn integration_endpoints_require_authentication_and_are_disabled_by_default() {
        let app = router(state(Some("secret-token-123")), 4096);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/integrations/pihole/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/integrations/pihole/health")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["health"]["state"], "disabled");
        assert_eq!(json["health"]["enabled"], false);
        assert_eq!(json["snapshot_available"], false);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/integrations/pihole/stats")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["available"], false);
        assert!(json["stats"].is_null());

        let response = app
            .oneshot(post_json("/api/v1/integrations/pihole/test", "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn integration_management_is_rejected_in_read_only_mode() {
        let app = router(state(None), 4096);
        for (method, uri, body) in [
            ("POST", "/api/v1/integrations/pihole/test", "{}"),
            ("POST", "/api/v1/integrations/pihole/refresh", "{}"),
            (
                "PUT",
                "/api/v1/integrations/pihole/config",
                "{\"enabled\":true}",
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
            let json = body_json(response).await;
            assert_eq!(json["code"], "read_only");
        }
    }

    #[tokio::test]
    async fn integration_demo_endpoints_are_clearly_simulated() {
        let (api_state, manager) = demo_state(None, 4, true);
        let app = router(api_state, 4096);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/integrations/pihole/stats")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["simulated"], true);
        assert_eq!(json["source"], "demo_simulated");
        assert_eq!(json["stats"]["total_queries"], 6);
        assert_eq!(json["stats"]["blocked_queries"], 2);

        // Start the dedicated correlation demo and let it run to completion.
        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"pihole-correlation","speed":2.0}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let session = body_json(response).await;
        let id = session["id"].as_str().unwrap().to_string();
        let now = crate::flow::unix_ms() + 120_000;
        manager.tick_at(now);
        manager.tick_at(now + 2_000);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/demo/sessions/{id}/status"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let detail = body_json(response).await;
        assert_eq!(detail["pihole"]["simulated"], true);
        assert_eq!(detail["pihole"]["source"], "demo_simulated");
        assert!(detail["pihole"]["label"]
            .as_str()
            .unwrap()
            .contains("DEMO DATA"));
        assert!(detail["dns_correlations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["association"] == "confirmed" && item["simulated"] == true));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/integrations/pihole/correlations")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["simulated"], true);
        assert_eq!(json["source"], "demo_simulated");
        assert!(!json["items"].as_array().unwrap().is_empty());
        assert!(json["caveats"].as_array().unwrap().iter().any(|c| c
            .as_str()
            .unwrap()
            .contains("never triggers automatic traffic blocking")));
    }

    #[tokio::test]
    async fn demo_session_lifecycle_and_real_output() {
        let (api_state, manager) = demo_state(None, 4, false);
        let production = Arc::clone(&api_state.engine);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"socks5-proxy","speed":1.0}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let json = body_json(response).await;
        let id = json["id"].as_str().unwrap().to_string();
        assert_eq!(json["state"], "playing");
        assert_eq!(json["scenario_id"], "socks5-proxy");
        assert_eq!(json["enforcement"]["can_enforce"], false);

        // Drive the bounded ticker deterministically.
        let now = crate::flow::unix_ms() + 120_000;
        manager.tick_at(now);
        manager.tick_at(now + 2_000);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/demo/sessions/{id}/status"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["state"], "completed");
        assert_eq!(json["processed_frames"], 1);
        assert_eq!(json["flows"].as_array().unwrap().len(), 1);
        assert!(json["flows"][0]["proxy_score"].as_f64().unwrap() > 0.9);
        assert_eq!(json["flows"][0]["action"], "drop");
        assert_eq!(json["flows"][0]["blocked"], false);
        assert_eq!(json["events"].as_array().unwrap().len(), 1);
        assert_eq!(json["events"][0]["action"], "drop");
        assert!(json["metrics"]["packets_total"].as_u64().unwrap() >= 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/demo/sessions/{id}/events"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await.as_array().unwrap().len(), 1);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/demo/sessions/{id}/flows"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let flows = body_json(response).await;
        assert_eq!(flows.as_array().unwrap().len(), 1);
        assert_eq!(flows[0]["detected_protocols"][0], "socks5");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/demo/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["active_sessions"], 1);
        assert_eq!(json["sessions"][0]["state"], "completed");
        assert_eq!(json["isolation"]["real_enforcement"], false);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/demo/sessions")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["active_sessions"], 1);

        // Production counters are isolated from demo playback.
        assert_eq!(
            production
                .telemetry()
                .metrics
                .snapshot(production.active_flows())
                .packets_total,
            0
        );
        assert_eq!(production.telemetry().events.len(), 0);
        assert_eq!(production.active_flows(), 0);

        let response = app
            .clone()
            .oneshot(post_json(&format!("/api/demo/sessions/{id}/pause"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            body_json(response).await["error"],
            "pause is only available while playback is running"
        );

        let response = app
            .clone()
            .oneshot(post_json(&format!("/api/demo/sessions/{id}/reset"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["state"], "playing");
        assert_eq!(json["processed_frames"], 0);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/demo/sessions/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["stopped"], true);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/demo/sessions/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn demo_pause_resume_speed_and_reset() {
        let (api_state, _manager) = demo_state(None, 4, false);
        let app = router(api_state, 4096);
        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"mixed-traffic"}"#,
            ))
            .await
            .unwrap();
        let json = body_json(response).await;
        let id = json["id"].as_str().unwrap().to_string();

        let response = app
            .clone()
            .oneshot(post_json(&format!("/api/demo/sessions/{id}/pause"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["state"], "paused");

        let response = app
            .clone()
            .oneshot(post_json(
                &format!("/api/demo/sessions/{id}/speed"),
                r#"{"speed":2.0}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["speed"], 2.0);

        let response = app
            .clone()
            .oneshot(post_json(
                &format!("/api/demo/sessions/{id}/speed"),
                r#"{"speed":99.0}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = app
            .clone()
            .oneshot(post_json(&format!("/api/demo/sessions/{id}/resume"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["state"], "playing");

        let response = app
            .clone()
            .oneshot(post_json(&format!("/api/demo/sessions/{id}/reset"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["processed_frames"], 0);
    }

    #[tokio::test]
    async fn demo_endpoints_require_the_management_token() {
        let (api_state, _) = demo_state(Some("secret-token-123"), 4, false);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/demo/scenarios")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/demo/scenarios")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/demo/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"scenario_id":"normal-https"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/demo/sessions")
                    .header("content-type", "application/json")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::from(r#"{"scenario_id":"normal-https"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn demo_only_blocks_production_management_but_not_demo_controls() {
        let (api_state, _) = demo_state(None, 4, true);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(post_json("/api/mode", r#"{"mode":"enforce"}"#))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(post_json("/api/rules/reload", "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"normal-https"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(response).await;
        assert_eq!(json["demo_only"], true);
        assert_eq!(json["demo_enabled"], true);
        assert_eq!(json["enforcement_active"], false);
    }

    #[tokio::test]
    async fn foreign_host_headers_are_rejected_for_api_reads() {
        let app = router(state(None), 4096);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("host", "attacker.example:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let json = body_json(response).await;
        assert_eq!(json["code"], "bad_host");

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn read_only_allows_validation_and_simulation_posts_only() {
        let mut api_state = state(None);
        let runtime = crate::runtime::Runtime::new(
            Arc::clone(&api_state.engine),
            "test.toml".into(),
            None,
            Arc::new(crate::logbuf::LogBuffer::new(64)),
        )
        .unwrap();
        api_state.runtime = Some(runtime);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/v1/config/validate",
                r#"{"raw":"[general]\nmode = \"monitor\"\n"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["valid"], true);

        let response = app
            .oneshot(post_json(
                "/api/v1/enforcement/mode",
                r#"{"mode":"monitor"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let json = body_json(response).await;
        assert_eq!(json["code"], "read_only");
    }

    #[tokio::test]
    async fn config_validation_preserves_diagnostics_without_exposing_credentials() {
        let mut config = Config::default();
        let fixture_password = "fixture-pihole-credential";
        config.integrations.pihole.password = Some(fixture_password.to_owned());
        let (api_state, runtime, dir) = runtime_state(config, None, vec![]);
        let app = router(api_state, 4096);

        let valid = json!({"raw": r#"integrations = { pihole = { enabled = false, password = "__AXION_REDACTED__" } }"#});
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/validate", &valid.to_string()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["valid"], true);

        let wrong_type = json!({"raw": r#"integrations = { pihole = { enabled = "false", password = "__AXION_REDACTED__" } }"#});
        let response = app
            .clone()
            .oneshot(post_json(
                "/api/v1/config/validate",
                &wrong_type.to_string(),
            ))
            .await
            .unwrap();
        let invalid = body_json(response).await;
        assert_eq!(invalid["valid"], false);
        assert_eq!(invalid["issues"][0]["field"], "toml");
        assert!(invalid["issues"][0]["message"]
            .as_str()
            .unwrap()
            .starts_with("invalid TOML configuration at line 1"));
        assert!(!invalid.to_string().contains(fixture_password));

        let invalid_range = json!({"raw": "[general]\nmax_flows = 1"});
        let response = app
            .oneshot(post_json(
                "/api/v1/config/validate",
                &invalid_range.to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(
            body_json(response).await["issues"][0]["field"],
            "general.max_flows"
        );
        runtime.shutdown();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn demo_session_limit_and_unknown_ids_are_safe() {
        let (api_state, _manager) = demo_state(None, 1, false);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"normal-https"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"socks5-proxy"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        let response = app
            .clone()
            .oneshot(post_json(
                "/api/demo/sessions",
                r#"{"scenario_id":"../../etc/passwd"}"#,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/demo/sessions/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    #[tokio::test]
    async fn wireguard_status_redacts_private_keys_and_config_download_requires_auth() {
        let mut config = Config::default();
        config.wireguard.endpoint_host = "vpn.example.test".to_string();
        let (api_state, runtime, dir) = runtime_state(config, None, vec![]);
        let wg_config = runtime.engine.config().wireguard.clone();
        let peer = runtime
            .wireguard
            .add_peer(&wg_config, "laptop", None)
            .unwrap();
        let state_raw =
            std::fs::read_to_string(dir.join("state").join(crate::wireguard::STATE_FILE)).unwrap();
        let state_json: serde_json::Value = serde_json::from_str(&state_raw).unwrap();
        let server_private = state_json["server_private_key"]
            .as_str()
            .unwrap()
            .to_string();
        let client_private = state_json["peers"][0]["client_private_key"]
            .as_str()
            .unwrap()
            .to_string();
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/wireguard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains(&server_private));
        assert!(!text.contains(&client_private));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["state"]["peers"][0]["name"], "laptop");
        assert_eq!(json["client_endpoint"], "vpn.example.test:51820");
        assert_eq!(json["client_endpoint_source"], "config");
        assert!(json.get("server_private_key").is_none());
        assert!(json["state"].get("server_private_key").is_none());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/wireguard/peers/{}/config", peer.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let json = body_json(response).await;
        assert_eq!(json["code"], "forbidden");
        assert!(json["error"].as_str().unwrap().contains("private keys"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wireguard_peer_crud_and_config_download_with_authentication() {
        let config = Config::default();
        let (api_state, runtime, dir) =
            runtime_state(config, Some("secret-token-123"), vec!["vpn.example.test"]);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wireguard/peers")
                    .header("x-axion-token", "secret-token-123")
                    .header("host", "vpn.example.test:8787")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"phone","address":"10.66.0.9/32"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body_json(response).await;
        let peer_id = created["peer"]["id"].as_str().unwrap().to_string();
        assert_eq!(created["peer"]["address"], "10.66.0.9");
        assert_eq!(created["endpoint"], "vpn.example.test:51820");
        assert_eq!(created["endpoint_source"], "host_header");
        assert_eq!(created["filename"], format!("axion-wg-{peer_id}.conf"));
        let client_config = created["client_config"].as_str().unwrap();
        assert!(client_config.contains("Address = 10.66.0.9/32"));
        assert!(client_config.contains("Endpoint = vpn.example.test:51820"));

        let state_raw =
            std::fs::read_to_string(dir.join("state").join(crate::wireguard::STATE_FILE)).unwrap();
        let state_json: serde_json::Value = serde_json::from_str(&state_raw).unwrap();
        let server_private = state_json["server_private_key"].as_str().unwrap();
        assert!(!created.to_string().contains(server_private));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/wireguard")
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let status = body_json(response).await;
        assert_eq!(status["state"]["peers"].as_array().unwrap().len(), 1);
        assert!(!status.to_string().contains(server_private));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/wireguard/peers/{peer_id}/config"))
                    .header("x-axion-token", "secret-token-123")
                    .header("host", "vpn.example.test:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert!(response
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .contains(&format!("axion-wg-{peer_id}.conf")));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8(body.to_vec()).unwrap(), client_config);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/wireguard/peers/{peer_id}"))
                    .header("x-axion-token", "secret-token-123")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let removed = body_json(response).await;
        assert_eq!(removed["removed"]["id"], peer_id);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/wireguard/peers/{peer_id}/config"))
                    .header("x-axion-token", "secret-token-123")
                    .header("host", "vpn.example.test:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let audit = serde_json::to_string(&runtime.audit.recent(100, None)).unwrap();
        assert!(!audit.contains(server_private));
        assert!(!audit.contains(
            client_config
                .lines()
                .find_map(|line| line.strip_prefix("PrivateKey = "))
                .unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wireguard_rejects_loopback_endpoint_fallback_before_adding_a_peer() {
        let config = Config::default();
        let (api_state, runtime, dir) = runtime_state(config, Some("secret-token-123"), vec![]);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/wireguard/peers")
                    .header("x-axion-token", "secret-token-123")
                    .header("host", "127.0.0.1:8787")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"laptop"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = body_json(response).await;
        assert!(json["error"]
            .as_str()
            .unwrap()
            .contains("wireguard.endpoint_host"));
        assert!(runtime
            .wireguard
            .snapshot(&runtime.engine.config().wireguard, false)
            .peers
            .is_empty());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/wireguard")
                    .header("x-axion-token", "secret-token-123")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert!(json["client_endpoint"].is_null());
        assert!(json["client_endpoint_error"]
            .as_str()
            .unwrap()
            .contains("loopback"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wireguard_config_update_validates_and_writes_toml() {
        let config = Config::default();
        let (api_state, _runtime, dir) = runtime_state(config, Some("secret-token-123"), vec![]);
        let app = router(api_state, 4096);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/wireguard/config")
                    .header("x-axion-token", "secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"listen_port":0}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let json = body_json(response).await;
        assert_eq!(json["code"], "validation_failed");
        assert!(json["details"]["issues"]
            .to_string()
            .contains("wireguard.listen_port"));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/wireguard/config")
                    .header("x-axion-token", "secret-token-123")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"enabled":true,"interface":"wg-axion","address":"10.88.0.1/24","listen_port":51821,"endpoint_host":"vpn.example.test","dns":"","mtu":1380,"nat":false,"nat_interface":"","capture_traffic":true,"persistent_keepalive_seconds":0,"restart":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["outcome"]["version"], 2);
        assert!(json["outcome"]["restart_required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "wireguard"));
        assert_eq!(json["restart_applied"], false);
        assert_eq!(json["status"]["state"]["listen_port"], 51821);
        assert_eq!(json["status"]["config"]["enabled"], true);
        assert_eq!(json["status"]["config"]["interface"], "wg-axion");
        assert_eq!(json["status"]["client_endpoint"], "vpn.example.test:51821");

        let raw = std::fs::read_to_string(dir.join("axion.toml")).unwrap();
        assert!(raw.contains("[wireguard]"));
        assert!(raw.contains("listen_port = 51821"));
        assert!(raw.contains("endpoint_host = \"vpn.example.test\""));
        assert!(raw.contains("[general]"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wireguard_endpoints_require_full_runtime() {
        let app = router(state(None), 4096);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/wireguard")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let json = body_json(response).await;
        assert_eq!(json["code"], "forbidden");
    }

    #[tokio::test]
    async fn first_boot_setup_applies_configuration_and_token() {
        let mut config = Config::default();
        config.general.setup_wizard = true;
        config.capture.backend = crate::config::CaptureBackend::None;
        let (api_state, _runtime, dir) = runtime_state(config, None, vec![]);
        let app = router(api_state.clone(), 4096);

        let response = app
            .clone()
            .oneshot(from_peer(
                Request::builder()
                    .uri("/api/v1/setup")
                    .header("host", "127.0.0.1:8787")
                    .body(Body::empty())
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = body_json(response).await;
        assert_eq!(json["required"], true);
        assert_eq!(json["allowed"], true);
        assert_eq!(json["current"]["token_configured"], false);
        assert!(json["current"].get("token").is_none());

        let token = "correct-horse-battery-staple";
        let body = format!(r#"{{"interface":"lo","backend":"none","api_token":"{token}"}}"#);
        let response = app
            .clone()
            .oneshot(from_peer(
                post_json("/api/v1/setup/apply", &body),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        let status = response.status();
        let json = body_json(response).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["token_applied"], true);
        assert!(json.get("token").is_none());
        assert!(!api_state.engine.config().general.setup_wizard);
        assert!(api_state.token.is_some());

        let saved = std::fs::read_to_string(dir.join("axion.toml")).unwrap();
        assert!(saved.contains("setup_wizard = false"), "{saved}");
        assert!(saved.contains(token), "{saved}");
        assert!(!saved.contains("setup_wizard = true"), "{saved}");

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/session")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json = body_json(response).await;
        assert_eq!(json["setup_required"], false);
        assert_eq!(json["auth_required"], true);

        let response = app
            .clone()
            .oneshot(from_peer(
                Request::builder()
                    .uri("/api/v1/setup")
                    .body(Body::empty())
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = app
            .clone()
            .oneshot(from_peer(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/setup/apply")
                    .header("x-axion-token", token)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn first_boot_setup_rejects_proxy_hosts_and_forwarding_headers() {
        let mut config = Config::default();
        config.general.setup_wizard = true;
        config.capture.backend = crate::config::CaptureBackend::None;
        let (api_state, _runtime, dir) = runtime_state(config, None, vec!["axion.example.com"]);
        let app = router(api_state, 4096);
        let body =
            r#"{"interface":"lo","backend":"none","api_token":"correct-horse-battery-staple"}"#;

        // Reverse proxy preserving an allowed external Host: rejected even
        // though the TCP peer is 127.0.0.1.
        let response = app
            .clone()
            .oneshot(from_peer(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/setup/apply")
                    .header("host", "axion.example.com")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // Loopback Host but reverse-proxy forwarding headers present: rejected.
        let response = app
            .clone()
            .oneshot(from_peer(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/setup/apply")
                    .header("host", "127.0.0.1:8787")
                    .header("x-forwarded-for", "203.0.113.9")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .oneshot(from_peer(
                Request::builder()
                    .uri("/api/v1/setup")
                    .header("host", "127.0.0.1:8787")
                    .header("forwarded", "for=203.0.113.9")
                    .body(Body::empty())
                    .unwrap(),
                [127, 0, 0, 1],
            ))
            .await
            .unwrap();
        let json = body_json(response).await;
        assert_eq!(json["allowed"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn first_boot_setup_mutation_is_loopback_only() {
        let mut config = Config::default();
        config.general.setup_wizard = true;
        config.capture.backend = crate::config::CaptureBackend::None;
        let (api_state, _runtime, dir) = runtime_state(config, None, vec![]);
        let app = router(api_state, 4096);
        let response = app
            .oneshot(from_peer(
                post_json(
                    "/api/v1/setup/apply",
                    r#"{"interface":"lo","backend":"none"}"#,
                ),
                [192, 0, 2, 10],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let json = body_json(response).await;
        assert_eq!(json["code"], "read_only");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
