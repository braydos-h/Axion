//! Embedded management API and dashboard. Binds to localhost by default and
//! supports an optional bearer token. There is no external web dependency.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Query, State};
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

use crate::config::ApiConfig;
use crate::engine::Engine;
use crate::runtime::Runtime;

pub mod auth;
mod pcap;
mod policy;
mod query;
mod setup;
mod system;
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
    pub(crate) runtime: Option<Arc<Runtime>>,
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
}

impl ApiHandle {
    pub async fn wait(self) {
        let _ = self.join.await;
    }
}

pub async fn serve(
    engine: Arc<Engine>,
    config: &ApiConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    serve_internal(engine, None, config, shutdown).await
}

/// Start the management API attached to a full runtime/control plane.
pub async fn serve_runtime(
    runtime: Arc<Runtime>,
    config: &ApiConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    let engine = Arc::clone(&runtime.engine);
    serve_internal(engine, Some(runtime), config, shutdown).await
}

async fn serve_internal(
    engine: Arc<Engine>,
    runtime: Option<Arc<Runtime>>,
    config: &ApiConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<ApiHandle> {
    let listener = TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    let state = ApiState {
        engine,
        token: ApiToken::new(config.token.as_deref()),
        runtime,
        auth: Arc::new(SessionStore::new()),
        auth_config: Arc::new(ApiAuthConfig {
            bind: addr,
            allowed_hosts: config.allowed_hosts.clone(),
            cookie_secure: config.cookie_secure,
        }),
    };
    let app = router(state, config.request_body_limit);
    tracing::info!(%addr, "management API listening");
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
    Ok(ApiHandle { addr, join })
}

fn router(state: ApiState, body_limit: usize) -> Router {
    Router::new()
        .route("/", get(index_html))
        .fallback(static_asset)
        .route("/api/health", get(health))
        .merge(query::router())
        .merge(policy::router())
        .merge(pcap::router())
        .merge(system::router())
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
    mode: &'static str,
    backend: String,
    capture_source: String,
    capture_workers: usize,
    active_flows: usize,
    event_buffer: usize,
    uptime_seconds: u64,
    monitor_confidence: f32,
    detection_enabled: bool,
    rules: RuleSummary,
    metrics: crate::telemetry::MetricsSnapshot,
}

#[derive(Debug, Serialize)]
struct RuleSummary {
    compiled: usize,
    allowlist: usize,
}

async fn status(State(state): State<ApiState>) -> impl IntoResponse {
    let engine = &state.engine;
    let active = engine.active_flows();
    Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION"),
        mode: "detect",
        backend: engine.backend(),
        capture_source: engine.capture_source(),
        capture_workers: engine.capture_workers(),
        active_flows: active,
        event_buffer: engine.telemetry().events.len(),
        uptime_seconds: engine.telemetry().metrics.uptime_seconds(),
        monitor_confidence: engine.config().general.monitor_confidence,
        detection_enabled: engine.config().detection.enabled,
        rules: RuleSummary {
            compiled: engine.rules().current().rule_count(),
            allowlist: engine.rules().current().allowlist_len(),
        },
        metrics: engine.telemetry().metrics.snapshot(active),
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
    allow_overrides: bool,
    allowlist_cidrs: Vec<String>,
    monitor_confidence: f32,
    compiled_count: usize,
}

async fn rules(State(state): State<ApiState>) -> impl IntoResponse {
    let rules = state.engine.rules().current();
    let config = state.engine.config();
    Json(RulesResponse {
        rules: rules.views().to_vec(),
        allow_overrides: config.policy.allow_overrides,
        allowlist_cidrs: config.policy.allowlist_cidrs.clone(),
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

    let safe = is_safe_method(&method);
    if state.token.is_none()
        && !safe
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

/// POST endpoints that only validate or simulate and never mutate runtime or
/// on-disk state. They remain available in tokenless read-only mode.
fn is_read_only_post(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/config/validate"
            | "/api/v1/rules/lint"
            | "/api/v1/rules/simulate"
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
    state.runtime.is_some() && state.engine.config().general.setup_wizard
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
        let engine = Engine::new(Arc::new(config), rules, telemetry, "test").unwrap();
        ApiState {
            engine,
            token: ApiToken::new(token),
            runtime: None,
            auth: Arc::new(SessionStore::new()),
            auth_config: Arc::new(ApiAuthConfig {
                bind: "127.0.0.1:8787".parse().unwrap(),
                allowed_hosts: Vec::new(),
                cookie_secure: false,
            }),
        }
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("host", "127.0.0.1:8787")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn health_is_public() {
        let app = router(state(None), 64 * 1024);
        let response = app.oneshot(get("/api/health")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn token_is_required_for_status() {
        let app = router(state(Some("secret-token-123")), 64 * 1024);
        let response = app.oneshot(get("/api/status")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn status_includes_detection_metrics() {
        let app = router(state(None), 64 * 1024);
        let response = app.oneshot(get("/api/status")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert!(json["metrics"]["packets_total"].is_u64());
        assert!(json.get("enforcement_active").is_none());
        assert_eq!(json["mode"], "detect");
    }

    #[tokio::test]
    async fn unauthenticated_management_is_read_only() {
        let app = router(state(None), 64 * 1024);
        let request = Request::builder()
            .method("POST")
            .uri("/api/rules/reload")
            .header("host", "127.0.0.1:8787")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn dashboard_is_served() {
        let app = router(state(None), 64 * 1024);
        let response = app.oneshot(get("/")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
