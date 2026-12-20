//! Read-only Pi-hole v6 API connector.
//!
//! Verified against the official Pi-hole v6 OpenAPI specification
//! (`/api/auth`, `/api/stats/*`, `/api/history`, `/api/queries`,
//! `/api/info/version`, `/api/dns/blocking`). The connector only ever performs
//! `POST /api/auth` (to obtain a session) and read-only `GET` requests. It
//! never modifies blocklists, DNS settings or firewall state.
//!
//! Security properties:
//! - TLS certificate verification is handled by rustls/webpki-roots; there is
//!   no insecure-certificate option.
//! - redirects are rejected (`redirects(0)`) so credentials/session headers
//!   are never forwarded to another endpoint;
//! - responses are capped at [`MAX_RESPONSE_BYTES`];
//! - passwords and session IDs never appear in errors, logs or serialized
//!   health state;
//! - URLs with embedded userinfo, query strings or fragments are rejected.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::PiHoleConfig;
use crate::integrations::parse_base_url;
use crate::util::now_ms;

pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_HISTORY_POINTS: usize = 1440;
const MAX_TOP_ITEMS: usize = 50;
const MAX_QUERY_FETCH: usize = 1000;
const MAX_UPSTREAMS: usize = 64;
const MAX_QUERY_TYPES: usize = 64;
const MAX_STRING: usize = 255;
const DEFAULT_SESSION_VALIDITY_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiHoleErrorKind {
    AuthRequired,
    AuthFailed,
    Forbidden,
    RateLimited,
    NotFound,
    ServerError(u16),
    Timeout,
    Network,
    RedirectRejected,
    ResponseTooLarge,
    MalformedResponse,
    InvalidConfig,
}

#[derive(Debug, Clone)]
pub struct PiHoleError {
    pub kind: PiHoleErrorKind,
    pub message: String,
}

impl PiHoleError {
    pub fn new(kind: PiHoleErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: sanitize_error(&message.into()),
        }
    }
}

impl std::fmt::Display for PiHoleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PiHoleError {}

fn sanitize_error(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_control())
        .take(200)
        .collect();
    cleaned.trim().to_string()
}

/// A parsed, validated base URL. Only `http`/`https` origins with optional
/// reverse-proxy path prefixes are accepted. Embedded credentials, query
/// strings and fragments are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    pub scheme: String,
    pub base: String,
}

pub fn parse_base_url_impl(raw: &str) -> Result<BaseUrl, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if raw.len() > 2048 {
        return Err("URL must be at most 2048 characters".to_string());
    }
    if raw.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("URL must not contain whitespace or control characters".to_string());
    }
    if raw.contains('?') || raw.contains('#') {
        return Err("URL must not contain a query string or fragment".to_string());
    }
    let Some((scheme_raw, rest)) = raw.split_once("://") else {
        return Err("URL must start with https:// or http://".to_string());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("URL scheme must be http or https".to_string());
    }
    let (authority, path_raw) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("URL host must not be empty".to_string());
    }
    if authority.contains('@') {
        return Err("URL must not contain embedded credentials (userinfo)".to_string());
    }
    if path_raw.contains("..") || path_raw.contains('\\') {
        return Err("URL path must not contain traversal segments".to_string());
    }
    let path = if path_raw.is_empty() || path_raw == "/" {
        String::new()
    } else {
        path_raw.trim_end_matches('/').to_string()
    };
    if path.len() > 512 {
        return Err("URL path prefix is too long".to_string());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err("URL has an invalid IPv6 host".to_string());
        };
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("URL has an invalid IPv6 host".to_string());
        }
        let port = if rest.is_empty() {
            if scheme == "https" {
                443
            } else {
                80
            }
        } else if let Some(port) = rest.strip_prefix(':') {
            parse_port(port)?
        } else {
            return Err("URL has an invalid authority".to_string());
        };
        (host.to_string(), port)
    } else {
        let (host, port_raw) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty()
            || host.len() > 253
            || !host
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return Err("URL has an invalid host".to_string());
        }
        let port = match port_raw {
            Some(port) => parse_port(port)?,
            None => {
                if scheme == "https" {
                    443
                } else {
                    80
                }
            }
        };
        (host.to_string(), port)
    };
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let base = format!("{scheme}://{host_part}:{port}{path}");
    Ok(BaseUrl { scheme, base })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.chars().all(|ch| ch.is_ascii_digit()) {
        return Err("URL has an invalid port".to_string());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| "URL has an invalid port".to_string())?;
    if port == 0 {
        return Err("URL port must be in [1, 65535]".to_string());
    }
    Ok(port)
}

fn clean_string(raw: &str, max: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.chars().take(max).collect())
}

fn clean_domain(raw: &str) -> Option<String> {
    let cleaned = clean_string(raw, 253)?.to_ascii_lowercase();
    let cleaned = cleaned.trim_end_matches('.').to_string();
    if cleaned.is_empty()
        || cleaned.contains(char::is_whitespace)
        || cleaned
            .chars()
            .any(|ch| matches!(ch, '/' | '\\' | '"' | '\'' | '<' | '>'))
    {
        return None;
    }
    Some(cleaned)
}

fn clean_ip(raw: &str) -> Option<String> {
    let cleaned = clean_string(raw, 64)?;
    cleaned
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string())
}

fn non_negative_f64(value: Option<&Value>, fallback: f64) -> f64 {
    value
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(fallback)
}

fn non_negative_u64(value: Option<&Value>, fallback: u64) -> u64 {
    match value {
        Some(Value::Number(number)) => number
            .as_u64()
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|v| v.is_finite() && *v >= 0.0 && *v <= u64::MAX as f64)
                    .map(|v| v as u64)
            })
            .unwrap_or(fallback),
        _ => fallback,
    }
}

fn required_u64(map: &serde_json::Map<String, Value>, key: &str) -> Result<u64, PiHoleError> {
    match map.get(key) {
        Some(Value::Number(number)) => number
            .as_u64()
            .or_else(|| {
                number
                    .as_f64()
                    .filter(|v| v.is_finite() && *v >= 0.0 && *v <= u64::MAX as f64)
                    .map(|v| v as u64)
            })
            .ok_or_else(|| {
                PiHoleError::new(
                    PiHoleErrorKind::MalformedResponse,
                    format!("field {key} is not a non-negative integer"),
                )
            }),
        _ => Err(PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            format!("missing or invalid field {key}"),
        )),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PiHoleVersion {
    pub core: Option<String>,
    pub web: Option<String>,
    pub ftl: Option<String>,
}

impl PiHoleVersion {
    pub fn display(&self) -> Option<String> {
        self.core
            .clone()
            .or_else(|| self.ftl.clone())
            .or_else(|| self.web.clone())
    }
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct NamedCount {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct ClientCount {
    pub ip: String,
    pub name: Option<String>,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct UpstreamStat {
    pub ip: Option<String>,
    pub name: Option<String>,
    pub port: i32,
    pub count: u64,
    pub response_seconds: f64,
    pub variance_seconds: f64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct PiHoleHistoryPoint {
    pub ts_ms: u64,
    pub total: u64,
    pub cached: u64,
    pub blocked: u64,
    pub forwarded: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct PiHoleQuery {
    pub id: Option<i64>,
    pub time_ms: u64,
    pub query_type: String,
    pub domain: String,
    pub cname: Option<String>,
    pub status: String,
    pub client_ip: String,
    pub client_name: Option<String>,
    pub dnssec: Option<String>,
    pub reply_type: Option<String>,
    pub reply_time_seconds: Option<f64>,
    pub upstream: Option<String>,
    pub blocked: bool,
}

fn is_blocked_status(status: &str) -> bool {
    matches!(
        status.to_ascii_uppercase().as_str(),
        "GRAVITY"
            | "REGEX"
            | "DENYLIST"
            | "GRAVITY_CNAME"
            | "REGEX_CNAME"
            | "DENYLIST_CNAME"
            | "EXTERNAL_BLOCKED_IP"
            | "EXTERNAL_BLOCKED_NULL"
            | "EXTERNAL_BLOCKED_NXRA"
            | "EXTERNAL_BLOCKED_EDE15"
    )
}

/// Snapshot of the metrics exposed by the Pi-hole v6 API. Fields are only
/// populated from API responses or derived directly from them.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct PiHoleSnapshot {
    pub fetched_at_ms: u64,
    pub poll_duration_ms: u64,
    pub simulated: bool,
    pub source: String,
    pub version: PiHoleVersion,
    pub blocking_enabled: Option<bool>,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub percent_blocked: f64,
    pub unique_domains: u64,
    pub forwarded_queries: u64,
    pub cached_queries: u64,
    pub query_frequency: f64,
    pub active_clients: u64,
    pub total_clients: u64,
    pub gravity_domains_blocked: u64,
    pub gravity_last_update_ms: Option<u64>,
    pub query_types: BTreeMap<String, u64>,
    pub status_counts: BTreeMap<String, u64>,
    pub reply_counts: BTreeMap<String, u64>,
    pub top_domains: Vec<NamedCount>,
    pub top_blocked_domains: Vec<NamedCount>,
    pub top_clients: Vec<ClientCount>,
    pub upstreams: Vec<UpstreamStat>,
    pub upstreams_forwarded_queries: u64,
    pub upstreams_total_queries: u64,
    pub history: Vec<PiHoleHistoryPoint>,
}

impl PiHoleSnapshot {
    pub fn allowed_queries(&self) -> u64 {
        self.total_queries.saturating_sub(self.blocked_queries)
    }
}

#[derive(Debug, Clone)]
pub struct PollOutput {
    pub snapshot: PiHoleSnapshot,
    pub queries: Vec<PiHoleQuery>,
    pub session_logins: u64,
    pub authenticated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionTestResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub authenticated: bool,
    pub version: PiHoleVersion,
    pub blocking_enabled: Option<bool>,
    pub message: String,
}

struct Session {
    sid: String,
    expires_ms: u64,
}

pub struct PiHoleClient {
    agent: ureq::Agent,
    base: String,
    password: Option<String>,
    timeout: Duration,
    session: Option<Session>,
    session_logins: u64,
}

impl PiHoleClient {
    pub fn new(config: &PiHoleConfig) -> Result<Self, PiHoleError> {
        let parsed = parse_base_url(&config.url)
            .map_err(|err| PiHoleError::new(PiHoleErrorKind::InvalidConfig, err))?;
        let timeout = Duration::from_secs(config.request_timeout_seconds.clamp(1, 60));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .redirects(0)
            .build();
        let password = config
            .password
            .as_deref()
            .filter(|password| !password.is_empty())
            .map(str::to_string);
        Ok(Self {
            agent,
            base: parsed.base,
            password,
            timeout,
            session: None,
            session_logins: 0,
        })
    }

    pub fn authenticated(&self) -> bool {
        self.password.is_some()
    }

    pub fn session_logins(&self) -> u64 {
        self.session_logins
    }

    fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        sid: Option<&str>,
    ) -> Result<(u16, Vec<u8>), PiHoleError> {
        let url = format!("{}{}", self.base, path);
        let mut request = match method {
            "GET" => self.agent.get(&url),
            "POST" => self.agent.post(&url),
            _ => {
                return Err(PiHoleError::new(
                    PiHoleErrorKind::InvalidConfig,
                    "unsupported HTTP method",
                ))
            }
        };
        request = request
            .timeout(self.timeout)
            .set("Accept", "application/json");
        if let Some(sid) = sid {
            request = request.set("X-FTL-SID", sid);
        }
        let result = if method == "POST" {
            request
                .set("Content-Type", "application/json")
                .send_string(body.unwrap_or(""))
        } else {
            request.call()
        };
        match result {
            Ok(response) => {
                let status = response.status();
                self.read_response(status, response)
            }
            Err(ureq::Error::Status(code, response)) => self.read_response(code, response),
            Err(ureq::Error::Transport(transport)) => Err(transport_error(&transport.to_string())),
        }
    }

    fn read_response(
        &self,
        status: u16,
        response: ureq::Response,
    ) -> Result<(u16, Vec<u8>), PiHoleError> {
        if (300..=399).contains(&status) {
            return Err(PiHoleError::new(
                PiHoleErrorKind::RedirectRejected,
                format!("Pi-hole API returned redirect HTTP {status}; redirects are not followed"),
            ));
        }
        if let Some(length) = response
            .header("Content-Length")
            .and_then(|value| value.trim().parse::<u64>().ok())
        {
            if length > MAX_RESPONSE_BYTES as u64 {
                return Err(PiHoleError::new(
                    PiHoleErrorKind::ResponseTooLarge,
                    "Pi-hole API response exceeds the size limit",
                ));
            }
        }
        let mut body = Vec::new();
        let mut reader = response.into_reader().take(MAX_RESPONSE_BYTES as u64 + 1);
        reader
            .read_to_end(&mut body)
            .map_err(|err| transport_error(&err.to_string()))?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(PiHoleError::new(
                PiHoleErrorKind::ResponseTooLarge,
                "Pi-hole API response exceeds the size limit",
            ));
        }
        Ok((status, body))
    }

    fn authenticate(&mut self) -> Result<(), PiHoleError> {
        let Some(password) = self.password.clone() else {
            self.session = None;
            return Ok(());
        };
        let payload = serde_json::json!({ "password": password }).to_string();
        let (status, body) = self.raw_request("POST", "/api/auth", Some(&payload), None)?;
        match status {
            200..=299 => {}
            401 | 403 => {
                return Err(PiHoleError::new(
                    PiHoleErrorKind::AuthFailed,
                    "Pi-hole rejected the configured password/application password",
                ))
            }
            429 => {
                return Err(PiHoleError::new(
                    PiHoleErrorKind::RateLimited,
                    "Pi-hole API rate-limited login attempts",
                ))
            }
            other => {
                return Err(http_error(other, &body));
            }
        }
        let json: Value = serde_json::from_slice(&body).map_err(|_| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole authentication response was not valid JSON",
            )
        })?;
        let session_obj = json
            .get("session")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                PiHoleError::new(
                    PiHoleErrorKind::MalformedResponse,
                    "Pi-hole authentication response is missing session",
                )
            })?;
        let valid = session_obj
            .get("valid")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let sid = session_obj
            .get("sid")
            .and_then(Value::as_str)
            .and_then(|sid| clean_string(sid, 1024));
        if !valid || sid.is_none() {
            return Err(PiHoleError::new(
                PiHoleErrorKind::AuthFailed,
                "Pi-hole did not issue a valid session (check password and 2FA app password)",
            ));
        }
        let validity = session_obj
            .get("validity")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v > 0.0)
            .map(|v| v.clamp(1.0, 86_400.0) as u64)
            .unwrap_or(DEFAULT_SESSION_VALIDITY_SECS);
        let validity_ms = validity.saturating_mul(1000);
        let margin_ms = (validity_ms / 10).min(10_000);
        let expires_ms = now_ms().saturating_add(validity_ms.saturating_sub(margin_ms));
        self.session = Some(Session {
            sid: sid.unwrap_or_default(),
            expires_ms,
        });
        self.session_logins = self.session_logins.saturating_add(1);
        Ok(())
    }

    fn get_json(&mut self, path: &str) -> Result<Value, PiHoleError> {
        let needs_auth = self.password.is_some();
        let mut retried = false;
        loop {
            if needs_auth {
                let expired = self
                    .session
                    .as_ref()
                    .is_some_and(|session| now_ms() >= session.expires_ms);
                if self.session.is_none() || expired {
                    self.session = None;
                    self.authenticate()?;
                }
            }
            let sid = self.session.as_ref().map(|session| session.sid.clone());
            let (status, body) = self.raw_request("GET", path, None, sid.as_deref())?;
            match status {
                200..=299 => {
                    return serde_json::from_slice(&body).map_err(|_| {
                        PiHoleError::new(
                            PiHoleErrorKind::MalformedResponse,
                            format!("Pi-hole endpoint {path} returned malformed JSON"),
                        )
                    });
                }
                401 if needs_auth && !retried && self.session.is_some() => {
                    // Session expired or was invalidated server-side: renew once.
                    self.session = None;
                    retried = true;
                    continue;
                }
                401 => {
                    return Err(PiHoleError::new(
                        if needs_auth {
                            PiHoleErrorKind::AuthFailed
                        } else {
                            PiHoleErrorKind::AuthRequired
                        },
                        "Pi-hole API authentication is required or the session was rejected",
                    ))
                }
                403 => {
                    return Err(PiHoleError::new(
                        PiHoleErrorKind::Forbidden,
                        "Pi-hole API denied access to a read-only endpoint",
                    ))
                }
                404 => {
                    return Err(PiHoleError::new(
                        PiHoleErrorKind::NotFound,
                        format!("Pi-hole endpoint {path} was not found (requires Pi-hole v6 API)"),
                    ))
                }
                429 => {
                    return Err(PiHoleError::new(
                        PiHoleErrorKind::RateLimited,
                        "Pi-hole API rate limit reached",
                    ))
                }
                other => return Err(http_error(other, &body)),
            }
        }
    }

    /// Fetch one complete bounded snapshot using only read-only GET calls.
    pub fn poll(&mut self, config: &PiHoleConfig) -> Result<PollOutput, PiHoleError> {
        let started = Instant::now();
        let fetched_at_ms = now_ms();
        let summary = self.get_json("/api/stats/summary")?;
        let version = self.get_json("/api/info/version")?;
        let query_types = self.get_json("/api/stats/query_types")?;
        let upstreams = self.get_json("/api/stats/upstreams")?;
        let top_allowed = self.get_json("/api/stats/top_domains?blocked=false&count=20")?;
        let top_blocked = self.get_json("/api/stats/top_domains?blocked=true&count=20")?;
        let top_clients = self.get_json("/api/stats/top_clients?blocked=false&count=20")?;
        let history = self.get_json("/api/history")?;
        let blocking = self.get_json("/api/dns/blocking")?;
        let query_limit = config
            .max_cached_queries
            .clamp(100, 100_000)
            .min(MAX_QUERY_FETCH);
        let queries_json = self.get_json(&format!("/api/queries?length={query_limit}"))?;

        let responses = SnapshotResponses {
            summary: &summary,
            version: &version,
            query_types: &query_types,
            upstreams: &upstreams,
            top_allowed: &top_allowed,
            top_blocked: &top_blocked,
            top_clients: &top_clients,
            history: &history,
            blocking: &blocking,
        };
        let mut snapshot = parse_snapshot(fetched_at_ms, &responses)?;
        snapshot.poll_duration_ms = started.elapsed().as_millis() as u64;
        let queries = parse_queries(&queries_json, query_limit)?;
        Ok(PollOutput {
            snapshot,
            queries,
            session_logins: self.session_logins,
            authenticated: self.authenticated(),
        })
    }
}

fn transport_error(message: &str) -> PiHoleError {
    let lower = message.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        PiHoleError::new(PiHoleErrorKind::Timeout, "Pi-hole request timed out")
    } else {
        PiHoleError::new(
            PiHoleErrorKind::Network,
            format!("Pi-hole request failed: {}", sanitize_error(message)),
        )
    }
}

fn http_error(status: u16, body: &[u8]) -> PiHoleError {
    let detail = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|error| error.get("message").or(Some(error)))
                .and_then(Value::as_str)
                .and_then(|text| clean_string(text, 160))
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    if (500..=599).contains(&status) {
        PiHoleError::new(
            PiHoleErrorKind::ServerError(status),
            format!("Pi-hole server error ({detail})"),
        )
    } else {
        PiHoleError::new(
            PiHoleErrorKind::Network,
            format!("Pi-hole API returned HTTP {status} ({detail})"),
        )
    }
}

fn parse_version(value: &Value) -> Result<PiHoleVersion, PiHoleError> {
    let root = value
        .get("version")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole version response is missing version object",
            )
        })?;
    let local = |component: &str| -> Option<String> {
        root.get(component)
            .and_then(Value::as_object)
            .and_then(|obj| obj.get("local"))
            .and_then(Value::as_object)
            .and_then(|obj| obj.get("version"))
            .and_then(Value::as_str)
            .and_then(|text| clean_string(text, 64))
    };
    Ok(PiHoleVersion {
        core: local("core"),
        web: local("web"),
        ftl: local("ftl"),
    })
}

struct SnapshotResponses<'a> {
    summary: &'a Value,
    version: &'a Value,
    query_types: &'a Value,
    upstreams: &'a Value,
    top_allowed: &'a Value,
    top_blocked: &'a Value,
    top_clients: &'a Value,
    history: &'a Value,
    blocking: &'a Value,
}

fn parse_snapshot(
    fetched_at_ms: u64,
    responses: &SnapshotResponses<'_>,
) -> Result<PiHoleSnapshot, PiHoleError> {
    let summary = responses.summary;
    let version = responses.version;
    let query_types_value = responses.query_types;
    let upstreams_value = responses.upstreams;
    let top_allowed_value = responses.top_allowed;
    let top_blocked_value = responses.top_blocked;
    let top_clients_value = responses.top_clients;
    let history_value = responses.history;
    let blocking_value = responses.blocking;
    let summary_obj = summary.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole summary response is not an object",
        )
    })?;
    let queries = summary_obj
        .get("queries")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole summary response is missing queries object",
            )
        })?;
    let total_queries = required_u64(queries, "total")?;
    let blocked_queries = required_u64(queries, "blocked")?;
    let percent_blocked = queries
        .get("percent_blocked")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.clamp(0.0, 100.0))
        .unwrap_or_else(|| {
            if total_queries > 0 {
                blocked_queries as f64 / total_queries as f64 * 100.0
            } else {
                0.0
            }
        });
    let unique_domains = non_negative_u64(queries.get("unique_domains"), 0);
    let forwarded_queries = non_negative_u64(queries.get("forwarded"), 0);
    let cached_queries = non_negative_u64(queries.get("cached"), 0);
    let query_frequency = non_negative_f64(queries.get("frequency"), 0.0);
    let status_counts = parse_count_map(queries.get("status"));
    let reply_counts = parse_count_map(queries.get("replies"));
    let summary_types = parse_count_map(queries.get("types"));

    let clients = summary_obj.get("clients").and_then(Value::as_object);
    let active_clients = non_negative_u64(clients.and_then(|c| c.get("active")), 0);
    let total_clients = non_negative_u64(clients.and_then(|c| c.get("total")), 0);
    let gravity = summary_obj.get("gravity").and_then(Value::as_object);
    let gravity_domains_blocked =
        non_negative_u64(gravity.and_then(|g| g.get("domains_being_blocked")), 0);
    let gravity_last_update_ms = gravity
        .and_then(|g| g.get("last_update"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|secs| (secs * 1000.0) as u64);

    let parsed_version = parse_version(version)?;

    let query_types_obj = query_types_value
        .get("types")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole query types response is missing types object",
            )
        })?;
    let mut query_types = BTreeMap::new();
    for (key, value) in query_types_obj.iter().take(MAX_QUERY_TYPES) {
        let Some(name) = clean_string(key, 32) else {
            continue;
        };
        let count = non_negative_u64(Some(value), 0);
        query_types.insert(name, count);
    }

    let upstreams_obj = upstreams_value.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole upstreams response is not an object",
        )
    })?;
    let upstreams = parse_upstreams(upstreams_obj.get("upstreams"))?;
    let upstreams_forwarded_queries = non_negative_u64(upstreams_obj.get("forwarded_queries"), 0);
    let upstreams_total_queries = non_negative_u64(upstreams_obj.get("total_queries"), 0);

    let top_domains = parse_top_domains(top_allowed_value, "domains")?;
    let top_blocked_domains = parse_top_domains(top_blocked_value, "domains")?;
    let top_clients = parse_top_clients(top_clients_value)?;
    let history = parse_history(history_value)?;
    let blocking_enabled = blocking_value
        .as_object()
        .and_then(|obj| obj.get("blocking"))
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole blocking response is missing boolean blocking field",
            )
        })?;

    Ok(PiHoleSnapshot {
        fetched_at_ms,
        poll_duration_ms: 0,
        simulated: false,
        source: "live".to_string(),
        version: parsed_version,
        blocking_enabled: Some(blocking_enabled),
        total_queries,
        blocked_queries,
        percent_blocked,
        unique_domains,
        forwarded_queries,
        cached_queries,
        query_frequency,
        active_clients,
        total_clients,
        gravity_domains_blocked,
        gravity_last_update_ms,
        query_types: if query_types.is_empty() {
            summary_types
        } else {
            query_types
        },
        status_counts,
        reply_counts,
        top_domains,
        top_blocked_domains,
        top_clients,
        upstreams,
        upstreams_forwarded_queries,
        upstreams_total_queries,
        history,
    })
}

fn parse_count_map(value: Option<&Value>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Some(map) = value.and_then(Value::as_object) else {
        return out;
    };
    for (key, value) in map.iter().take(MAX_QUERY_TYPES) {
        let Some(name) = clean_string(key, 32) else {
            continue;
        };
        out.insert(name, non_negative_u64(Some(value), 0));
    }
    out
}

fn parse_upstreams(value: Option<&Value>) -> Result<Vec<UpstreamStat>, PiHoleError> {
    let Some(array) = value.and_then(Value::as_array) else {
        return Err(PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole upstreams response is missing upstreams array",
        ));
    };
    let mut out = Vec::new();
    for item in array.iter().take(MAX_UPSTREAMS) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ip = obj.get("ip").and_then(Value::as_str).and_then(clean_ip);
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .and_then(|name| clean_string(name, MAX_STRING));
        let port = match obj.get("port") {
            Some(Value::Number(number)) => number.as_i64().unwrap_or(-1).clamp(-1, 65_535) as i32,
            _ => -1,
        };
        let count = non_negative_u64(obj.get("count"), 0);
        let stats = obj.get("statistics").and_then(Value::as_object);
        let response_seconds =
            non_negative_f64(stats.and_then(|s| s.get("response")), 0.0).min(3600.0);
        let variance_seconds =
            non_negative_f64(stats.and_then(|s| s.get("variance")), 0.0).min(3600.0);
        if ip.is_none() && name.is_none() && count == 0 {
            continue;
        }
        out.push(UpstreamStat {
            ip,
            name,
            port,
            count,
            response_seconds,
            variance_seconds,
        });
    }
    Ok(out)
}

fn parse_top_domains(value: &Value, key: &str) -> Result<Vec<NamedCount>, PiHoleError> {
    let obj = value.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole top domains response is not an object",
        )
    })?;
    let array = obj.get(key).and_then(Value::as_array).ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            format!("Pi-hole top domains response is missing {key} array"),
        )
    })?;
    let mut out = Vec::new();
    for item in array.iter().take(MAX_TOP_ITEMS) {
        let Some(item) = item.as_object() else {
            continue;
        };
        let Some(domain) = item
            .get("domain")
            .and_then(Value::as_str)
            .and_then(clean_domain)
        else {
            continue;
        };
        out.push(NamedCount {
            name: domain,
            count: non_negative_u64(item.get("count"), 0),
        });
    }
    out.sort_by_key(|entry| std::cmp::Reverse(entry.count));
    Ok(out)
}

fn parse_top_clients(value: &Value) -> Result<Vec<ClientCount>, PiHoleError> {
    let obj = value.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole top clients response is not an object",
        )
    })?;
    let array = obj
        .get("clients")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole top clients response is missing clients array",
            )
        })?;
    let mut out = Vec::new();
    for item in array.iter().take(MAX_TOP_ITEMS) {
        let Some(item) = item.as_object() else {
            continue;
        };
        let Some(ip) = item.get("ip").and_then(Value::as_str).and_then(clean_ip) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .and_then(|name| clean_string(name, MAX_STRING));
        out.push(ClientCount {
            ip,
            name,
            count: non_negative_u64(item.get("count"), 0),
        });
    }
    out.sort_by_key(|entry| std::cmp::Reverse(entry.count));
    Ok(out)
}

fn parse_history(value: &Value) -> Result<Vec<PiHoleHistoryPoint>, PiHoleError> {
    let obj = value.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole history response is not an object",
        )
    })?;
    let array = obj
        .get("history")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole history response is missing history array",
            )
        })?;
    let mut out = Vec::new();
    for item in array.iter().rev().take(MAX_HISTORY_POINTS) {
        let Some(item) = item.as_object() else {
            continue;
        };
        let Some(ts) = item
            .get("timestamp")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 4102444800.0)
        else {
            continue;
        };
        out.push(PiHoleHistoryPoint {
            ts_ms: (ts * 1000.0) as u64,
            total: non_negative_u64(item.get("total"), 0),
            cached: non_negative_u64(item.get("cached"), 0),
            blocked: non_negative_u64(item.get("blocked"), 0),
            forwarded: non_negative_u64(item.get("forwarded"), 0),
        });
    }
    out.reverse();
    Ok(out)
}

fn parse_queries(value: &Value, limit: usize) -> Result<Vec<PiHoleQuery>, PiHoleError> {
    let obj = value.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole queries response is not an object",
        )
    })?;
    let array = obj
        .get("queries")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole queries response is missing queries array",
            )
        })?;
    parse_query_items(array, limit)
}

pub fn parse_query_items(array: &[Value], limit: usize) -> Result<Vec<PiHoleQuery>, PiHoleError> {
    let mut out = Vec::with_capacity(array.len().min(limit));
    for item in array.iter().take(limit) {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(time) = obj
            .get("time")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 4102444800.0)
        else {
            continue;
        };
        let Some(domain) = obj
            .get("domain")
            .and_then(Value::as_str)
            .and_then(clean_domain)
        else {
            continue;
        };
        let client_obj = obj.get("client").and_then(Value::as_object);
        let client_ip = client_obj
            .and_then(|client| client.get("ip"))
            .and_then(Value::as_str)
            .and_then(clean_ip)
            .unwrap_or_default();
        let client_name = client_obj
            .and_then(|client| client.get("name"))
            .and_then(Value::as_str)
            .and_then(|name| clean_string(name, MAX_STRING));
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .and_then(|status| clean_string(status, 64))
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let query_type = obj
            .get("type")
            .and_then(Value::as_str)
            .and_then(|kind| clean_string(kind, 32))
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let cname = obj
            .get("cname")
            .and_then(Value::as_str)
            .and_then(clean_domain);
        let dnssec = obj
            .get("dnssec")
            .and_then(Value::as_str)
            .and_then(|value| clean_string(value, 32));
        let upstream = obj
            .get("upstream")
            .and_then(Value::as_str)
            .and_then(|value| clean_string(value, 128));
        let reply = obj.get("reply").and_then(Value::as_object);
        let reply_type = reply
            .and_then(|reply| reply.get("type"))
            .and_then(Value::as_str)
            .and_then(|value| clean_string(value, 32));
        let reply_time_seconds = reply
            .and_then(|reply| reply.get("time"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.min(3600.0));
        let id = obj.get("id").and_then(Value::as_i64).or_else(|| {
            obj.get("id")
                .and_then(Value::as_u64)
                .filter(|v| *v <= i64::MAX as u64)
                .map(|v| v as i64)
        });
        out.push(PiHoleQuery {
            id,
            time_ms: (time * 1000.0) as u64,
            query_type,
            domain,
            cname,
            blocked: is_blocked_status(&status),
            status: status.to_ascii_uppercase(),
            client_ip,
            client_name,
            dnssec,
            reply_type,
            reply_time_seconds,
            upstream,
        });
    }
    Ok(out)
}

/// Test a configured Pi-hole connection with a fresh bounded session. Never
/// exposes the password, session ID or raw response body.
pub fn test_connection(config: &PiHoleConfig) -> Result<ConnectionTestResult, PiHoleError> {
    let started = Instant::now();
    let mut client = PiHoleClient::new(config)?;
    let summary = client.get_json("/api/stats/summary")?;
    let version = parse_version(&client.get_json("/api/info/version")?)?;
    let blocking = client
        .get_json("/api/dns/blocking")?
        .as_object()
        .and_then(|obj| obj.get("blocking"))
        .and_then(Value::as_bool);
    // Validate that the summary carries usable query fields.
    let obj = summary.as_object().ok_or_else(|| {
        PiHoleError::new(
            PiHoleErrorKind::MalformedResponse,
            "Pi-hole summary response is not an object",
        )
    })?;
    let queries = obj
        .get("queries")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            PiHoleError::new(
                PiHoleErrorKind::MalformedResponse,
                "Pi-hole summary response is missing queries object",
            )
        })?;
    let _ = required_u64(queries, "total")?;
    let _ = required_u64(queries, "blocked")?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let version_display = version
        .display()
        .unwrap_or_else(|| "Pi-hole v6 (version unavailable)".to_string());
    Ok(ConnectionTestResult {
        ok: true,
        latency_ms,
        authenticated: client.authenticated(),
        version,
        blocking_enabled: blocking,
        message: format!("Connected to Pi-hole {version_display} using read-only API access"),
    })
}

/// Deterministic, clearly labelled simulated Pi-hole dataset for demo mode.
/// It is never returned by a live integration and always carries
/// `simulated: true` / `source: "demo_simulated"`.
pub fn simulated_snapshot(base_ms: u64) -> (PiHoleSnapshot, Vec<PiHoleQuery>) {
    let query = |id: i64,
                 offset: u64,
                 domain: &str,
                 qtype: &str,
                 status: &str,
                 client: &str,
                 client_name: Option<&str>,
                 blocked: bool| PiHoleQuery {
        id: Some(id),
        time_ms: base_ms.saturating_add(offset),
        query_type: qtype.to_string(),
        domain: domain.to_string(),
        cname: None,
        status: status.to_string(),
        client_ip: client.to_string(),
        client_name: client_name.map(str::to_string),
        dnssec: Some("INSECURE".to_string()),
        reply_type: Some("IP".to_string()),
        reply_time_seconds: Some(0.012),
        upstream: if status == "FORWARDED" {
            Some("192.0.2.53#53".to_string())
        } else {
            None
        },
        blocked,
    };
    let queries = vec![
        query(
            101,
            250,
            "www.example.com",
            "A",
            "FORWARDED",
            "192.0.2.10",
            Some("demo-laptop.lan"),
            false,
        ),
        query(
            102,
            300,
            "ads.example.invalid",
            "A",
            "GRAVITY",
            "192.0.2.10",
            Some("demo-laptop.lan"),
            true,
        ),
        query(
            103,
            350,
            "cdn.example.com",
            "AAAA",
            "CACHE",
            "192.0.2.10",
            Some("demo-laptop.lan"),
            false,
        ),
        query(
            104,
            400,
            "metrics.example.invalid",
            "A",
            "REGEX",
            "192.0.2.20",
            Some("demo-phone.lan"),
            true,
        ),
        query(
            105,
            500,
            "api.example.com",
            "A",
            "FORWARDED",
            "192.0.2.20",
            Some("demo-phone.lan"),
            false,
        ),
        query(
            106,
            550,
            "www.example.com",
            "A",
            "CACHE",
            "192.0.2.20",
            Some("demo-phone.lan"),
            false,
        ),
    ];
    let mut status_counts = BTreeMap::new();
    status_counts.insert("FORWARDED".to_string(), 2);
    status_counts.insert("CACHE".to_string(), 2);
    status_counts.insert("GRAVITY".to_string(), 1);
    status_counts.insert("REGEX".to_string(), 1);
    let mut query_types = BTreeMap::new();
    query_types.insert("A".to_string(), 5);
    query_types.insert("AAAA".to_string(), 1);
    let mut reply_counts = BTreeMap::new();
    reply_counts.insert("IP".to_string(), 6);
    let mut history = Vec::new();
    for (index, total) in [1u64, 2, 3, 5, 6].into_iter().enumerate() {
        let blocked = match total {
            0 | 1 => 0,
            2 => 1,
            3 => 1,
            5 => 2,
            _ => 2,
        };
        let cached = match total {
            1 => 0,
            2 => 0,
            3 => 1,
            5 => 1,
            _ => 2,
        };
        let forwarded = total.saturating_sub(blocked + cached);
        history.push(PiHoleHistoryPoint {
            ts_ms: base_ms.saturating_add(index as u64 * 60_000),
            total,
            cached,
            blocked,
            forwarded,
        });
    }
    let snapshot = PiHoleSnapshot {
        fetched_at_ms: base_ms,
        poll_duration_ms: 0,
        simulated: true,
        source: "demo_simulated".to_string(),
        version: PiHoleVersion {
            core: Some("v6.0-simulated".to_string()),
            web: Some("v6.0-simulated".to_string()),
            ftl: Some("v6.0-simulated".to_string()),
        },
        blocking_enabled: Some(true),
        total_queries: 6,
        blocked_queries: 2,
        percent_blocked: (2.0 / 6.0) * 100.0,
        unique_domains: 5,
        forwarded_queries: 2,
        cached_queries: 2,
        query_frequency: 0.1,
        active_clients: 2,
        total_clients: 2,
        gravity_domains_blocked: 120_000,
        gravity_last_update_ms: Some(base_ms.saturating_sub(3_600_000)),
        query_types,
        status_counts,
        reply_counts,
        top_domains: vec![
            NamedCount {
                name: "www.example.com".to_string(),
                count: 2,
            },
            NamedCount {
                name: "cdn.example.com".to_string(),
                count: 1,
            },
            NamedCount {
                name: "api.example.com".to_string(),
                count: 1,
            },
        ],
        top_blocked_domains: vec![
            NamedCount {
                name: "ads.example.invalid".to_string(),
                count: 1,
            },
            NamedCount {
                name: "metrics.example.invalid".to_string(),
                count: 1,
            },
        ],
        top_clients: vec![
            ClientCount {
                ip: "192.0.2.10".to_string(),
                name: Some("demo-laptop.lan".to_string()),
                count: 3,
            },
            ClientCount {
                ip: "192.0.2.20".to_string(),
                name: Some("demo-phone.lan".to_string()),
                count: 3,
            },
        ],
        upstreams: vec![UpstreamStat {
            ip: Some("192.0.2.53".to_string()),
            name: Some("simulated-upstream".to_string()),
            port: 53,
            count: 2,
            response_seconds: 0.012,
            variance_seconds: 0.002,
        }],
        upstreams_forwarded_queries: 2,
        upstreams_total_queries: 6,
        history,
    };
    (snapshot, queries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::integrations::test_support::{MockMode, MockPiHole};

    fn mock_config(mock: &MockPiHole) -> PiHoleConfig {
        PiHoleConfig {
            enabled: true,
            url: mock.url(),
            poll_interval_seconds: 10,
            request_timeout_seconds: 1,
            max_cached_queries: 1000,
            password: Some("secret".to_string()),
        }
    }

    #[test]
    fn successful_authentication_and_read_only_poll() {
        let mock = MockPiHole::start();
        let config = mock_config(&mock);
        let mut client = PiHoleClient::new(&config).unwrap();
        let output = client.poll(&config).expect("poll succeeds");
        assert!(output.authenticated);
        assert_eq!(output.session_logins, 1);
        assert_eq!(mock.login_count(), 1);
        let snapshot = &output.snapshot;
        assert_eq!(snapshot.total_queries, 120);
        assert_eq!(snapshot.blocked_queries, 30);
        assert!((snapshot.percent_blocked - 25.0).abs() < 0.01);
        assert_eq!(snapshot.allowed_queries(), 90);
        assert_eq!(snapshot.active_clients, 3);
        assert_eq!(snapshot.version.core.as_deref(), Some("v6.1.2"));
        assert_eq!(snapshot.blocking_enabled, Some(true));
        assert_eq!(snapshot.top_domains[0].name, "www.example.com");
        assert_eq!(snapshot.top_blocked_domains[0].name, "ads.example.invalid");
        assert_eq!(snapshot.top_clients[0].ip, "192.0.2.10");
        assert_eq!(snapshot.query_types.get("A"), Some(&100));
        assert_eq!(snapshot.upstreams.len(), 1);
        assert_eq!(snapshot.history.len(), 2);
        assert!(!snapshot.simulated);
        assert_eq!(snapshot.source, "live");
        assert_eq!(output.queries.len(), 2);
        let blocked_query = output
            .queries
            .iter()
            .find(|query| query.blocked)
            .expect("blocked query");
        assert_eq!(blocked_query.domain, "ads.example.invalid");
        assert_eq!(blocked_query.status, "GRAVITY");
        assert_eq!(blocked_query.client_ip, "192.0.2.10");
        // Second poll reuses the session instead of logging in again.
        let output2 = client.poll(&config).expect("second poll");
        assert_eq!(output2.session_logins, 1);
        assert_eq!(mock.login_count(), 1);
        // Only POST /api/auth and read-only GETs were issued.
        let requests = mock.requests();
        assert!(requests
            .iter()
            .all(|line| { line.starts_with("GET /api/") || line == "POST /api/auth" }));
        assert!(!mock.has_sensitive_leak(&["secret", "mock-sid-123"]));
    }

    #[test]
    fn authentication_failure_is_reported_without_secret() {
        let mock = MockPiHole::start();
        let mut config = mock_config(&mock);
        config.password = Some("wrong-password-value".to_string());
        let mut client = PiHoleClient::new(&config).unwrap();
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::AuthFailed));
        assert!(!error.to_string().contains("wrong-password-value"));
        assert_eq!(mock.login_count(), 0);

        mock.set_mode(MockMode::AuthReject);
        config.password = Some("secret".to_string());
        let mut client = PiHoleClient::new(&config).unwrap();
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::AuthFailed));
    }

    #[test]
    fn passwordless_pihole_works_without_session() {
        let mock = MockPiHole::start();
        mock.set_password(None);
        let mut config = mock_config(&mock);
        config.password = None;
        let mut client = PiHoleClient::new(&config).unwrap();
        let output = client.poll(&config).expect("passwordless poll");
        assert!(!output.authenticated);
        assert_eq!(output.session_logins, 0);
        assert_eq!(mock.login_count(), 0);
    }

    #[test]
    fn expired_session_is_renewed_automatically() {
        let mock = MockPiHole::start();
        let config = mock_config(&mock);
        let mut client = PiHoleClient::new(&config).unwrap();
        client.poll(&config).expect("initial poll");
        assert_eq!(mock.login_count(), 1);
        mock.expire_session();
        let output = client.poll(&config).expect("renewed poll");
        assert_eq!(mock.login_count(), 2);
        assert_eq!(output.session_logins, 2);
        assert!(mock.unauthorized_count() >= 1);
    }

    #[test]
    fn malformed_responses_are_rejected() {
        let mock = MockPiHole::start();
        let config = mock_config(&mock);
        let mut client = PiHoleClient::new(&config).unwrap();
        mock.set_mode(MockMode::MalformedSummary);
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::MalformedResponse));

        mock.set_mode(MockMode::MissingVersion);
        let mut client = PiHoleClient::new(&config).unwrap();
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::NotFound));
    }

    #[test]
    fn unavailable_redirect_oversized_and_timeout_are_handled() {
        // Unavailable instance (closed loopback port).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let unavailable = PiHoleConfig {
            enabled: true,
            url: format!("http://127.0.0.1:{port}"),
            poll_interval_seconds: 10,
            request_timeout_seconds: 1,
            max_cached_queries: 100,
            password: Some("secret".to_string()),
        };
        let mut client = PiHoleClient::new(&unavailable).unwrap();
        let error = client.poll(&unavailable).unwrap_err();
        assert!(matches!(
            error.kind,
            PiHoleErrorKind::Network | PiHoleErrorKind::Timeout
        ));

        let mock = MockPiHole::start();
        let config = mock_config(&mock);
        mock.set_mode(MockMode::Redirect);
        let mut client = PiHoleClient::new(&config).unwrap();
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::RedirectRejected));

        mock.set_mode(MockMode::Oversized);
        let mut client = PiHoleClient::new(&config).unwrap();
        let error = client.poll(&config).unwrap_err();
        assert!(matches!(error.kind, PiHoleErrorKind::ResponseTooLarge));

        mock.set_mode(MockMode::Timeout);
        let mut client = PiHoleClient::new(&config).unwrap();
        let started = std::time::Instant::now();
        let error = client.poll(&config).unwrap_err();
        assert!(
            matches!(
                error.kind,
                PiHoleErrorKind::Timeout | PiHoleErrorKind::Network
            ),
            "unexpected error: {error:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn connection_test_reports_version_without_secrets() {
        let mock = MockPiHole::start();
        let config = mock_config(&mock);
        let result = test_connection(&config).expect("test connection");
        assert!(result.ok);
        assert!(result.authenticated);
        assert_eq!(result.version.core.as_deref(), Some("v6.1.2"));
        assert_eq!(result.blocking_enabled, Some(true));
        assert!(!result.message.contains("secret"));
        assert!(!mock.has_sensitive_leak(&["secret", "mock-sid-123"]));
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("secret"));
        assert!(!json.contains("sid"));
    }

    #[test]
    fn history_and_query_parsing_are_bounded_and_validated() {
        let history: Value = serde_json::json!({
            "history": (0..2000).map(|i| json!({
                "timestamp": 1_700_000_000.0 + i as f64,
                "total": 1, "cached": 0, "blocked": 0, "forwarded": 1
            })).collect::<Vec<_>>()
        });
        let parsed = parse_history(&history).unwrap();
        assert!(parsed.len() <= MAX_HISTORY_POINTS);
        assert_eq!(parsed.len(), MAX_HISTORY_POINTS);
        let items = vec![
            json!({"id": 1, "time": 1700000000.0, "type": "A", "domain": "<bad>", "client": {"ip": "bad"}}),
            json!({"id": 2, "time": 1700000001.0, "type": "A", "domain": "ok.example.com", "client": {"ip": "bad-ip"}, "status": "FORWARDED"}),
        ];
        let queries = parse_query_items(&items, 100).unwrap();
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].domain, "ok.example.com");
        assert!(queries[0].client_ip.is_empty());
    }

    #[test]
    fn url_validation_rejects_unsafe_shapes() {
        assert!(parse_base_url_impl("https://pihole.example.local").is_ok());
        assert!(parse_base_url_impl("http://127.0.0.1:8080/pi-hole/").is_ok());
        assert!(parse_base_url_impl("ftp://pihole.example.local").is_err());
        assert!(parse_base_url_impl("https://user:pass@pihole.example.local").is_err());
        assert!(parse_base_url_impl("https://pihole.example.local/?x=1").is_err());
        assert!(parse_base_url_impl("https://pihole.example.local/#frag").is_err());
        assert!(parse_base_url_impl("https://pihole.example.local/../admin").is_err());
        assert!(parse_base_url_impl("https://[::1]:8443").is_ok());
    }

    #[test]
    fn simulated_data_is_clearly_labelled_and_coherent() {
        let (snapshot, queries) = simulated_snapshot(1_000_000);
        assert!(snapshot.simulated);
        assert_eq!(snapshot.source, "demo_simulated");
        assert_eq!(snapshot.total_queries, 6);
        assert_eq!(snapshot.blocked_queries, 2);
        assert_eq!(snapshot.allowed_queries(), 4);
        assert_eq!(queries.len(), 6);
        assert_eq!(queries.iter().filter(|q| q.blocked).count(), 2);
        assert!(snapshot
            .version
            .core
            .as_deref()
            .unwrap()
            .contains("simulated"));
    }

    #[test]
    fn error_messages_are_control_free_and_bounded() {
        let error = PiHoleError::new(
            PiHoleErrorKind::Network,
            format!("bad\n{}", "x".repeat(500)),
        );
        assert!(!error.message.contains('\n'));
        assert!(error.message.len() <= 200);
    }
}
