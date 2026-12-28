//! Single-operator authentication helpers for the management API.

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::http::HeaderMap;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::util::{now_ms, random_hex};

pub const SESSION_COOKIE: &str = "axion_session";
pub const SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS: u64 = 60_000;
const LOGIN_MAX_FAILURES: u32 = 10;

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub csrf: String,
    pub created_ms: u64,
    pub last_seen_ms: u64,
}

pub struct SessionStore {
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<String, (u64, u32)>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self) -> Session {
        let session = Session {
            id: random_hex(32),
            csrf: random_hex(16),
            created_ms: now_ms(),
            last_seen_ms: now_ms(),
        };
        let mut sessions = self.sessions.lock();
        sessions
            .retain(|_, existing| now_ms().saturating_sub(existing.last_seen_ms) < SESSION_TTL_MS);
        if sessions.len() >= 64 {
            if let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, session)| session.last_seen_ms)
                .map(|(id, _)| id.clone())
            {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(session.id.clone(), session.clone());
        session
    }

    pub fn get(&self, id: &str) -> Option<Session> {
        let mut sessions = self.sessions.lock();
        let now = now_ms();
        sessions.retain(|_, existing| now.saturating_sub(existing.last_seen_ms) < SESSION_TTL_MS);
        let session = sessions.get_mut(id)?;
        session.last_seen_ms = now;
        Some(session.clone())
    }

    pub fn remove(&self, id: &str) {
        self.sessions.lock().remove(id);
    }

    /// Returns false when the key is temporarily locked out.
    pub fn allow_login_attempt(&self, key: &str) -> bool {
        let mut failures = self.failures.lock();
        let now = now_ms();
        failures.retain(|_, (started, _)| now.saturating_sub(*started) < LOGIN_WINDOW_MS);
        failures
            .get(key)
            .map(|(_, count)| *count < LOGIN_MAX_FAILURES)
            .unwrap_or(true)
    }

    pub fn record_login_failure(&self, key: &str) {
        let mut failures = self.failures.lock();
        let now = now_ms();
        let entry = failures.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= LOGIN_WINDOW_MS {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
    }

    pub fn clear_login_failures(&self, key: &str) {
        self.failures.lock().remove(key);
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Compare token digests in constant time so length differences do not leak
/// the expected token length.
pub fn token_matches(provided: &str, expected: &str) -> bool {
    let a = Sha256::digest(provided.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in header.split(';') {
        let part = part.trim();
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        if key.trim() == name {
            return Some(value.to_string());
        }
    }
    None
}

pub fn session_cookie(id: &str, secure: bool, max_age_seconds: u64) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_seconds}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

pub fn is_safe_method(method: &axum::http::Method) -> bool {
    matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    )
}

/// Validate a Host header for cookie-authenticated requests. Loopback names
/// and the configured bind IP are accepted, plus explicit `allowed_hosts`.
pub fn host_is_allowed(
    host_header: Option<&str>,
    bind: SocketAddr,
    allowed_hosts: &[String],
) -> bool {
    let Some(host_header) = host_header else {
        // HTTP/1.0 and test harnesses may omit Host. No browser DNS-rebinding
        // request does, so rejecting would only break non-browser clients that
        // already need the CSRF token.
        return true;
    };
    let host_lower = host_header.to_ascii_lowercase();
    let host_no_port = strip_port(&host_lower);
    let host_name = host_no_port.trim_matches(['[', ']']);
    let bind_ip = bind.ip();
    let is_loopback_name = matches!(host_name, "localhost" | "127.0.0.1" | "::1");
    let is_bind_ip =
        !bind_ip.is_unspecified() && host_name == bind_ip.to_string().trim_matches(['[', ']']);
    // When bound to a wildcard address, accept literal IP hosts (for example
    // http://192.168.1.10:8787/). Domain names still require allowed_hosts, so
    // DNS-rebinding requests from attacker domains are rejected.
    let is_literal_ip = bind_ip.is_unspecified() && host_name.parse::<std::net::IpAddr>().is_ok();
    if is_loopback_name || is_bind_ip || is_literal_ip {
        return true;
    }
    let host_without_brackets = host_lower.trim_matches(['[', ']']);
    allowed_hosts.iter().any(|allowed| {
        let allowed = allowed.to_ascii_lowercase();
        allowed == host_lower
            || allowed == host_no_port
            || allowed.trim_matches(['[', ']']) == host_name
            || host_without_brackets == allowed
    })
}

/// True only when an explicit Host header names loopback (`localhost`,
/// `127.0.0.0/8`, `::1`). Used for the unauthenticated first-boot setup
/// exception so a local reverse proxy with an allowed external Host cannot
/// complete setup on a remote client's behalf.
pub fn host_is_loopback(host_header: Option<&str>) -> bool {
    let Some(host) = host_header else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    let host_no_port = strip_port(&lower);
    let host_name = host_no_port.trim_matches(['[', ']']);
    if host_name == "localhost" {
        return true;
    }
    host_name
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Detect common reverse-proxy/forwarding headers. Tokenless first-boot setup
/// is rejected whenever a proxy header is present, because the TCP peer would
/// be the local proxy rather than the operator's browser.
pub fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    const HEADERS: &[&str] = &[
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
        "x-client-ip",
        "cf-connecting-ip",
        "true-client-ip",
    ];
    HEADERS.iter().any(|name| headers.contains_key(*name))
}

pub fn origin_matches_host(origin: Option<&str>, host: Option<&str>) -> bool {
    let (Some(origin), Some(host)) = (origin, host) else {
        return true;
    };
    let origin = origin.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    match origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    {
        Some(stripped) => stripped.trim_end_matches('/') == host,
        None => false,
    }
}

fn strip_port(host: &str) -> String {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return host[..=end].to_string();
        }
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|ch| ch.is_ascii_digit()) => name.to_string(),
        _ => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_compare_in_constant_shape() {
        assert!(token_matches("secret", "secret"));
        assert!(!token_matches("secret", "secre"));
        assert!(!token_matches("secret", "secrex"));
    }

    #[test]
    fn host_allowlist_recognizes_loopback_and_configured_hosts() {
        let bind: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert!(host_is_allowed(Some("localhost:8787"), bind, &[]));
        assert!(host_is_allowed(Some("127.0.0.1:8787"), bind, &[]));
        assert!(host_is_allowed(Some("[::1]:8787"), bind, &[]));
        assert!(!host_is_allowed(Some("evil.example:8787"), bind, &[]));
        assert!(host_is_allowed(
            Some("axion.example:443"),
            bind,
            &["axion.example".to_string()]
        ));
        assert!(origin_matches_host(
            Some("http://localhost:8787"),
            Some("localhost:8787")
        ));
        assert!(!origin_matches_host(
            Some("https://evil.example"),
            Some("localhost:8787")
        ));

        // Non-loopback IPv6 bind must accept its own bracketed host form.
        let bind6: SocketAddr = "[fd00::1]:8787".parse().unwrap();
        assert!(host_is_allowed(Some("[fd00::1]:8787"), bind6, &[]));
        assert!(host_is_allowed(Some("localhost:8787"), bind6, &[]));
        assert!(!host_is_allowed(Some("evil.example:8787"), bind6, &[]));

        // Wildcard binds accept literal-IP hosts but still reject foreign names.
        let wildcard: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        assert!(host_is_allowed(Some("192.168.1.10:8787"), wildcard, &[]));
        assert!(!host_is_allowed(
            Some("attacker.example:8787"),
            wildcard,
            &[]
        ));
        assert!(host_is_allowed(
            Some("attacker.example:8787"),
            wildcard,
            &["attacker.example".to_string()]
        ));
    }

    #[test]
    fn cookie_parser_skips_malformed_parts() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("broken; axion_session=abc123; other=1"),
        );
        assert_eq!(
            cookie_value(&headers, SESSION_COOKIE).as_deref(),
            Some("abc123")
        );
    }

    #[test]
    fn sessions_expire_and_rate_limit() {
        let store = SessionStore::new();
        let session = store.create();
        assert!(store.get(&session.id).is_some());
        for _ in 0..LOGIN_MAX_FAILURES {
            assert!(store.allow_login_attempt("peer"));
            store.record_login_failure("peer");
        }
        assert!(!store.allow_login_attempt("peer"));
        store.clear_login_failures("peer");
        assert!(store.allow_login_attempt("peer"));
    }
}
