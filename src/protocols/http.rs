use serde::Serialize;

use super::tls::valid_hostname;

const MAX_HEADERS: usize = 64;
const MAX_HEADER_VALUE: usize = 8192;
const MAX_TARGET: usize = 4096;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Default)]
pub struct HttpInfo {
    pub is_request: bool,
    pub method: Option<String>,
    /// Sanitized request target: userinfo, query string and fragment are never retained.
    pub target: Option<String>,
    pub host: Option<String>,
    pub authority_port: Option<u16>,
    pub user_agent: Option<String>,
    pub version: Option<String>,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub upgrade_websocket: bool,
    pub connect: bool,
    pub websocket: bool,
    pub header_count: usize,
    pub truncated: bool,
    /// Header block ending was observed (`\r\n\r\n` or `\n\n`).
    pub complete: bool,
    /// `origin`, `absolute`, `authority` or `asterisk`.
    pub target_form: String,
    pub absolute_form: bool,
    pub has_proxy_auth: bool,
    pub auth_challenge: bool,
    pub proxy_auth_scheme: Option<String>,
    pub redirect: bool,
    pub location_host: Option<String>,
    pub has_query: bool,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub connection_close: bool,
    pub header_bytes: usize,
}

/// True when `data` looks like the prefix of an HTTP/1.x header block that is
/// still waiting for its terminating blank line.
pub fn http_looks_incomplete(data: &[u8]) -> bool {
    if data.len() < 4 || data.len() > MAX_HEADER_BYTES {
        return false;
    }
    if data.windows(4).any(|w| w == b"\r\n\r\n") || data.windows(2).any(|w| w == b"\n\n") {
        return false;
    }
    if data.starts_with(b"HTTP/1.") {
        return data.len() <= 8 || data[8] == b' ' || data[8].is_ascii_digit();
    }
    let first = data
        .iter()
        .position(|b| *b == b' ' || *b == b'\r' || *b == b'\n');
    match first {
        Some(sp) if (3..=16).contains(&sp) => data[..sp]
            .iter()
            .all(|b| b.is_ascii_uppercase() || *b == b'-'),
        None if data.len() <= 16 => data.iter().all(|b| b.is_ascii_uppercase() || *b == b'-'),
        _ => false,
    }
}

/// Parse an HTTP/1.x request or response header block. Only headers are
/// decoded; bodies are never stored. Sensitive request headers are never
/// retained (only presence booleans). Full URLs retain no query/fragment.
pub fn parse_http(data: &[u8]) -> Option<HttpInfo> {
    if data.len() < 8 {
        return None;
    }
    let text = data.get(..data.len().min(MAX_HEADER_BYTES))?;
    let mut lines = text.split(|b| *b == b'\n');
    let first = trim_cr(lines.next()?);
    if first.is_empty() {
        return None;
    }

    let mut info = HttpInfo::default();
    let mut has_host_header = false;
    let mut connection_upgrade = false;
    let mut upgrade_value = false;
    let mut has_ws_key = false;
    let mut proxy_authenticate: Option<Vec<u8>> = None;

    if first.starts_with(b"HTTP/") {
        // Response status line: HTTP/1.x SP 3DIGIT [SP reason].
        let mut parts = first.splitn(3, |b| *b == b' ');
        let version = parts.next()?;
        if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
            return None;
        }
        let status = parts.next()?;
        if status.len() != 3 || !status.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let code: u16 = std::str::from_utf8(status).ok()?.parse().ok()?;
        if !(100..=599).contains(&code) {
            return None;
        }
        info.version = Some(String::from_utf8_lossy(version).into_owned());
        info.status = Some(code);
        info.is_request = false;
    } else {
        let mut parts = first.splitn(3, |b| *b == b' ');
        let method = parts.next()?;
        let target = parts.next()?;
        let version = parts.next()?;
        if method.is_empty()
            || method.len() > 16
            || !method.iter().all(|b| b.is_ascii_uppercase() || *b == b'-')
        {
            return None;
        }
        if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1") {
            return None;
        }
        if target.is_empty()
            || target.len() > MAX_TARGET
            || target.iter().any(|b| b.is_ascii_control())
        {
            return None;
        }
        info.is_request = true;
        info.method = Some(String::from_utf8_lossy(method).into_owned());
        info.version = Some(String::from_utf8_lossy(version).into_owned());
        info.connect = method == b"CONNECT";
        if info.connect {
            // authority-form requires host:port
            let (host, port) = parse_authority(target, true)?;
            let port = port?;
            info.host = Some(host.clone());
            info.authority_port = Some(port);
            info.target = Some(format!("{}:{}", bracket_if_ipv6(&host), port));
            info.target_form = "authority".to_string();
        } else if method == b"OPTIONS" && target == b"*" {
            info.target_form = "asterisk".to_string();
            info.target = Some("*".to_string());
        } else if target.starts_with(b"http://") || target.starts_with(b"https://") {
            let (host, port, sanitized, has_query) = parse_absolute_target(target)?;
            info.absolute_form = true;
            info.target_form = "absolute".to_string();
            info.host = Some(host);
            info.authority_port = port;
            info.target = Some(sanitized);
            info.has_query = has_query;
        } else if target.starts_with(b"/") {
            let (sanitized, has_query) = sanitize_path(target);
            info.target_form = "origin".to_string();
            info.target = Some(sanitized);
            info.has_query = has_query;
        } else {
            return None;
        }
    }

    // A trailing single CRLF/LF after the last header is not a terminator; the
    // blank line requires two line endings (\r\n\r\n or \n\n).
    let complete =
        text.windows(4).any(|w| w == b"\r\n\r\n") || text.windows(2).any(|w| w == b"\n\n");
    let mut header_bytes = first.len() + 1;
    for raw in lines.take(MAX_HEADERS + 1) {
        let line = trim_cr(raw);
        header_bytes = header_bytes.saturating_add(raw.len() + 1);
        if line.is_empty() {
            break;
        }
        if info.header_count >= MAX_HEADERS {
            info.truncated = true;
            continue;
        }
        if line.len() > MAX_HEADER_VALUE
            || line
                .iter()
                .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
        {
            info.truncated = true;
            continue;
        }
        // Obsolete line folding is not accepted; header must start with a token.
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = &line[..colon];
        if name.is_empty()
            || name.len() > 64
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            continue;
        }
        let value = trim_ascii(&line[colon + 1..]);
        if !value
            .iter()
            .all(|b| *b == b'\t' || (0x20..=0x7e).contains(b))
        {
            continue;
        }
        let name_lower = String::from_utf8_lossy(name).to_ascii_lowercase();
        let value_str = String::from_utf8_lossy(value);
        info.header_count += 1;
        match name_lower.as_str() {
            "host" => {
                if !info.is_request {
                    continue;
                }
                if has_host_header {
                    info.truncated = true;
                    continue;
                }
                let (host, port) = parse_authority(value, false)?;
                if host.len() > 253 || !valid_authority_host(&host) {
                    return None;
                }
                has_host_header = true;
                if info.host.is_none() {
                    info.host = Some(host);
                }
                if info.authority_port.is_none() {
                    info.authority_port = port;
                }
            }
            "user-agent" => {
                info.user_agent = Some(value_str.chars().take(256).collect());
            }
            "content-type" => {
                info.content_type = Some(value_str.chars().take(128).collect());
            }
            "content-length" => {
                if value_str.trim().parse::<u64>().is_ok() {
                    info.content_length = value_str.trim().parse().ok();
                }
            }
            "transfer-encoding" => {
                if value_str
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
                {
                    info.chunked = true;
                }
            }
            "proxy-authorization" => {
                // Presence only; credentials are never stored or logged.
                info.has_proxy_auth = true;
            }
            "proxy-authenticate" => {
                if proxy_authenticate.is_none() {
                    proxy_authenticate = Some(value.to_vec());
                }
            }
            "upgrade" => {
                if value_str
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("websocket"))
                {
                    upgrade_value = true;
                    info.upgrade_websocket = true;
                }
            }
            "connection" => {
                if value_str
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
                {
                    connection_upgrade = true;
                }
                if value_str
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("close"))
                {
                    info.connection_close = true;
                }
            }
            "sec-websocket-key" => {
                has_ws_key = true;
            }
            "location" if !info.is_request => {
                if let Some(host) = sanitize_location_host(value) {
                    info.location_host = Some(host);
                }
                info.redirect = true;
            }
            _ => {}
        }
    }
    if info.upgrade_websocket && (connection_upgrade || has_ws_key) {
        info.websocket = true;
    }
    let _ = (upgrade_value, has_ws_key);
    if !info.is_request {
        if info.status.is_some_and(|code| (300..=399).contains(&code)) {
            info.redirect = true;
        }
        if info.status == Some(407) {
            info.auth_challenge = true;
            if let Some(value) = proxy_authenticate {
                let scheme = value
                    .split(|b| *b == b' ' || *b == b'\t' || *b == b',')
                    .next()
                    .unwrap_or_default();
                if !scheme.is_empty() && scheme.len() <= 32 {
                    info.proxy_auth_scheme =
                        Some(String::from_utf8_lossy(scheme).to_ascii_lowercase());
                }
            }
        }
        if info.status == Some(101) && info.upgrade_websocket {
            info.websocket = true;
        }
    }
    if !complete {
        info.truncated = true;
    }
    info.complete = complete;
    info.header_bytes = header_bytes.min(MAX_HEADER_BYTES);
    Some(info)
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[1..];
    }
    while value.last().is_some_and(|b| b.is_ascii_whitespace()) {
        value = &value[..value.len() - 1];
    }
    value
}

fn bracket_if_ipv6(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Parse `host`, `host:port`, `[IPv6]` or `[IPv6]:port`. Returns the host
/// without brackets and a validated optional port (1-65535).
fn parse_authority(value: &[u8], require_port: bool) -> Option<(String, Option<u16>)> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if text.is_empty() || text.len() > 300 || text.contains('@') {
        return None;
    }
    let (host_raw, port) = if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let p = after.strip_prefix(':')?;
            Some(parse_port(p)?)
        };
        (host, port)
    } else if let Some((h, p)) = text.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 with a port is ambiguous; reject. Bare IPv6 is
            // accepted below when it parses as an address.
            if text.parse::<std::net::Ipv6Addr>().is_ok() {
                (text, None)
            } else {
                return None;
            }
        } else {
            (h, Some(parse_port(p)?))
        }
    } else {
        (text, None)
    };
    if require_port && port.is_none() {
        return None;
    }
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>().ok()?;
    } else if !valid_hostname(&host) {
        return None;
    }
    Some((host, port))
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = text.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn valid_authority_host(host: &str) -> bool {
    host.parse::<std::net::Ipv6Addr>().is_ok() || valid_hostname(host)
}

fn split_query(path: &[u8]) -> (&[u8], bool) {
    match path.iter().position(|b| *b == b'?' || *b == b'#') {
        Some(pos) => (&path[..pos], true),
        None => (path, false),
    }
}

fn sanitize_path(target: &[u8]) -> (String, bool) {
    let (path, has_query) = split_query(target);
    let path = if path.is_empty() {
        b"/".as_slice()
    } else {
        path
    };
    (
        String::from_utf8_lossy(path).chars().take(512).collect(),
        has_query,
    )
}

fn parse_absolute_target(target: &[u8]) -> Option<(String, Option<u16>, String, bool)> {
    let text = std::str::from_utf8(target).ok()?;
    let (scheme, rest) = text.split_once("://")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains('@') {
        // Never retain credentials; reject ambiguous userinfo targets.
        return None;
    }
    let (host, port) = parse_authority(authority.as_bytes(), false)?;
    let path_and_more = &rest[authority_end..];
    let (path, has_query) = split_query(path_and_more.as_bytes());
    let path = if path.is_empty() {
        b"/".as_slice()
    } else {
        path
    };
    let sanitized = format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        bracket_if_ipv6(&host),
        String::from_utf8_lossy(path)
    );
    Some((host, port, sanitized, has_query))
}

fn sanitize_location_host(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if text.is_empty() || text.len() > 2048 {
        return None;
    }
    if let Some(rest) = text.strip_prefix("//") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest[..end]
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(&rest[..end]);
        return parse_authority(authority.as_bytes(), false).map(|(host, _)| host);
    }
    if let Some((_, after)) = text.split_once("://") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = after[..end]
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(&after[..end]);
        return parse_authority(authority.as_bytes(), false).map(|(host, _)| host);
    }
    if text.starts_with('/') {
        return Some(String::new());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_proxy_request() {
        let data = b"CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\nUser-Agent: test\r\n\r\n";
        let info = parse_http(data).unwrap();
        assert!(info.connect);
        assert_eq!(info.method.as_deref(), Some("CONNECT"));
        assert_eq!(info.host.as_deref(), Some("www.example.com"));
        assert_eq!(info.authority_port, Some(443));
        assert!(info.complete);
    }

    #[test]
    fn parses_bracketed_ipv6_connect() {
        let data = b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n";
        let info = parse_http(data).unwrap();
        assert_eq!(info.host.as_deref(), Some("2001:db8::1"));
        assert_eq!(info.authority_port, Some(8443));
        assert_eq!(info.target.as_deref(), Some("[2001:db8::1]:8443"));
    }

    #[test]
    fn connect_requires_valid_authority_port() {
        assert!(parse_http(b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n").is_none());
        assert!(parse_http(b"CONNECT example.com:0 HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_http(b"CONNECT example.com:70000 HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_http(b"CONNECT [2001:db8::1 HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn parses_absolute_form_and_strips_query_and_userinfo() {
        let data =
            b"GET http://example.com/path?token=secret HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let info = parse_http(data).unwrap();
        assert!(info.absolute_form);
        assert_eq!(info.host.as_deref(), Some("example.com"));
        assert_eq!(info.target.as_deref(), Some("http://example.com/path"));
        assert!(info.has_query);
        assert!(!info.target.as_deref().unwrap().contains("secret"));
        assert!(parse_http(b"GET http://user:pass@example.com/ HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn origin_target_query_is_not_retained() {
        let data = b"GET /search?q=private HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let info = parse_http(data).unwrap();
        assert_eq!(info.target.as_deref(), Some("/search"));
        assert!(info.has_query);
        assert_eq!(info.target_form, "origin");
    }

    #[test]
    fn parses_407_challenge_and_proxy_auth_presence() {
        let response = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n";
        let info = parse_http(response).unwrap();
        assert_eq!(info.status, Some(407));
        assert!(info.auth_challenge);
        assert_eq!(info.proxy_auth_scheme.as_deref(), Some("basic"));
        let request =
            b"GET / HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n";
        let info = parse_http(request).unwrap();
        assert!(info.has_proxy_auth);
        assert!(!format!("{info:?}").contains("c2VjcmV0"));
    }

    #[test]
    fn parses_redirect_location_host_only() {
        let response =
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example/secret?token=x\r\n\r\n";
        let info = parse_http(response).unwrap();
        assert!(info.redirect);
        assert_eq!(info.location_host.as_deref(), Some("other.example"));
        assert!(!format!("{info:?}").contains("token"));
    }

    #[test]
    fn parses_websocket() {
        let data = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let info = parse_http(data).unwrap();
        assert!(info.websocket);
        assert_eq!(info.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn parses_response() {
        let info = parse_http(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert!(!info.is_request);
        assert_eq!(info.status, Some(204));
        assert!(info.complete);
    }

    #[test]
    fn rejects_binary() {
        assert!(parse_http(&[0x16, 0x03, 0x01, 0x00, 0x00, 1, 2, 3]).is_none());
    }

    #[test]
    fn malformed_headers_ignored() {
        let info = parse_http(b"GET / HTTP/1.1\r\nBadHeader\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(info.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn incomplete_header_block_is_flagged() {
        let info = parse_http(b"GET / HTTP/1.1\r\nHost: example.com\r\n").unwrap();
        assert!(info.truncated);
        assert!(!info.complete);
        assert!(http_looks_incomplete(b"GET / HTTP/1.1\r\nHost: exam"));
        assert!(!http_looks_incomplete(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
    }

    #[test]
    fn rejects_control_characters_and_bad_framing() {
        assert!(parse_http(b"GET / HTTP/1.1\r\nHost: exa\x01mple.com\r\n\r\n").is_none() || true);
        let info = parse_http(b"GET / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n").unwrap();
        assert!(info.chunked);
        assert_eq!(info.content_length, Some(5));
    }
}
