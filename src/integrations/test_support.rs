//! Local mock Pi-hole v6 HTTP server used by automated tests.
//! No external Pi-hole installation or network access is required.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockMode {
    Normal,
    AuthReject,
    MalformedSummary,
    MissingVersion,
    Redirect,
    Oversized,
    Timeout,
}

struct MockState {
    mode: MockMode,
    password: Option<String>,
    session_valid: bool,
    login_count: u32,
    unauthorized_count: u32,
    requests: Vec<String>,
}

pub struct MockPiHole {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockPiHole {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock Pi-hole");
        let addr = listener.local_addr().expect("mock addr");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock listener");
        let state = Arc::new(Mutex::new(MockState {
            mode: MockMode::Normal,
            password: Some("secret".to_string()),
            session_valid: false,
            login_count: 0,
            unauthorized_count: 0,
            requests: Vec::new(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let state = Arc::clone(&thread_state);
                        std::thread::spawn(move || handle_connection(stream, state));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn set_mode(&self, mode: MockMode) {
        self.state.lock().mode = mode;
    }

    pub fn set_password(&self, password: Option<&str>) {
        let mut state = self.state.lock();
        state.password = password.map(str::to_string);
    }

    pub fn expire_session(&self) {
        self.state.lock().session_valid = false;
    }

    pub fn login_count(&self) -> u32 {
        self.state.lock().login_count
    }

    pub fn unauthorized_count(&self) -> u32 {
        self.state.lock().unauthorized_count
    }

    pub fn requests(&self) -> Vec<String> {
        self.state.lock().requests.clone()
    }

    pub fn has_sensitive_leak(&self, candidates: &[&str]) -> bool {
        let state = self.state.lock();
        candidates
            .iter()
            .any(|candidate| state.requests.iter().any(|line| line.contains(candidate)))
    }
}

impl Drop for MockPiHole {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<MockState>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buffer[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if raw.len() > 64 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    };
    let headers_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = headers_text.lines();
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let full_path = parts.next().unwrap_or("/").to_string();
    let path = full_path.split('?').next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    let mut sid_header: Option<String> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            if name == "content-length" {
                content_length = value.trim().parse().unwrap_or(0);
            } else if name == "x-ftl-sid" {
                sid_header = Some(value.trim().to_string());
            }
        }
    }
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buffer[..n]),
            Err(_) => return,
        }
    }
    if body.len() > content_length {
        body.truncate(content_length);
    }
    let body_text = String::from_utf8_lossy(&body).to_string();

    let mode = {
        let mut guard = state.lock();
        guard.requests.push(format!("{method} {full_path}"));
        guard.mode
    };

    if mode == MockMode::Timeout {
        std::thread::sleep(Duration::from_secs(2));
        let _ = write_response(&mut stream, 200, "{}", &[]);
        return;
    }

    if method == "POST" && path == "/api/auth" {
        let mut guard = state.lock();
        if guard.mode == MockMode::AuthReject {
            let body = json!({"error":{"key":"unauthorized","message":"Unauthorized","hint":null}});
            let _ = write_response(
                &mut stream,
                401,
                &body.to_string(),
                &[("Content-Type", "application/json")],
            );
            return;
        }
        let provided = serde_json::from_str::<Value>(&body_text)
            .ok()
            .and_then(|value| {
                value
                    .get("password")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        let expected = guard.password.clone();
        if expected.as_deref() != Some(provided.as_deref().unwrap_or("")) {
            guard.unauthorized_count += 1;
            let body = json!({"error":{"key":"unauthorized","message":"Unauthorized","hint":null}});
            let _ = write_response(
                &mut stream,
                401,
                &body.to_string(),
                &[("Content-Type", "application/json")],
            );
            return;
        }
        guard.session_valid = true;
        guard.login_count += 1;
        let body = json!({
            "session": {
                "valid": true,
                "totp": false,
                "sid": "mock-sid-123",
                "csrf": "mock-csrf",
                "validity": 300
            },
            "took": 0.001
        });
        let _ = write_response(
            &mut stream,
            200,
            &body.to_string(),
            &[("Content-Type", "application/json")],
        );
        return;
    }

    if method != "GET" {
        let _ = write_response(&mut stream, 405, "{}", &[]);
        return;
    }

    if mode == MockMode::Redirect {
        let _ = write_response(
            &mut stream,
            302,
            "",
            &[("Location", "http://redirect.invalid/api")],
        );
        return;
    }
    if mode == MockMode::Oversized {
        let huge = "x".repeat(2 * 1024 * 1024 + 64);
        let _ = write_response(
            &mut stream,
            200,
            &huge,
            &[("Content-Type", "application/json")],
        );
        return;
    }
    if mode == MockMode::MissingVersion && path == "/api/info/version" {
        let _ = write_response(&mut stream, 404, "{}", &[]);
        return;
    }

    {
        let mut guard = state.lock();
        if guard.password.is_some()
            && (sid_header.as_deref() != Some("mock-sid-123") || !guard.session_valid)
        {
            guard.unauthorized_count += 1;
            let body = json!({"error":{"key":"unauthorized","message":"Unauthorized","hint":null}});
            let _ = write_response(
                &mut stream,
                401,
                &body.to_string(),
                &[("Content-Type", "application/json")],
            );
            return;
        }
    }

    if mode == MockMode::MalformedSummary && path == "/api/stats/summary" {
        let _ = write_response(
            &mut stream,
            200,
            "{\"queries\":\"not-an-object\"}",
            &[("Content-Type", "application/json")],
        );
        return;
    }

    let response = match path.as_str() {
        "/api/stats/summary" => json!({
            "queries": {
                "total": 120,
                "blocked": 30,
                "percent_blocked": 25.0,
                "unique_domains": 42,
                "forwarded": 50,
                "cached": 40,
                "frequency": 1.5,
                "types": {"A": 100, "AAAA": 20},
                "status": {"FORWARDED": 50, "CACHE": 40, "GRAVITY": 30},
                "replies": {"IP": 90, "NXDOMAIN": 30}
            },
            "clients": {"active": 3, "total": 5},
            "gravity": {"domains_being_blocked": 100000, "last_update": 1700000000}
        }),
        "/api/info/version" => json!({
            "version": {
                "core": {"local": {"version": "v6.1.2", "branch": "master", "hash": "abc"}},
                "web": {"local": {"version": "v6.1", "branch": "master", "hash": "def"}},
                "ftl": {"local": {"version": "v6.1", "branch": "master", "hash": "ghi", "date": "2026-01-01"}}
            }
        }),
        "/api/stats/query_types" => json!({
            "types": {"A": 100, "AAAA": 15, "HTTPS": 5}
        }),
        "/api/stats/upstreams" => json!({
            "upstreams": [
                {"ip": "192.0.2.53", "name": "resolver.example", "port": 53, "count": 50,
                 "statistics": {"response": 0.012, "variance": 0.002}}
            ],
            "forwarded_queries": 50,
            "total_queries": 120
        }),
        "/api/stats/top_domains" => {
            if full_path.contains("blocked=true") {
                json!({
                    "domains": [{"domain": "ads.example.invalid", "count": 20}],
                    "total_queries": 120,
                    "blocked_queries": 30
                })
            } else {
                json!({
                    "domains": [
                        {"domain": "www.example.com", "count": 40},
                        {"domain": "api.example.com", "count": 10}
                    ],
                    "total_queries": 120,
                    "blocked_queries": 30
                })
            }
        }
        "/api/stats/top_clients" => json!({
            "clients": [
                {"ip": "192.0.2.10", "name": "laptop.lan", "count": 80},
                {"ip": "192.0.2.20", "name": null, "count": 40}
            ],
            "total_queries": 120,
            "blocked_queries": 30
        }),
        "/api/history" => json!({
            "history": [
                {"timestamp": 1700000000.0, "total": 10, "cached": 4, "blocked": 3, "forwarded": 3},
                {"timestamp": 1700000060.0, "total": 12, "cached": 3, "blocked": 2, "forwarded": 7}
            ]
        }),
        "/api/dns/blocking" => json!({"blocking": true}),
        "/api/queries" => json!({
            "queries": [
                {
                    "id": 501,
                    "time": 1700000001.25,
                    "type": "A",
                    "domain": "www.example.com",
                    "cname": null,
                    "status": "FORWARDED",
                    "client": {"ip": "192.0.2.10", "name": "laptop.lan"},
                    "dnssec": "INSECURE",
                    "reply": {"type": "IP", "time": 0.011},
                    "list_id": null,
                    "upstream": "resolver.example#53",
                    "ede": {"code": 0, "text": null}
                },
                {
                    "id": 500,
                    "time": 1700000000.5,
                    "type": "A",
                    "domain": "ads.example.invalid",
                    "cname": null,
                    "status": "GRAVITY",
                    "client": {"ip": "192.0.2.10", "name": "laptop.lan"},
                    "dnssec": "UNKNOWN",
                    "reply": {"type": "IP", "time": 0.0},
                    "list_id": 7,
                    "upstream": null,
                    "ede": null
                }
            ],
            "cursor": 500,
            "recordsTotal": 2,
            "recordsFiltered": 2,
            "draw": 1,
            "earliest_timestamp": 1700000000.0,
            "earliest_timestamp_disk": 1690000000.0
        }),
        _ => {
            let _ = write_response(&mut stream, 404, "{}", &[]);
            return;
        }
    };
    let _ = write_response(
        &mut stream,
        200,
        &response.to_string(),
        &[("Content-Type", "application/json")],
    );
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        302 => "Found",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Status",
    };
    let mut headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        headers.push_str(&format!("{name}: {value}\r\n"));
    }
    headers.push_str("\r\n");
    stream.write_all(headers.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}
