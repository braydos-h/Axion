//! Original Rust DPI classifier.
//!
//! The classifier combines independent protocol parsers. Every finding carries
//! its own confidence and evidence so that policy can distinguish a decoded
//! SOCKS5 request from a weak TLS-mimicry heuristic. Encrypted payloads are
//! never treated as if their plaintext were visible.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::DetectionConfig;
use crate::packet::IpProtocol;
use crate::protocols::dns::{dns_type_name, parse_dns, DnsInfo};
use crate::protocols::http::{parse_http, HttpInfo};
use crate::protocols::http2::{parse_http2, Http2Info};
use crate::protocols::opaque::{self, OpaqueOutcome};
use crate::protocols::plaintext_proxy::{parse_trojan, parse_vless, TrojanInfo, VlessInfo};
use crate::protocols::quic::{parse_quic_with_fingerprints, QuicInfo};
use crate::protocols::registry;
use crate::protocols::socks::{parse_socks, SocksInfo};
use crate::protocols::tls::{parse_tls_with_status, TlsInfo};
use crate::protocols::{looks_like_tls_record, MAX_INSPECT_BYTES};

pub const CAT_ENCRYPTED: &str = "encrypted";
pub const CAT_HTTP: &str = "http";
pub const CAT_DNS: &str = "dns";
pub const CAT_PROXY: &str = "proxy";
pub const CAT_PROXY_TRANSPORT: &str = "proxy_transport";
pub const CAT_OBFUSCATION: &str = "obfuscation";
pub const CAT_APPLICATION: &str = "application";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Stable protocol ID from `protocols::registry`.
    pub protocol: String,
    pub category: String,
    /// Confidence/score that belongs to *this* finding only. Never borrowed
    /// from an unrelated finding on the same flow.
    pub confidence: f32,
    pub evidence: Vec<String>,
    #[serde(default)]
    pub family: String,
    /// Observed protocol layer (`tls`, `http`, `proxy`, `transport`, ...).
    #[serde(default)]
    pub observed_layer: String,
    /// `client_to_server`, `server_to_client` or `either`.
    #[serde(default)]
    pub direction: String,
    /// Handshake stage observed (`greeting`, `request`, `client_hello`, ...).
    #[serde(default)]
    pub handshake_stage: String,
    /// `deterministic_parser`, `structural_heuristic` or `weak_heuristic`.
    #[serde(default)]
    pub evidence_strength: String,
    /// Alias of `confidence` for consumers that call it a score.
    #[serde(default)]
    pub score: f32,
    #[serde(default)]
    pub reason_codes: Vec<String>,
    #[serde(default)]
    pub limitation: String,
    #[serde(default)]
    pub time_first_seen_ms: u64,
    /// Whether this finding alone may trigger the built-in automatic block.
    #[serde(default)]
    pub auto_action_eligible: bool,
}

impl Default for Finding {
    fn default() -> Self {
        Self {
            protocol: String::new(),
            category: String::new(),
            confidence: 0.0,
            evidence: Vec::new(),
            family: String::new(),
            observed_layer: String::new(),
            direction: String::new(),
            handshake_stage: String::new(),
            evidence_strength: String::new(),
            score: 0.0,
            reason_codes: Vec::new(),
            limitation: String::new(),
            time_first_seen_ms: 0,
            auto_action_eligible: false,
        }
    }
}

impl Finding {
    /// Construct a finding using the shared protocol registry for metadata.
    pub fn new(protocol: &str, category: &str, confidence: f32, evidence: Vec<String>) -> Self {
        let confidence = confidence.clamp(0.0, 1.0);
        let spec = registry::lookup(protocol);
        Self {
            protocol: protocol.to_string(),
            category: if category.is_empty() {
                spec.map(|s| s.category.to_string()).unwrap_or_default()
            } else {
                category.to_string()
            },
            confidence,
            evidence,
            family: spec.map(|s| s.family.to_string()).unwrap_or_default(),
            observed_layer: spec
                .map(|s| s.layer.to_string())
                .unwrap_or_else(|| "application".to_string()),
            direction: "client_to_server".to_string(),
            handshake_stage: "observed".to_string(),
            evidence_strength: spec
                .map(|s| s.evidence_strength.to_string())
                .unwrap_or_else(|| "structural_heuristic".to_string()),
            score: confidence,
            reason_codes: Vec::new(),
            limitation: spec
                .map(|s| s.limitation.to_string())
                .unwrap_or_else(|| "Custom detector finding; see evidence.".to_string()),
            time_first_seen_ms: 0,
            auto_action_eligible: spec.map(|s| s.auto_action_eligible).unwrap_or(false),
        }
    }

    pub fn with_direction(mut self, direction: &str) -> Self {
        self.direction = direction.to_string();
        self
    }

    pub fn with_stage(mut self, stage: &str) -> Self {
        self.handshake_stage = stage.to_string();
        self
    }

    pub fn with_reason(mut self, reason: &str) -> Self {
        if !self.reason_codes.iter().any(|r| r == reason) {
            self.reason_codes.push(reason.to_string());
        }
        self
    }

    pub fn with_limitation(mut self, limitation: &str) -> Self {
        self.limitation = limitation.to_string();
        self
    }

    pub fn with_time(mut self, time_ms: u64) -> Self {
        self.time_first_seen_ms = time_ms;
        self
    }

    /// Positive, eligible evidence for default automatic action. Requires a
    /// direct proxy parser finding with an actual positive score. Weak
    /// heuristics, aggregate scores and zero-confidence findings never qualify.
    pub fn is_auto_action_eligible(&self) -> bool {
        self.auto_action_eligible
            && self.category == CAT_PROXY
            && self.evidence_strength == "deterministic_parser"
            && self.confidence > 0.0
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct FlowAnalysis {
    pub findings: Vec<Finding>,
    pub detected_protocols: Vec<String>,
    pub primary_protocol: Option<String>,
    pub max_confidence: f32,
    pub proxy_score: f32,
    pub proxy_transport_score: f32,
    pub obfuscation_score: f32,
    pub category_scores: BTreeMap<String, f32>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub dns_names: Vec<String>,
    /// DNS question names (without answer names/IPs).
    pub dns_queries: Vec<String>,
    /// A/AAAA answer addresses observed on the wire.
    pub dns_answer_ips: Vec<String>,
    pub dns_is_response: bool,
    pub dns_rcode: Option<u8>,
    /// Compact TLS metadata retained after parser state is dropped.
    pub tls_version: Option<String>,
    /// Highest version offered in ClientHello (not proof of negotiation).
    pub tls_offered_version: Option<String>,
    /// Version negotiated in ServerHello when visible.
    pub tls_negotiated_version: Option<String>,
    pub tls_cipher_count: usize,
    pub tls_extension_count: usize,
    pub tls_grease_count: usize,
    pub tls_grease: Option<crate::protocols::tls::GreaseValues>,
    pub tls_ech_present: bool,
    /// Compact HTTP metadata retained for dashboards and offline reports.
    pub http_method: Option<String>,
    pub http_host: Option<String>,
    pub http_target: Option<String>,
    /// DNS question type name (`A`, `AAAA`, ...).
    pub dns_qtype: Option<String>,
    pub tls: Option<TlsInfo>,
    pub quic_ja4: Option<String>,
    pub http: Option<HttpInfo>,
    pub http2: Option<Http2Info>,
    pub dns: Option<DnsInfo>,
    pub quic: Option<QuicInfo>,
    pub socks: Option<SocksInfo>,
    pub vless: Option<VlessInfo>,
    pub trojan: Option<TrojanInfo>,
    pub evidence: Vec<String>,
    /// A handshake/header was cut short by the reassembled prefix. The engine
    /// re-runs classification when more contiguous bytes arrive.
    pub incomplete: bool,
}
impl FlowAnalysis {
    /// Drop detailed parser state after policy/event evaluation. Rule matching,
    /// flow snapshots and re-analysis only need the summary fields; retaining
    /// cipher lists, HPACK hints and per-protocol structs for every idle flow
    /// would multiply memory use.
    pub fn compact(&mut self) {
        if let Some(tls) = &mut self.tls {
            *tls = TlsInfo {
                ja3: tls.ja3.take(),
                ja3_hash: tls.ja3_hash.take(),
                ja3s: tls.ja3s.take(),
                ja3s_hash: tls.ja3s_hash.take(),
                ja4: tls.ja4.take(),
                ..Default::default()
            };
        }
        self.http = None;
        self.http2 = None;
        self.dns = None;
        self.quic = None;
        self.socks = None;
        self.vless = None;
        self.trojan = None;
        self.evidence.truncate(12);
        for finding in &mut self.findings {
            finding.evidence.truncate(6);
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AnalysisInput<'a> {
    pub client_payload: &'a [u8],
    pub server_payload: &'a [u8],
    pub client_port: u16,
    pub server_port: u16,
    pub transport: IpProtocol,
    pub duration_ms: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    /// Capture/replay timestamp for first-seen stamping (0 = unknown).
    pub observed_at_ms: u64,
}

/// Extension point for Axion's classifier. Built-in detectors are ordinary
/// Rust modules; this trait lets applications or tests add bounded detectors
/// without a runtime plugin framework or external process.
pub trait ProtocolDetector: Send + Sync {
    fn name(&self) -> &'static str;
    fn inspect(&self, input: &AnalysisInput<'_>) -> Vec<Finding>;
}

/// Library-level classifier with optional extra detectors. The CLI uses an
/// empty extra set; all built-in logic remains in this module.
#[derive(Default)]
pub struct Classifier {
    detectors: Vec<Box<dyn ProtocolDetector>>,
}

impl Classifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<D: ProtocolDetector + 'static>(&mut self, detector: D) {
        self.detectors.push(Box::new(detector));
    }

    pub fn detector_names(&self) -> Vec<&'static str> {
        self.detectors.iter().map(|d| d.name()).collect()
    }

    pub fn analyze(&self, input: AnalysisInput<'_>, config: &DetectionConfig) -> FlowAnalysis {
        let mut analysis = analyze(input, config);
        if self.detectors.is_empty() {
            return analysis;
        }
        for detector in &self.detectors {
            for finding in detector.inspect(&input) {
                merge_finding(&mut analysis, finding);
            }
        }
        finalize(&mut analysis);
        analysis
    }
}

pub fn analyze(input: AnalysisInput<'_>, config: &DetectionConfig) -> FlowAnalysis {
    let client = &input.client_payload[..input.client_payload.len().min(MAX_INSPECT_BYTES)];
    let server = &input.server_payload[..input.server_payload.len().min(MAX_INSPECT_BYTES)];
    let mut out = FlowAnalysis::default();
    let tcp = input.transport == IpProtocol::TCP;
    let udp = input.transport == IpProtocol::UDP;

    // --- TLS ---------------------------------------------------------------
    let fingerprints = config.enable_tls_fingerprint;
    let (client_tls, client_pending) = parse_tls_with_status(client, fingerprints && tcp);
    let (server_tls, server_pending) = parse_tls_with_status(server, fingerprints && tcp);
    out.incomplete |= tcp && (client_pending || server_pending);
    let client_hello = client_tls.filter(|t| t.handshake == "client_hello");
    let server_hello = server_tls.filter(|t| t.handshake == "server_hello");
    if let Some(info) = &client_hello {
        let version =
            crate::protocols::tls::highest_offered_version(info).unwrap_or(info.legacy_version);
        let version_name = crate::protocols::tls::tls_version_name(version);
        let evidence = format!(
            "TLS {} ClientHello, {} ciphers, {} extensions",
            version_name,
            info.cipher_suites.len(),
            info.extensions.len()
        );
        add_directed(
            &mut out,
            "tls",
            CAT_ENCRYPTED,
            0.99,
            vec![evidence],
            "client_to_server",
            "client_hello",
            &["tls_client_hello"],
        );
        out.incomplete |= info.truncated;
        out.sni = info.sni.clone();
        out.alpn = info.alpn.clone();
        out.tls_offered_version = Some(version_name.to_string());
        out.tls_version = Some(version_name.to_string());
        out.tls_cipher_count = info.cipher_suites.len();
        out.tls_extension_count = info.extensions.len();
        out.tls_grease_count = info.grease_count;
        out.tls_grease = info.grease_values();
        out.tls_ech_present = info.ech_present;
        if info.ech_present {
            out.evidence
                .push("TLS Encrypted ClientHello extension present".to_string());
        }
        if let Some(sni) = &info.sni {
            out.evidence.push(format!("TLS SNI: {sni}"));
        }
        out.tls = Some(info.clone());
    }
    if let Some(info) = &server_hello {
        // ServerHello can arrive in the same flow as a ClientHello: pair them
        // so offered vs negotiated versions/ALPN are distinct.
        let version = info
            .negotiated_version
            .filter(|v| !crate::protocols::tls::is_grease_version(*v))
            .or_else(|| crate::protocols::tls::highest_offered_version(info))
            .unwrap_or(info.legacy_version);
        let version_name = crate::protocols::tls::tls_version_name(version);
        let server_stage = if info.hello_retry_request {
            "hello_retry_request"
        } else {
            "server_hello"
        };
        add_directed(
            &mut out,
            "tls",
            CAT_ENCRYPTED,
            0.94,
            vec![format!(
                "TLS ServerHello ({}) cipher 0x{:04x}",
                version_name,
                info.cipher_suites.first().copied().unwrap_or(0)
            )],
            "server_to_client",
            server_stage,
            &["tls_server_hello"],
        );
        if out
            .findings
            .iter()
            .any(|f| f.protocol == "tls" && f.handshake_stage == "client_hello")
        {
            add_directed(
                &mut out,
                "tls",
                CAT_ENCRYPTED,
                0.94,
                vec![format!("TLS negotiated version: {version_name}")],
                "server_to_client",
                server_stage,
                &["tls_version_paired"],
            );
        }
        out.incomplete |= info.truncated;
        if !info.alpn.is_empty() {
            out.alpn = info.alpn.clone();
        }
        out.tls_negotiated_version = Some(version_name.to_string());
        if client_hello.is_none() {
            out.tls_version = Some(version_name.to_string());
        }
        if let Some(existing) = out.tls.as_mut() {
            existing.negotiated_version = info.negotiated_version;
            existing.selected_cipher_suite = info.selected_cipher_suite;
            existing.hello_retry_request = info.hello_retry_request;
            existing.ja3s.clone_from(&info.ja3s);
            existing.ja3s_hash.clone_from(&info.ja3s_hash);
        } else {
            out.tls = Some(info.clone());
        }
    } else if client_hello.is_none() && looks_like_tls_record(client) {
        add_directed(
            &mut out,
            "tls",
            CAT_ENCRYPTED,
            0.65,
            vec!["TLS record header (handshake not fully visible)".to_string()],
            "client_to_server",
            "record_header",
            &["tls_record_truncated"],
        );
    }

    // --- HTTP/1.x (both directions) ---------------------------------------
    let client_http = parse_http(client);
    let server_http = parse_http(server);
    if tcp
        && client_http.is_none()
        && server_http.is_none()
        && (crate::protocols::http::http_looks_incomplete(client)
            || crate::protocols::http::http_looks_incomplete(server))
    {
        out.incomplete = true;
    }
    if let Some(info) = &client_http {
        out.incomplete |= info.truncated && !info.complete;
        out.http_method = info.method.clone();
        out.http_host = info.host.clone();
        out.http_target = info.target.clone();
        let target = info.target.clone().unwrap_or_default();
        let evidence = format!(
            "{} {} {} (target-form {})",
            info.method.as_deref().unwrap_or("?"),
            target,
            info.version.as_deref().unwrap_or(""),
            info.target_form
        );
        let stage = if info.connect {
            "connect_request"
        } else if info.absolute_form {
            "absolute_form_request"
        } else {
            "request"
        };
        add_directed(
            &mut out,
            "http1",
            CAT_HTTP,
            0.97,
            vec![evidence],
            "client_to_server",
            stage,
            &["http_headers_parsed"],
        );
        if info.absolute_form {
            add_directed(
                &mut out,
                "http-forward",
                CAT_PROXY,
                0.42,
                vec![format!(
                    "HTTP absolute-form request for host {}; origins may legally receive this",
                    info.host.as_deref().unwrap_or("?")
                )],
                "client_to_server",
                "absolute_form_request",
                &["absolute_form_low_confidence"],
            );
        }
        if let Some(host) = &info.host {
            out.evidence.push(format!("HTTP host: {host}"));
        }
        if info.has_proxy_auth {
            out.evidence
                .push("Proxy-Authorization header present (credentials not retained)".to_string());
        }
        if info.connect {
            let connect_evidence = if info
                .host
                .as_deref()
                .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                .is_some_and(|ip| ip.is_ipv6())
            {
                format!("HTTP CONNECT request to {target} (ipv6 authority)")
            } else {
                format!("HTTP CONNECT request to {target}")
            };
            add_directed(
                &mut out,
                "http-connect",
                CAT_PROXY,
                0.97,
                vec![connect_evidence],
                "client_to_server",
                "connect_request",
                &["http_connect_request"],
            );
            if let Some(finding) = out
                .findings
                .iter_mut()
                .find(|f| f.protocol == "http-connect")
            {
                // Only a fully framed CONNECT request (completed header block)
                // is eligible; truncated header lines must stay monitor-only.
                finding.auto_action_eligible = info.complete;
            }
            // Wait for the proxy's CONNECT response (2xx/4xx/407) to refine the
            // stage; the inner TLS is visible only after the header block.
            if server_http.is_none() {
                out.incomplete = true;
            }
            for (tail, direction) in [
                (after_headers(client), "client_to_server"),
                (after_headers(server), "server_to_client"),
            ] {
                if let Some(tail) = tail {
                    let (tls, pending) = parse_tls_with_status(tail, fingerprints);
                    out.incomplete |= pending;
                    if let Some(tls) = tls {
                        add_directed(
                            &mut out,
                            "tls-in-connect",
                            CAT_ENCRYPTED,
                            0.98,
                            vec![format!(
                                "TLS {} observed inside CONNECT tunnel",
                                tls.handshake
                            )],
                            direction,
                            "inner_tls",
                            &["connect_inner_tls"],
                        );
                        if out.sni.is_none() {
                            out.sni = tls.sni.clone();
                        }
                        if let Some(existing) = out.tls.as_mut() {
                            if tls.handshake == "server_hello" {
                                existing.ja3s = tls.ja3s;
                                existing.ja3s_hash = tls.ja3s_hash;
                            }
                        } else {
                            out.tls = Some(tls);
                        }
                    }
                }
            }
        }
        if info.websocket {
            add_directed(
                &mut out,
                "websocket",
                CAT_HTTP,
                0.96,
                vec![format!("WebSocket upgrade handshake on {target}")],
                "client_to_server",
                "upgrade_request",
                &["websocket_upgrade"],
            );
            add_directed(
                &mut out,
                "websocket-transport",
                CAT_PROXY_TRANSPORT,
                0.32,
                vec!["WebSocket is a common proxy transport (not proof by itself)".to_string()],
                "client_to_server",
                "upgrade_request",
                &["transport_hint_only"],
            );
        }
        out.http = Some(info.clone());
    }
    if let Some(info) = &server_http {
        out.incomplete |= info.truncated && !info.complete;
        if out.http.is_none() {
            out.http_host = info.host.clone();
            out.http_target = info.target.clone();
        }
        let status = info.status.unwrap_or(0);
        let stage = match status {
            101 => "response_101_upgrade",
            200..=299 => "response_2xx",
            300..=399 => "response_redirect",
            407 => "response_407_auth_required",
            403 => "response_403_forbidden",
            _ => "response",
        };
        let mut evidence = vec![format!(
            "HTTP response {} ({} headers)",
            info.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".to_string()),
            info.header_count
        )];
        if let Some(scheme) = &info.proxy_auth_scheme {
            evidence.push(format!("407 proxy auth challenge scheme: {scheme}"));
        }
        if let Some(host) = &info.location_host {
            if !host.is_empty() {
                evidence.push(format!("redirect location host: {host}"));
            }
        }
        add_directed(
            &mut out,
            "http1",
            CAT_HTTP,
            0.90,
            evidence,
            "server_to_client",
            stage,
            if info.auth_challenge {
                &["http_headers_parsed", "proxy_auth_challenge"]
            } else if info.redirect {
                &["http_headers_parsed", "http_redirect"]
            } else {
                &["http_headers_parsed"]
            },
        );
        if info.websocket && status == 101 {
            add_directed(
                &mut out,
                "websocket",
                CAT_HTTP,
                0.96,
                vec!["WebSocket 101 Switching Protocols response".to_string()],
                "server_to_client",
                "upgrade_response",
                &["websocket_upgrade"],
            );
        }
        // Pair CONNECT response with the request stage.
        if let Some(request) = &client_http {
            if request.connect {
                let (new_stage, reason) = if (200..=299).contains(&status) {
                    ("connect_established", "connect_response_2xx")
                } else if status == 407 {
                    ("connect_auth_required", "connect_response_407")
                } else if (300..=599).contains(&status) {
                    ("connect_refused", "connect_response_refused")
                } else {
                    ("connect_request", "connect_response_incomplete")
                };
                if let Some(finding) = out
                    .findings
                    .iter_mut()
                    .find(|f| f.protocol == "http-connect")
                {
                    finding.handshake_stage = new_stage.to_string();
                    if !finding.reason_codes.iter().any(|r| r == reason) {
                        finding.reason_codes.push(reason.to_string());
                    }
                    let item = format!(
                        "CONNECT response {} -> {}",
                        info.status.unwrap_or(0),
                        new_stage
                    );
                    if !finding.evidence.contains(&item) {
                        finding.evidence.push(item);
                    }
                    // A complete CONNECT request stays eligible for automatic
                    // action regardless of whether the tunnel succeeded;
                    // incomplete/truncated requests never become eligible.
                    finding.auto_action_eligible = request.complete;
                }
                if matches!(
                    new_stage,
                    "connect_established" | "connect_auth_required" | "connect_refused"
                ) {
                    // The CONNECT exchange is complete; do not keep
                    // reclassifying every payload byte on this flow.
                    out.incomplete = false;
                } else {
                    out.incomplete = true;
                }
            }
        }
        if out.http.is_none() {
            out.http = Some(info.clone());
        }
    }

    // --- HTTP/2 and gRPC ---------------------------------------------------
    let h2 = parse_http2(client).or_else(|| parse_http2(server));
    if let Some(info) = h2 {
        out.incomplete |= info.truncated;
        let confidence = if info.preface { 0.99 } else { 0.82 };
        add(
            &mut out,
            "http2",
            CAT_HTTP,
            confidence,
            vec![format!(
                "HTTP/2 preface={} frames={}",
                info.preface, info.frame_count
            )],
        );
        if info.grpc_hint {
            add(
                &mut out,
                "grpc",
                CAT_HTTP,
                0.80,
                vec!["HTTP/2 application/grpc literal observed".to_string()],
            );
            add(
                &mut out,
                "grpc-transport",
                CAT_PROXY_TRANSPORT,
                0.30,
                vec!["gRPC is a supported proxy transport (not proof by itself)".to_string()],
            );
        }
        out.http2 = Some(info);
    }

    // --- DNS ---------------------------------------------------------------
    if let Some((dns, confidence)) = detect_dns(input, client, server, tcp, udp) {
        let name = dns
            .questions
            .first()
            .map(|q| q.name.clone())
            .unwrap_or_default();
        let qtype = dns
            .questions
            .first()
            .map(|q| dns_type_name(q.qtype))
            .unwrap_or("?");
        add_directed(
            &mut out,
            "dns",
            CAT_DNS,
            confidence,
            vec![format!("DNS query {name} {qtype}")],
            if dns.is_response {
                "server_to_client"
            } else {
                "client_to_server"
            },
            if dns.is_response { "response" } else { "query" },
            &["dns_message_parsed"],
        );
        out.dns_names = dns.questions.iter().map(|q| q.name.clone()).collect();
        out.dns_names.extend(dns.answers.iter().cloned());
        out.dns_queries = dns.questions.iter().map(|q| q.name.clone()).collect();
        out.dns_answer_ips = dns.answer_ips.clone();
        out.dns_is_response = dns.is_response;
        out.dns_rcode = Some(dns.rcode);
        out.dns_qtype = dns
            .questions
            .first()
            .map(|q| dns_type_name(q.qtype).to_string());
        out.dns = Some(dns);
    }

    // --- QUIC --------------------------------------------------------------
    if udp && config.enable_quic_initial {
        if let Some(info) = parse_quic_with_fingerprints(client, fingerprints) {
            let confidence = if info.client_hello.is_some() {
                0.99
            } else if info.decrypted {
                0.94
            } else if info.is_initial {
                0.84
            } else if info.version != 0 {
                0.55
            } else {
                0.40
            };
            let mut evidence = vec![format!(
                "QUIC {} long-header type {} dcid={}",
                info.version_name,
                info.packet_type,
                short(&info.dcid, 16)
            )];
            if info.client_hello.is_some() {
                evidence.push("QUIC Initial decrypted; TLS ClientHello recovered".to_string());
            }
            add_directed(
                &mut out,
                "quic",
                CAT_ENCRYPTED,
                confidence,
                evidence,
                "client_to_server",
                if info.is_initial {
                    "initial"
                } else {
                    "long_header"
                },
                &["quic_header_parsed"],
            );
            if let Some(hello) = &info.client_hello {
                out.quic_ja4.clone_from(&hello.ja4);
                if out.sni.is_none() {
                    out.sni = hello.sni.clone();
                }
                if out.alpn.is_empty() {
                    out.alpn = hello.alpn.clone();
                }
                if let Some(sni) = &hello.sni {
                    out.evidence.push(format!("QUIC SNI: {sni}"));
                }
            }
            out.quic = Some(info);
        }
    }

    // --- SOCKS -------------------------------------------------------------
    if tcp {
        if let Some(info) = crate::protocols::socks::parse_socks_pair(client, server) {
            let protocol = if info.version == 5 {
                "socks5"
            } else {
                "socks4"
            };
            let complete_request = info.request_complete
                && matches!(
                    info.stage.as_str(),
                    "request"
                        | "connect_established"
                        | "bind_established"
                        | "udp_associate_established"
                        | "request_refused"
                );
            let confidence = if complete_request {
                0.97
            } else if info.stage == "request_incomplete" || info.stage == "invalid_request" {
                0.60
            } else {
                0.72
            };
            let mut evidence = vec![format!("SOCKS{} {}", info.version, info.stage)];
            if let Some(addr) = &info.address {
                evidence.push(format!(
                    "SOCKS{} target {}:{} ({})",
                    info.version,
                    addr,
                    info.port.unwrap_or_default(),
                    info.address_type
                ));
            }
            if let Some(method) = info.selected_method {
                evidence.push(format!("method selected 0x{method:02x}"));
            }
            if let Some(outcome) = &info.auth_outcome {
                evidence.push(format!(
                    "authentication outcome: {outcome} (secrets not retained)"
                ));
            }
            if let Some(reply) = &info.reply_name {
                evidence.push(format!("reply: {reply}"));
            }
            out.incomplete |= info.incomplete;
            let stage = info.stage.clone();
            add_directed(
                &mut out,
                protocol,
                CAT_PROXY,
                confidence,
                evidence,
                "client_to_server",
                &stage,
                if complete_request {
                    &["socks_request_complete"]
                } else {
                    &["socks_handshake_incomplete"]
                },
            );
            if let Some(last) = out.findings.iter_mut().find(|f| f.protocol == protocol) {
                // Only a complete, structurally valid request is eligible for
                // default automatic action. Greetings, method selection, auth
                // frames, truncated headers and replies are not.
                last.auto_action_eligible = complete_request;
            }
            out.socks = Some(info);
        }
    } else if udp {
        if let Some(info) = parse_socks(client, false) {
            add_directed(
                &mut out,
                "socks5-udp",
                CAT_PROXY,
                0.80,
                vec!["SOCKS5 UDP request header".to_string()],
                "client_to_server",
                "udp_datagram",
                &["socks_udp_shape_only"],
            );
            out.socks = Some(info);
        }
    }

    // --- Plaintext VLESS / Trojan -----------------------------------------
    if tcp {
        if let Some(info) = parse_vless(client) {
            let confidence = if info.uuid_v4_like { 0.95 } else { 0.84 };
            let mut evidence = vec![format!(
                "VLESS request version={} command={} target={}:{} ({})",
                info.version, info.command, info.address, info.port, info.address_type
            )];
            if info.addons_len > 0 {
                evidence.push(format!("VLESS addons length {}", info.addons_len));
            }
            add_directed(
                &mut out,
                "xray-vless",
                CAT_PROXY,
                confidence,
                evidence,
                "client_to_server",
                "request",
                &["vless_plaintext_header"],
            );
            out.vless = Some(info);
        }
        if let Some(info) = parse_trojan(client) {
            add_directed(
                &mut out,
                "trojan-plaintext",
                CAT_PROXY,
                0.97,
                vec![format!(
                    "Trojan request command={} target={}:{} ({})",
                    info.command, info.address, info.port, info.address_type
                )],
                "client_to_server",
                "request",
                &["trojan_plaintext_header"],
            );
            out.trojan = Some(info);
        }
    }

    // --- VPN / encrypted protocol structural recognition -------------------
    {
        use crate::protocols::vpn::{self, Transport, VpnObservation};
        let transport = match input.transport {
            IpProtocol::TCP => Transport::Tcp,
            IpProtocol::UDP => Transport::Udp,
            other => Transport::Other(other.0),
        };
        let add_obs = |out: &mut FlowAnalysis, obs: VpnObservation| {
            out.incomplete |= obs.incomplete;
            add_directed(
                out,
                obs.protocol,
                CAT_ENCRYPTED,
                obs.confidence,
                vec![obs.evidence],
                obs.direction,
                obs.stage,
                &[obs.reason_code],
            );
        };
        if tcp {
            for (data, direction) in [(client, "client_to_server"), (server, "server_to_client")] {
                if let Some(mut obs) = vpn::detect_ssh(data, transport) {
                    obs.direction = direction;
                    add_obs(&mut out, obs);
                }
                if let Some(obs) = vpn::detect_openvpn(data, transport) {
                    add_obs(&mut out, obs);
                }
            }
        } else if udp {
            let client_obs = [
                vpn::detect_wireguard(client, transport),
                vpn::detect_ikev2(client, transport),
                vpn::detect_openvpn(client, transport),
                vpn::detect_dtls(client, transport),
            ];
            let mut found = false;
            for obs in client_obs.into_iter().flatten() {
                found = true;
                add_obs(&mut out, obs);
            }
            if !found {
                for obs in [
                    vpn::detect_wireguard(server, transport),
                    vpn::detect_ikev2(server, transport),
                    vpn::detect_openvpn(server, transport),
                    vpn::detect_dtls(server, transport),
                ]
                .into_iter()
                .flatten()
                {
                    add_obs(&mut out, obs);
                }
            }
        }
        if let Some(obs) = vpn::detect_esp(client, transport) {
            add_obs(&mut out, obs);
        }
    }

    // --- Widely used application protocols (metadata only) -----------------
    {
        use crate::protocols::application::{self, Transport as AppTransport};
        let app_transport = match input.transport {
            IpProtocol::TCP => Some(AppTransport::Tcp),
            IpProtocol::UDP => Some(AppTransport::Udp),
            _ => None,
        };
        if let Some(transport) = app_transport {
            for (data, direction) in [(client, "client_to_server"), (server, "server_to_client")] {
                if let Some(obs) = application::detect(data, transport) {
                    out.incomplete |= obs.incomplete;
                    add_directed(
                        &mut out,
                        obs.protocol,
                        CAT_APPLICATION,
                        obs.confidence,
                        vec![obs.evidence],
                        direction,
                        obs.stage,
                        &[obs.reason_code],
                    );
                }
            }
        }
    }

    // --- Heuristics (never treated as proof) ------------------------------
    if config.enable_heuristics {
        if let Some(tls) = out.tls.clone() {
            tls_heuristics(&mut out, &tls, &input);
        }
        // Protocol-neutral opaque-stream observation. Only evaluated when no
        // stronger protocol parser recognized the flow; never port-based and
        // never attributed to a specific encrypted proxy. TLS/QUIC/HTTP/VPN
        // findings neither inflate this score nor receive confidence from it.
        if out.findings.is_empty() && matches!(input.transport, IpProtocol::TCP | IpProtocol::UDP) {
            let result = opaque::analyze(client, server, input.transport);
            if result.outcome == OpaqueOutcome::EncryptedAmbiguous && result.confidence > 0.0 {
                let mut finding = Finding::new(
                    result.protocol,
                    CAT_OBFUSCATION,
                    result.confidence,
                    result.evidence.clone(),
                )
                .with_direction("either")
                .with_stage("opaque_prefix")
                .with_reason("no_recognized_protocol_signature");
                for code in &result.reason_codes {
                    finding = finding.with_reason(code);
                }
                finding.limitation = crate::protocols::registry::lookup(result.protocol)
                    .map(|spec| spec.limitation.to_string())
                    .unwrap_or(finding.limitation);
                merge_finding(&mut out, finding);
            }
        }
    }

    finalize(&mut out);
    for finding in &mut out.findings {
        if finding.time_first_seen_ms == 0 {
            finding.time_first_seen_ms = input.observed_at_ms;
        }
    }
    out
}

fn merge_dns(client: Option<DnsInfo>, server: Option<DnsInfo>) -> Option<DnsInfo> {
    match (client, server) {
        (Some(client), Some(server)) => {
            // Prefer the response so answer IPs are captured, while preserving
            // questions from either direction if the response omits them.
            let (mut primary, secondary) = if server.is_response && !client.is_response {
                (server, client)
            } else if client.is_response && !server.is_response {
                (client, server)
            } else {
                (server, client)
            };
            if primary.questions.is_empty() {
                primary.questions = secondary.questions;
            }
            if primary.answers.is_empty() {
                primary.answers = secondary.answers;
                primary.answer_ips = secondary.answer_ips;
                primary.answer_names = secondary.answer_names;
            }
            Some(primary)
        }
        (Some(info), None) | (None, Some(info)) => Some(info),
        (None, None) => None,
    }
}

fn detect_dns(
    input: AnalysisInput<'_>,
    client: &[u8],
    server: &[u8],
    tcp: bool,
    udp: bool,
) -> Option<(DnsInfo, f32)> {
    if !tcp && !udp {
        return None;
    }
    let dns_port = input.server_port == 53
        || input.client_port == 53
        || input.server_port == 5353
        || input.client_port == 5353;
    if udp {
        if let Some(dns) = merge_dns(parse_dns(client, false), parse_dns(server, false)) {
            return Some((dns, if dns_port { 0.97 } else { 0.62 }));
        }
    }
    if tcp && dns_port {
        if let Some(dns) = merge_dns(parse_dns(client, true), parse_dns(server, true)) {
            return Some((dns, 0.95));
        }
    }
    None
}

fn tls_heuristics(out: &mut FlowAnalysis, tls: &TlsInfo, input: &AnalysisInput<'_>) {
    if tls.handshake != "client_hello" {
        return;
    }
    // Legacy 0x0303 only proves TLS 1.2 compatibility; TLS 1.3 requires the
    // supported_versions extension (0x0304) offered or negotiated.
    let tls13 = crate::protocols::tls::highest_offered_version(tls) == Some(0x0304)
        || tls.negotiated_version == Some(0x0304);
    let h2_alpn = tls.alpn.iter().any(|a| a == "h2");
    let mut score = 0.0f32;
    let mut evidence = Vec::new();
    if tls13 {
        score += 0.05;
        evidence.push("TLS 1.3 offered/negotiated via supported_versions".to_string());
    }
    if tls.grease_count > 0 {
        score += 0.06;
        evidence.push("GREASE values in ClientHello".to_string());
    }
    if h2_alpn && tls.alpn.len() >= 2 {
        score += 0.04;
        evidence.push("h2 + HTTP/1.1 ALPN mix".to_string());
    }
    if tls.session_id_len == 32 {
        score += 0.02;
        evidence.push("32-byte compatibility session ID".to_string());
    }
    if tls.ech_present {
        score += 0.02;
        evidence.push("ECH offered".to_string());
    }
    if score > 0.0 {
        score = (score + 0.06).min(0.28);
        evidence.push(
            "uTLS/REALITY also exhibit these features; ordinary browsers do too (weak indicator)"
                .to_string(),
        );
        add_directed(
            out,
            "reality-suspected",
            CAT_OBFUSCATION,
            score,
            evidence,
            "client_to_server",
            "client_hello",
            &["tls_mimicry_weak"],
        );
    }
    let total_bytes = input.client_bytes + input.server_bytes;
    if tls13 && input.duration_ms > 5_000 && total_bytes > 512 * 1024 {
        add_directed(
            out,
            "xtls-suspected",
            CAT_OBFUSCATION,
            0.15,
            vec![format!(
                "long-lived TLS 1.3 flow ({} bytes, {} ms); video/legitimate TLS also matches",
                total_bytes, input.duration_ms
            )],
            "either",
            "flow_behavior",
            &["long_lived_tls13_weak"],
        );
    }
}

fn add(
    out: &mut FlowAnalysis,
    protocol: &str,
    category: &str,
    confidence: f32,
    evidence: Vec<String>,
) {
    add_directed(
        out,
        protocol,
        category,
        confidence,
        evidence,
        "client_to_server",
        "",
        &[],
    );
}

#[allow(clippy::too_many_arguments)]
fn add_directed(
    out: &mut FlowAnalysis,
    protocol: &str,
    category: &str,
    confidence: f32,
    evidence: Vec<String>,
    direction: &str,
    stage: &str,
    reason_codes: &[&str],
) {
    let mut finding =
        Finding::new(protocol, category, confidence, evidence).with_direction(direction);
    if !stage.is_empty() {
        finding = finding.with_stage(stage);
    }
    for reason in reason_codes {
        finding = finding.with_reason(reason);
    }
    merge_finding(out, finding);
}

fn merge_finding(out: &mut FlowAnalysis, incoming: Finding) {
    let confidence = incoming.confidence.clamp(0.0, 1.0);
    if let Some(existing) = out
        .findings
        .iter_mut()
        .find(|f| f.protocol == incoming.protocol)
    {
        if confidence > existing.confidence {
            existing.confidence = confidence;
            existing.score = confidence;
            // The stronger observation supplies the stage/direction/reasons.
            existing.handshake_stage = incoming.handshake_stage;
            existing.direction = incoming.direction;
            existing.reason_codes = incoming.reason_codes;
            if !incoming.limitation.is_empty() {
                existing.limitation = incoming.limitation;
            }
        } else {
            for code in incoming.reason_codes {
                if !existing.reason_codes.contains(&code) {
                    existing.reason_codes.push(code);
                }
            }
        }
        existing.auto_action_eligible |= incoming.auto_action_eligible;
        for item in incoming.evidence {
            if !existing.evidence.contains(&item) {
                existing.evidence.push(item);
            }
        }
        if incoming.time_first_seen_ms != 0
            && (existing.time_first_seen_ms == 0
                || incoming.time_first_seen_ms < existing.time_first_seen_ms)
        {
            existing.time_first_seen_ms = incoming.time_first_seen_ms;
        }
        return;
    }
    let mut finding = incoming;
    finding.confidence = confidence;
    finding.score = confidence;
    out.findings.push(finding);
}

fn finalize(out: &mut FlowAnalysis) {
    let mut category_findings: BTreeMap<String, Vec<f32>> = BTreeMap::new();
    for finding in &mut out.findings {
        finding.confidence = finding.confidence.clamp(0.0, 1.0);
        finding.score = finding.confidence;
    }
    for finding in &out.findings {
        category_findings
            .entry(finding.category.clone())
            .or_default()
            .push(finding.confidence);
        if !out.detected_protocols.contains(&finding.protocol) {
            out.detected_protocols.push(finding.protocol.clone());
        }
        out.max_confidence = out.max_confidence.max(finding.confidence);
    }
    for (category, scores) in category_findings {
        out.category_scores.insert(category, noisy_or(&scores));
    }
    out.proxy_score = out.category_scores.get(CAT_PROXY).copied().unwrap_or(0.0);
    out.proxy_transport_score = out
        .category_scores
        .get(CAT_PROXY_TRANSPORT)
        .copied()
        .unwrap_or(0.0);
    out.obfuscation_score = out
        .category_scores
        .get(CAT_OBFUSCATION)
        .copied()
        .unwrap_or(0.0);
    out.findings.sort_by(|a, b| {
        b.confidence
            .partial_cmp(&a.confidence)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out.primary_protocol = out.findings.first().map(|f| f.protocol.clone());
    for finding in &out.findings {
        for evidence in &finding.evidence {
            if !out.evidence.contains(evidence) {
                out.evidence.push(evidence.clone());
            }
        }
    }
}

pub fn noisy_or(scores: &[f32]) -> f32 {
    let miss: f32 = scores
        .iter()
        .fold(1.0f32, |acc, score| acc * (1.0 - score.clamp(0.0, 1.0)));
    (1.0 - miss).clamp(0.0, 1.0)
}

fn after_headers(data: &[u8]) -> Option<&[u8]> {
    let end = data.windows(4).position(|w| w == b"\r\n\r\n")?;
    data.get(end + 4..)
}

fn short(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_string()
    } else {
        format!("{}…", &value[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::test_utils::client_hello;

    fn config() -> DetectionConfig {
        DetectionConfig::default()
    }

    fn input<'a>(client: &'a [u8], server: &'a [u8]) -> AnalysisInput<'a> {
        AnalysisInput {
            client_payload: client,
            server_payload: server,
            client_port: 50000,
            server_port: 443,
            transport: IpProtocol::TCP,
            duration_ms: 100,
            client_bytes: client.len() as u64,
            server_bytes: server.len() as u64,
            observed_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn classifies_benign_tls_without_proxy_finding() {
        let hello = client_hello("www.example.com", &["h2", "http/1.1"], 0x0304);
        let a = analyze(input(&hello, &[]), &config());
        assert!(a.detected_protocols.contains(&"tls".to_string()));
        assert_eq!(a.sni.as_deref(), Some("www.example.com"));
        assert_eq!(a.proxy_score, 0.0);
    }

    #[test]
    fn classifies_http_connect_as_proxy() {
        let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let a = analyze(input(request, &[]), &config());
        assert!(a.proxy_score > 0.9);
        assert!(a.detected_protocols.contains(&"http-connect".to_string()));
        let finding = a
            .findings
            .iter()
            .find(|f| f.protocol == "http-connect")
            .expect("http-connect finding");
        assert!(finding.auto_action_eligible);
    }

    #[test]
    fn incomplete_http_connect_is_not_auto_action_eligible() {
        let partial = b"CONNECT example.com:443 HTTP/1.1\r\n";
        let a = analyze(input(partial, &[]), &config());
        assert!(a.incomplete);
        if let Some(finding) = a.findings.iter().find(|f| f.protocol == "http-connect") {
            assert!(
                !finding.auto_action_eligible,
                "truncated CONNECT header block must not be eligible for automatic action"
            );
        }
    }

    #[test]
    fn classifies_socks5_and_extracts_request() {
        let mut data = vec![5, 1, 0, 5, 1, 0, 3, 11];
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&443u16.to_be_bytes());
        let a = analyze(input(&data, &[]), &config());
        assert!(a.detected_protocols.contains(&"socks5".to_string()));
        assert!(a.proxy_score > 0.9);
    }

    #[test]
    fn classifies_plaintext_vless() {
        let mut data = vec![0u8];
        data.extend_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        data.push(0);
        data.push(1);
        data.extend_from_slice(&443u16.to_be_bytes());
        data.push(2);
        data.push(11);
        data.extend_from_slice(b"example.com");
        let a = analyze(input(&data, &[]), &config());
        assert!(a.detected_protocols.contains(&"xray-vless".to_string()));
        assert!(a.proxy_score >= 0.9);
    }

    #[test]
    fn encrypted_tls_is_not_labelled_vmess() {
        let hello = client_hello("example.com", &["h2"], 0x0304);
        let a = analyze(input(&hello, &[]), &config());
        assert!(!a
            .detected_protocols
            .contains(&"vmess-suspected".to_string()));
        assert!(!a
            .detected_protocols
            .contains(&"opaque-encrypted-stream".to_string()));
        let tls = a.findings.iter().find(|f| f.protocol == "tls").unwrap();
        assert!(tls.confidence > 0.9);
        assert!(a.max_confidence <= 0.99 + f32::EPSILON);
    }

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            out.push((state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u8);
        }
        out
    }

    #[test]
    fn opaque_stream_is_neutral_port_independent_and_not_flagged() {
        let data = pseudo_random(1500, 12345);
        let mut a = input(&data, &[]);
        a.server_port = 39999;
        let a = analyze(a, &config());
        let finding = a
            .findings
            .iter()
            .find(|f| f.protocol == "opaque-encrypted-stream")
            .expect("opaque finding");
        assert_eq!(finding.category, CAT_OBFUSCATION);
        assert_eq!(finding.evidence_strength, "weak_heuristic");
        assert!(!finding.auto_action_eligible);
        assert!(!finding.is_auto_action_eligible());
        assert!(finding.confidence > 0.0 && finding.confidence <= 0.22);
        assert!(finding
            .reason_codes
            .iter()
            .any(|c| c == "opaque_port_independent"));
        assert!(!a
            .detected_protocols
            .contains(&"vmess-suspected".to_string()));
        assert!(!a
            .detected_protocols
            .contains(&"shadowsocks-suspected".to_string()));

        // Same payload on port 443 must have exactly the same confidence and
        // must not be upgraded to a VMess/Shadowsocks attribution.
        let mut b = input(&data, &[]);
        b.server_port = 443;
        let b = analyze(b, &config());
        let other = b
            .findings
            .iter()
            .find(|f| f.protocol == "opaque-encrypted-stream")
            .unwrap();
        assert!((finding.confidence - other.confidence).abs() < f32::EPSILON);
    }

    #[test]
    fn opaque_stream_supports_udp_without_protocol_attribution() {
        let data = pseudo_random(512, 777);
        let mut a = input(&data, &[]);
        a.transport = IpProtocol::UDP;
        a.server_port = 8388;
        let a = analyze(a, &config());
        let finding = a
            .findings
            .iter()
            .find(|f| f.protocol == "opaque-encrypted-stream")
            .expect("udp opaque finding");
        assert!(finding
            .reason_codes
            .iter()
            .any(|c| c == "opaque_udp_datagram_prefix"));
        assert!(!finding.auto_action_eligible);
        assert!(finding.confidence <= 0.22);
    }

    #[test]
    fn short_or_low_entropy_flows_do_not_emit_opaque_finding() {
        let short = pseudo_random(32, 1);
        let a = analyze(input(&short, &[]), &config());
        assert!(!a
            .detected_protocols
            .contains(&"opaque-encrypted-stream".to_string()));
        let text = b"hello world this is plain text repeated repeated repeated repeated repeated repeated repeated repeated repeated repeated repeated repeated";
        let a = analyze(input(text, &[]), &config());
        assert!(!a
            .detected_protocols
            .contains(&"opaque-encrypted-stream".to_string()));
    }

    #[test]
    fn findings_carry_registry_metadata_and_single_confidence() {
        let hello = client_hello("www.example.com", &["h2"], 0x0304);
        let a = analyze(input(&hello, &[]), &config());
        let tls = a.findings.iter().find(|f| f.protocol == "tls").unwrap();
        assert_eq!(tls.family, "tls");
        assert_eq!(tls.observed_layer, "tls");
        assert_eq!(tls.direction, "client_to_server");
        assert_eq!(tls.handshake_stage, "client_hello");
        assert_eq!(tls.evidence_strength, "deterministic_parser");
        assert_eq!(tls.score, tls.confidence);
        assert!(!tls.auto_action_eligible);
        assert_eq!(tls.time_first_seen_ms, 1_700_000_000_000);
        assert!(tls.limitation.contains("encrypted"));
        assert!(a.findings.iter().any(|f| f.protocol == "reality-suspected"));
        // The weak heuristic keeps its own low confidence and is not eligible
        // for automatic action.
        let reality = a
            .findings
            .iter()
            .find(|f| f.protocol == "reality-suspected")
            .unwrap();
        assert!(reality.confidence <= 0.28);
        assert!(!reality.is_auto_action_eligible());
        assert!(!reality.auto_action_eligible);
    }

    #[test]
    fn legacy_0x0303_alone_does_not_claim_tls13_heuristic() {
        let hello = client_hello("www.example.com", &["h2"], 0x0303);
        let a = analyze(input(&hello, &[]), &config());
        let reality = a
            .findings
            .iter()
            .find(|f| f.protocol == "reality-suspected")
            .unwrap();
        assert!(reality
            .evidence
            .iter()
            .all(|e| !e.contains("TLS 1.3 offered/negotiated")));
    }

    #[test]
    fn noisy_or_is_bounded() {
        assert!((noisy_or(&[0.5, 0.5]) - 0.75).abs() < 0.001);
        assert_eq!(noisy_or(&[]), 0.0);
    }

    #[test]
    fn compact_preserves_rule_snapshot_fields() {
        let hello = client_hello("www.example.com", &["h2"], 0x0304);
        let mut a = analyze(input(&hello, &[]), &config());
        let ja3 = a.tls.as_ref().and_then(|t| t.ja3_hash.clone());
        assert!(ja3.is_some());
        assert!(a.tls.as_ref().is_some_and(|t| t.ja3.is_some()));
        a.compact();
        assert_eq!(a.tls.as_ref().and_then(|t| t.ja3_hash.clone()), ja3);
        assert!(a.tls.as_ref().is_some_and(|t| t.ja3.is_some()));
        assert!(a.http.is_none());
        assert_eq!(a.sni.as_deref(), Some("www.example.com"));
        assert!(a.detected_protocols.contains(&"tls".to_string()));
    }

    #[test]
    fn tls_fingerprint_can_be_disabled() {
        let hello = client_hello("www.example.com", &["h2"], 0x0304);
        let mut cfg = config();
        cfg.enable_tls_fingerprint = false;
        let a = analyze(input(&hello, &[]), &cfg);
        let tls = a.tls.expect("tls metadata");
        assert!(tls.ja3.is_none());
        assert!(tls.ja3_hash.is_none());
    }

    #[test]
    fn popular_application_protocols_are_metadata_only_findings() {
        let mut smb = vec![0u8; 64];
        smb[0..4].copy_from_slice(b"\xfeSMB");
        let mut rdp = vec![0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0];
        rdp.extend_from_slice(&[0; 13]);
        let mut mysql_payload = vec![0x0a];
        mysql_payload.extend_from_slice(b"8.0.36\0");
        mysql_payload.extend_from_slice(&[1, 0, 0, 0]);
        mysql_payload.extend_from_slice(&[0; 8]);
        mysql_payload.push(0);
        mysql_payload.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut mysql = (mysql_payload.len() as u32).to_le_bytes()[..3].to_vec();
        mysql.push(0);
        mysql.extend_from_slice(&mysql_payload);
        let mut pg = vec![0, 0, 0, 24];
        pg.extend_from_slice(&196608u32.to_be_bytes());
        pg.extend_from_slice(b"user\0alice\0database\0db\0\0");
        let mut mqtt = vec![0x10, 0x0c, 0x00, 0x04];
        mqtt.extend_from_slice(b"MQTT");
        mqtt.extend_from_slice(&[4, 2, 0, 60, 0, 16]);
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 1;
        dhcp[1] = 1;
        dhcp[2] = 6;
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        dhcp.extend_from_slice(&[53, 1, 1, 255]);
        let mut stun = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[0x11; 12]);
        let mut snmp = vec![
            0x30, 0x1a, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x0d, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x02, 0x05, 0x00,
        ];
        snmp[1] = (snmp.len() - 2) as u8;
        let mut ntp = vec![0u8; 48];
        ntp[0] = 0x23;
        ntp[2] = 6;
        ntp[3] = 0xec;
        let mut tftp = vec![0x00, 0x01];
        tftp.extend_from_slice(b"file.txt\0octet\0");

        let tcp_cases: Vec<(&str, Vec<u8>)> = vec![
            ("ftp", b"220 (vsFTPd 3.0.5)\r\n".to_vec()),
            ("smtp", b"220 mail.example.com ESMTP Postfix\r\n".to_vec()),
            (
                "imap",
                b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n".to_vec(),
            ),
            ("pop3", b"+OK Dovecot ready.\r\n".to_vec()),
            ("smb", smb),
            ("rdp", rdp),
            ("vnc", b"RFB 003.008\n".to_vec()),
            ("telnet", vec![0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01]),
            (
                "sip",
                b"INVITE sip:bob@example.com SIP/2.0\r\n\r\n".to_vec(),
            ),
            (
                "rtsp",
                b"DESCRIBE rtsp://example.com/stream RTSP/1.0\r\n\r\n".to_vec(),
            ),
            ("mqtt", mqtt),
            ("redis", b"*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n".to_vec()),
            ("memcached", b"set key 0 60 5\r\nhello\r\n".to_vec()),
            ("mysql", mysql),
            ("postgresql", pg),
        ];
        for (protocol, payload) in tcp_cases {
            let a = analyze(input(&[], &payload), &config());
            let finding = a
                .findings
                .iter()
                .find(|f| f.protocol == protocol)
                .unwrap_or_else(|| panic!("missing {protocol}; got {:?}", a.detected_protocols));
            assert_eq!(finding.category, CAT_APPLICATION, "{protocol}");
            assert!(!finding.auto_action_eligible, "{protocol}");
            assert!(!finding.is_auto_action_eligible(), "{protocol}");
            assert!(crate::protocols::registry::lookup(protocol).is_some());
            assert_eq!(a.proxy_score, 0.0, "{protocol}");
        }

        let udp_cases: Vec<(&str, Vec<u8>)> = vec![
            ("ntp", ntp),
            ("dhcp", dhcp),
            ("tftp", tftp),
            ("snmp", snmp),
            ("stun", stun),
            ("sip", b"REGISTER sip:example.com SIP/2.0\r\n\r\n".to_vec()),
        ];
        for (protocol, payload) in udp_cases {
            let mut i = input(&payload, &[]);
            i.transport = IpProtocol::UDP;
            let a = analyze(i, &config());
            let finding = a
                .findings
                .iter()
                .find(|f| f.protocol == protocol)
                .unwrap_or_else(|| {
                    panic!("missing UDP {protocol}; got {:?}", a.detected_protocols)
                });
            assert_eq!(finding.category, CAT_APPLICATION, "{protocol}");
            assert!(!finding.auto_action_eligible, "{protocol}");
            assert_eq!(a.proxy_score, 0.0, "{protocol}");
        }
    }

    #[test]
    fn custom_detector_extends_classifier() {
        struct Custom;
        impl ProtocolDetector for Custom {
            fn name(&self) -> &'static str {
                "custom"
            }

            fn inspect(&self, _input: &AnalysisInput<'_>) -> Vec<Finding> {
                vec![Finding::new(
                    "custom-proxy",
                    CAT_PROXY,
                    0.8,
                    vec!["synthetic detector".into()],
                )]
            }
        }
        let mut classifier = Classifier::new();
        classifier.register(Custom);
        let hello = client_hello("www.example.com", &["h2"], 0x0304);
        let analysis = classifier.analyze(input(&hello, &[]), &config());
        assert!(analysis
            .detected_protocols
            .contains(&"custom-proxy".to_string()));
        assert!((analysis.proxy_score - 0.8).abs() < 0.001);
        assert_eq!(classifier.detector_names(), vec!["custom"]);
    }
}
