//! Bounded DNS-to-flow correlation between Pi-hole query observations and
//! Axion flow metadata.
//!
//! Correlations are supporting evidence only. They are never fed into the rule
//! engine, automatic blocking or NFQUEUE verdicts. Each association is labelled
//! `confirmed` or `inferred` and carries explicit evidence and caveats so
//! operators can see how the link was established.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::flow::FlowSnapshot;
use crate::integrations::pihole::PiHoleQuery;

pub const MAX_CORRELATION_FLOWS: usize = 2000;
pub const MAX_CORRELATION_QUERIES: usize = 2000;
pub const MAX_CORRELATION_RESULTS: usize = 500;
pub const MAX_ASSOCIATION_WINDOW_MS: i64 = 15 * 60 * 1000;
pub const CLOCK_SKEW_ALLOWANCE_MS: i64 = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlowDnsCorrelation {
    pub flow_id: u64,
    pub query_id: Option<i64>,
    pub domain: String,
    pub client_ip: String,
    pub resolved_ips: Vec<String>,
    pub dns_timestamp_ms: u64,
    pub flow_started_ms: u64,
    pub time_delta_ms: i64,
    /// `confirmed` means Axion observed a DNS answer for this domain resolving
    /// to the flow's destination IP for the same client. Everything else is
    /// `inferred` from SNI/host, client and timing.
    pub association: String,
    pub confidence: f32,
    pub evidence: Vec<String>,
    pub caveats: Vec<String>,
    pub protocol: String,
    pub detected_protocols: Vec<String>,
    pub sni: Option<String>,
    pub flow_confidence: f32,
    pub flow_action: String,
    pub matched_rule: Option<String>,
    pub pihole_status: Option<String>,
    pub pihole_blocked: bool,
    pub simulated: bool,
}

#[derive(Debug, Clone)]
struct ObservedDns {
    flow_id: u64,
    domain: String,
    client_ip: String,
    ips: Vec<String>,
}

fn normalize_domain(raw: &str) -> Option<String> {
    let value = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        None
    } else {
        Some(value)
    }
}

fn is_dns_transport(flow: &FlowSnapshot) -> bool {
    flow.detected_protocols.iter().any(|p| p == "dns")
        || matches!(flow.server_port, 53 | 5353)
        || matches!(flow.client_port, 53 | 5353)
}

fn parse_ip(value: &str) -> Option<std::net::IpAddr> {
    value.parse().ok()
}

fn same_ip(a: &str, b: &str) -> bool {
    match (parse_ip(a), parse_ip(b)) {
        (Some(a), Some(b)) => a == b,
        _ => !a.is_empty() && a == b,
    }
}

fn age_confidence(base: f32, age_ms: i64) -> f32 {
    if age_ms <= 60_000 {
        base
    } else if age_ms <= 300_000 {
        base - 0.10
    } else {
        base - 0.20
    }
}

fn format_age(age_ms: i64) -> String {
    let secs = age_ms.max(0) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Correlate cached Pi-hole queries against retained flow snapshots. The
/// computation is bounded: at most [`MAX_CORRELATION_FLOWS`] flows and
/// [`MAX_CORRELATION_QUERIES`] queries are considered and at most
/// [`MAX_CORRELATION_RESULTS`] associations are returned.
pub fn correlate(
    queries: &[PiHoleQuery],
    flows: &[FlowSnapshot],
    simulated: bool,
) -> Vec<FlowDnsCorrelation> {
    if queries.is_empty() || flows.is_empty() {
        return Vec::new();
    }

    // Bound and normalize inputs deterministically (most recent first).
    let mut flow_refs: Vec<&FlowSnapshot> = flows.iter().collect();
    flow_refs.sort_by_key(|flow| std::cmp::Reverse(flow.last_seen_ms));
    flow_refs.truncate(MAX_CORRELATION_FLOWS);

    let mut query_refs: Vec<&PiHoleQuery> = queries.iter().collect();
    query_refs.sort_by_key(|query| std::cmp::Reverse(query.time_ms));
    query_refs.truncate(MAX_CORRELATION_QUERIES);

    // Extract wire-observed DNS resolutions (Axion's own DNS parser).
    let mut observed: Vec<ObservedDns> = Vec::new();
    for flow in &flow_refs {
        if !is_dns_transport(flow) || flow.dns_answer_ips.is_empty() {
            continue;
        }
        let dns_client = if flow.server_port == 53 || flow.server_port == 5353 {
            flow.client_ip.clone()
        } else if flow.client_port == 53 || flow.client_port == 5353 {
            flow.server_ip.clone()
        } else {
            flow.client_ip.clone()
        };
        for name in &flow.dns_queries {
            let Some(domain) = normalize_domain(name) else {
                continue;
            };
            observed.push(ObservedDns {
                flow_id: flow.id,
                domain: domain.clone(),
                client_ip: dns_client.clone(),
                ips: flow.dns_answer_ips.clone(),
            });
        }
    }
    let mut observed_by_domain: HashMap<String, Vec<&ObservedDns>> = HashMap::new();
    let mut domains_by_ip: HashMap<String, HashSet<String>> = HashMap::new();
    for item in &observed {
        observed_by_domain
            .entry(item.domain.clone())
            .or_default()
            .push(item);
        for ip in &item.ips {
            domains_by_ip
                .entry(ip.clone())
                .or_default()
                .insert(item.domain.clone());
        }
    }

    // Index non-DNS traffic flows by SNI/host and destination IP.
    let mut by_domain: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_ip: HashMap<String, Vec<usize>> = HashMap::new();
    let traffic: Vec<&FlowSnapshot> = flow_refs
        .iter()
        .copied()
        .filter(|flow| !is_dns_transport(flow))
        .collect();
    for (index, flow) in traffic.iter().enumerate() {
        if let Some(sni) = flow.sni.as_deref().and_then(normalize_domain) {
            by_domain.entry(sni).or_default().push(index);
        }
        if let Some(host) = flow.http_host.as_deref().and_then(normalize_domain) {
            let entry = by_domain.entry(host).or_default();
            if !entry.contains(&index) {
                entry.push(index);
            }
        }
        by_ip.entry(flow.server_ip.clone()).or_default().push(index);
    }

    let mut best: HashMap<(u64, String), FlowDnsCorrelation> = HashMap::new();
    for query in &query_refs {
        let Some(domain) = normalize_domain(&query.domain) else {
            continue;
        };
        if query.time_ms == 0 {
            continue;
        }
        let resolutions = observed_by_domain.get(&domain).cloned().unwrap_or_default();
        let mut candidates: Vec<usize> = Vec::new();
        if let Some(ids) = by_domain.get(&domain) {
            candidates.extend(ids.iter().copied());
        }
        for resolution in &resolutions {
            for ip in &resolution.ips {
                if let Some(ids) = by_ip.get(ip) {
                    for id in ids {
                        if !candidates.contains(id) {
                            candidates.push(*id);
                        }
                    }
                }
            }
        }
        for index in candidates {
            let flow = traffic[index];
            let delta = flow.started_ms as i64 - query.time_ms as i64;
            if !(-CLOCK_SKEW_ALLOWANCE_MS..=MAX_ASSOCIATION_WINDOW_MS).contains(&delta) {
                continue;
            }
            let age_ms = delta.max(0);
            let sni_match = flow
                .sni
                .as_deref()
                .and_then(normalize_domain)
                .is_some_and(|sni| sni == domain);
            let host_match = flow
                .http_host
                .as_deref()
                .and_then(normalize_domain)
                .is_some_and(|host| host == domain);
            let name_match = sni_match || host_match;
            let client_match =
                !query.client_ip.is_empty() && same_ip(&query.client_ip, &flow.client_ip);

            let matching_resolutions: Vec<&ObservedDns> = resolutions
                .iter()
                .copied()
                .filter(|resolution| resolution.ips.iter().any(|ip| same_ip(ip, &flow.server_ip)))
                .collect();
            let ip_match = !matching_resolutions.is_empty();
            let wire_client_match = matching_resolutions
                .iter()
                .any(|resolution| same_ip(&resolution.client_ip, &flow.client_ip));
            if !ip_match && !name_match {
                continue;
            }

            let mut resolved_ips: Vec<String> = Vec::new();
            for resolution in &resolutions {
                for ip in &resolution.ips {
                    if !resolved_ips.contains(ip) {
                        resolved_ips.push(ip.clone());
                    }
                }
            }
            resolved_ips.sort();
            resolved_ips.truncate(16);

            let mut evidence: Vec<String> = Vec::new();
            let mut caveats: Vec<String> = Vec::new();
            let query_label = query
                .id
                .map(|id| format!("#{id}"))
                .unwrap_or_else(|| "record".to_string());
            evidence.push(format!(
                "Pi-hole query {query_label} for {domain} type {} from {} status {} at {}",
                query.query_type,
                if query.client_ip.is_empty() {
                    "unknown client"
                } else {
                    query.client_ip.as_str()
                },
                query.status,
                query.time_ms
            ));
            evidence.push(format!(
                "Flow #{} ({} -> {}) started {} after the DNS query",
                flow.id,
                flow.client,
                flow.server,
                format_age(age_ms)
            ));
            if let Some(resolution) = matching_resolutions.first() {
                evidence.push(format!(
                    "Axion observed DNS answer for {domain}: {} (DNS flow #{}, client {})",
                    resolution.ips.join(", "),
                    resolution.flow_id,
                    resolution.client_ip
                ));
            }
            if name_match {
                if sni_match {
                    evidence.push(format!("TLS SNI matches queried domain {domain}"));
                } else {
                    evidence.push(format!("HTTP host matches queried domain {domain}"));
                }
            }
            if client_match {
                evidence.push(format!(
                    "Flow client {} matches Pi-hole client",
                    flow.client_ip
                ));
            }
            if !flow.detected_protocols.is_empty() {
                evidence.push(format!(
                    "DPI protocols: {}; policy action: {}",
                    flow.detected_protocols.join(", "),
                    flow.action
                ));
            }

            let shared_ip_domains = domains_by_ip
                .get(&flow.server_ip)
                .map(|domains| domains.len())
                .unwrap_or(0);
            let shared_ip = shared_ip_domains > 1;

            let mut association = "inferred".to_string();
            let mut confidence: f32;
            if ip_match && wire_client_match && client_match && (!shared_ip || name_match) {
                association = "confirmed".to_string();
                confidence = age_confidence(0.96, age_ms);
            } else if ip_match && wire_client_match && !client_match {
                confidence = age_confidence(0.55, age_ms);
                caveats.push(
                    "Pi-hole query client differs from the flow client; possible NAT, proxy or shared DNS client."
                        .to_string(),
                );
            } else if ip_match && !wire_client_match {
                confidence = age_confidence(0.45, age_ms);
                caveats.push(
                    "DNS answer was observed from a different client than the flow; possible NAT or shared cache."
                        .to_string(),
                );
            } else if name_match && client_match {
                confidence = age_confidence(0.78, age_ms);
            } else if name_match {
                confidence = age_confidence(0.32, age_ms);
                caveats.push(
                    "Client IP differs between Pi-hole query and flow; possible NAT, shared resolver or unrelated client."
                        .to_string(),
                );
            } else {
                // Shared destination IP without an SNI/host match.
                confidence = age_confidence(0.42, age_ms);
                caveats.push(
                    "No SNI/host match; association relies on a shared destination IP and timing."
                        .to_string(),
                );
            }

            if shared_ip {
                caveats.push(format!(
                    "Shared destination IP: observed DNS answers map {} distinct domains to {}; SNI/client checks reduce ambiguity but CDN/shared hosting remains possible.",
                    shared_ip_domains, flow.server_ip
                ));
                confidence -= 0.08;
            }
            if resolved_ips.is_empty() {
                caveats.push(
                    "Resolved destination IP is not available from the Pi-hole query API; association is inferred from SNI/client/timing."
                        .to_string(),
                );
            } else if !ip_match && name_match {
                caveats.push(format!(
                    "Flow destination {} does not match observed DNS answers [{}]; possible CDN/shared hosting, alternate cache or fronting.",
                    flow.server_ip,
                    resolved_ips.join(", ")
                ));
                confidence -= 0.12;
            }
            if age_ms > 60_000 {
                caveats.push(format!(
                    "Query is {} older than the flow; the DNS answer may be cached (caching/TTL may explain the gap; TTL is not exposed by the API).",
                    format_age(age_ms)
                ));
            }
            if query.blocked {
                caveats.push(format!(
                    "Pi-hole reported the query as blocked ({}); the observed flow does not prove blocking succeeded or failed.",
                    query.status
                ));
                confidence -= 0.08;
            }
            if flow.incomplete {
                caveats.push(
                    "Flow classification was incomplete; additional metadata may change this association."
                        .to_string(),
                );
                confidence -= 0.10;
            }
            if age_ms > 0 && age_ms <= CLOCK_SKEW_ALLOWANCE_MS {
                // no caveat for normal small delay
            }
            if delta < 0 {
                caveats.push(format!(
                    "Flow started {} before the Pi-hole query timestamp; clock skew or pre-existing cache is possible.",
                    format_age(-delta)
                ));
            }
            confidence = confidence.clamp(0.05, 0.99);
            if association == "confirmed" && !client_match {
                association = "inferred".to_string();
            }

            let result = FlowDnsCorrelation {
                flow_id: flow.id,
                query_id: query.id,
                domain: domain.clone(),
                client_ip: flow.client_ip.clone(),
                resolved_ips: resolved_ips.clone(),
                dns_timestamp_ms: query.time_ms,
                flow_started_ms: flow.started_ms,
                time_delta_ms: delta,
                association: association.clone(),
                confidence,
                evidence,
                caveats,
                protocol: flow.protocol.clone(),
                detected_protocols: flow.detected_protocols.clone(),
                sni: flow.sni.clone(),
                flow_confidence: flow.confidence,
                flow_action: flow.action.clone(),
                matched_rule: flow.matched_rule.clone(),
                pihole_status: Some(query.status.clone()),
                pihole_blocked: query.blocked,
                simulated,
            };
            let key = (flow.id, domain.clone());
            let replace = match best.get(&key) {
                Some(existing) => {
                    result.confidence > existing.confidence
                        || (result.confidence == existing.confidence
                            && result.dns_timestamp_ms > existing.dns_timestamp_ms)
                }
                None => true,
            };
            if replace {
                best.insert(key, result);
            }
        }
    }

    let mut results: Vec<FlowDnsCorrelation> = best.into_values().collect();
    results.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.dns_timestamp_ms.cmp(&a.dns_timestamp_ms))
            .then_with(|| a.flow_id.cmp(&b.flow_id))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    results.truncate(MAX_CORRELATION_RESULTS);
    results
}

/// Correlate for a single flow without scanning the whole retained table.
pub fn correlate_flow(
    queries: &[PiHoleQuery],
    flow: &FlowSnapshot,
    simulated: bool,
) -> Vec<FlowDnsCorrelation> {
    correlate(queries, std::slice::from_ref(flow), simulated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowSnapshot;
    use std::collections::BTreeMap;

    fn flow(id: u64, sni: Option<&str>, server_ip: &str) -> FlowSnapshot {
        FlowSnapshot {
            id,
            traffic_source: "live".to_string(),
            interface: None,
            zone: None,
            client: "192.0.2.10:50000".to_string(),
            server: format!("{server_ip}:443"),
            client_ip: "192.0.2.10".to_string(),
            client_port: 50000,
            server_ip: server_ip.to_string(),
            server_port: 443,
            protocol: "tcp".to_string(),
            started_ms: 1_000_500,
            last_seen_ms: 1_001_000,
            duration_ms: 500,
            packets: 3,
            client_packets: 2,
            server_packets: 1,
            client_bytes: 300,
            server_bytes: 200,
            total_bytes: 500,
            packet_sizes: [0; 8],
            detected_protocols: vec!["tls".to_string()],
            primary_protocol: Some("tls".to_string()),
            confidence: 0.99,
            proxy_score: 0.0,
            incomplete: false,
            sni: sni.map(str::to_string),
            alpn: vec!["h2".to_string()],
            dns_names: Vec::new(),
            dns_queries: Vec::new(),
            dns_answer_ips: Vec::new(),
            tls_ja3: None,
            tls_ja3_string: None,
            tls_ja3s: None,
            tls_ja3s_string: None,
            tls_ja4: None,
            quic_ja4: None,
            tls_version: Some("TLS 1.3".to_string()),
            tls_offered_version: Some("TLS 1.3".to_string()),
            tls_negotiated_version: None,
            tls_cipher_count: 5,
            tls_extension_count: 7,
            tls_grease_count: 1,
            tls_grease: None,
            tls_ech_present: false,
            http_method: None,
            http_host: None,
            http_target: None,
            dns_qtype: None,
            categories: BTreeMap::new(),
            evidence: Vec::new(),
            action: "allow".to_string(),
            matched_rule: None,
            matched_protocol: None,
            matched_confidence: None,
            reason_codes: Vec::new(),
            blocked: false,
            closed: false,
            dns_correlations: Vec::new(),
            findings: Vec::new(),
            datagrams_retained: 0,
            datagrams_dropped: 0,
            datagrams_truncated: 0,
            first_finding_ms: None,
            first_decision_ms: None,
            action_transitions: Vec::new(),
        }
    }

    fn dns_flow(id: u64, domain: &str, answer_ip: &str, time_ms: u64) -> FlowSnapshot {
        let mut f = flow(id, None, "198.51.100.53");
        f.protocol = "udp".to_string();
        f.client_port = 53000;
        f.server_port = 53;
        f.server = "198.51.100.53:53".to_string();
        f.started_ms = time_ms;
        f.last_seen_ms = time_ms + 20;
        f.detected_protocols = vec!["dns".to_string()];
        f.dns_queries = vec![domain.to_string()];
        f.dns_answer_ips = vec![answer_ip.to_string()];
        f
    }

    fn query(id: i64, domain: &str, client: &str, time_ms: u64, status: &str) -> PiHoleQuery {
        PiHoleQuery {
            id: Some(id),
            time_ms,
            query_type: "A".to_string(),
            domain: domain.to_string(),
            cname: None,
            status: status.to_string(),
            client_ip: client.to_string(),
            client_name: None,
            dnssec: None,
            reply_type: Some("IP".to_string()),
            reply_time_seconds: Some(0.01),
            upstream: None,
            blocked: matches!(status, "GRAVITY" | "REGEX" | "DENYLIST"),
        }
    }

    #[test]
    fn confirmed_when_wire_dns_answer_and_client_match() {
        let flows = vec![
            flow(1, Some("www.example.com"), "198.51.100.20"),
            dns_flow(2, "www.example.com", "198.51.100.20", 1_000_100),
        ];
        let queries = vec![query(
            10,
            "www.example.com",
            "192.0.2.10",
            1_000_000,
            "FORWARDED",
        )];
        let results = correlate(&queries, &flows, false);
        assert_eq!(results.len(), 1);
        let c = &results[0];
        assert_eq!(c.flow_id, 1);
        assert_eq!(c.association, "confirmed");
        assert!(c.confidence > 0.9);
        assert_eq!(c.resolved_ips, vec!["198.51.100.20"]);
        assert!(c.evidence.iter().any(|e| e.contains("observed DNS answer")));
        assert!(!c.simulated);
    }

    #[test]
    fn inferred_from_sni_and_client_without_resolved_ip() {
        let flows = vec![flow(1, Some("www.example.com"), "198.51.100.20")];
        let queries = vec![query(
            11,
            "www.example.com",
            "192.0.2.10",
            1_000_000,
            "CACHE",
        )];
        let results = correlate(&queries, &flows, false);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].association, "inferred");
        assert!(results[0].confidence < 0.85);
        assert!(results[0]
            .caveats
            .iter()
            .any(|c| c.contains("not available from the Pi-hole query API")));
    }

    #[test]
    fn shared_ip_is_flagged_and_downgraded_without_sni() {
        let flows = vec![
            flow(1, None, "198.51.100.20"),
            dns_flow(2, "a.example.com", "198.51.100.20", 1_000_050),
            dns_flow(3, "b.example.com", "198.51.100.20", 1_000_060),
        ];
        let queries = vec![query(
            12,
            "a.example.com",
            "192.0.2.10",
            1_000_000,
            "FORWARDED",
        )];
        let results = correlate(&queries, &flows, false);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].association, "inferred");
        assert!(results[0]
            .caveats
            .iter()
            .any(|c| c.contains("Shared destination IP")));
    }

    #[test]
    fn nat_client_mismatch_is_inferred_with_caveat() {
        let flows = vec![flow(1, Some("www.example.com"), "198.51.100.20")];
        let queries = vec![query(
            13,
            "www.example.com",
            "192.0.2.1",
            1_000_000,
            "FORWARDED",
        )];
        let results = correlate(&queries, &flows, false);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].association, "inferred");
        assert!(results[0].confidence < 0.5);
        assert!(results[0]
            .caveats
            .iter()
            .any(|c| c.contains("possible NAT") || c.contains("Client IP differs")));
    }

    #[test]
    fn caching_window_and_stale_queries_are_bounded() {
        let flows = vec![flow(1, Some("www.example.com"), "198.51.100.20")];
        let near = vec![query(
            14,
            "www.example.com",
            "192.0.2.10",
            1_000_000,
            "FORWARDED",
        )];
        let far = vec![query(
            15,
            "www.example.com",
            "192.0.2.10",
            1_000_000 - MAX_ASSOCIATION_WINDOW_MS as u64 - 1,
            "FORWARDED",
        )];
        assert_eq!(correlate(&far, &flows, false).len(), 0);
        let cached = vec![query(
            16,
            "www.example.com",
            "192.0.2.10",
            1_000_500 - 400_000,
            "CACHE",
        )];
        let results = correlate(&cached, &flows, false);
        assert_eq!(results.len(), 1);
        assert!(results[0].caveats.iter().any(|c| c.contains("cached")));
        let _ = near;
    }

    #[test]
    fn blocked_query_never_claims_enforcement_and_dns_flows_are_not_targets() {
        let flows = vec![
            dns_flow(2, "ads.example.com", "203.0.113.9", 1_000_000),
            flow(3, Some("ads.example.com"), "203.0.113.9"),
        ];
        let queries = vec![query(
            17,
            "ads.example.com",
            "192.0.2.10",
            1_000_000,
            "GRAVITY",
        )];
        let results = correlate(&queries, &flows, false);
        assert!(results.iter().all(|r| r.flow_id != 2));
        assert_eq!(results.len(), 1);
        assert!(results[0].pihole_blocked);
        assert!(results[0]
            .caveats
            .iter()
            .any(|c| c.contains("does not prove blocking")));
    }

    #[test]
    fn correlation_output_is_bounded_and_simulated_is_propagated() {
        let mut flows = Vec::new();
        let mut queries = Vec::new();
        for i in 0..800u64 {
            flows.push(flow(
                i + 1,
                Some(&format!("d{i}.example.com")),
                "198.51.100.20",
            ));
            queries.push(query(
                i as i64,
                &format!("d{i}.example.com"),
                "192.0.2.10",
                1_000_000,
                "FORWARDED",
            ));
        }
        let results = correlate(&queries, &flows, true);
        assert!(results.len() <= MAX_CORRELATION_RESULTS);
        assert!(results.iter().all(|r| r.simulated));
    }
}
