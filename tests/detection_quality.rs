//! Exact protocol/stage/action evaluation over the labelled synthetic fixture
//! set. This is a deterministic parser regression suite, not a claim about
//! Internet-wide accuracy; real lab sessions are evaluated separately.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Disposition {
    MustMonitor,
    MustNotMonitor,
}

struct Case {
    file: &'static str,
    family: &'static str,
    protocol: &'static str,
    stage: Option<&'static str>,
    disposition: Disposition,
    extra: ExtraCheck,
}

#[derive(Clone, Copy)]
enum ExtraCheck {
    None,
    NoSecrets,
    QueryStripped,
    TlsPair,
    ConnectAuthRequired,
    TupleReuse,
    MultiDatagram,
}

fn run_inspect(file: &str) -> (serde_json::Value, String) {
    let path = fixture(file);
    let output = Command::new(env!("CARGO_BIN_EXE_axion"))
        .arg("inspect")
        .arg("--pcap")
        .arg(&path)
        .arg("--json")
        .output()
        .expect("run inspect");
    assert!(
        output.status.success(),
        "inspect {} failed: {}",
        file,
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let report: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|err| {
        panic!(
            "inspect {file} did not return JSON: {err}: {}",
            &text[..text.len().min(400)]
        )
    });
    (report, text)
}

fn snapshot_findings(report: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if let Some(records) = report["flow_records"].as_array() {
        for record in records {
            if let Some(findings) = record["snapshot"]["findings"].as_array() {
                out.extend(findings.iter().cloned());
            }
        }
    }
    if out.is_empty() {
        if let Some(flows) = report["flows"].as_array() {
            for flow in flows {
                if let Some(findings) = flow["findings"].as_array() {
                    out.extend(findings.iter().cloned());
                }
            }
        }
    }
    out
}

fn flow_snapshots(report: &serde_json::Value) -> Vec<serde_json::Value> {
    if let Some(records) = report["flow_records"].as_array() {
        return records
            .iter()
            .filter_map(|record| {
                record["snapshot"]
                    .as_object()
                    .map(|_| record["snapshot"].clone())
            })
            .collect();
    }
    report["flows"].as_array().cloned().unwrap_or_default()
}

#[test]
fn labelled_fixture_exact_protocol_stage_and_disposition() {
    let cases = vec![
        Case {
            file: "benign_tls.pcap",
            family: "tls",
            protocol: "tls",
            stage: Some("client_hello"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_http.pcap",
            family: "http",
            protocol: "http1",
            stage: Some("request"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_dns.pcap",
            family: "dns",
            protocol: "dns",
            stage: Some("query"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "ipv4_fragmented_dns.pcap",
            family: "dns",
            protocol: "dns",
            stage: None,
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_http_absolute.pcap",
            family: "http_proxy_control",
            protocol: "http-forward",
            stage: Some("absolute_form_request"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_http_incomplete.pcap",
            family: "http_incomplete",
            protocol: "http1",
            stage: Some("request"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_tls_pair.pcap",
            family: "tls",
            protocol: "tls",
            stage: None,
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::TlsPair,
        },
        Case {
            file: "benign_ssh.pcap",
            family: "ssh",
            protocol: "ssh",
            stage: Some("identification"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_wireguard.pcap",
            family: "wireguard",
            protocol: "wireguard",
            stage: Some("handshake_initiation"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "benign_ikev2.pcap",
            family: "ipsec",
            protocol: "ikev2",
            stage: Some("ike_sa_init"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_socks4_ipv4.pcap",
            family: "socks",
            protocol: "socks4",
            stage: Some("request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_socks4a_hostname.pcap",
            family: "socks",
            protocol: "socks4",
            stage: Some("request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "negative_socks4_unterminated_user.pcap",
            family: "socks_control",
            protocol: "socks4",
            stage: Some("userid_incomplete"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_socks5.pcap",
            family: "socks",
            protocol: "socks5",
            stage: Some("request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_socks5_split.pcap",
            family: "socks",
            protocol: "socks5",
            stage: Some("connect_established"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_socks5_auth.pcap",
            family: "socks",
            protocol: "socks5",
            stage: Some("connect_established"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::NoSecrets,
        },
        Case {
            file: "proxy_socks5_udp_only.pcap",
            family: "socks_udp_control",
            protocol: "socks5-udp",
            stage: Some("udp_datagram"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_http_connect.pcap",
            family: "http_proxy",
            protocol: "http-connect",
            stage: Some("connect_request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_http_connect_success.pcap",
            family: "http_proxy",
            protocol: "http-connect",
            stage: Some("connect_established"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_http_connect_refused.pcap",
            family: "http_proxy",
            protocol: "http-connect",
            stage: Some("connect_auth_required"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::ConnectAuthRequired,
        },
        Case {
            file: "proxy_http_forward.pcap",
            family: "http_proxy",
            protocol: "http-forward",
            stage: Some("absolute_form_request"),
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::QueryStripped,
        },
        Case {
            file: "proxy_vless_plaintext.pcap",
            family: "vless",
            protocol: "xray-vless",
            stage: Some("request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "proxy_trojan_plaintext.pcap",
            family: "trojan",
            protocol: "trojan-plaintext",
            stage: Some("request"),
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::None,
        },
        Case {
            file: "dns_multi_datagram.pcap",
            family: "dns",
            protocol: "dns",
            stage: None,
            disposition: Disposition::MustNotMonitor,
            extra: ExtraCheck::MultiDatagram,
        },
        Case {
            file: "tcp_tuple_reuse.pcap",
            family: "flow_lifecycle",
            protocol: "http-connect",
            stage: None,
            disposition: Disposition::MustMonitor,
            extra: ExtraCheck::TupleReuse,
        },
    ];

    let mut failures = Vec::new();
    let mut families = std::collections::BTreeSet::new();
    let mut must_monitor_total = 0u32;
    let mut must_monitor_pass = 0u32;
    let mut must_not_monitor_total = 0u32;
    let mut must_not_monitor_pass = 0u32;

    for case in &cases {
        families.insert(case.family);
        if case.disposition == Disposition::MustMonitor {
            must_monitor_total += 1;
        } else {
            must_not_monitor_total += 1;
        }
        let (report, text) = run_inspect(case.file);
        let findings = snapshot_findings(&report);
        let snapshots = flow_snapshots(&report);
        let expected = findings.iter().find(|f| f["protocol"] == case.protocol);
        let Some(expected) = expected else {
            failures.push(format!(
                "{}: expected finding protocol {:?}, got {:?}",
                case.file,
                case.protocol,
                findings
                    .iter()
                    .filter_map(|f| f["protocol"].as_str())
                    .collect::<Vec<_>>()
            ));
            continue;
        };
        if let Some(stage) = case.stage {
            let actual_stage = expected["handshake_stage"].as_str().unwrap_or("");
            if actual_stage != stage {
                failures.push(format!(
                    "{}: expected stage {stage:?} for {}, got {actual_stage:?}",
                    case.file, case.protocol
                ));
            }
        }
        let monitored = snapshots.iter().any(|s| {
            s["action"] == "monitor"
                && s["matched_rule"] == "builtin:monitor-suspicion"
                && s["matched_protocol"] == case.protocol
        });
        let has_blocking_label = snapshots
            .iter()
            .any(|s| matches!(s["action"].as_str().unwrap_or("allow"), "drop" | "reject"));
        if has_blocking_label {
            failures.push(format!(
                "{}: detection-only inspect must never emit a blocking action; flows={}",
                case.file,
                serde_json::to_string(&snapshots).unwrap_or_default()
            ));
        }
        match case.disposition {
            Disposition::MustMonitor => {
                if monitored {
                    must_monitor_pass += 1;
                } else {
                    failures.push(format!(
                        "{}: expected builtin monitor on {}; flows={}",
                        case.file,
                        case.protocol,
                        serde_json::to_string(&snapshots).unwrap_or_default()
                    ));
                }
            }
            Disposition::MustNotMonitor => {
                if has_blocking_label {
                    failures.push(format!(
                        "{}: control traffic must never carry a blocking verdict; flows={}",
                        case.file,
                        serde_json::to_string(&snapshots).unwrap_or_default()
                    ));
                } else {
                    must_not_monitor_pass += 1;
                }
            }
        }
        match case.extra {
            ExtraCheck::None => {}
            ExtraCheck::NoSecrets => {
                for secret in ["usr1", "pwd1", "c2VjcmV0OnBhc3N3b3Jk"] {
                    if text.contains(secret) {
                        failures.push(format!(
                            "{}: leaked secret {secret:?} into report",
                            case.file
                        ));
                    }
                }
            }
            ExtraCheck::QueryStripped => {
                if text.contains("fixture-secret-token") || text.contains("c2VjcmV0OnBhc3N3b3Jk") {
                    failures.push(format!(
                        "{}: query/auth material leaked into report",
                        case.file
                    ));
                }
                if expected["confidence"].as_f64().unwrap_or(1.0) >= 0.9
                    || expected["auto_action_eligible"] == true
                {
                    failures.push(format!(
                        "{}: absolute-form evidence must stay low-confidence",
                        case.file
                    ));
                }
            }
            ExtraCheck::TlsPair => {
                let flow = snapshots.first().cloned().unwrap_or_default();
                if flow["tls_offered_version"] != "TLS 1.3"
                    || flow["tls_negotiated_version"] != "TLS 1.2"
                {
                    failures.push(format!(
                        "{}: expected offered TLS 1.3 / negotiated TLS 1.2, got {:?} / {:?}",
                        case.file, flow["tls_offered_version"], flow["tls_negotiated_version"]
                    ));
                }
                let reasons = expected["reason_codes"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if !reasons.iter().any(|r| r == "tls_version_paired") {
                    failures.push(format!("{}: missing tls_version_paired reason", case.file));
                }
            }
            ExtraCheck::ConnectAuthRequired => {
                let http1 = findings.iter().find(|f| f["protocol"] == "http1");
                let has_challenge = http1.is_some_and(|f| {
                    f["reason_codes"]
                        .as_array()
                        .is_some_and(|codes| codes.iter().any(|c| c == "proxy_auth_challenge"))
                });
                if !has_challenge {
                    failures.push(format!(
                        "{}: missing proxy_auth_challenge reason",
                        case.file
                    ));
                }
            }
            ExtraCheck::TupleReuse => {
                let records = report["flow_records"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if records.len() < 2 || !records.iter().any(|r| r["reason"] == "tuple_reuse") {
                    failures.push(format!(
                        "{}: expected a tuple_reuse finalized record plus the new flow, got {} records",
                        case.file,
                        records.len()
                    ));
                }
            }
            ExtraCheck::MultiDatagram => {
                let flow = snapshots.first().cloned().unwrap_or_default();
                if flow["datagrams_retained"].as_u64().unwrap_or(0) < 2 {
                    failures.push(format!(
                        "{}: expected bounded multi-datagram retention, got {}",
                        case.file, flow["datagrams_retained"]
                    ));
                }
            }
        }
    }
    let precision = must_monitor_pass as f64 / must_monitor_total.max(1) as f64;
    let negative_accuracy = must_not_monitor_pass as f64 / must_not_monitor_total.max(1) as f64;
    eprintln!(
        "synthetic exact fixture suite: cases={} families={} builtin-monitor={}/{} control-clean={}/{} precision={:.3} control_accuracy={:.3}",
        cases.len(), families.len(), must_monitor_pass, must_monitor_total, must_not_monitor_pass, must_not_monitor_total, precision, negative_accuracy
    );
    assert!(
        failures.is_empty(),
        "detection quality failures:\n  - {}",
        failures.join("\n  - ")
    );
    assert_eq!(must_monitor_pass, must_monitor_total);
    assert_eq!(must_not_monitor_pass, must_not_monitor_total);
}

#[test]
fn opaque_encrypted_streams_are_neutral_port_independent_and_not_monitored() {
    for file in [
        "opaque_tcp_nonstandard.pcap",
        "opaque_tcp_segmented.pcap",
        "opaque_udp.pcap",
    ] {
        let (report, text) = run_inspect(file);
        let findings = snapshot_findings(&report);
        let opaque = findings
            .iter()
            .find(|f| f["protocol"] == "opaque-encrypted-stream")
            .unwrap_or_else(|| {
                panic!("{file}: missing opaque-encrypted-stream finding; got {findings:?}")
            });
        assert_eq!(opaque["category"], "obfuscation", "{file}");
        assert_eq!(opaque["evidence_strength"], "weak_heuristic", "{file}");
        assert_eq!(opaque["auto_action_eligible"], false, "{file}");
        assert!(
            opaque["confidence"].as_f64().unwrap_or(1.0) <= 0.22,
            "{file}: opaque confidence must stay bounded"
        );
        let reasons = opaque["reason_codes"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            reasons.iter().any(|r| r == "opaque_port_independent"),
            "{file}: missing port-independent reason"
        );
        assert!(
            findings.iter().all(|f| f["protocol"] != "vmess-suspected"),
            "{file}: opaque streams must not be attributed to VMess"
        );
        assert!(
            findings
                .iter()
                .all(|f| f["protocol"] != "shadowsocks-suspected"),
            "{file}: no unjustified Shadowsocks-specific finding"
        );
        let snapshots = flow_snapshots(&report);
        assert!(
            snapshots.iter().all(|s| !matches!(
                s["action"].as_str().unwrap_or("allow"),
                "drop" | "reject" | "monitor"
            )),
            "{file}: weak opaque suspicion must not trigger the builtin monitor"
        );
        if file == "opaque_tcp_segmented.pcap" {
            assert!(text.contains("opaque_tcp_reassembled_prefix"));
        }
        if file == "opaque_udp.pcap" {
            assert!(text.contains("opaque_udp_datagram_prefix"));
        }
    }
    // Short/low-entropy control must not emit the opaque finding.
    let (_, text) = run_inspect("opaque_low_entropy.pcap");
    assert!(!text.contains("opaque-encrypted-stream"));
}

#[test]
fn segmented_plaintext_vless_remains_deterministic() {
    let (report, _) = run_inspect("proxy_vless_split.pcap");
    let findings = snapshot_findings(&report);
    let vless = findings
        .iter()
        .find(|f| f["protocol"] == "xray-vless")
        .expect("xray-vless finding after reassembly");
    assert_eq!(vless["auto_action_eligible"], true);
}

#[test]
fn replay_is_deterministic_and_finalizes_every_flow() {
    let (report_a, _) = run_inspect("proxy_socks5_split.pcap");
    let (report_b, _) = run_inspect("proxy_socks5_split.pcap");
    assert_eq!(report_a["flow_records"], report_b["flow_records"]);
    assert_eq!(report_a["events"], report_b["events"]);
    assert_eq!(
        report_a["finalized_total"].as_u64(),
        Some(report_a["flow_records"].as_array().unwrap().len() as u64)
    );
    assert_eq!(report_a["finalized_dropped"].as_u64(), Some(0));
}
