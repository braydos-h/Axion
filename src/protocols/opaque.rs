//! Bounded, protocol-neutral analysis of opaque encrypted streams.
//!
//! VMess AEAD, Shadowsocks AEAD/2022, encrypted VLESS/Trojan transports and
//! other encrypted proxies all present as high-entropy application payloads.
//! Without session keys or an observable handshake they cannot be distinguished
//! from one another (or from benign encrypted application data). This module
//! therefore deliberately reports *one* ambiguous, protocol-neutral signal
//! (`opaque-encrypted-stream`) and never attributes it to VMess or Shadowsocks.
//!
//! Properties:
//! - No port or hostname input: port-independent by construction.
//! - Works on TCP and UDP payload prefixes supplied by the flow tracker's
//!   bounded reassembly/datagram window, so segmented TCP streams and multiple
//!   UDP datagrams are analyzed through their contiguous bounded prefix.
//! - Bounded CPU/memory: at most [`MAX_OPAQUE_SAMPLE_BYTES`] bytes per direction
//!   are inspected with fixed-size histograms and no per-flow heap allocation.
//! - Explicit outcomes for insufficient data and low-entropy/structured input.
//! - Confidence is intentionally low and never triggers the built-in monitor.

use serde::Serialize;

use super::plaintext_proxy::byte_entropy;
use crate::packet::IpProtocol;

/// Stable finding/registry identifier for the protocol-neutral stream signal.
pub const OPAQUE_PROTOCOL_ID: &str = "opaque-encrypted-stream";

/// Maximum bytes inspected per direction.
pub const MAX_OPAQUE_SAMPLE_BYTES: usize = 4096;

/// Minimum bytes before making any encrypted-stream statement.
pub const MIN_OPAQUE_SAMPLE_BYTES: usize = 96;

/// Shannon entropy threshold (bits per byte) over the bounded sample.
pub const HIGH_ENTROPY_BITS: f32 = 7.45;

/// Maximum confidence this heuristic can ever emit.
pub const MAX_OPAQUE_CONFIDENCE: f32 = 0.22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpaqueOutcome {
    /// Too few bytes have been observed to make any statement.
    InsufficientData,
    /// Encrypted or not, the observed prefix is low-entropy/structured enough
    /// that no opaque-encrypted-stream finding is warranted.
    StructuredOrLowEntropy,
    /// High-entropy, otherwise-unrecognized traffic. Ambiguous by definition:
    /// consistent with encrypted proxies and benign encrypted payloads.
    EncryptedAmbiguous,
}

#[derive(Debug, Clone, Serialize)]
pub struct OpaqueAnalysis {
    pub outcome: OpaqueOutcome,
    pub protocol: &'static str,
    pub confidence: f32,
    pub reason_codes: Vec<String>,
    pub evidence: Vec<String>,
    pub sample_bytes: usize,
    pub client_entropy: f32,
    pub server_entropy: f32,
    pub transport: &'static str,
    /// Always true: an opaque stream cannot be attributed to a specific proxy.
    pub ambiguous: bool,
    /// Always true: no destination/source port was consulted.
    pub port_independent: bool,
}

#[derive(Debug, Clone, Copy)]
struct SampleStats {
    bytes: usize,
    entropy: f32,
    printable_ratio: f32,
    truncated: bool,
}

fn sample_stats(data: &[u8]) -> SampleStats {
    let visible = &data[..data.len().min(MAX_OPAQUE_SAMPLE_BYTES)];
    if visible.is_empty() {
        return SampleStats {
            bytes: 0,
            entropy: 0.0,
            printable_ratio: 0.0,
            truncated: false,
        };
    }
    let mut counts = [0u32; 256];
    let mut printable = 0usize;
    for &byte in visible {
        counts[byte as usize] += 1;
        if byte == b'\t' || byte == b'\n' || byte == b'\r' || (0x20..=0x7e).contains(&byte) {
            printable += 1;
        }
    }
    let len = visible.len() as f32;
    let mut entropy = 0.0f32;
    for count in counts {
        if count > 0 {
            let p = count as f32 / len;
            entropy -= p * p.log2();
        }
    }
    SampleStats {
        bytes: visible.len(),
        entropy: if visible.len() >= 64 {
            entropy
        } else {
            byte_entropy(visible)
        },
        printable_ratio: printable as f32 / len,
        truncated: data.len() > MAX_OPAQUE_SAMPLE_BYTES,
    }
}

fn looks_structured(stats: &SampleStats) -> bool {
    // Text/JSON/HTTP/config/data with mostly printable bytes is not an opaque
    // encrypted stream. High entropy requires a nearly uniform byte histogram;
    // printable ASCII alone caps around 6.5 bits/byte, so a very high printable
    // ratio with entropy near the threshold indicates structured/encoded data
    // (base64, HTML, logs) rather than opaque ciphertext.
    stats.printable_ratio > 0.85 && stats.entropy < 7.90
}

fn transport_name(transport: IpProtocol) -> &'static str {
    match transport {
        IpProtocol::TCP => "tcp",
        IpProtocol::UDP => "udp",
        other => other.as_str(),
    }
}

/// Analyze a flow's bounded client/server payload prefixes.
///
/// The function is pure, deterministic, bounded and allocation-light. It is
/// called only when no stronger protocol parser has already recognized the
/// flow, so TLS/QUIC/HTTP/VPN findings never inflate this score and this score
/// never inflates theirs.
pub fn analyze(client: &[u8], server: &[u8], transport: IpProtocol) -> OpaqueAnalysis {
    let transport_name = transport_name(transport);
    let client_stats = sample_stats(client);
    let server_stats = sample_stats(server);
    let (primary, secondary) = if client_stats.bytes >= server_stats.bytes {
        (client_stats, server_stats)
    } else {
        (server_stats, client_stats)
    };

    if primary.bytes == 0 {
        return OpaqueAnalysis {
            outcome: OpaqueOutcome::InsufficientData,
            protocol: OPAQUE_PROTOCOL_ID,
            confidence: 0.0,
            reason_codes: vec!["opaque_insufficient_data".to_string()],
            evidence: Vec::new(),
            sample_bytes: 0,
            client_entropy: client_stats.entropy,
            server_entropy: server_stats.entropy,
            transport: transport_name,
            ambiguous: true,
            port_independent: true,
        };
    }

    if primary.bytes < MIN_OPAQUE_SAMPLE_BYTES {
        return OpaqueAnalysis {
            outcome: OpaqueOutcome::InsufficientData,
            protocol: OPAQUE_PROTOCOL_ID,
            confidence: 0.0,
            reason_codes: vec!["opaque_insufficient_data".to_string()],
            evidence: vec![format!(
                "only {} bytes available in the larger direction; need at least {} for an opaque-stream observation",
                primary.bytes, MIN_OPAQUE_SAMPLE_BYTES
            )],
            sample_bytes: primary.bytes,
            client_entropy: client_stats.entropy,
            server_entropy: server_stats.entropy,
            transport: transport_name,
            ambiguous: true,
            port_independent: true,
        };
    }

    // Small samples have a lower empirical entropy ceiling (at most
    // log2(sample_bytes) for distinct bytes). Normalize the threshold for
    // short/segmented prefixes so a 96-512 byte ciphertext prefix is still
    // observable while staying bounded, without lowering it for full samples.
    let required_entropy = HIGH_ENTROPY_BITS.min((primary.bytes as f32).log2() * 0.88);
    if primary.entropy < required_entropy || looks_structured(&primary) {
        return OpaqueAnalysis {
            outcome: OpaqueOutcome::StructuredOrLowEntropy,
            protocol: OPAQUE_PROTOCOL_ID,
            confidence: 0.0,
            reason_codes: vec!["opaque_not_high_entropy".to_string()],
            evidence: vec![format!(
                "observed {} prefix is below the opaque high-entropy threshold (entropy {:.2} bits/byte, printable {:.0}%)",
                transport_name,
                primary.entropy,
                primary.printable_ratio * 100.0
            )],
            sample_bytes: primary.bytes,
            client_entropy: client_stats.entropy,
            server_entropy: server_stats.entropy,
            transport: transport_name,
            ambiguous: true,
            port_independent: true,
        };
    }

    let client_threshold = HIGH_ENTROPY_BITS.min((client_stats.bytes as f32).log2() * 0.88);
    let server_threshold = HIGH_ENTROPY_BITS.min((server_stats.bytes as f32).log2() * 0.88);
    let both_directions = client_stats.bytes >= MIN_OPAQUE_SAMPLE_BYTES
        && server_stats.bytes >= MIN_OPAQUE_SAMPLE_BYTES
        && client_stats.entropy >= client_threshold
        && server_stats.entropy >= server_threshold
        && !looks_structured(&client_stats)
        && !looks_structured(&server_stats);

    let mut confidence = 0.12f32;
    let mut reason_codes = vec![
        "opaque_encrypted_stream".to_string(),
        "opaque_no_protocol_signature".to_string(),
        "opaque_ambiguous_with_benign_encrypted".to_string(),
        "opaque_port_independent".to_string(),
    ];
    let mut evidence = vec![format!(
        "opaque high-entropy {} stream (entropy {:.2} bits/byte over {}-byte bounded sample); protocol-neutral, not VMess/Shadowsocks identification",
        transport_name, primary.entropy, primary.bytes
    )];
    if primary.bytes >= 512 {
        confidence += 0.03;
    }
    if both_directions {
        confidence += 0.03;
        reason_codes.push("opaque_bidirectional_high_entropy".to_string());
        evidence.push(format!(
            "both directions are high-entropy (client {:.2}, server {:.2} bits/byte)",
            client_stats.entropy, server_stats.entropy
        ));
    }
    if primary.truncated || secondary.truncated {
        reason_codes.push("opaque_sample_bounded".to_string());
        evidence.push(format!(
            "analysis sampled at most {MAX_OPAQUE_SAMPLE_BYTES} bytes per direction"
        ));
    }
    if transport == IpProtocol::UDP {
        reason_codes.push("opaque_udp_datagram_prefix".to_string());
    } else if transport == IpProtocol::TCP {
        reason_codes.push("opaque_tcp_reassembled_prefix".to_string());
    }

    let confidence = confidence.clamp(0.0, MAX_OPAQUE_CONFIDENCE);
    OpaqueAnalysis {
        outcome: OpaqueOutcome::EncryptedAmbiguous,
        protocol: OPAQUE_PROTOCOL_ID,
        confidence,
        reason_codes,
        evidence,
        sample_bytes: primary.bytes,
        client_entropy: client_stats.entropy,
        server_entropy: server_stats.entropy,
        transport: transport_name,
        ambiguous: true,
        port_independent: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            // xorshift64* deterministic high-entropy bytes (test only).
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            out.push((value >> 32) as u8);
        }
        out
    }

    #[test]
    fn insufficient_data_abstains() {
        let data = pseudo_random(32, 7);
        let result = analyze(&data, &[], IpProtocol::TCP);
        assert_eq!(result.outcome, OpaqueOutcome::InsufficientData);
        assert_eq!(result.confidence, 0.0);
        assert!(result
            .reason_codes
            .contains(&"opaque_insufficient_data".to_string()));
    }

    #[test]
    fn structured_text_is_not_opaque() {
        let text =
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n".repeat(4);
        let result = analyze(&text, &[], IpProtocol::TCP);
        assert_eq!(result.outcome, OpaqueOutcome::StructuredOrLowEntropy);
        assert_eq!(result.confidence, 0.0);
    }

    #[test]
    fn high_entropy_tcp_is_neutral_and_low_confidence() {
        let data = pseudo_random(2048, 42);
        let result = analyze(&data, &[], IpProtocol::TCP);
        assert_eq!(result.outcome, OpaqueOutcome::EncryptedAmbiguous);
        assert_eq!(result.protocol, OPAQUE_PROTOCOL_ID);
        assert!(result.confidence >= 0.12 && result.confidence <= MAX_OPAQUE_CONFIDENCE);
        assert!(result.ambiguous && result.port_independent);
        assert!(result
            .reason_codes
            .contains(&"opaque_encrypted_stream".to_string()));
        assert!(result
            .reason_codes
            .contains(&"opaque_ambiguous_with_benign_encrypted".to_string()));
        assert!(result.evidence.iter().all(|e| !e.contains("VMess is")));
    }

    #[test]
    fn high_entropy_udp_is_supported_and_bounded() {
        let data = pseudo_random(16 * 1024, 99);
        let result = analyze(&data, &[], IpProtocol::UDP);
        assert_eq!(result.outcome, OpaqueOutcome::EncryptedAmbiguous);
        assert_eq!(result.transport, "udp");
        assert!(result.sample_bytes <= MAX_OPAQUE_SAMPLE_BYTES);
        assert!(result
            .reason_codes
            .contains(&"opaque_sample_bounded".to_string()));
        assert!(result
            .reason_codes
            .contains(&"opaque_udp_datagram_prefix".to_string()));
    }

    #[test]
    fn bidirectional_streams_add_evidence_but_stay_below_monitor_threshold() {
        let client = pseudo_random(1024, 1);
        let server = pseudo_random(1024, 2);
        let result = analyze(&client, &server, IpProtocol::TCP);
        assert!(result
            .reason_codes
            .contains(&"opaque_bidirectional_high_entropy".to_string()));
        assert!(result.confidence <= MAX_OPAQUE_CONFIDENCE);
        assert!(result.confidence < 0.5);
    }

    #[test]
    fn segmentation_after_reassembly_matches_single_buffer() {
        // The flow layer supplies contiguous reassembled bytes; analysis must
        // depend only on that prefix regardless of where segment boundaries were.
        let data = pseudo_random(1500, 5);
        let whole = analyze(&data, &[], IpProtocol::TCP);
        let mut reconstructed = Vec::new();
        for chunk in data.chunks(37) {
            reconstructed.extend_from_slice(chunk);
        }
        let after = analyze(&reconstructed, &[], IpProtocol::TCP);
        assert_eq!(whole.outcome, after.outcome);
        assert!((whole.confidence - after.confidence).abs() < f32::EPSILON);
        assert_eq!(whole.sample_bytes, after.sample_bytes);
    }

    #[test]
    fn server_direction_can_supply_sample_when_client_is_short() {
        let client = pseudo_random(32, 3);
        let server = pseudo_random(256, 4);
        let result = analyze(&client, &server, IpProtocol::TCP);
        assert_eq!(result.outcome, OpaqueOutcome::EncryptedAmbiguous);
        assert_eq!(result.sample_bytes, 256);
    }

    #[test]
    fn arbitrary_prefix_lengths_are_bounded_and_never_panic() {
        let data = pseudo_random(5000, 9);
        for len in [
            0usize, 1, 2, 63, 64, 95, 96, 127, 255, 256, 511, 512, 4095, 4096, 5000,
        ] {
            for server_len in [0usize, 32, 256, 4096] {
                for transport in [IpProtocol::TCP, IpProtocol::UDP, IpProtocol(50)] {
                    let result = analyze(&data[..len], &data[..server_len], transport);
                    assert!(result.sample_bytes <= MAX_OPAQUE_SAMPLE_BYTES);
                    assert!(result.confidence <= MAX_OPAQUE_CONFIDENCE);
                    assert!(result.port_independent && result.ambiguous);
                    assert_eq!(
                        result.outcome == OpaqueOutcome::EncryptedAmbiguous,
                        result.confidence > 0.0
                    );
                }
            }
        }
    }
}
