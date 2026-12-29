//! Shared protocol registry.
//!
//! Single source of truth for protocol IDs, families, observed layers,
//! evidence strength, limitations and default auto-action eligibility. The
//! engine, API catalog, console, documentation and tests are generated from or
//! validated against this table so a label can never drift between projects.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ProtocolSpec {
    /// Stable protocol ID used by findings, rules and APIs.
    pub id: &'static str,
    /// Broad family used in evaluations and confusion matrices.
    pub family: &'static str,
    /// Observed protocol layer (`transport`, `tls`, `http`, `dns`, `proxy`,
    /// `application`, `vpn`, `heuristic`).
    pub layer: &'static str,
    /// Default finding category.
    pub category: &'static str,
    /// `deterministic_parser`, `structural_heuristic` or `weak_heuristic`.
    pub evidence_strength: &'static str,
    /// True only for complete, observable client-to-server proxy requests that
    /// may trigger the built-in automatic block without an explicit rule.
    pub auto_action_eligible: bool,
    /// What remains unknown even when this protocol is observed.
    pub limitation: &'static str,
    pub description: &'static str,
}

pub static PROTOCOLS: &[ProtocolSpec] = &[
    ProtocolSpec {
        id: "tls",
        family: "tls",
        layer: "tls",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "TLS application payloads remain encrypted; SNI may be absent with ECH or resumption.",
        description: "TLS ClientHello/ServerHello metadata (versions offered vs negotiated, SNI, ALPN).",
    },
    ProtocolSpec {
        id: "tls-in-connect",
        family: "tls",
        layer: "tls",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Only visible when the inner TLS handshake follows the CONNECT header in the observed stream.",
        description: "TLS handshake observed after an HTTP CONNECT header.",
    },
    ProtocolSpec {
        id: "http1",
        family: "http",
        layer: "http",
        category: "http",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Only cleartext HTTP/1.x headers are visible; bodies and TLS payloads are not retained.",
        description: "HTTP/1.x request or response header block.",
    },
    ProtocolSpec {
        id: "http-connect",
        family: "http_proxy",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: true,
        limitation: "A CONNECT request does not prove the tunnel was established or what protocol is inside.",
        description: "HTTP CONNECT proxy request (attempt; success/refusal tracked separately).",
    },
    ProtocolSpec {
        id: "http-forward",
        family: "http_proxy",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "An origin server can legally receive absolute-form requests; forwarding is not proof.",
        description: "HTTP absolute-form request target consistent with a forward proxy request.",
    },
    ProtocolSpec {
        id: "http2",
        family: "http",
        layer: "http",
        category: "http",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "HPACK-encoded headers are bounded and mostly opaque.",
        description: "HTTP/2 connection preface or SETTINGS frame.",
    },
    ProtocolSpec {
        id: "websocket",
        family: "http",
        layer: "http",
        category: "http",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Upgrade headers are visible; frames after the handshake are opaque.",
        description: "HTTP WebSocket upgrade handshake.",
    },
    ProtocolSpec {
        id: "websocket-transport",
        family: "proxy",
        layer: "transport",
        category: "proxy_transport",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "WebSocket is a common proxy transport but also a normal web feature; never proof alone.",
        description: "WebSocket handshake usable as a proxy transport.",
    },
    ProtocolSpec {
        id: "grpc",
        family: "http",
        layer: "http",
        category: "http",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "Only a cleartext application/grpc literal is observed; encrypted gRPC is opaque.",
        description: "Cleartext HTTP/2 gRPC hint.",
    },
    ProtocolSpec {
        id: "grpc-transport",
        family: "proxy",
        layer: "transport",
        category: "proxy_transport",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "gRPC is a supported proxy transport and normal RPC transport; never proof alone.",
        description: "gRPC hint usable as a proxy transport.",
    },
    ProtocolSpec {
        id: "dns",
        family: "dns",
        layer: "dns",
        category: "dns",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Encrypted DNS (DoT/DoH) does not expose query names.",
        description: "DNS query/response metadata.",
    },
    ProtocolSpec {
        id: "quic",
        family: "quic",
        layer: "tls",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Only Initial metadata is decrypted/reassembled; application payloads stay encrypted.",
        description: "QUIC v1/v2 Initial or long-header metadata.",
    },
    ProtocolSpec {
        id: "socks4",
        family: "socks",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: true,
        limitation: "Only a complete SOCKS4/4a request is proof; hostname resolution and tunnel success are not.",
        description: "SOCKS4/4a CONNECT or BIND request.",
    },
    ProtocolSpec {
        id: "socks5",
        family: "socks",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: true,
        limitation: "A greeting or isolated failure is weaker; complete request stage is required for auto action.",
        description: "SOCKS5 negotiation, request or reply stage.",
    },
    ProtocolSpec {
        id: "socks5-udp",
        family: "socks",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "An isolated UDP header shape does not prove a SOCKS5 UDP association without control correlation.",
        description: "SOCKS5 UDP request header.",
    },
    ProtocolSpec {
        id: "xray-vless",
        family: "vless",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: true,
        limitation: "Plaintext VLESS header only; VLESS inside TLS/REALITY is encrypted and not claimed.",
        description: "Plaintext VLESS request header.",
    },
    ProtocolSpec {
        id: "trojan-plaintext",
        family: "trojan",
        layer: "proxy",
        category: "proxy",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: true,
        limitation: "Plaintext Trojan header only; Trojan inside TLS is opaque.",
        description: "Plaintext Trojan request header.",
    },
    ProtocolSpec {
        id: "opaque-encrypted-stream",
        family: "opaque",
        layer: "heuristic",
        category: "obfuscation",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "High-entropy encrypted streams (VMess, Shadowsocks, encrypted VLESS/Trojan and benign encrypted data) are indistinguishable without keys or an observable handshake; never proof and never auto-blocked. Use explicit scoped rules or verified endpoint policies for enforcement.",
        description: "Protocol-neutral opaque encrypted TCP/UDP stream observation (bounded, port-independent, ambiguous).",
    },
    ProtocolSpec {
        id: "vmess-suspected",
        family: "vmess",
        layer: "heuristic",
        category: "obfuscation",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "Deprecated legacy identifier retained for rule/API compatibility. New findings are emitted as opaque-encrypted-stream; rules referencing vmess-suspected are migrated to match it. VMess is not identified.",
        description: "Legacy VMess-suspected identifier (deprecated alias of opaque-encrypted-stream; not emitted).",
    },
    ProtocolSpec {
        id: "reality-suspected",
        family: "reality",
        layer: "heuristic",
        category: "obfuscation",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "REALITY mirrors a real TLS 1.3 site; short of endpoint context it is indistinguishable from ordinary TLS.",
        description: "TLS 1.3 traits compatible with REALITY/utls (weak; ordinary browsers match).",
    },
    ProtocolSpec {
        id: "xtls-suspected",
        family: "vless",
        layer: "heuristic",
        category: "obfuscation",
        evidence_strength: "weak_heuristic",
        auto_action_eligible: false,
        limitation: "Long-lived TLS 1.3 flows are common for video and downloads; never proof.",
        description: "Long-lived high-volume TLS 1.3 flow (weak heuristic).",
    },
    ProtocolSpec {
        id: "wireguard",
        family: "wireguard",
        layer: "vpn",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Only the outer handshake structure is visible; peer identity and inner traffic are encrypted.",
        description: "WireGuard outer handshake message (types 1-4).",
    },
    ProtocolSpec {
        id: "openvpn",
        family: "openvpn",
        layer: "vpn",
        category: "encrypted",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "OpenVPN control-channel opcodes are recognizable only before TLS wrapping; data channel is opaque.",
        description: "OpenVPN control or data-channel packet structure.",
    },
    ProtocolSpec {
        id: "ikev2",
        family: "ipsec",
        layer: "vpn",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Negotiation metadata only; ESP data is not decrypted and established state is not proven.",
        description: "IKEv2 header and exchange type (including NAT-T port 4500).",
    },
    ProtocolSpec {
        id: "ssh",
        family: "ssh",
        layer: "application",
        category: "encrypted",
        evidence_strength: "deterministic_parser",
        auto_action_eligible: false,
        limitation: "Banner/identification only; forwarded traffic inside SSH is opaque.",
        description: "SSH protocol identification string exchange.",
    },
    ProtocolSpec {
        id: "dtls",
        family: "dtls",
        layer: "tls",
        category: "encrypted",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "DTLS handshake records are visible; application data is encrypted.",
        description: "DTLS handshake record header.",
    },
    ProtocolSpec {
        id: "esp",
        family: "ipsec",
        layer: "vpn",
        category: "encrypted",
        evidence_strength: "structural_heuristic",
        auto_action_eligible: false,
        limitation: "IP protocol 50 alone is not proof of an established IPsec session.",
        description: "IPsec ESP transport (IP protocol 50).",
    },
];

pub fn lookup(id: &str) -> Option<&'static ProtocolSpec> {
    PROTOCOLS.iter().find(|spec| spec.id == id)
}

/// Migrate legacy protocol selector identifiers to their current canonical ID.
///
/// Existing rule/config files that select `vmess-suspected` continue to match
/// the new protocol-neutral `opaque-encrypted-stream` finding instead of being
/// silently attributed to VMess. The legacy registry entry remains for API
/// consumers that enumerate historical IDs.
pub fn canonical_id(id: &str) -> &str {
    if id.eq_ignore_ascii_case("vmess-suspected") {
        crate::protocols::opaque::OPAQUE_PROTOCOL_ID
    } else {
        id
    }
}

/// Legacy-to-current protocol selector aliases exposed in the API catalog.
pub fn legacy_aliases_json() -> serde_json::Value {
    serde_json::json!({
        "vmess-suspected": crate::protocols::opaque::OPAQUE_PROTOCOL_ID
    })
}

pub fn ids() -> Vec<&'static str> {
    PROTOCOLS.iter().map(|spec| spec.id).collect()
}

/// Registry as JSON for the API catalog and generated docs/UI checks.
pub fn catalog_json() -> serde_json::Value {
    serde_json::to_value(PROTOCOLS).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_ids_are_unique_and_nonempty() {
        let mut seen = HashSet::new();
        for spec in PROTOCOLS {
            assert!(!spec.id.is_empty());
            assert!(seen.insert(spec.id), "duplicate protocol id {}", spec.id);
            assert!(!spec.family.is_empty());
            assert!(!spec.limitation.is_empty());
        }
    }

    #[test]
    fn only_direct_observable_proxy_parsers_are_auto_eligible() {
        for spec in PROTOCOLS {
            if spec.auto_action_eligible {
                assert_eq!(spec.category, "proxy", "{}", spec.id);
                assert_eq!(
                    spec.evidence_strength, "deterministic_parser",
                    "{}",
                    spec.id
                );
            }
            if matches!(
                spec.id,
                "tls"
                    | "quic"
                    | "websocket-transport"
                    | "reality-suspected"
                    | "xtls-suspected"
                    | "opaque-encrypted-stream"
                    | "vmess-suspected"
            ) {
                assert!(!spec.auto_action_eligible, "{}", spec.id);
            }
        }
    }

    #[test]
    fn legacy_vmess_selector_migrates_to_opaque_encrypted_stream() {
        assert_eq!(canonical_id("vmess-suspected"), "opaque-encrypted-stream");
        assert_eq!(canonical_id("VMESS-SUSPECTED"), "opaque-encrypted-stream");
        assert_eq!(
            canonical_id("opaque-encrypted-stream"),
            "opaque-encrypted-stream"
        );
        assert!(lookup("opaque-encrypted-stream").is_some());
        assert!(lookup("shadowsocks-suspected").is_none());
    }
}
