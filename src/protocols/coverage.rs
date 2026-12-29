//! Proxy-platform coverage matrix exposed through the API catalog and docs.
//!
//! V2Ray and Xray are platforms (multiple inner protocols and transports), not
//! single wire protocols. Shadowsocks AEAD/2022 encrypts its framing and
//! payloads. This table keeps the honest distinction between deterministic
//! passive recognition, ambiguous suspected signals, explicit endpoint-policy
//! enforcement and unsupported variants in one place so code, API, console and
//! documentation cannot drift.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CoverageEntry {
    /// Platform (`v2ray-xray`, `shadowsocks`).
    pub platform: &'static str,
    /// Variant / protocol + transport.
    pub variant: &'static str,
    /// Transport scope.
    pub transport: &'static str,
    /// Passive deterministic recognition, or `none` when encrypted/opaque.
    pub deterministic_recognition: &'static str,
    /// Weak/ambiguous observation signal, never proof or auto-block.
    pub suspected_signal: &'static str,
    /// Explicit operator-enrolled endpoint policy support.
    pub endpoint_policy_enforcement: &'static str,
    /// Known limitation / unsupported aspect.
    pub unsupported: &'static str,
}

pub const PROXY_COVERAGE: &[CoverageEntry] = &[
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VMess AEAD over TCP",
        transport: "tcp",
        deterministic_recognition: "none (AEAD-encrypted authentication/instruction headers)",
        suspected_signal: "opaque-encrypted-stream (weak, ambiguous, protocol-neutral)",
        endpoint_policy_enforcement: "supported (explicit destination/port/transport/source policy)",
        unsupported: "inner VMess protocol identification without keys; no default block from suspicion",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VMess over TLS",
        transport: "tcp",
        deterministic_recognition: "outer TLS handshake metadata only (tls); inner VMess concealed",
        suspected_signal: "outer tls metadata; no VMess attribution",
        endpoint_policy_enforcement: "supported",
        unsupported: "inner VMess identification inside TLS",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VMess over WebSocket",
        transport: "tcp",
        deterministic_recognition: "none for VMess; websocket handshake only when cleartext",
        suspected_signal: "websocket-transport (weak) when cleartext handshake is visible; inner VMess payload not separately scored",
        endpoint_policy_enforcement: "supported",
        unsupported: "no VMess-specific signature after WebSocket upgrade/TLS",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VMess over gRPC",
        transport: "tcp",
        deterministic_recognition: "none for VMess; grpc hint only when cleartext",
        suspected_signal: "http2/grpc-transport metadata when visible; inner VMess payload not separately scored",
        endpoint_policy_enforcement: "supported",
        unsupported: "HPACK/TLS hides gRPC metadata; no VMess attribution",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "Plaintext VLESS",
        transport: "tcp",
        deterministic_recognition: "deterministic plaintext header parser (xray-vless)",
        suspected_signal: "not applicable (deterministic when header visible)",
        endpoint_policy_enforcement: "supported",
        unsupported: "identifiers (UUID) are not persisted; encrypted VLESS is not visible",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VLESS over TLS",
        transport: "tcp",
        deterministic_recognition: "outer TLS metadata only; inner VLESS concealed",
        suspected_signal: "tls metadata; no inner attribution",
        endpoint_policy_enforcement: "supported",
        unsupported: "inner VLESS without decryption; no REALITY proof from TLS alone",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VLESS with REALITY",
        transport: "tcp",
        deterministic_recognition: "none; REALITY mirrors real TLS 1.3 sites",
        suspected_signal: "reality-suspected (weak, non-blocking) plus outer tls metadata",
        endpoint_policy_enforcement: "supported",
        unsupported: "no deterministic REALITY identification; browsers match the same TLS traits",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VLESS with XTLS Vision",
        transport: "tcp",
        deterministic_recognition: "none; encrypted TLS flow",
        suspected_signal: "xtls-suspected (weak, long-lived TLS 1.3 heuristic)",
        endpoint_policy_enforcement: "supported",
        unsupported: "TLS-in-TLS content is opaque; no inner protocol claim",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "VLESS over WebSocket / gRPC / XHTTP",
        transport: "tcp",
        deterministic_recognition: "none for VLESS; websocket/grpc/http metadata only when cleartext",
        suspected_signal: "websocket-transport/grpc-transport/http transport hints; inner VLESS payload not separately scored",
        endpoint_policy_enforcement: "supported",
        unsupported: "transport handshake is not proof; XHTTP inner protocol not decoded",
    },
    CoverageEntry {
        platform: "v2ray-xray",
        variant: "Trojan over TLS",
        transport: "tcp",
        deterministic_recognition: "plaintext Trojan header only when visible; TLS conceals it",
        suspected_signal: "outer tls metadata; no inner Trojan attribution",
        endpoint_policy_enforcement: "supported",
        unsupported: "Trojan-in-TLS inner identification; credential/hash never retained",
    },
    CoverageEntry {
        platform: "shadowsocks",
        variant: "Shadowsocks AEAD 2017 (AES-128-GCM / AES-256-GCM / ChaCha20-IETF-Poly1305) TCP",
        transport: "tcp",
        deterministic_recognition: "none (salt + encrypted chunk lengths/payloads)",
        suspected_signal: "opaque-encrypted-stream (weak, ambiguous, protocol-neutral)",
        endpoint_policy_enforcement: "supported",
        unsupported: "cipher/key validation without PSK; no protocol-specific Shadowsocks attribution",
    },
    CoverageEntry {
        platform: "shadowsocks",
        variant: "Shadowsocks AEAD 2017 UDP",
        transport: "udp",
        deterministic_recognition: "none (independent AEAD-protected datagrams)",
        suspected_signal: "opaque-encrypted-stream over datagram prefix (weak, ambiguous)",
        endpoint_policy_enforcement: "supported (UDP transport scope, IPv4/IPv6)",
        unsupported: "no reliable passive protocol signature; no auto-block",
    },
    CoverageEntry {
        platform: "shadowsocks",
        variant: "Shadowsocks AEAD-2022 (SIP022) TCP/UDP",
        transport: "tcp, udp",
        deterministic_recognition: "none (encrypted framing, authentication and UDP sessions)",
        suspected_signal: "opaque-encrypted-stream (weak, ambiguous, protocol-neutral)",
        endpoint_policy_enforcement: "supported",
        unsupported: "no passive key validation or protocol-specific signature",
    },
    CoverageEntry {
        platform: "shadowsocks",
        variant: "Shadowsocks 2022 extensible identity headers (SIP023)",
        transport: "tcp, udp",
        deterministic_recognition: "none (identity headers are encrypted/authenticated)",
        suspected_signal: "opaque-encrypted-stream (weak, ambiguous)",
        endpoint_policy_enforcement: "supported",
        unsupported: "identities cannot be verified without keys; not claimed",
    },
    CoverageEntry {
        platform: "shadowsocks",
        variant: "Shadowsocks with transport/obfuscation plugins (v2ray-plugin, simple-obfs, etc.)",
        transport: "tcp, udp",
        deterministic_recognition: "none (delegated to plugin transport; outer metadata only if cleartext/TLS)",
        suspected_signal: "tls/websocket metadata or opaque-encrypted-stream (weak)",
        endpoint_policy_enforcement: "supported",
        unsupported: "plugin-specific protocols are not parsed; endpoint policy is the reliable control",
    },
];

pub fn catalog_json() -> serde_json::Value {
    serde_json::to_value(PROXY_COVERAGE).unwrap_or_default()
}
