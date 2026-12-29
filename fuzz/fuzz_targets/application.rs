#![no_main]

use axion::packet::IpProtocol;
use axion::protocols::opaque::{self, OpaqueOutcome};
use axion::protocols::{dns, http, http2, plaintext_proxy, quic, socks, tls, vpn};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for tcp in [false, true] {
        if let Some(info) = dns::parse_dns(data, tcp) {
            assert_eq!(info.tcp, tcp);
            assert!(info.questions.len() <= 32);
            assert!(info.answers.len() <= 32);
        }
        if let Some(info) = socks::parse_socks(data, tcp) {
            assert!(matches!(info.version, 4 | 5));
            assert!(!info.request_complete || !info.incomplete);
        }
    }
    let (client, server) = data.split_at(data.len() / 2);
    let _ = socks::parse_socks_pair(client, server);
    let _ = http::parse_http(data);
    let _ = http2::parse_http2(data);
    let _ = plaintext_proxy::parse_vless(data);
    let _ = plaintext_proxy::parse_trojan(data);
    for transport in [IpProtocol::TCP, IpProtocol::UDP] {
        let analysis = opaque::analyze(client, server, transport);
        assert!(analysis.confidence <= opaque::MAX_OPAQUE_CONFIDENCE);
        assert!(analysis.confidence >= 0.0);
        assert!(analysis.sample_bytes <= opaque::MAX_OPAQUE_SAMPLE_BYTES);
        assert!(analysis.ambiguous && analysis.port_independent);
        if analysis.outcome == OpaqueOutcome::EncryptedAmbiguous {
            assert!(analysis.confidence > 0.0);
            assert!(!analysis.evidence.is_empty());
            assert!(analysis.reason_codes.iter().any(|c| c == "opaque_encrypted_stream"));
        } else {
            assert_eq!(analysis.confidence, 0.0);
        }
    }
    for hello in [tls::parse_tls(data), tls::parse_quic_client_hello(data)]
        .into_iter()
        .flatten()
    {
        if hello.truncated || hello.malformed {
            assert!(hello.ja3_hash.is_none() && hello.ja3s_hash.is_none() && hello.ja4.is_none());
        }
        assert!(hello.ja3_hash.as_ref().is_none_or(|hash| hash.len() == 32));
        assert!(hello.ja3s_hash.as_ref().is_none_or(|hash| hash.len() == 32));
    }
    if let Some(info) = quic::parse_quic(data) {
        assert!(!info.decrypted || info.is_initial);
        assert!(info.client_hello.is_none() || info.decrypted);
    }
    for transport in [vpn::Transport::Tcp, vpn::Transport::Udp] {
        let _ = vpn::detect_wireguard(data, transport);
        let _ = vpn::detect_openvpn(data, transport);
        let _ = vpn::detect_ikev2(data, transport);
        let _ = vpn::detect_dtls(data, transport);
        let _ = vpn::detect_ssh(data, transport);
        let _ = vpn::detect_esp(data, transport);
    }
});
