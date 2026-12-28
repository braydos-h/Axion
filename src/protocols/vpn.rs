//! Bounded structural recognition for common VPN/protocol wrappers.
//!
//! None of these parsers decrypt payloads. They report structural observations
//! (and their limitations) so policy can distinguish e.g. an outer WireGuard
//! handshake from ordinary UDP, without ever using a port or packet length as
//! proof alone.

#[derive(Debug, Clone)]
pub struct VpnObservation {
    pub protocol: &'static str,
    pub confidence: f32,
    pub stage: &'static str,
    pub direction: &'static str,
    pub evidence: String,
    pub reason_code: &'static str,
    pub incomplete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    Other(u8),
}

/// WireGuard outer messages (protocol documentation: message types 1-4).
/// Type 1 initiation is exactly 148 bytes, type 2 response 92, type 3 cookie
/// reply 64, type 4 transport data >= 32 bytes. Reserved bytes must be zero.
pub fn detect_wireguard(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if transport != Transport::Udp || data.len() < 4 || data[1] != 0 || data[2] != 0 || data[3] != 0
    {
        return None;
    }
    match data[0] {
        1 if data.len() == 148 => {
            // ephemeral key (offset 8..40), encrypted_static (40..88),
            // encrypted_timestamp (88..116), mac1 (116..132), mac2 (132..148)
            if data[8..40].iter().all(|b| *b == 0)
                || data[40..88].iter().all(|b| *b == 0)
                || data[116..132].iter().all(|b| *b == 0)
            {
                return None;
            }
            Some(VpnObservation {
                protocol: "wireguard",
                confidence: 0.97,
                stage: "handshake_initiation",
                direction: "client_to_server",
                evidence: "WireGuard handshake initiation structure (148 bytes, reserved=0)"
                    .to_string(),
                reason_code: "wireguard_handshake_structure",
                incomplete: false,
            })
        }
        2 if data.len() == 92 => {
            if data[8..12].iter().all(|b| *b == 0)
                || data[48..64].iter().all(|b| *b == 0)
                || data[64..80].iter().all(|b| *b == 0)
            {
                return None;
            }
            Some(VpnObservation {
                protocol: "wireguard",
                confidence: 0.97,
                stage: "handshake_response",
                direction: "server_to_client",
                evidence: "WireGuard handshake response structure (92 bytes, reserved=0)"
                    .to_string(),
                reason_code: "wireguard_handshake_structure",
                incomplete: false,
            })
        }
        3 if data.len() == 64 => Some(VpnObservation {
            protocol: "wireguard",
            confidence: 0.94,
            stage: "cookie_reply",
            direction: "server_to_client",
            evidence: "WireGuard cookie reply structure (64 bytes)".to_string(),
            reason_code: "wireguard_cookie_structure",
            incomplete: false,
        }),
        4 if data.len() >= 32 => {
            if data[4..8].iter().all(|b| *b == 0) || data[8..12].iter().all(|b| *b == 0) {
                return None;
            }
            Some(VpnObservation {
                protocol: "wireguard",
                confidence: 0.72,
                stage: "transport_data",
                direction: "either",
                evidence: "WireGuard transport-data shape (receiver index + encrypted payload); payload stays opaque".to_string(),
                reason_code: "wireguard_transport_shape",
                incomplete: false,
            })
        }
        _ => None,
    }
}

/// OpenVPN control/data packet structure. The opcode is the high 5 bits of the
/// first byte; session id bytes must not be all zero/all 0xff.
pub fn detect_openvpn(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if !matches!(transport, Transport::Udp | Transport::Tcp) {
        return None;
    }
    let payload = if transport == Transport::Tcp {
        if data.len() < 16 {
            return None;
        }
        let declared = u16::from_be_bytes([data[0], data[1]]) as usize;
        if declared == data.len() - 2 && declared >= 14 {
            &data[2..]
        } else {
            return None;
        }
    } else {
        data
    };
    if payload.is_empty() {
        return None;
    }
    let opcode = payload[0] >> 3;
    let key_id = payload[0] & 0x07;
    let (name, min_len, client_side) = match opcode {
        7 => ("control_hard_reset_client_v2", 14, Some("client_to_server")),
        10 => ("control_hard_reset_client_v3", 14, Some("client_to_server")),
        1 => ("control_hard_reset_client_v1", 14, Some("client_to_server")),
        8 => ("control_hard_reset_server_v2", 14, Some("server_to_client")),
        2 => ("control_hard_reset_server_v1", 14, Some("server_to_client")),
        3 => ("control_soft_reset_v1", 14, None),
        4 => ("control_v1", 14, None),
        5 => ("ack_v1", 10, None),
        6 => ("data_v1", 10, None),
        9 => ("data_v2", 24, None),
        _ => return None,
    };
    if payload.len() < min_len {
        return None;
    }
    let session_ok = if payload.len() >= 9 {
        let session = &payload[1..9];
        let not_uniform = !session.iter().all(|b| *b == 0) && !session.iter().all(|b| *b == 0xff);
        // Reject all-printable session ids (e.g. HTTP text) — OpenVPN session
        // ids are random bytes.
        let not_text = !session.iter().all(|b| (0x20..=0x7e).contains(b));
        not_uniform && not_text
    } else {
        false
    };
    if !session_ok {
        return None;
    }
    let is_control = (1..=5).contains(&opcode) || (7..=8).contains(&opcode) || opcode == 10;
    if is_control && !(10..=4096).contains(&payload.len()) {
        return None;
    }
    // Hard reset (V2/V3) base size is exactly 14 bytes plus optional tls-auth
    // HMAC (16/20/32/48/64 bytes). Keep the structural window bounded.
    if matches!(opcode, 1 | 2 | 7 | 8 | 10) && payload.len() > 14 + 64 {
        return None;
    }
    Some(VpnObservation {
        protocol: "openvpn",
        confidence: if is_control { 0.82 } else { 0.68 },
        stage: name,
        direction: client_side.unwrap_or("either"),
        evidence: format!(
            "OpenVPN {} structure (opcode {opcode}, key-id {key_id}, {} bytes){}",
            name,
            payload.len(),
            if is_control {
                "; control channel may later be TLS-wrapped"
            } else {
                "; data channel payload is opaque"
            }
        ),
        reason_code: "openvpn_packet_structure",
        incomplete: false,
    })
}

/// IKEv2 header (RFC 7296): 28 bytes, version 2.0, bounded exchange type and
/// declared length matching the datagram. NAT-T (UDP 4500) may prefix four
/// zero bytes (non-ESP marker).
pub fn detect_ikev2(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if transport != Transport::Udp || data.len() < 28 {
        return None;
    }
    let (ike, natt) = if data.len() >= 32 && data[..4] == [0, 0, 0, 0] {
        (&data[4..], true)
    } else {
        (data, false)
    };
    if ike.len() < 28 {
        return None;
    }
    let initiator_spi = &ike[0..8];
    if initiator_spi.iter().all(|b| *b == 0) {
        return None;
    }
    let version = ike[17];
    if version != 0x20 {
        return None;
    }
    let exchange = ike[18];
    let (name, client_side) = match exchange {
        34 => ("ike_sa_init", "client_to_server"),
        35 => ("ike_auth", "client_to_server"),
        36 => ("create_child_sa", "either"),
        37 => ("informational", "either"),
        38 => ("ike_intermediate", "either"),
        39 => ("ike_followup_ke", "either"),
        _ => return None,
    };
    let declared = u32::from_be_bytes([ike[24], ike[25], ike[26], ike[27]]) as usize;
    if declared < 28 || declared != ike.len() {
        return None;
    }
    let flags = ike[19];
    let length_bits = flags & 0x03;
    // Unencrypted IKE_SA_INIT should declare zero length bits; encrypted
    // exchanges require the SK payload marker, but we do not parse payloads.
    let _ = length_bits;
    Some(VpnObservation {
        protocol: "ikev2",
        confidence: 0.97,
        stage: name,
        direction: client_side,
        evidence: format!(
            "IKEv2 {} header (version 2.0, length {}, next payload {}){}; negotiation only, no established data path proven",
            name,
            declared,
            ike[16],
            if natt { ", NAT-T non-ESP marker" } else { "" }
        ),
        reason_code: "ikev2_header_structure",
        incomplete: false,
    })
}

/// DTLS record header: content type 20-23, version DTLS 1.0/1.2, epoch/seq,
/// bounded fragment length matching the datagram.
pub fn detect_dtls(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if transport != Transport::Udp || data.len() < 13 {
        return None;
    }
    let content_type = data[0];
    if !(20..=23).contains(&content_type) {
        return None;
    }
    let version = u16::from_be_bytes([data[1], data[2]]);
    if !matches!(version, 0xfeff | 0xfefd) {
        return None;
    }
    let epoch = u16::from_be_bytes([data[3], data[4]]);
    let length = u16::from_be_bytes([data[11], data[12]]) as usize;
    if length == 0 || 13 + length > data.len() {
        return None;
    }
    Some(VpnObservation {
        protocol: "dtls",
        confidence: 0.88,
        stage: match content_type {
            22 => "handshake",
            23 => "application_data",
            _ => "record",
        },
        direction: "either",
        evidence: format!(
            "DTLS record header (content type {content_type}, version 0x{version:04x}, epoch {epoch}, length {length})"
        ),
        reason_code: "dtls_record_structure",
        incomplete: false,
    })
}

/// SSH protocol identification exchange (`SSH-2.0-...`).
pub fn detect_ssh(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if transport != Transport::Tcp {
        return None;
    }
    let prefix = b"SSH-";
    if data.len() < 5 || !data.starts_with(prefix) {
        return None;
    }
    // Pre-banner optional lines are allowed by RFC 4253; only inspect a small prefix.
    let line_end = data.iter().position(|b| *b == b'\n');
    let line = match line_end {
        Some(pos) if pos <= 255 => &data[..pos],
        Some(_) => return None,
        None if data.len() <= 255 => data,
        None => return None,
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line).ok()?;
    if !(text.starts_with("SSH-2.0-")
        || text.starts_with("SSH-1.99-")
        || text.starts_with("SSH-1.5-"))
    {
        return None;
    }
    if text.len() < 8 || !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    Some(VpnObservation {
        protocol: "ssh",
        confidence: 0.97,
        stage: "identification",
        direction: "either",
        evidence: format!(
            "SSH identification exchange ({})",
            if line_end.is_some() {
                "complete line"
            } else {
                "line incomplete"
            }
        ),
        reason_code: "ssh_banner",
        incomplete: line_end.is_none(),
    })
}

/// IPsec ESP (IP protocol 50) structural observation: SPI and sequence number
/// present with enough bytes for payload/padding/ICV. Never claims a session.
pub fn detect_esp(data: &[u8], transport: Transport) -> Option<VpnObservation> {
    if transport != Transport::Other(50) {
        return None;
    }
    if data.len() < 24 {
        return None;
    }
    let spi = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if spi == 0 {
        return None;
    }
    Some(VpnObservation {
        protocol: "esp",
        confidence: 0.78,
        stage: "esp_packet",
        direction: "either",
        evidence: format!(
            "IPsec ESP packet (IP protocol 50, {} bytes); encrypted payload not inspected",
            data.len()
        ),
        reason_code: "esp_ip_protocol",
        incomplete: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_initiation_and_transport_shapes() {
        let mut init = vec![0u8; 148];
        init[0] = 1;
        init[8..40].fill(7);
        init[40..88].fill(9);
        init[116..132].fill(3);
        let obs = detect_wireguard(&init, Transport::Udp).unwrap();
        assert_eq!(obs.protocol, "wireguard");
        assert_eq!(obs.stage, "handshake_initiation");
        init[2] = 1;
        assert!(detect_wireguard(&init, Transport::Udp).is_none());
        assert!(detect_wireguard(&init, Transport::Tcp).is_none());
        assert!(detect_wireguard(&init[..100], Transport::Udp).is_none());

        let mut transport = vec![0u8; 64];
        transport[0] = 4;
        transport[4] = 1;
        transport[8] = 2;
        assert_eq!(
            detect_wireguard(&transport, Transport::Udp).unwrap().stage,
            "transport_data"
        );
    }

    #[test]
    fn wireguard_cookie_reply() {
        let mut cookie = vec![0u8; 64];
        cookie[0] = 3;
        assert_eq!(
            detect_wireguard(&cookie, Transport::Udp).unwrap().stage,
            "cookie_reply"
        );
    }

    #[test]
    fn ikev2_init_and_natt() {
        let mut ike = vec![0u8; 28];
        ike[0] = 1;
        ike[16] = 33;
        ike[17] = 0x20;
        ike[18] = 34;
        ike[24..28].copy_from_slice(&28u32.to_be_bytes());
        let obs = detect_ikev2(&ike, Transport::Udp).unwrap();
        assert_eq!(obs.stage, "ike_sa_init");
        let mut natt = vec![0, 0, 0, 0];
        natt.extend_from_slice(&ike);
        assert!(detect_ikev2(&natt, Transport::Udp).is_some());
        // Wrong version/length is not IKEv2.
        ike[17] = 0x10;
        assert!(detect_ikev2(&ike, Transport::Udp).is_none());
    }

    #[test]
    fn openvpn_structure_not_port_based() {
        let mut p = vec![0u8; 14];
        p[0] = 7 << 3;
        p[1] = 1;
        let obs = detect_openvpn(&p, Transport::Udp).unwrap();
        assert_eq!(obs.stage, "control_hard_reset_client_v2");
        p[0] = 0;
        assert!(detect_openvpn(&p, Transport::Udp).is_none());
    }

    #[test]
    fn dtls_and_ssh_shapes() {
        let mut dtls = vec![0u8; 13];
        dtls[0] = 22;
        dtls[1..3].copy_from_slice(&0xfeffu16.to_be_bytes());
        dtls[11..13].copy_from_slice(&0u16.to_be_bytes());
        assert!(detect_dtls(&dtls, Transport::Udp).is_none());
        dtls[11..13].copy_from_slice(&1u16.to_be_bytes());
        dtls.push(0);
        assert!(detect_dtls(&dtls, Transport::Udp).is_some());
        let ssh = b"SSH-2.0-OpenSSH_9.6\r\n";
        let obs = detect_ssh(ssh, Transport::Tcp).unwrap();
        assert_eq!(obs.stage, "identification");
        assert!(
            detect_ssh(b"SSH-2.0-partial", Transport::Tcp)
                .unwrap()
                .incomplete
        );
        assert!(detect_ssh(b"GET / HTTP/1.1\r\n", Transport::Tcp).is_none());
    }

    #[test]
    fn esp_requires_protocol_and_spi() {
        let data = [0u8; 32];
        assert!(detect_esp(&data, Transport::Other(50)).is_none());
        let mut data = [0u8; 32];
        data[3] = 1;
        assert!(detect_esp(&data, Transport::Other(50)).is_some());
        assert!(detect_esp(&data, Transport::Other(17)).is_none());
    }
}
