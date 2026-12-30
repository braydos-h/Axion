//! Safe field projections for the offline packet explorer. No packet bytes are retained.
use super::{LinkType, PacketView, L4};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PacketField {
    pub layer: &'static str,
    pub name: &'static str,
    pub value: String,
    pub offset: usize,
    pub length: usize,
    pub interpretation: &'static str,
    pub parser_status: &'static str,
    pub evidence_source: &'static str,
}

/// Only call after the common packet parser has successfully decoded the frame.
/// Offsets are capture-record relative; unknown or incomplete layouts are omitted.
pub(crate) fn decoded_fields(
    link: LinkType,
    data: &[u8],
    packet: &PacketView<'_>,
) -> Vec<PacketField> {
    let mut fields = Vec::new();
    let mut add = |layer, name, value: String, offset: usize, length: usize, interpretation| {
        if offset
            .checked_add(length)
            .is_some_and(|end| end <= data.len())
        {
            fields.push(PacketField {
                layer,
                name,
                value,
                offset,
                length,
                interpretation,
                parser_status: "decoded",
                evidence_source: "Axion packet parser",
            });
        }
    };
    let ip = match link {
        LinkType::Ethernet => {
            let Some((mut typ, mut offset)) = data
                .get(12..14)
                .map(|v| (u16::from_be_bytes([v[0], v[1]]), 14usize))
            else {
                return fields;
            };
            add(
                "Ethernet",
                "EtherType",
                format!("0x{typ:04x}"),
                12,
                2,
                "Ethernet type or VLAN encapsulation",
            );
            for _ in 0..3 {
                if ![0x8100, 0x88a8, 0x9100, 0x9200].contains(&typ) {
                    break;
                }
                let Some(tag) = data.get(offset..offset + 4) else {
                    return fields;
                };
                let id = u16::from_be_bytes([tag[0], tag[1]]) & 0x0fff;
                add(
                    "VLAN",
                    "VLAN ID",
                    id.to_string(),
                    offset,
                    2,
                    "12-bit VLAN identifier (within TCI)",
                );
                typ = u16::from_be_bytes([tag[2], tag[3]]);
                add(
                    "VLAN",
                    "Encapsulated EtherType",
                    format!("0x{typ:04x}"),
                    offset + 2,
                    2,
                    "Next encapsulated protocol",
                );
                offset += 4;
            }
            offset
        }
        LinkType::RawIp => 0,
        LinkType::LinuxSll => 16,
        LinkType::LinuxSll2 => 20,
        LinkType::Null | LinkType::Loop => 4,
    };
    let Some(first) = data.get(ip) else {
        return fields;
    };
    let transport = match first >> 4 {
        4 => {
            let Some(header) = data.get(ip..ip + 20) else {
                return fields;
            };
            let size = usize::from(header[0] & 0x0f) * 4;
            add(
                "IPv4",
                "Version and header length",
                format!("version 4, {size} bytes"),
                ip,
                1,
                "IPv4 version and header length",
            );
            add(
                "IPv4",
                "Total length",
                u16::from_be_bytes([header[2], header[3]]).to_string(),
                ip + 2,
                2,
                "Declared IPv4 packet bytes",
            );
            add(
                "IPv4",
                "Time to live",
                packet.ttl.to_string(),
                ip + 8,
                1,
                "Remaining hop limit",
            );
            add(
                "IPv4",
                "Protocol",
                packet.protocol.to_string(),
                ip + 9,
                1,
                "IP transport protocol",
            );
            add(
                "IPv4",
                "Source",
                packet.src.to_string(),
                ip + 12,
                4,
                "Source IPv4 address",
            );
            add(
                "IPv4",
                "Destination",
                packet.dst.to_string(),
                ip + 16,
                4,
                "Destination IPv4 address",
            );
            ip.checked_add(size)
        }
        6 => {
            let Some(header) = data.get(ip..ip + 40) else {
                return fields;
            };
            add(
                "IPv6",
                "Version",
                "6".into(),
                ip,
                1,
                "IPv6 version in high four bits",
            );
            add(
                "IPv6",
                "Payload length",
                u16::from_be_bytes([header[4], header[5]]).to_string(),
                ip + 4,
                2,
                "Declared IPv6 payload bytes",
            );
            add(
                "IPv6",
                "Next header",
                header[6].to_string(),
                ip + 6,
                1,
                "First next-header value; extension headers may follow",
            );
            add(
                "IPv6",
                "Hop limit",
                packet.ttl.to_string(),
                ip + 7,
                1,
                "Remaining hop limit",
            );
            add(
                "IPv6",
                "Source",
                packet.src.to_string(),
                ip + 8,
                16,
                "Source IPv6 address",
            );
            add(
                "IPv6",
                "Destination",
                packet.dst.to_string(),
                ip + 24,
                16,
                "Destination IPv6 address",
            );
            let mut next = header[6];
            let mut pos = ip + 40;
            for _ in 0..8 {
                let step = match next {
                    0 | 43 | 60 => data
                        .get(pos..pos + 2)
                        .map(|b| (b[0], (usize::from(b[1]) + 1) * 8)),
                    51 => data
                        .get(pos..pos + 2)
                        .map(|b| (b[0], (usize::from(b[1]) + 2) * 4)),
                    44 => data.get(pos..pos + 8).map(|b| (b[0], 8)),
                    _ => break,
                };
                let Some((n, length)) = step else {
                    return fields;
                };
                let Some(end) = pos.checked_add(length) else {
                    return fields;
                };
                if end > data.len() {
                    return fields;
                }
                next = n;
                pos = end;
            }
            Some(pos)
        }
        _ => None,
    };
    let Some(t) = transport else { return fields };
    match &packet.l4 {
        L4::Tcp(tcp) => {
            add(
                "TCP",
                "Source port",
                tcp.src_port.to_string(),
                t,
                2,
                "TCP source port",
            );
            add(
                "TCP",
                "Destination port",
                tcp.dst_port.to_string(),
                t + 2,
                2,
                "TCP destination port",
            );
            add(
                "TCP",
                "Sequence",
                tcp.seq.to_string(),
                t + 4,
                4,
                "TCP sequence number",
            );
            add(
                "TCP",
                "Acknowledgment",
                tcp.ack.to_string(),
                t + 8,
                4,
                "TCP acknowledgment number",
            );
            add(
                "TCP",
                "Flags",
                format!("0x{:02x}", tcp.flags.0),
                t + 13,
                1,
                "TCP control bits",
            );
            add(
                "TCP",
                "Window",
                tcp.window.to_string(),
                t + 14,
                2,
                "Advertised receive window",
            );
        }
        L4::Udp(udp) => {
            add(
                "UDP",
                "Source port",
                udp.src_port.to_string(),
                t,
                2,
                "UDP source port",
            );
            add(
                "UDP",
                "Destination port",
                udp.dst_port.to_string(),
                t + 2,
                2,
                "UDP destination port",
            );
        }
        L4::Icmp(icmp) => {
            add(
                "ICMP",
                "Type",
                icmp.icmp_type.to_string(),
                t,
                1,
                "ICMP message type",
            );
            add(
                "ICMP",
                "Code",
                icmp.code.to_string(),
                t + 1,
                1,
                "ICMP message code",
            );
        }
        L4::Other { .. } => {}
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{parse_link_frame, ParseOutcome};

    fn fields(link: LinkType, data: &[u8]) -> Vec<PacketField> {
        match parse_link_frame(link, data, None) {
            ParseOutcome::Packet(packet) => decoded_fields(link, data, &packet),
            other => panic!("fixture should decode: {other:?}"),
        }
    }

    fn field<'a>(fields: &'a [PacketField], layer: &str, name: &str) -> &'a PacketField {
        fields
            .iter()
            .find(|field| field.layer == layer && field.name == name)
            .unwrap()
    }

    #[test]
    fn ethernet_vlan_ipv4_tcp_offsets_are_capture_relative() {
        let secret = b"Authorization: secret-value";
        let mut frame = vec![0u8; 18 + 20 + 20];
        frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        frame[14..16].copy_from_slice(&42u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[18] = 0x45;
        frame[20..22].copy_from_slice(&((40 + secret.len()) as u16).to_be_bytes());
        frame[26] = 64;
        frame[27] = 6;
        frame[30..34].copy_from_slice(&[192, 0, 2, 1]);
        frame[34..38].copy_from_slice(&[198, 51, 100, 2]);
        frame[38..40].copy_from_slice(&1234u16.to_be_bytes());
        frame[40..42].copy_from_slice(&443u16.to_be_bytes());
        frame[50] = 0x50;
        frame[51] = 0x18;
        frame.extend_from_slice(secret);
        let values = fields(LinkType::Ethernet, &frame);
        assert_eq!(
            (
                field(&values, "VLAN", "VLAN ID").offset,
                field(&values, "VLAN", "VLAN ID").value.as_str()
            ),
            (14, "42")
        );
        assert_eq!(field(&values, "IPv4", "Source").offset, 30);
        assert_eq!(field(&values, "TCP", "Flags").offset, 51);
        let json = serde_json::to_string(&values).unwrap();
        assert!(!json.contains("secret-value"));
        assert!(!json.contains("Authorization"));
    }

    #[test]
    fn ipv6_extension_header_changes_transport_offsets() {
        let mut ip = vec![0u8; 40 + 8 + 20];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&28u16.to_be_bytes());
        ip[6] = 0; // hop-by-hop extension
        ip[7] = 64;
        ip[40] = 6; // TCP after extension
        ip[41] = 0; // 8-byte extension
        ip[48..50].copy_from_slice(&123u16.to_be_bytes());
        ip[50..52].copy_from_slice(&456u16.to_be_bytes());
        ip[60] = 0x50;
        let values = fields(LinkType::RawIp, &ip);
        assert_eq!(field(&values, "IPv6", "Source").offset, 8);
        assert_eq!(field(&values, "TCP", "Source port").offset, 48);
        assert_eq!(field(&values, "TCP", "Flags").offset, 61);
    }
}
