//! Minimal generic-netlink client for the Linux kernel WireGuard device API.
//!
//! Uses only libc sockets and hand-encoded netlink attributes so Axion does not
//! depend on the `wg` / `wireguard-tools` userspace binaries or a C library.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ipnet::Ipv4Net;

const NETLINK_GENERIC: libc::c_int = 16;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_GENL_VERSION: u8 = 1;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1 << 0;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerStats {
    pub last_handshake_ms: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<Ipv4Net>,
}

pub fn encode_private_key(base64_key: &str) -> io::Result<[u8; 32]> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(base64_key)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid base64 key"))?;
    if decoded.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "key must be exactly 32 bytes",
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn push_attr(out: &mut Vec<u8>, typ: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&typ.to_ne_bytes());
    out.extend_from_slice(payload);
    let pad = align4(len) - len;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn push_nested(out: &mut Vec<u8>, typ: u16, build: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    build(&mut inner);
    push_attr(out, typ | NLA_F_NESTED, &inner);
}

fn push_u16(out: &mut Vec<u8>, typ: u16, value: u16) {
    push_attr(out, typ, &value.to_ne_bytes());
}

fn push_u32(out: &mut Vec<u8>, typ: u16, value: u32) {
    push_attr(out, typ, &value.to_ne_bytes());
}

fn push_u8(out: &mut Vec<u8>, typ: u16, value: u8) {
    push_attr(out, typ, &[value]);
}

fn parse_attr_list(data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while data.len().saturating_sub(offset) >= 4 {
        let len = u16::from_ne_bytes([data[offset], data[offset + 1]]) as usize;
        let typ = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]);
        if len < 4 || offset + len > data.len() {
            break;
        }
        out.push((typ & NLA_TYPE_MASK, &data[offset + 4..offset + len]));
        let next = offset + align4(len);
        if next <= offset {
            break;
        }
        offset = next;
    }
    out
}

fn find_attr<'a>(attrs: &[(u16, &'a [u8])], typ: u16) -> Option<&'a [u8]> {
    attrs
        .iter()
        .find(|(t, _)| *t == typ)
        .map(|(_, payload)| *payload)
}

struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open() -> io::Result<Self> {
        // SAFETY: socket(2) with constant arguments.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_GENERIC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a newly created owned fd; no other owner exists.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: sockaddr_nl is POD and zero-initialised before use.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = 0;
        // SAFETY: bind receives a valid sockaddr and length.
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let timeout = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        // SAFETY: valid timeval for SO_RCVTIMEO / SO_SNDTIMEO.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        seq
    }

    fn build_message(&mut self, msg_type: u16, flags: u16, genl_cmd: u8, attrs: &[u8]) -> Vec<u8> {
        let seq = self.next_seq();
        let len = 16 + 4 + attrs.len();
        let mut msg = Vec::with_capacity(align4(len));
        msg.extend_from_slice(&(len as u32).to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        msg.extend_from_slice(&flags.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.push(genl_cmd);
        msg.push(WG_GENL_VERSION);
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(attrs);
        let pad = align4(len) - len;
        msg.extend(std::iter::repeat_n(0u8, pad));
        msg
    }

    fn send(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: kernel destination sockaddr_nl is zeroed POD.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = 0;
        addr.nl_groups = 0;
        // SAFETY: sendto with valid buffer pointer and destination.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink send",
            ));
        }
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: recv writes up to buf.len() bytes into valid memory.
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn resolve_family(&mut self, name: &str) -> io::Result<u16> {
        let mut attrs = Vec::new();
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        push_attr(&mut attrs, CTRL_ATTR_FAMILY_NAME, &name_bytes);
        let msg = self.build_message(GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, &attrs);
        let seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
        self.send(&msg)?;
        let mut buf = vec![0u8; 65_536];
        for _ in 0..8 {
            let n = self.recv(&mut buf)?;
            for (msg_type, payload, msg_seq) in parse_messages(&buf[..n]) {
                if msg_seq != seq {
                    continue;
                }
                match msg_type {
                    NLMSG_ERROR => return Err(nl_error(payload)),
                    NLMSG_DONE => return Err(io::Error::other("unexpected netlink dump end")),
                    _ => {
                        if payload.len() < 4 {
                            continue;
                        }
                        let attrs = parse_attr_list(&payload[4..]);
                        if let Some(id) = find_attr(&attrs, CTRL_ATTR_FAMILY_ID) {
                            if id.len() >= 2 {
                                return Ok(u16::from_ne_bytes([id[0], id[1]]));
                            }
                        }
                    }
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no generic netlink family response",
        ))
    }

    fn send_ack(&mut self, family: u16, cmd: u8, attrs: &[u8], context: &str) -> io::Result<()> {
        let msg = self.build_message(family, NLM_F_REQUEST | NLM_F_ACK, cmd, attrs);
        let seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
        self.send(&msg)?;
        let mut buf = vec![0u8; 65_536];
        for _ in 0..8 {
            let n = self.recv(&mut buf)?;
            for (msg_type, payload, msg_seq) in parse_messages(&buf[..n]) {
                if msg_seq != seq {
                    continue;
                }
                match msg_type {
                    NLMSG_ERROR => {
                        let err = nl_error(payload);
                        if err.raw_os_error() == Some(0) {
                            return Ok(());
                        }
                        return Err(io::Error::new(err.kind(), format!("{context}: {err}")));
                    }
                    NLMSG_DONE => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("{context}: unexpected dump end"),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{context}: netlink acknowledgement timed out"),
        ))
    }

    fn get_device(
        &mut self,
        family: u16,
        ifindex: u32,
    ) -> io::Result<HashMap<[u8; 32], PeerStats>> {
        let mut attrs = Vec::new();
        push_u32(&mut attrs, WGDEVICE_A_IFINDEX, ifindex);
        let msg = self.build_message(
            family,
            NLM_F_REQUEST | NLM_F_DUMP,
            WG_CMD_GET_DEVICE,
            &attrs,
        );
        let seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
        self.send(&msg)?;
        let mut peers: HashMap<[u8; 32], PeerStats> = HashMap::new();
        let mut buf = vec![0u8; 65_536];
        let mut done = false;
        for _ in 0..64 {
            let n = self.recv(&mut buf)?;
            for (msg_type, payload, msg_seq) in parse_messages(&buf[..n]) {
                if msg_seq != seq {
                    continue;
                }
                match msg_type {
                    NLMSG_ERROR => {
                        let err = nl_error(payload);
                        if err.raw_os_error() == Some(0) {
                            return Ok(peers);
                        }
                        return Err(err);
                    }
                    NLMSG_DONE => {
                        if payload.len() >= 4 {
                            let err = i32::from_ne_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]);
                            if err != 0 {
                                return Err(io::Error::from_raw_os_error(-err));
                            }
                        }
                        done = true;
                        break;
                    }
                    _ => {
                        parse_device_message(payload, &mut peers)?;
                    }
                }
            }
            if done {
                return Ok(peers);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "WireGuard device dump did not finish",
        ))
    }
}

fn nl_error(payload: &[u8]) -> io::Error {
    if payload.len() < 4 {
        return io::Error::new(io::ErrorKind::InvalidData, "short netlink error message");
    }
    let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if code == 0 {
        io::Error::from_raw_os_error(0)
    } else if code < 0 {
        io::Error::from_raw_os_error(-code)
    } else {
        io::Error::other(format!("netlink error code {code}"))
    }
}

fn parse_messages(data: &[u8]) -> Vec<(u16, &[u8], u32)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while data.len().saturating_sub(offset) >= 16 {
        let len = u32::from_ne_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        if len < 16 || offset + len > data.len() {
            break;
        }
        let msg_type = u16::from_ne_bytes([data[offset + 4], data[offset + 5]]);
        let seq = u32::from_ne_bytes([
            data[offset + 8],
            data[offset + 9],
            data[offset + 10],
            data[offset + 11],
        ]);
        out.push((msg_type, &data[offset + 16..offset + len], seq));
        let next = offset + align4(len);
        if next <= offset {
            break;
        }
        offset = next;
    }
    out
}

fn parse_device_message(
    payload: &[u8],
    peers: &mut HashMap<[u8; 32], PeerStats>,
) -> io::Result<()> {
    if payload.len() < 4 {
        return Ok(());
    }
    let attrs = parse_attr_list(&payload[4..]);
    let Some(peer_list) = find_attr(&attrs, WGDEVICE_A_PEERS) else {
        return Ok(());
    };
    for (_, peer_payload) in parse_attr_list(peer_list) {
        let peer_attrs = parse_attr_list(peer_payload);
        let Some(public_key) = find_attr(&peer_attrs, WGPEER_A_PUBLIC_KEY) else {
            continue;
        };
        if public_key.len() != 32 {
            continue;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(public_key);
        let entry = peers.entry(key).or_default();
        if let Some(endpoint) = find_attr(&peer_attrs, WGPEER_A_ENDPOINT) {
            entry.endpoint = parse_endpoint(endpoint);
        }
        if let Some(handshake) = find_attr(&peer_attrs, WGPEER_A_LAST_HANDSHAKE_TIME) {
            if handshake.len() >= 16 {
                let sec = i64::from_ne_bytes([
                    handshake[0],
                    handshake[1],
                    handshake[2],
                    handshake[3],
                    handshake[4],
                    handshake[5],
                    handshake[6],
                    handshake[7],
                ]);
                let nsec = i64::from_ne_bytes([
                    handshake[8],
                    handshake[9],
                    handshake[10],
                    handshake[11],
                    handshake[12],
                    handshake[13],
                    handshake[14],
                    handshake[15],
                ]);
                entry.last_handshake_ms = if sec > 0 {
                    Some(sec as u64 * 1000 + (nsec.max(0) as u64) / 1_000_000)
                } else {
                    None
                };
            }
        }
        if let Some(rx) = find_attr(&peer_attrs, WGPEER_A_RX_BYTES) {
            if rx.len() >= 8 {
                entry.rx_bytes =
                    u64::from_ne_bytes([rx[0], rx[1], rx[2], rx[3], rx[4], rx[5], rx[6], rx[7]]);
            }
        }
        if let Some(tx) = find_attr(&peer_attrs, WGPEER_A_TX_BYTES) {
            if tx.len() >= 8 {
                entry.tx_bytes =
                    u64::from_ne_bytes([tx[0], tx[1], tx[2], tx[3], tx[4], tx[5], tx[6], tx[7]]);
            }
        }
    }
    Ok(())
}

fn parse_endpoint(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([data[0], data[1]]);
    match family {
        AF_INET if data.len() >= 8 => {
            let port = u16::from_be_bytes([data[2], data[3]]);
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            Some(SocketAddr::new(IpAddr::V4(ip), port).to_string())
        }
        AF_INET6 if data.len() >= 24 => {
            let port = u16::from_be_bytes([data[2], data[3]]);
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[8..24]);
            let ip = Ipv6Addr::from(bytes);
            Some(SocketAddr::new(IpAddr::V6(ip), port).to_string())
        }
        _ => None,
    }
}

fn set_device_attrs(
    ifindex: u32,
    private_key: &[u8; 32],
    listen_port: u16,
    peers: &[PeerConfig],
) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_u32(&mut attrs, WGDEVICE_A_IFINDEX, ifindex);
    push_attr(&mut attrs, WGDEVICE_A_PRIVATE_KEY, private_key);
    push_u32(&mut attrs, WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    push_u16(&mut attrs, WGDEVICE_A_LISTEN_PORT, listen_port);
    push_nested(&mut attrs, WGDEVICE_A_PEERS, |out| {
        for (index, peer) in peers.iter().enumerate() {
            let peer_index = index.min((NLA_TYPE_MASK - 1) as usize) as u16;
            push_nested(out, peer_index, |peer_out| {
                push_attr(peer_out, WGPEER_A_PUBLIC_KEY, &peer.public_key);
                push_u32(peer_out, WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
                push_nested(peer_out, WGPEER_A_ALLOWEDIPS, |allowed_out| {
                    for (ip_index, net) in peer.allowed_ips.iter().enumerate() {
                        let ip_index = ip_index.min((NLA_TYPE_MASK - 1) as usize) as u16;
                        push_nested(allowed_out, ip_index, |ip_out| {
                            push_u16(ip_out, WGALLOWEDIP_A_FAMILY, AF_INET);
                            push_attr(ip_out, WGALLOWEDIP_A_IPADDR, &net.addr().octets());
                            push_u8(ip_out, WGALLOWEDIP_A_CIDR_MASK, net.prefix_len());
                        });
                    }
                });
            });
        }
    });
    attrs
}

/// Check whether the kernel exposes the generic netlink `wireguard` family.
pub fn family_available() -> io::Result<u16> {
    let mut socket = Socket::open()?;
    socket.resolve_family("wireguard")
}

/// Replace the complete WireGuard device configuration (private key, listen
/// port and peer list) for `ifindex`.
pub fn set_device(
    ifindex: u32,
    private_key: &[u8; 32],
    listen_port: u16,
    peers: &[PeerConfig],
) -> io::Result<()> {
    let mut socket = Socket::open()?;
    let family = socket.resolve_family("wireguard")?;
    let attrs = set_device_attrs(ifindex, private_key, listen_port, peers);
    if attrs.len() > 16_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WireGuard peer configuration exceeds a single netlink message; remove some peers",
        ));
    }
    socket.send_ack(
        family,
        WG_CMD_SET_DEVICE,
        &attrs,
        "configure WireGuard device",
    )
}

/// Query peer handshake/byte counters for the interface with `ifindex`.
pub fn peer_stats(ifindex: u32) -> io::Result<HashMap<[u8; 32], PeerStats>> {
    let mut socket = Socket::open()?;
    let family = socket.resolve_family("wireguard")?;
    socket.get_device(family, ifindex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_round_trip_handles_alignment_and_nesting() {
        let mut buf = Vec::new();
        push_u32(&mut buf, 7, 42);
        push_nested(&mut buf, 8, |inner| {
            push_u16(inner, 1, 2);
            push_attr(inner, 2, b"abc");
        });
        assert_eq!(buf.len() % 4, 0);
        let attrs = parse_attr_list(&buf);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].0, 7);
        assert_eq!(find_attr(&attrs, 7).unwrap().len(), 4);
        let nested = parse_attr_list(find_attr(&attrs, 8).unwrap());
        assert_eq!(nested.len(), 2);
        assert_eq!(find_attr(&nested, 1), Some(&[2u8, 0][..]));
        assert_eq!(find_attr(&nested, 2), Some(&b"abc"[..]));
    }

    #[test]
    fn device_peer_parser_reads_stats_and_endpoint() {
        let mut key = [0u8; 32];
        key[0] = 9;
        let peer_attrs = {
            let mut p = Vec::new();
            push_attr(&mut p, WGPEER_A_PUBLIC_KEY, &key);
            let mut endpoint = Vec::new();
            endpoint.extend_from_slice(&AF_INET.to_ne_bytes());
            endpoint.extend_from_slice(&51820u16.to_be_bytes());
            endpoint.extend_from_slice(&[203, 0, 113, 7]);
            endpoint.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            push_attr(&mut p, WGPEER_A_ENDPOINT, &endpoint);
            let mut ts = Vec::new();
            ts.extend_from_slice(&1_700_000_000i64.to_ne_bytes());
            ts.extend_from_slice(&500_000_000i64.to_ne_bytes());
            push_attr(&mut p, WGPEER_A_LAST_HANDSHAKE_TIME, &ts);
            push_attr(&mut p, WGPEER_A_RX_BYTES, &123u64.to_ne_bytes());
            push_attr(&mut p, WGPEER_A_TX_BYTES, &456u64.to_ne_bytes());
            p
        };
        let mut peers_attr = Vec::new();
        push_nested(&mut peers_attr, 0, |out| out.extend_from_slice(&peer_attrs));
        let mut device_attrs = Vec::new();
        push_nested(&mut device_attrs, WGDEVICE_A_PEERS, |out| {
            out.extend_from_slice(&peers_attr);
        });
        let mut payload = vec![0u8; 4];
        payload.extend_from_slice(&device_attrs);
        let mut map = HashMap::new();
        parse_device_message(&payload, &mut map).unwrap();
        let stats = map.get(&key).expect("peer stats");
        assert_eq!(stats.rx_bytes, 123);
        assert_eq!(stats.tx_bytes, 456);
        assert_eq!(stats.endpoint.as_deref(), Some("203.0.113.7:51820"));
        assert_eq!(stats.last_handshake_ms, Some(1_700_000_000_500));
    }

    #[test]
    fn set_device_attrs_encodes_peer_and_allowed_ip() {
        let key = [3u8; 32];
        let peer = PeerConfig {
            public_key: key,
            allowed_ips: vec!["10.66.0.2/32".parse().unwrap()],
        };
        let attrs = set_device_attrs(4, &[1u8; 32], 51820, &[peer]);
        let top = parse_attr_list(&attrs);
        assert!(find_attr(&top, WGDEVICE_A_IFINDEX).is_some());
        assert_eq!(
            find_attr(&top, WGDEVICE_A_LISTEN_PORT),
            Some(&51820u16.to_ne_bytes()[..])
        );
        let peers_nested = parse_attr_list(find_attr(&top, WGDEVICE_A_PEERS).unwrap());
        assert_eq!(peers_nested.len(), 1);
        let peer_attrs = parse_attr_list(peers_nested[0].1);
        assert_eq!(find_attr(&peer_attrs, WGPEER_A_PUBLIC_KEY), Some(&key[..]));
        let allowed_nested = parse_attr_list(find_attr(&peer_attrs, WGPEER_A_ALLOWEDIPS).unwrap());
        let ip_attrs = parse_attr_list(allowed_nested[0].1);
        assert_eq!(
            find_attr(&ip_attrs, WGALLOWEDIP_A_FAMILY),
            Some(&AF_INET.to_ne_bytes()[..])
        );
        assert_eq!(
            find_attr(&ip_attrs, WGALLOWEDIP_A_IPADDR),
            Some(&[10, 66, 0, 2][..])
        );
        assert_eq!(
            find_attr(&ip_attrs, WGALLOWEDIP_A_CIDR_MASK),
            Some(&[32u8][..])
        );
    }
}
