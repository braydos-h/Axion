//! Minimal, dependency-free NFQUEUE netlink client used for inline verdicts.
//!
//! The queue is bound with NFQA_CFG_F_FAIL_OPEN when configured. Packets are
//! parsed at L3 (the kernel strips the Ethernet header for NFQUEUE). Verdicts
//! are batched into netlink datagrams for throughput.

use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::packet;

const NETLINK_NETFILTER: libc::c_int = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_COPY_PACKET: u8 = 2;
// Attribute numbers are defined by the kernel UAPI
// (include/uapi/linux/netfilter/nfnetlink_queue.h). Note that NFQA_HWADDR (9)
// sits between NFQA_TIMESTAMP (4) and NFQA_PAYLOAD (10); using the wrong
// number silently drops the packet payload on real queues.
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_TIMESTAMP: u16 = 4;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_IFINDEX_OUTDEV: u16 = 6;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;
const NFQA_CFG_F_FAIL_OPEN: u32 = 1;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLMSG_ERROR: u16 = 2;
const NF_ACCEPT: u32 = 1;
const NF_DROP: u32 = 0;
const RECV_BUFFER: usize = 256 * 1024;
const VERDICT_TIMEOUT_MS: i64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

impl Verdict {
    fn value(self) -> u32 {
        match self {
            Verdict::Accept => NF_ACCEPT,
            Verdict::Drop => NF_DROP,
        }
    }
}

#[derive(Debug)]
pub struct QueuePacket {
    pub id: u32,
    /// `None` means the packet metadata/id was recovered but the payload was
    /// missing or malformed. It must still receive a fail-mode verdict so the
    /// kernel does not hold it until its queue timeout.
    pub payload: Option<Vec<u8>>,
    pub timestamp: Option<SystemTime>,
    pub hook: u8,
    pub hw_protocol: u16,
    pub in_dev: Option<u32>,
    pub out_dev: Option<u32>,
}

pub struct NfQueue {
    fd: RawFd,
    queue_num: u16,
    seq: u32,
    recv_buf: Vec<u8>,
    pending: VecDeque<QueuePacket>,
    receive_error: Option<io::Error>,
    fail_open: bool,
}

impl NfQueue {
    pub fn open(
        queue_num: u16,
        queue_max_len: u32,
        copy_range: u32,
        fail_open: bool,
    ) -> io::Result<Self> {
        // SAFETY: standard netlink socket creation with constant arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "open NETLINK_NETFILTER socket failed (CAP_NET_ADMIN/root required): {}",
                    io::Error::last_os_error()
                ),
            ));
        }

        let mut queue = Self {
            fd,
            queue_num,
            seq: 1,
            recv_buf: vec![0u8; RECV_BUFFER],
            pending: VecDeque::new(),
            receive_error: None,
            fail_open,
        };
        queue.configure(queue_max_len, copy_range)?;
        Ok(queue)
    }

    fn configure(&mut self, queue_max_len: u32, copy_range: u32) -> io::Result<()> {
        // Bind address. nl_pid=0 asks the kernel to assign a port ID.
        // SAFETY: sockaddr_nl is POD and fully initialised.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: valid address/length for bind.
        let rc = unsafe {
            libc::bind(
                self.fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::other(format!(
                "bind netlink socket failed: {}",
                io::Error::last_os_error()
            )));
        }

        let rcvbuf: i32 = 4 * 1024 * 1024;
        // SAFETY: valid int option.
        unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
        }
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: VERDICT_TIMEOUT_MS * 1000,
        };
        // Startup and shutdown rely on blocking reads having a timeout.
        // SAFETY: valid timeval for SO_RCVTIMEO.
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::other(format!(
                "set NFQUEUE receive timeout failed: {}",
                io::Error::last_os_error()
            )));
        }

        // Bind this userspace client to the queue.
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&[NFQNL_CFG_CMD_BIND, 0]);
        cmd.extend_from_slice(&0u16.to_be_bytes()); // pf = AF_UNSPEC
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NFQA_CFG_CMD, &cmd);
        self.config(attrs)?;

        // Maximum queued packets.
        let mut attrs = Vec::new();
        put_attr(
            &mut attrs,
            NFQA_CFG_QUEUE_MAXLEN,
            &queue_max_len.to_be_bytes(),
        );
        self.config(attrs)?;

        // Fail-open flag. The mask/flags attributes are network byte order.
        let mask = NFQA_CFG_F_FAIL_OPEN;
        let flags = if self.fail_open {
            NFQA_CFG_F_FAIL_OPEN
        } else {
            0
        };
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NFQA_CFG_MASK, &mask.to_be_bytes());
        put_attr(&mut attrs, NFQA_CFG_FLAGS, &flags.to_be_bytes());
        self.config(attrs)?;

        // Start receiving packets after the queue limits and fail mode are set.
        let mut params = Vec::with_capacity(5);
        params.extend_from_slice(&copy_range.to_be_bytes());
        params.push(NFQNL_COPY_PACKET);
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NFQA_CFG_PARAMS, &params);
        self.config(attrs)
    }

    fn config(&mut self, attrs: Vec<u8>) -> io::Result<()> {
        let seq = self.next_seq();
        let mut msg = Vec::with_capacity(16 + 4 + attrs.len());
        msg.resize(16, 0); // nlmsghdr placeholder
        msg.extend_from_slice(&[libc::AF_UNSPEC as u8, 0]);
        msg.extend_from_slice(&self.queue_num.to_be_bytes());
        msg.extend_from_slice(&attrs);
        fill_nlmsg(
            &mut msg,
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
        );
        self.send_raw(&msg)?;
        self.wait_ack(seq)
    }

    fn next_seq(&mut self) -> u32 {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        seq
    }

    fn send_raw(&self, msg: &[u8]) -> io::Result<()> {
        // SAFETY: sockaddr_nl is POD and zeroed. Dest is the kernel (pid 0).
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: valid buffer and address for sendto.
        let sent = unsafe {
            libc::sendto(
                self.fd,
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

    fn wait_ack(&mut self, seq: u32) -> io::Result<()> {
        for _ in 0..20 {
            // SAFETY: recv into a valid owned buffer.
            let n = unsafe {
                libc::recv(
                    self.fd,
                    self.recv_buf.as_mut_ptr() as *mut libc::c_void,
                    self.recv_buf.len(),
                    0,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.kind(), io::ErrorKind::Interrupted) {
                    continue;
                }
                return Err(err);
            }
            let mut ack = None;
            for msg in netlink_messages(&self.recv_buf[..n as usize]) {
                let msg_type = u16::from_ne_bytes([msg[4], msg[5]]);
                let msg_seq = u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]);
                if msg_type == NLMSG_ERROR && msg_seq == seq {
                    ack = Some(netlink_status(msg));
                } else if msg_type == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET {
                    self.pending.extend(parse_packet(msg));
                }
            }
            if let Some(result) = ack {
                return result;
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for nfnetlink ack",
        ))
    }

    /// Receive up to `max` queued packets. Returns an empty vector on timeout.
    pub fn recv_batch(&mut self, max: usize) -> io::Result<Vec<QueuePacket>> {
        let mut first = self.pending.is_empty();
        while self.pending.len() < max && self.receive_error.is_none() {
            // Block only for the first datagram (SO_RCVTIMEO bounds shutdown
            // latency); drain the rest of the available queue non-blocking so
            // verdicts can be batched without adding a timeout per packet.
            let flags = if first { 0 } else { libc::MSG_DONTWAIT };
            // SAFETY: recv into a valid owned buffer.
            let n = unsafe {
                libc::recv(
                    self.fd,
                    self.recv_buf.as_mut_ptr() as *mut libc::c_void,
                    self.recv_buf.len(),
                    flags,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted => {}
                    _ => self.receive_error = Some(err),
                }
                break;
            }
            first = false;
            if n == 0 {
                break;
            }
            for msg in netlink_messages(&self.recv_buf[..n as usize]) {
                let msg_type = u16::from_ne_bytes([msg[4], msg[5]]);
                if msg_type == NLMSG_ERROR {
                    if let Err(err) = netlink_status(msg) {
                        self.receive_error.get_or_insert(err);
                    }
                } else if msg_type == (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET {
                    self.pending.extend(parse_packet(msg));
                }
            }
        }
        // Already received packets still need verdicts if a later receive fails.
        if self.pending.is_empty() {
            if let Some(err) = self.receive_error.take() {
                return Err(err);
            }
        }
        let count = max.min(self.pending.len());
        Ok(self.pending.drain(..count).collect())
    }

    pub fn send_verdicts(&mut self, verdicts: &[(u32, Verdict)]) -> io::Result<()> {
        if verdicts.is_empty() {
            return Ok(());
        }
        let mut msg = Vec::with_capacity(verdicts.len() * 32);
        let seq = self.next_seq();
        for (id, verdict) in verdicts {
            encode_verdict(&mut msg, self.queue_num, *id, *verdict, seq);
        }
        self.send_raw(&msg)
    }

    pub fn queue_num(&self) -> u16 {
        self.queue_num
    }

    pub fn fail_open(&self) -> bool {
        self.fail_open
    }

    pub fn unbind(&mut self) {
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&[NFQNL_CFG_CMD_UNBIND, 0]);
        cmd.extend_from_slice(&0u16.to_be_bytes());
        let mut attrs = Vec::new();
        put_attr(&mut attrs, NFQA_CFG_CMD, &cmd);
        let _ = self.config(attrs);
    }
}

impl Drop for NfQueue {
    fn drop(&mut self) {
        let _ = self.queue_num;
        // SAFETY: fd is owned by this object and closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn netlink_messages(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let header = data.get(..16)?;
        let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if len < header.len() {
            return None;
        }
        let msg = data.get(..len)?;
        data = data.get(align4(len)..).unwrap_or_default();
        Some(msg)
    })
}

fn netlink_status(msg: &[u8]) -> io::Result<()> {
    let code = msg
        .get(16..20)
        .and_then(|bytes| bytes.try_into().ok())
        .map(i32::from_ne_bytes);
    match code {
        Some(0) => Ok(()),
        Some(code) if (-4095..0).contains(&code) => Err(io::Error::from_raw_os_error(-code)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid netlink status",
        )),
    }
}

fn parse_packet(msg: &[u8]) -> Option<QueuePacket> {
    // nlmsghdr (16) + nfgenmsg (4)
    if msg.len() < 20 {
        return None;
    }
    let mut attrs = &msg[20..];
    let mut id = None;
    let mut payload = None;
    let mut timestamp = None;
    let mut hook = 0;
    let mut hw_protocol = 0;
    let mut in_dev = None;
    let mut out_dev = None;
    while attrs.len() >= 4 {
        let alen = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let atype = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
        if alen < 4 || alen > attrs.len() {
            break;
        }
        let value = &attrs[4..alen];
        match atype {
            // The packed UAPI struct is 7 bytes: be32 packet_id, be16 hw_protocol, u8 hook.
            NFQA_PACKET_HDR if value.len() >= 7 => {
                id = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
                hw_protocol = u16::from_be_bytes([value[4], value[5]]);
                hook = value[6];
            }
            NFQA_TIMESTAMP if value.len() >= 16 => {
                let sec = u64::from_be_bytes(value[0..8].try_into().ok()?);
                let usec = u64::from_be_bytes(value[8..16].try_into().ok()?);
                timestamp =
                    UNIX_EPOCH.checked_add(Duration::new(sec, (usec.min(999_999) * 1000) as u32));
            }
            NFQA_IFINDEX_INDEV if value.len() >= 4 => {
                in_dev = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            NFQA_IFINDEX_OUTDEV if value.len() >= 4 => {
                out_dev = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
            }
            NFQA_PAYLOAD => payload = Some(value.to_vec()),
            _ => {}
        }
        let padded = align4(alen);
        if padded > attrs.len() {
            break;
        }
        attrs = &attrs[padded..];
    }
    // Without an id no verdict can be addressed to the packet. Keep the id
    // even when the payload attribute is missing so the caller can fail-open
    // or fail-closed immediately instead of waiting for nfnetlink timeout.
    Some(QueuePacket {
        id: id?,
        payload,
        timestamp,
        hook,
        hw_protocol,
        in_dev,
        out_dev,
    })
}

fn put_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn fill_nlmsg(msg: &mut [u8], kind: u16, flags: u16, seq: u32) {
    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    msg[4..6].copy_from_slice(&kind.to_ne_bytes());
    msg[6..8].copy_from_slice(&flags.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

/// Append one NFQNL_MSG_VERDICT nlmsg:
/// nlmsghdr (16) + nfgenmsg (4) + NFQA_VERDICT_HDR attr (4 + 8).
fn encode_verdict(out: &mut Vec<u8>, queue_num: u16, id: u32, verdict: Verdict, seq: u32) {
    let start = out.len();
    out.resize(start + 16, 0); // nlmsghdr placeholder
    out.extend_from_slice(&[libc::AF_UNSPEC as u8, 0]);
    out.extend_from_slice(&queue_num.to_be_bytes());
    let mut hdr = [0u8; 8];
    hdr[..4].copy_from_slice(&verdict.value().to_be_bytes());
    hdr[4..].copy_from_slice(&id.to_be_bytes());
    put_attr(out, NFQA_VERDICT_HDR, &hdr);
    fill_nlmsg(
        &mut out[start..],
        (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
        NLM_F_REQUEST,
        seq,
    );
    let len = out.len() - start;
    let aligned = align4(len);
    if aligned > len {
        out.resize(start + aligned, 0);
    }
}

/// Parse and classify an NFQUEUE payload as a raw L3 packet. Exposed for tests.
pub fn parse_queue_payload(payload: &[u8]) -> packet::ParseOutcome<'_> {
    packet::parse_l3(payload, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_alignment() {
        let mut out = Vec::new();
        put_attr(&mut out, 1, &[1, 2, 3]);
        assert_eq!(out.len(), 8);
        put_attr(&mut out, 2, &[4, 5, 6, 7, 8]);
        assert_eq!(out.len(), 20);
    }

    #[test]
    fn received_packets_are_delivered_before_receive_errors() {
        use std::os::fd::IntoRawFd;

        let fd = std::fs::File::open("/dev/null").unwrap().into_raw_fd();
        let mut queue = NfQueue {
            fd,
            queue_num: 1,
            seq: 1,
            recv_buf: Vec::new(),
            pending: VecDeque::from([QueuePacket {
                id: 42,
                payload: None,
                timestamp: None,
                hook: 0,
                hw_protocol: 0,
                in_dev: None,
                out_dev: None,
            }]),
            receive_error: Some(io::Error::from_raw_os_error(libc::ENOBUFS)),
            fail_open: true,
        };
        assert_eq!(queue.recv_batch(8).unwrap()[0].id, 42);
        assert_eq!(
            queue.recv_batch(8).unwrap_err().raw_os_error(),
            Some(libc::ENOBUFS)
        );
    }

    #[test]
    fn builds_verdict_batch_shape() {
        let mut msg = Vec::new();
        encode_verdict(&mut msg, 65001, 42, Verdict::Accept, 7);
        assert_eq!(msg.len(), 32);
        assert_eq!(&msg[0..4], &(msg.len() as u32).to_ne_bytes());
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT
        );
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 7);
        // nfgenmsg at 16: family AF_UNSPEC, version 0, res_id queue number (be16).
        assert_eq!(msg[16], libc::AF_UNSPEC as u8);
        assert_eq!(u16::from_be_bytes(msg[18..20].try_into().unwrap()), 65001);
        // NFQA_VERDICT_HDR attribute: len=12, type=2, verdict be32, id be32.
        assert_eq!(u16::from_ne_bytes(msg[20..22].try_into().unwrap()), 12);
        assert_eq!(
            u16::from_ne_bytes(msg[22..24].try_into().unwrap()),
            NFQA_VERDICT_HDR
        );
        assert_eq!(
            u32::from_be_bytes(msg[24..28].try_into().unwrap()),
            NF_ACCEPT
        );
        assert_eq!(u32::from_be_bytes(msg[28..32].try_into().unwrap()), 42);
    }

    #[test]
    fn parses_queue_packet_attributes() {
        let mut attrs = Vec::new();
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&42u32.to_be_bytes());
        hdr.extend_from_slice(&0x0800u16.to_be_bytes());
        hdr.push(1);
        // Packed kernel struct is 7 bytes (no trailing padding byte).
        put_attr(&mut attrs, NFQA_PACKET_HDR, &hdr);
        let payload = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1,
        ];
        put_attr(&mut attrs, NFQA_PAYLOAD, &payload);
        let mut msg = vec![0u8; 20];
        msg.extend_from_slice(&attrs);
        fill_nlmsg(&mut msg, 0x300, 0, 1);
        let packet = parse_packet(&msg).expect("packet");
        assert_eq!(packet.id, 42);
        assert_eq!(packet.hook, 1);
        assert_eq!(packet.payload.as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn recovers_id_without_payload() {
        let mut attrs = Vec::new();
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&7u32.to_be_bytes());
        hdr.extend_from_slice(&0x0800u16.to_be_bytes());
        hdr.push(3);
        put_attr(&mut attrs, NFQA_PACKET_HDR, &hdr);
        let mut msg = vec![0u8; 20];
        msg.extend_from_slice(&attrs);
        fill_nlmsg(&mut msg, 0x300, 0, 1);
        let packet = parse_packet(&msg).expect("id recovered");
        assert_eq!(packet.id, 7);
        assert!(packet.payload.is_none());
    }

    #[test]
    fn rejects_short_message() {
        assert!(parse_packet(&[0u8; 16]).is_none());
    }

    #[test]
    fn kernel_attribute_numbers_match_uapi() {
        // Guard against regressions in the ABI constants above. Values come
        // from include/uapi/linux/netfilter/nfnetlink_queue.h.
        assert_eq!(NFQA_PACKET_HDR, 1);
        assert_eq!(NFQA_VERDICT_HDR, 2);
        assert_eq!(NFQA_TIMESTAMP, 4);
        assert_eq!(NFQA_PAYLOAD, 10);
        assert_eq!(NFQA_CFG_CMD, 1);
        assert_eq!(NFQA_CFG_PARAMS, 2);
        assert_eq!(NFQA_CFG_QUEUE_MAXLEN, 3);
        assert_eq!(NFQA_CFG_MASK, 4);
        assert_eq!(NFQA_CFG_FLAGS, 5);
    }
}
