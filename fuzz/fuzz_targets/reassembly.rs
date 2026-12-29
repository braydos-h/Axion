#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use axion::flow::reassembly::TcpReassembler;
use axion::packet::{FragmentCache, FragmentedView, IpProtocol, MAX_IP_PACKET};
use libfuzzer_sys::fuzz_target;

const TCP_CAP: usize = 1024;

fuzz_target!(|data: &[u8]| {
    let mut tcp = TcpReassembler::new(TCP_CAP);
    let mut fragments = FragmentCache::new(4, MAX_IP_PACKET, Duration::from_millis(64));
    let start = Instant::now();
    let mut data = data;
    while let Some((header, rest)) = data.split_first_chunk::<6>() {
        let [flags, key, seq_hi, seq_lo, length, tick] = *header;
        let seq = u16::from_be_bytes([seq_hi, seq_lo]);
        let (bytes, next) = rest.split_at(usize::from(length).min(rest.len()));
        data = next;

        let tcp_seq = u32::MAX.wrapping_sub(64).wrapping_add(u32::from(seq));
        if flags & 1 != 0 {
            tcp.observe_syn(tcp_seq);
        }
        let old_len = tcp.len();
        assert_eq!(tcp.push(tcp_seq, bytes), tcp.len() > old_len);
        assert!(tcp.len() + tcp.pending_bytes() <= TCP_CAP);

        let ipv6 = flags & 2 != 0;
        let (src, dst) = if ipv6 {
            (
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            )
        };
        let fragment = FragmentedView {
            timestamp: None,
            src,
            dst,
            id: u32::from(key),
            protocol: IpProtocol::UDP,
            offset: u32::from(seq) * 8,
            more_fragments: flags & 4 != 0,
            payload: bytes,
            ipv6,
        };
        if let Some(packet) =
            fragments.insert(&fragment, start + Duration::from_millis(tick.into()))
        {
            assert_eq!((packet.src, packet.dst, packet.ipv6), (src, dst, ipv6));
            assert!(packet.payload.len() <= MAX_IP_PACKET);
        }
        assert!(fragments.len() <= 4);
        assert!(fragments.memory_bytes() <= MAX_IP_PACKET);
    }
});
