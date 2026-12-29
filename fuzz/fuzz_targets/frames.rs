#![no_main]

use axion::packet::{parse_link_frame, LinkType, ParseOutcome};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|frame: &[u8]| {
    for link in [
        LinkType::Ethernet,
        LinkType::RawIp,
        LinkType::LinuxSll,
        LinkType::LinuxSll2,
        LinkType::Null,
        LinkType::Loop,
    ] {
        match parse_link_frame(link, frame, None) {
            ParseOutcome::Packet(packet) => {
                assert_eq!(packet.src.is_ipv4(), packet.dst.is_ipv4());
                assert_eq!(packet.protocol, packet.l4.protocol());
                assert!(packet.payload().len() <= frame.len());
            }
            ParseOutcome::Fragment(fragment) => {
                assert_eq!(fragment.src.is_ipv6(), fragment.ipv6);
                assert!(fragment.payload.len() <= frame.len());
            }
            ParseOutcome::Unsupported(_) | ParseOutcome::Malformed(_) => {}
        }
    }
});
