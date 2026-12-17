//! Embedded deterministic sample captures used by Demo Lab, PCAP Lab and
//! policy simulation. These are the same synthetic fixtures replayed by demos.

use serde::Serialize;

pub struct SampleCapture {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub bytes: &'static [u8],
}

#[derive(Debug, Serialize)]
pub struct SampleSummary {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub bytes: usize,
}

pub static SAMPLES: &[SampleCapture] = &[
    SampleCapture {
        id: "benign-tls",
        name: "benign_tls.pcap",
        description: "TLS 1.3 ClientHello for www.example.com — ordinary encrypted traffic.",
        bytes: include_bytes!("../tests/fixtures/benign_tls.pcap"),
    },
    SampleCapture {
        id: "benign-tls-ng",
        name: "benign_tls.pcapng",
        description: "The same normal HTTPS flow stored as pcapng.",
        bytes: include_bytes!("../tests/fixtures/benign_tls.pcapng"),
    },
    SampleCapture {
        id: "benign-http",
        name: "benign_http.pcap",
        description: "Plain HTTP request metadata for an ordinary host.",
        bytes: include_bytes!("../tests/fixtures/benign_http.pcap"),
    },
    SampleCapture {
        id: "benign-dns",
        name: "benign_dns.pcap",
        description: "A normal DNS A query for www.example.com.",
        bytes: include_bytes!("../tests/fixtures/benign_dns.pcap"),
    },
    SampleCapture {
        id: "fragmented-dns",
        name: "ipv4_fragmented_dns.pcap",
        description: "Out-of-order IPv4 fragments that reassemble into a DNS query.",
        bytes: include_bytes!("../tests/fixtures/ipv4_fragmented_dns.pcap"),
    },
    SampleCapture {
        id: "proxy-socks5",
        name: "proxy_socks5.pcap",
        description: "Complete SOCKS5 CONNECT request to example.com:443.",
        bytes: include_bytes!("../tests/fixtures/proxy_socks5.pcap"),
    },
    SampleCapture {
        id: "proxy-http-connect",
        name: "proxy_http_connect.pcap",
        description: "Plaintext HTTP CONNECT proxy request.",
        bytes: include_bytes!("../tests/fixtures/proxy_http_connect.pcap"),
    },
    SampleCapture {
        id: "proxy-vless",
        name: "proxy_vless_plaintext.pcap",
        description: "Field-validated plaintext VLESS request header.",
        bytes: include_bytes!("../tests/fixtures/proxy_vless_plaintext.pcap"),
    },
    SampleCapture {
        id: "proxy-trojan",
        name: "proxy_trojan_plaintext.pcap",
        description: "Plaintext Trojan header with the 56-hex password hash.",
        bytes: include_bytes!("../tests/fixtures/proxy_trojan_plaintext.pcap"),
    },
];

pub fn find(id: &str) -> Option<&'static SampleCapture> {
    SAMPLES.iter().find(|sample| sample.id == id)
}

pub fn summaries() -> Vec<SampleSummary> {
    SAMPLES
        .iter()
        .map(|sample| SampleSummary {
            id: sample.id,
            name: sample.name,
            description: sample.description,
            bytes: sample.bytes.len(),
        })
        .collect()
}
