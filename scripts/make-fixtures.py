#!/usr/bin/env python3
"""Generate deterministic pcap/pcapng fixtures for Axion tests and offline fixtures.

No third-party packages are used. Every packet is built from first principles so
the fixtures remain reviewable and reproducible.
"""

import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1,
         frag: int = 0) -> bytes:
    src_b = bytes(map(int, src.split(".")))
    dst_b = bytes(map(int, dst.split(".")))
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, ident, frag, 64, proto, 0, src_b, dst_b,
    )
    return header + payload


def tcp(src: str, dst: str, sport: int, dport: int, payload: bytes,
        seq: int = 1, flags: int = 0x18) -> bytes:
    header = struct.pack(
        "!HHIIBBHHH",
        sport, dport, seq, 0, 0x50, flags, 65535, 0, 0,
    )
    return ipv4(src, dst, 6, header + payload)


def udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return ipv4(src, dst, 17, header + payload)


def dns_query(name: str = "www.example.com", ident: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    return header + qname + struct.pack("!HH", 1, 1)


def dns_response(name: str = "www.example.com", address: str = "198.51.100.20",
                 ident: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0"
    question = qname + struct.pack("!HH", 1, 1)
    answer = (
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4)
        + bytes(map(int, address.split(".")))
    )
    return header + question + answer


def tls_client_hello(sni: str = "www.example.com", *, grease_in_lists: bool = False) -> bytes:
    session_id = bytes([0x22]) * 32
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F]
    group_ids = [0x001D, 0x0017, 0x0018]
    if grease_in_lists:
        ciphers.insert(0, 0x1A1A)
        group_ids.insert(1, 0x2A2A)
    suites = b"".join(struct.pack("!H", c) for c in ciphers)
    groups = b"".join(struct.pack("!H", g) for g in group_ids)
    point_formats = bytes([1, 0])

    def ext(kind: int, value: bytes) -> bytes:
        return struct.pack("!HH", kind, len(value)) + value

    # SNI
    host = sni.encode()
    sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    # ALPN
    protos = b"".join(bytes([len(p)]) + p for p in (b"h2", b"http/1.1"))
    alpn = struct.pack("!H", len(protos)) + protos
    supported_versions = bytes([4]) + struct.pack("!HH", 0x0304, 0x0303)
    signature_algorithms = struct.pack("!H", 4) + struct.pack("!HH", 0x0403, 0x0804)

    extensions = b"".join([
        ext(0, sni_list),
        ext(10, struct.pack("!H", len(groups)) + groups),
        ext(11, struct.pack("!B", len(point_formats)) + point_formats),
        ext(13, signature_algorithms),
        ext(16, alpn),
        ext(43, supported_versions),
        ext(0x0A0A, b""),  # GREASE, exercising fingerprint parsing
    ])
    body = (
        struct.pack("!H", 0x0303)
        + bytes([0x11]) * 32
        + bytes([len(session_id)]) + session_id
        + struct.pack("!H", len(suites)) + suites
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def socks5_request(host: str = "example.com", port: int = 443) -> bytes:
    greeting = bytes([5, 1, 0])
    request = bytes([5, 1, 0, 3, len(host)]) + host.encode() + struct.pack("!H", port)
    return greeting + request


def vless_request(host: str = "example.com", port: int = 443) -> bytes:
    uuid = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
                  0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00])
    return (
        b"\x00" + uuid + b"\x00" + b"\x01"
        + struct.pack("!H", port)
        + b"\x02" + bytes([len(host)]) + host.encode()
        + b"GET / HTTP/1.1\r\n"
    )


def trojan_request(host: str = "example.com", port: int = 443) -> bytes:
    return (
        b"a" * 56 + b"\r\n" + b"\x01\x03" + bytes([len(host)]) + host.encode()
        + struct.pack("!H", port) + b"\r\n" + b"payload"
    )


def http_connect(host: str = "example.com", port: int = 443) -> bytes:
    return (
        f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        "Proxy-Connection: keep-alive\r\n\r\n"
    ).encode()


def http_get(host: str = "example.com") -> bytes:
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: fixture/1.0\r\n\r\n"
    ).encode()


def socks4_request(host_ip: str = "198.51.100.20", port: int = 80, user: bytes = b"") -> bytes:
    ip = bytes(map(int, host_ip.split(".")))
    return bytes([4, 1]) + struct.pack("!H", port) + ip + user + b"\0"


def socks4a_request(host: str = "example.org", port: int = 80, user: bytes = b"") -> bytes:
    return bytes([4, 1]) + struct.pack("!H", port) + b"\x00\x00\x00\x01" + user + b"\0" + host.encode() + b"\0"


def socks5_split_client() -> bytes:
    # Deliberately only greeting in the first flight; caller splits the request
    # so the short second flight exercises incremental re-analysis.
    greeting = bytes([5, 1, 0])
    request = bytes([5, 1, 0, 1, 93, 184, 216, 34]) + struct.pack("!H", 443)
    return greeting + request


def socks5_auth_flow():
    greeting = bytes([5, 2, 0, 2])
    method = bytes([5, 2])
    auth_req = bytes([1, 4]) + b"usr1" + bytes([4]) + b"pwd1"
    auth_ok = bytes([1, 0])
    request = bytes([5, 1, 0, 1, 93, 184, 216, 34]) + struct.pack("!H", 443)
    reply = bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
    return greeting, method, auth_req, auth_ok, request, reply


def socks5_udp_datagram() -> bytes:
    # RSV(2)=0, FRAG=0, ATYP=1, IPv4, port, payload
    return b"\x00\x00\x00\x01\xc0\x00\x02\x0a\x00\x35" + b"dns-udp-payload"


def http_absolute_via_proxy() -> bytes:
    return (
        b"GET http://example.com/search?token=fixture-secret-token HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Proxy-Authorization: Basic c2VjcmV0OnBhc3N3b3Jk\r\n"
        b"User-Agent: fixture/1.0\r\n\r\n"
    )


def http_response(status: int = 200) -> bytes:
    reason = {200: "OK", 407: "Proxy Authentication Required", 302: "Found", 403: "Forbidden"}[status]
    extra = ""
    if status == 407:
        extra = 'Proxy-Authenticate: Basic realm="lab"\r\n'
    if status == 302:
        extra = "Location: https://other.example/path?token=redirect-secret\r\n"
    return f"HTTP/1.1 {status} {reason}\r\n{extra}Content-Length: 0\r\n\r\n".encode()


def opaque_bytes(length: int, seed: int) -> bytes:
    """Deterministic high-entropy bytes for opaque-encrypted-stream fixtures."""
    state = seed & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while len(out) < length:
        state ^= (state >> 12) & 0xFFFFFFFFFFFFFFFF
        state ^= (state << 25) & 0xFFFFFFFFFFFFFFFF
        state ^= (state >> 27) & 0xFFFFFFFFFFFFFFFF
        value = (state * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF
        out.extend(((value >> 32) & 0xFFFFFFFF).to_bytes(4, "big"))
    return bytes(out[:length])


def tls12_server_hello() -> bytes:
    session_id = bytes([0x22]) * 32
    # The TLS 1.2 server selects one ALPN value and an offered TLS 1.2 suite.
    alpn = b"\x00\x03\x02h2"
    extensions = struct.pack("!HH", 16, len(alpn)) + alpn
    body = (
        struct.pack("!H", 0x0303) + bytes([0x33]) * 32
        + bytes([len(session_id)]) + session_id
        + struct.pack("!H", 0xC02F)
        + b"\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def ssh_banner(software: str = "OpenSSH_9.6") -> bytes:
    return f"SSH-2.0-{software}\r\n".encode()


def wireguard_message(kind: int) -> bytes:
    if kind == 1:
        p = bytearray(148)
        p[0] = 1
        p[8:40] = bytes([7]) * 32
        p[40:88] = bytes([9]) * 48
        p[88:116] = bytes([5]) * 28
        p[116:132] = bytes([3]) * 16
        return bytes(p)
    if kind == 2:
        p = bytearray(92)
        p[0] = 2
        p[4:8] = b"\x00\x00\x00\x02"
        p[8:40] = bytes([11]) * 32
        p[40:56] = bytes([4]) * 16
        p[56:72] = bytes([6]) * 16
        return bytes(p)
    if kind == 3:
        p = bytearray(64)
        p[0] = 3
        p[4:8] = b"\x00\x00\x00\x02"
        p[8:32] = bytes([8]) * 24
        p[32:48] = bytes([2]) * 16
        return bytes(p)
    p = bytearray(64)
    p[0] = 4
    p[4:8] = b"\x00\x00\x00\x01"
    p[8:12] = b"\x00\x00\x00\x02"
    p[12:32] = bytes([13]) * 20
    return bytes(p)


def ikev2_init() -> bytes:
    p = bytearray(28)
    p[0:8] = b"\x11\x22\x33\x44\x55\x66\x77\x88"
    p[16] = 33  # next payload: SA
    p[17] = 0x20  # IKEv2
    p[18] = 34  # IKE_SA_INIT
    p[24:28] = struct.pack("!I", 28)
    return bytes(p)


def write_pcap(path: str, frames, linktype: int = 1) -> None:
    write_pcap_timed(path, [(1_700_000_000 + i, i * 1000, frame) for i, frame in enumerate(frames)], linktype)


def write_pcap_timed(path: str, records, linktype: int = 1,
                     original_lengths: dict[int, int] | None = None) -> None:
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        lengths = original_lengths or {}
        for index, (ts_sec, ts_usec, frame) in enumerate(records):
            out.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), lengths.get(index, len(frame))))
            out.write(frame)


def write_pcapng(path: str, frames, linktype: int = 1) -> None:
    def block(kind: int, body: bytes) -> bytes:
        total = 12 + len(body)
        padded = body + b"\0" * ((4 - len(body) % 4) % 4)
        total = 12 + len(padded)
        return struct.pack("<II", kind, total) + padded + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", linktype, 0, 65535))
    with open(path, "wb") as out:
        out.write(shb)
        out.write(idb)
        for index, frame in enumerate(frames):
            ts = (1_700_000_000 + index) * 1_000_000 + index
            body = struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(frame), len(frame)) + frame
            out.write(block(6, body))


def main() -> None:
    os.makedirs(FIXTURES, exist_ok=True)

    benign_tls = ethernet(tcp("192.0.2.10", "198.51.100.20", 50000, 443, tls_client_hello()))
    write_pcap(os.path.join(FIXTURES, "benign_tls.pcap"), [benign_tls])
    write_pcapng(os.path.join(FIXTURES, "benign_tls.pcapng"), [benign_tls])

    benign_http = ethernet(tcp("192.0.2.10", "198.51.100.30", 50001, 80, http_get()))
    write_pcap(os.path.join(FIXTURES, "benign_http.pcap"), [benign_http])

    dns = dns_query()
    dns_frame = ethernet(udp("192.0.2.10", "198.51.100.53", 53000, 53, dns))
    write_pcap(os.path.join(FIXTURES, "benign_dns.pcap"), [dns_frame])

    dns_r = dns_response("www.example.com", "198.51.100.20", ident=0x2222)
    dns_resp_frames = [
        ethernet(udp("192.0.2.10", "198.51.100.53", 53002, 53,
                     dns_query("www.example.com", ident=0x2222))),
        ethernet(udp("198.51.100.53", "192.0.2.10", 53, 53002, dns_r)),
    ]
    write_pcap(os.path.join(FIXTURES, "dns_response.pcap"), dns_resp_frames)

    # A generic IP protocol, a snaplen-truncated UDP frame, and a TCP header
    # with an invalid data offset exercise capture and parser status independently.
    other_ip = ethernet(ipv4("192.0.2.10", "198.51.100.53", 253, b"\x00\x00"))
    malformed_tcp = bytearray(benign_http)
    malformed_tcp[14 + 20 + 12] = 0x40
    write_pcap_timed(os.path.join(FIXTURES, "packet_parse_status.pcap"), [
        (1_700_000_000, 0, other_ip),
        (1_700_000_001, 0, dns_frame[:38]),
        (1_700_000_002, 0, malformed_tcp),
    ], original_lengths={1: len(dns_frame)})

    # IPv4 fragmentation: split the complete UDP datagram at a multiple of 8.
    l4 = struct.pack("!HHHH", 53001, 53, 8 + len(dns), 0) + dns
    split = 32
    first = ipv4("192.0.2.10", "198.51.100.53", 17, l4[:split], ident=0xBEEF, frag=0x2000)
    second = ipv4("192.0.2.10", "198.51.100.53", 17, l4[split:], ident=0xBEEF,
                  frag=split // 8)
    write_pcap(os.path.join(FIXTURES, "ipv4_fragmented_dns.pcap"),
               [ethernet(second), ethernet(first)])  # deliberately out of order

    write_pcap(os.path.join(FIXTURES, "proxy_socks5.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.108", 50002, 1080, socks5_request()))])
    write_pcap(os.path.join(FIXTURES, "proxy_http_connect.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.50", 50003, 8080, http_connect()))])
    write_pcap(os.path.join(FIXTURES, "proxy_vless_plaintext.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.60", 50004, 8443, vless_request()))])
    write_pcap(os.path.join(FIXTURES, "proxy_trojan_plaintext.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.70", 50005, 8443, trojan_request()))])

    # Plaintext VLESS split across out-of-order TCP segments: reassembly must
    # preserve deterministic recognition.
    vless = vless_request()
    split_vless = 15
    write_pcap_timed(os.path.join(FIXTURES, "proxy_vless_split.pcap"), [
        (1_700_000_069, 500, ethernet(tcp(
            "192.0.2.10", "198.51.100.60", 50006, 8443, b"", seq=999, flags=0x02))),
        (1_700_000_070, 2000, ethernet(tcp(
            "192.0.2.10", "198.51.100.60", 50006, 8443, vless[split_vless:],
            seq=1000 + split_vless))),
        (1_700_000_070, 1000, ethernet(tcp(
            "192.0.2.10", "198.51.100.60", 50006, 8443, vless[:split_vless],
            seq=1000))),
    ])

    # Protocol-neutral opaque-encrypted-stream controls: high-entropy TCP (on a
    # nonstandard port), segmented TCP, UDP datagrams, and short/low-entropy
    # negatives. None of these may be attributed to VMess/Shadowsocks or flagged by the builtin monitor.
    opaque_tcp = opaque_bytes(1500, 0x12345678)
    write_pcap_timed(os.path.join(FIXTURES, "opaque_tcp_nonstandard.pcap"), [
        (1_700_000_071, 1000, ethernet(tcp(
            "192.0.2.10", "198.51.100.80", 51000, 39999, opaque_tcp, seq=1000))),
        (1_700_000_071, 200000, ethernet(tcp(
            "198.51.100.80", "192.0.2.10", 39999, 51000, opaque_bytes(600, 0x87654321), seq=5000))),
    ])
    write_pcap_timed(os.path.join(FIXTURES, "opaque_tcp_segmented.pcap"), [
        (1_700_000_072, 1000, ethernet(tcp(
            "192.0.2.10", "198.51.100.81", 51001, 39998, opaque_tcp[:400], seq=1000))),
        (1_700_000_072, 20000, ethernet(tcp(
            "192.0.2.10", "198.51.100.81", 51001, 39998, opaque_tcp[400:1000], seq=1400))),
        (1_700_000_072, 40000, ethernet(tcp(
            "192.0.2.10", "198.51.100.81", 51001, 39998, opaque_tcp[1000:], seq=2000))),
    ])
    write_pcap(os.path.join(FIXTURES, "opaque_udp.pcap"), [
        ethernet(udp("192.0.2.10", "198.51.100.82", 51002, 39997, opaque_bytes(512, 0xABCDEF))),
        ethernet(udp("192.0.2.10", "198.51.100.82", 51002, 39997, opaque_bytes(512, 0x0BADF00D))),
    ])
    write_pcap(os.path.join(FIXTURES, "opaque_low_entropy.pcap"), [ethernet(tcp(
        "192.0.2.10", "198.51.100.83", 51003, 39996,
        (b"AXION-LAB-BENIGN-PATTERN-" * 80), seq=1000))])

    # SOCKS4 / SOCKS4a requests (empty and nonempty user fields).
    write_pcap(os.path.join(FIXTURES, "proxy_socks4_ipv4.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.108", 50010, 1080,
            socks4_request("198.51.100.20", 80, b"tester")))])
    write_pcap(os.path.join(FIXTURES, "proxy_socks4a_hostname.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.108", 50011, 1080,
            socks4a_request("example.org", 80, b"")))])
    # SOCKS4 unterminated user field must never reach the request stage or trigger the builtin monitor.
    write_pcap(os.path.join(FIXTURES, "negative_socks4_unterminated_user.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.108", 50012, 1080,
            bytes([4, 1, 0, 80, 198, 51, 100, 20]) + b"unterminated"))])

    # SOCKS5 split across flights: greeting, truncated request, completion, reply.
    split_payload = socks5_split_client()
    greeting_len = 3
    request_part = split_payload[greeting_len:]
    part1 = request_part[:4]
    part2 = request_part[4:]
    s5_split_frames = [
        (1_700_000_010, 1000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50020, 1080, split_payload[:greeting_len], seq=1000))),
        # Short second flight (4 bytes) arrives 200ms later: must be re-analysed.
        (1_700_000_010, 201000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50020, 1080, part1, seq=1000 + greeting_len))),
        (1_700_000_010, 402000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50020, 1080, part2, seq=1000 + greeting_len + len(part1)))),
        (1_700_000_010, 603000, ethernet(tcp("198.51.100.108", "192.0.2.10", 1080, 50020,
            bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]), seq=2000))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "proxy_socks5_split.pcap"), s5_split_frames)

    # SOCKS5 username/password negotiation (secrets must not be retained).
    greeting, method, auth_req, auth_ok, request, reply = socks5_auth_flow()
    s5_auth_frames = [
        (1_700_000_020, 1000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50021, 1080, greeting, seq=1000))),
        (1_700_000_020, 50000, ethernet(tcp("198.51.100.108", "192.0.2.10", 1080, 50021, method, seq=5000))),
        (1_700_000_020, 100000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50021, 1080, auth_req, seq=1000 + len(greeting)))),
        (1_700_000_020, 150000, ethernet(tcp("198.51.100.108", "192.0.2.10", 1080, 50021, auth_ok, seq=5000 + len(method)))),
        (1_700_000_020, 200000, ethernet(tcp("192.0.2.10", "198.51.100.108", 50021, 1080, request, seq=1000 + len(greeting) + len(auth_req)))),
        (1_700_000_020, 250000, ethernet(tcp("198.51.100.108", "192.0.2.10", 1080, 50021, reply, seq=5000 + len(method) + len(auth_ok)))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "proxy_socks5_auth.pcap"), s5_auth_frames)

    # Isolated SOCKS5 UDP header shape (not sufficient for default blocking).
    write_pcap(os.path.join(FIXTURES, "proxy_socks5_udp_only.pcap"), [ethernet(
        udp("192.0.2.10", "198.51.100.108", 50022, 1080, socks5_udp_datagram()))])

    # HTTP forward proxy absolute-form request (structural evidence, sanitized).
    write_pcap(os.path.join(FIXTURES, "proxy_http_forward.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.50", 50030, 8080, http_absolute_via_proxy()))])
    # Benign origin control: absolute-form without proxy credentials, still a legal request.
    write_pcap(os.path.join(FIXTURES, "benign_http_absolute.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.30", 50031, 80,
            b"GET http://origin.example/index HTTP/1.1\r\nHost: origin.example\r\n\r\n"))])

    # HTTP CONNECT success + inner TLS and 407 auth challenge refusal.
    connect = http_connect("example.com", 443)
    inner_hello = tls_client_hello("inner.example.com")
    s5_connect_frames = [
        (1_700_000_030, 1000, ethernet(tcp("192.0.2.10", "198.51.100.50", 50032, 8080, connect, seq=1000))),
        (1_700_000_030, 100000, ethernet(tcp("198.51.100.50", "192.0.2.10", 8080, 50032,
            http_response(200), seq=3000))),
        (1_700_000_030, 200000, ethernet(tcp("192.0.2.10", "198.51.100.50", 50032, 8080, inner_hello, seq=1000 + len(connect)))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "proxy_http_connect_success.pcap"), s5_connect_frames)
    refused_frames = [
        (1_700_000_031, 1000, ethernet(tcp("192.0.2.10", "198.51.100.50", 50033, 8080, connect, seq=1000))),
        (1_700_000_031, 100000, ethernet(tcp("198.51.100.50", "192.0.2.10", 8080, 50033,
            http_response(407), seq=3000))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "proxy_http_connect_refused.pcap"), refused_frames)
    # Incomplete HTTP header block (not a proxy request).
    write_pcap(os.path.join(FIXTURES, "benign_http_incomplete.pcap"), [ethernet(
        tcp("192.0.2.10", "198.51.100.30", 50034, 80, b"GET / HTTP/1.1\r\nHost: example.com\r\n"))])

    # TLS ClientHello + ServerHello pairing (offered TLS 1.3, negotiated TLS 1.2).
    tls_pair_frames = [
        (1_700_000_040, 1000, ethernet(tcp("192.0.2.10", "198.51.100.40", 50040, 443, tls_client_hello(grease_in_lists=True), seq=1000))),
        (1_700_000_040, 50000, ethernet(tcp("198.51.100.40", "192.0.2.10", 443, 50040,
            tls12_server_hello(), seq=4000))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "benign_tls_pair.pcap"), tls_pair_frames)

    # Ordinary SSH and outer VPN handshakes: observable metadata, never triggering the builtin monitor.
    # Nonstandard SSH port: default management bypass port 22 is intentionally
    # never captured/classified by the engine.
    ssh_frames = [
        (1_700_000_050, 1000, ethernet(tcp("192.0.2.10", "198.51.100.22", 50050, 2222, ssh_banner(), seq=1000))),
        (1_700_000_050, 50000, ethernet(tcp("198.51.100.22", "192.0.2.10", 2222, 50050, ssh_banner("OpenSSH_9.6"), seq=5000))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "benign_ssh.pcap"), ssh_frames)
    wg_frames = [
        ethernet(udp("192.0.2.10", "198.51.100.60", 51820, 51820, wireguard_message(1))),
        ethernet(udp("198.51.100.60", "192.0.2.10", 51820, 51820, wireguard_message(2))),
    ]
    write_pcap(os.path.join(FIXTURES, "benign_wireguard.pcap"), wg_frames)
    write_pcap(os.path.join(FIXTURES, "benign_ikev2.pcap"), [ethernet(
        udp("192.0.2.10", "198.51.100.61", 500, 500, ikev2_init()))])

    # Multiple UDP datagrams in one direction must be retained in a bounded window.
    dns_multi = [
        ethernet(udp("192.0.2.10", "198.51.100.53", 53010, 53, dns_query("one.example", ident=1))),
        ethernet(udp("192.0.2.10", "198.51.100.53", 53010, 53, dns_query("two.example", ident=2))),
        ethernet(udp("198.51.100.53", "192.0.2.10", 53, 53010, dns_response("one.example", "198.51.100.20", ident=1))),
    ]
    write_pcap(os.path.join(FIXTURES, "dns_multi_datagram.pcap"), dns_multi)

    # Reused 5-tuple: a new SYN starts a fresh flow instance.
    reuse_frames = [
        (1_700_000_060, 1000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, b"", seq=999, flags=0x02))),
        (1_700_000_060, 2000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, http_get(), seq=1000))),
        (1_700_000_061, 1000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, b"", seq=4999, flags=0x02))),
        (1_700_000_061, 2000, ethernet(tcp("192.168.10.30", "192.0.2.10", 56800, 53, dns_query("reuse.example", ident=7)))),
    ]
    # Note: last frame is a different flow; keep reuse itself as two TCP instances.
    reuse_frames = [
        (1_700_000_060, 1000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, b"", seq=999, flags=0x02))),
        (1_700_000_060, 2000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, http_get(), seq=1000))),
        (1_700_000_061, 1000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80, b"", seq=4999, flags=0x02))),
        (1_700_000_061, 2000, ethernet(tcp("192.0.2.10", "198.51.100.30", 50060, 80,
            http_connect("reuse.example", 443), seq=5000))),
    ]
    write_pcap_timed(os.path.join(FIXTURES, "tcp_tuple_reuse.pcap"), reuse_frames)

    print(f"wrote fixtures to {FIXTURES}")


if __name__ == "__main__":
    main()
