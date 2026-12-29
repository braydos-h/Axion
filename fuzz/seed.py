#!/usr/bin/env python3
"""Seed libFuzzer from the repository's deterministic captures."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from


FUZZ = Path(__file__).resolve().parent


def seed(target, data):
    if data:
        directory = FUZZ / "corpus" / target
        directory.mkdir(parents=True, exist_ok=True)
        (directory / sha256(data).hexdigest()).write_bytes(data)


def seed_classic(capture):
    if capture[:4] != bytes.fromhex("d4c3b2a1") or unpack_from("<I", capture, 20)[0] != 1:
        raise ValueError("expected generated Ethernet classic pcap")
    pos = 24
    while pos < len(capture):
        caplen = unpack_from("<I", capture, pos + 8)[0]
        frame = capture[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        seed("frames", frame)
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        packet = frame[14:]
        seed("frames", packet)
        hlen = 4 * (packet[0] & 15)
        transport = packet[hlen:]
        if packet[9] == 6 and len(transport) >= 20:
            seed("application", transport[4 * (transport[12] >> 4):])
        if packet[9] == 17 and len(transport) >= 8:
            seed("application", transport[8:])


def main():
    for path in sorted((FUZZ.parent / "tests" / "fixtures").glob("*.pcap*")):
        capture = path.read_bytes()
        seed("capture", capture)
        if path.suffix == ".pcap":
            seed_classic(capture)

    seed("frames", bytes.fromhex("6000000000083a4000000000000000000000000000000001000000000000000000000000000000018000000000010001"))
    seed("frames", bytes.fromhex("ffffffffffff0200000000018100006486dd6000000000003b400000000000000000000000000000000100000000000000000000000000000001"))
    seed("application", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    seed("application", bytes.fromhex("c00000000108010203040506070800001000000000000000000000000000000000"))
    seed("reassembly", bytes([4, 1, 0, 0, 8, 0]) + b"abcdefgh" +
         bytes([0, 1, 0, 1, 8, 0]) + b"ijklmnop")
    seed("reassembly", bytes([1, 1, 0, 0, 0, 0, 0, 1, 0, 5, 4, 1]) + b"efgh" +
         bytes([0, 1, 0, 1, 4, 2]) + b"abcd")


if __name__ == "__main__":
    main()
