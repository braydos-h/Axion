<h1 align="center">Axion</h1>
<img width="2172" height="724" alt="Axion" src="https://github.com/user-attachments/assets/ce5664bb-f042-43da-a175-25e45dee9317" />

<p align="center"><strong>Passive deep packet inspection and proxy detection in a single Rust binary, with a built-in web console.</strong></p>

<p align="center">
  <a href="https://github.com/braydos-h/Axion/actions/workflows/rust.yml"><img src="https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main" alt="Rust CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue" alt="License: GPL-3.0-only"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95+"></a>
  <a href="https://opencode.ai"><picture><source media="(prefers-color-scheme: dark)" srcset="https://opencode.ai/brand/badges/opencode-built-with-g-dark-20.svg"><img alt="Built with OpenCode" src="https://opencode.ai/brand/badges/opencode-built-with-g-light-20.svg" height="20" /></picture></a>
</p>

> [!WARNING]
> **Axion is detection-only.** It watches a copy of traffic and labels what it finds. It never blocks, drops, rejects or alters packets, and it does not replace your firewall or router.

## What is Axion?

Axion is a passive network sensor for Linux. It captures traffic on an interface (or replays a pcap/pcapng file), tracks flows, reassembles TCP streams, recognizes protocols and proxies, and shows the results in a self-contained web console served from the same loopback listener as its API.

**Encrypted traffic is never decrypted.** Axion reports only what is visible on the wire: TLS and QUIC ClientHello metadata, HTTP and DNS metadata, plaintext proxy handshakes, outer VPN handshakes and flow behaviour. Encrypted proxies such as VLESS, Trojan, VMess, REALITY, XTLS and Shadowsocks inside ordinary TLS stay opaque; weak heuristics are clearly marked as guesses with evidence and limitations.

![Axion operator console - Overview](docs/assets/console-overview.png)

## Features

- ✅ **Passive by design** — captures with Linux `AF_PACKET` (optional libpcap) or replays pcap/pcapng; needs only `CAP_NET_RAW` for live capture.
- ✅ **Proxy detection** — SOCKS4, SOCKS4a, SOCKS5, SOCKS5 UDP shape, HTTP CONNECT, HTTP forward proxy, plaintext VLESS and plaintext Trojan.
- ✅ **Protocol metadata** — TLS (SNI, ALPN, JA3, JA3S, JA4), QUIC Initial, HTTP/1, HTTP/2, gRPC, WebSocket and DNS.
- ✅ **VPN and encrypted protocol recognition** — WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and ESP (outer handshake/banner metadata only).
- ✅ **Popular application protocols** — bounded structural metadata for FTP, SMTP, IMAP, POP3, NTP, DHCP, TFTP, SNMP, SMB, RDP, VNC, Telnet, SIP, RTSP, MQTT, Redis, Memcached, MySQL, PostgreSQL and STUN.
- ✅ **Honest heuristics** — opaque encrypted streams, REALITY-like TLS and XTLS-like long flows get low-confidence findings, never fake certainty.
- ✅ **Label-only rules** — `allow`, `log` and `monitor` rules with hot reload, TOML validation, automatic pre-apply backups and a Decision Trace explaining every result.
- ✅ **Embedded operator console** — Overview, Flows, Detections, Visibility, Policies, Capture, PCAP Lab and System. No Node.js runtime or external assets needed.
- ✅ **Try it without root** — `axion inspect --pcap FILE --serve` opens a read-only workbench for any capture.
- ✅ **Small and private** — one Rust binary, bounded memory, no outbound network calls or telemetry, and a loopback-only management API by default.

## How Axion compares

An approximate out-of-the-box comparison of open-source DPI and traffic-analysis tools. ✅ = built in, ⚠️ = partial, scriptable or extension-dependent, ❌ = not built in or out of scope. Many tools can gain features through plugins or scripts; check their docs for current details.

| Capability | Axion | nDPI | Zeek | Suricata | Wireshark / TShark |
|---|:---:|:---:|:---:|:---:|:---:|
| Passive, read-only analysis | ✅ | ✅ | ✅ | ⚠️ | ✅ |
| Live Linux capture built in | ✅ | ❌ | ✅ | ✅ | ✅ |
| Offline pcap / pcapng replay | ✅ | ⚠️ | ✅ | ✅ | ✅ |
| TCP stream reassembly | ✅ | ❌ | ✅ | ✅ | ✅ |
| TLS / QUIC / HTTP / DNS metadata | ✅ | ✅ | ✅ | ✅ | ✅ |
| TLS fingerprints (SNI, ALPN, JA3/JA3S/JA4) | ✅ | ✅ | ⚠️ | ✅ | ⚠️ |
| Plaintext SOCKS / HTTP CONNECT detection | ✅ | ⚠️ | ⚠️ | ⚠️ | ⚠️ |
| Plaintext VLESS / Trojan detection | ✅ | ❌ | ❌ | ❌ | ❌ |
| REALITY / XTLS / encrypted-proxy hints | ⚠️ | ❌ | ❌ | ❌ | ❌ |
| Label-only allow / log / monitor rules | ✅ | ❌ | ⚠️ | ⚠️ | ❌ |
| Embedded web console + PCAP lab | ✅ | ❌ | ❌ | ❌ | ❌ |
| Single self-contained binary | ✅ | ❌ | ❌ | ✅ | ❌ |
| Blocks or alters traffic | ❌ (by design) | ❌ | ❌ | ✅ | ❌ |

Notes: nDPI is a library — capture and a web UI come from host applications such as ntopng. Zeek's policy logic lives in scripts, and Suricata's rule engine also supports blocking actions. Axion intentionally stays detection-only; pair it with your firewall or an IPS if you need enforcement.

## Quick start

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked

# Replay a sample capture and open the read-only console (no root needed)
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Offline report or finalized-flow JSONL
./target/release/axion inspect --pcap tests/fixtures/benign_tls.pcap --json
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --jsonl

# Install for live passive capture on Linux
sudo ./install.sh --binary target/release/axion --interface eth0 --yes
```

`inspect --serve` prints a loopback URL. For a remote install, tunnel the console instead of exposing it:

```bash
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>
sudo cat /etc/axion/axion.token   # enter this token on the login screen
```

Then open `http://127.0.0.1:8787/`. The install uses the Quick Monitor workflow; service setup, lifecycle commands and the migration path for old `setup_wizard` configs are covered in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Documentation

| Document | What it covers |
|---|---|
| [Operator console](docs/CONSOLE.md) | First run, console pages, Decision Trace, read-only mode and keyboard shortcuts |
| [Detection methodology](docs/DETECTION.md) | What is detected, confidence scores, evidence, limitations and coverage matrix |
| [Rules and configuration](docs/RULES.md) | Complete TOML schema, label-only rules, precedence and examples |
| [Deployment and operations](docs/DEPLOYMENT.md) | Installer, CLI reference, service setup, readiness and troubleshooting |
| [Management API](docs/API.md) | Endpoints, authentication, CSRF, exports and error shapes |
| [Security](docs/SECURITY.md) | Threat model, privilege model, redaction and hardening gaps |
| [Architecture](docs/ARCHITECTURE.md) | Modules, pipeline, concurrency, resource bounds and technology stack |
| [Development](docs/DEVELOPMENT.md) | Local setup, console workflow, debugging and conventions |
| [Testing](docs/TESTING.md) | Test layers, fixtures, fuzzing and offline parser comparisons |
| [Benchmarks](docs/BENCHMARKS.md) | Criterion packet and reassembly benchmarks |
| [Compatibility](docs/COMPATIBILITY.md) | Measured parser field comparisons and specification licensing |
| [Detection accuracy](docs/DETECTION-ACCURACY.md) | Offline evaluation metrics, intervals and limits |
| [Visibility](docs/VISIBILITY.md) / [Packet Explorer](docs/PACKET-EXPLORER.md) | Live-snapshot visibility views and offline packet metadata playback |
| [Research methodology](docs/RESEARCH-METHODOLOGY.md) | Evaluation design, independence and statistical limits |
| [Contributing](CONTRIBUTING.md) / [Changelog](CHANGELOG.md) / [Security policy](SECURITY.md) | How to contribute, release history and vulnerability reporting |

## License

Axion is licensed under **GPL-3.0-only**. See [LICENSE](LICENSE). Third-party specification and fingerprinting attributions are in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#specification-licensing).
