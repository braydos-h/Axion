<h1 align="center">Axion</h1>
<img width="2172" height="724" alt="image" src="https://github.com/user-attachments/assets/ce5664bb-f042-43da-a175-25e45dee9317" />

<p align="center"><strong>Rust-native deep packet inspection and Linux traffic enforcement, with an embedded operator console.</strong></p>

<p align="center">
  <a href="https://github.com/braydos-h/Axion/actions/workflows/rust.yml"><img src="https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main" alt="Rust CI"></a>
  <a href="https://github.com/braydos-h/Axion/releases"><img src="https://img.shields.io/github/v/release/braydos-h/Axion?sort=semver" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue" alt="License: GPL-3.0-only"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95+"></a>
  <a href="https://opencode.ai"><picture><source media="(prefers-color-scheme: dark)" srcset="https://opencode.ai/brand/badges/opencode-built-with-g-dark-20.svg"><img alt="Built with OpenCode" src="https://opencode.ai/brand/badges/opencode-built-with-g-light-20.svg" height="20" /></picture></a>
</p>

<p align="center">
  <a href="#quick-install">Quick install</a> ·
  <a href="#overview">Overview</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#install-axion">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#development-and-testing">Development</a> ·
  <a href="#documentation">Documentation</a>
</p>

> [!WARNING]
> **Axion is not router software or a complete firewall operating system.**
> Axion is a deep packet inspection (DPI) and traffic enforcement engine designed
> to work alongside existing Linux networking infrastructure. General-purpose
> routing, NAT, DHCP, DNS and stateful firewall management remain the
> responsibility of the host system or an existing network gateway.

## Quick install

Run this on a Linux host or in WSL to install Axion v2.5.1 with the default
Quick Monitor configuration:

```bash
(work=$(mktemp -d) && trap 'rm -rf -- "$work"' EXIT && arch=$(uname -m) && case "$arch" in x86_64) ;; aarch64|arm64) arch=aarch64 ;; *) echo "unsupported architecture: $arch" >&2; exit 1 ;; esac && v=2.5.1 && base="https://github.com/braydos-h/Axion/releases/download/v${v}" && archive="axion-v${v}-linux-${arch}.tar.gz" && curl -fsSL "$base/$archive" -o "$work/$archive" && curl -fsSL "$base/SHA256SUMS" -o "$work/SHA256SUMS" && (cd "$work" && sha256sum --check --ignore-missing SHA256SUMS) && tar -xzf "$work/$archive" -C "$work" && sudo "$work/install.sh" --offline --binary "$work/axion")
```

The command verifies the archive checksum, then installs passive monitoring
with blocking off, binds the private console to `127.0.0.1:8787`, and prints
the SSH forwarding command for remote hosts. Press **Enter** to accept Quick
Monitor. Read the management token with `sudo cat /etc/axion/axion.token`. For
an optional authenticated remote console over HTTPS, pass `--opentunnel`
(powered by [OpenTunnel](https://github.com/anomalyco/opentunnel)) or choose it
in the interactive installer; see
[Install Axion](#install-axion) for offline, source-build and advanced options.

## Overview

Axion is a single Rust binary and reusable library for deep packet inspection
and Linux traffic enforcement. It parses packets itself, tracks bidirectional
flows, reassembles TCP streams, classifies observable protocol metadata through
a shared protocol registry, emits structured findings with explicit evidence and
limitations, evaluates a finding-scoped rule and endpoint-policy engine, and can
accept or drop packets inline through NFQUEUE. A self-contained Svelte 5
operator console is compiled into the binary and served from the same loopback
listener as the HTTP management API.

> **Scope and honesty.** Encrypted traffic cannot be inspected without keys.
> Axion detects what is observable: decoded plaintext proxy handshakes,
> TLS/QUIC ClientHello metadata, HTTP metadata, DNS names, packet and flow
> behaviour, and structural VPN handshakes. VLESS, Trojan, VMess, REALITY, XTLS
> and Shadowsocks carried inside ordinary TLS are **not** decrypted. REALITY is
> designed to resemble normal TLS, so Axion exposes only low-confidence
> heuristics and never auto-blocks on them. An enrolled endpoint policy denies a
> verified destination, but earns no protocol-detection credit. See
> [Detection methodology](docs/DETECTION.md).

![Axion operator console - Overview](docs/assets/console-overview.png)

### Detects

**Proxies and tunnels:** SOCKS4, SOCKS4a, SOCKS5, SOCKS5 UDP, HTTP CONNECT, HTTP forward proxy, plaintext VLESS, plaintext Trojan

**Protocols and metadata:** TLS (SNI, ALPN, JA3, JA3S, JA4), QUIC, HTTP/1, HTTP/2, gRPC, WebSocket, DNS

**VPN and encrypted transports:** WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH, ESP

**Heuristics:** opaque encrypted streams (TCP/UDP), REALITY, XTLS

Encrypted payloads (TLS/QUIC data, VPN tunnels, Shadowsocks, VMess, TLS-wrapped VLESS/Trojan) are not decrypted. See [Detection coverage](#detection-coverage) for confidence levels and [detection methodology](docs/DETECTION.md) for limitations.

## Table of contents

- [Quick install](#quick-install)
- [Overview](#overview)
- [Key features](#key-features)
- [Detection coverage](#detection-coverage)
- [Quick start](#quick-start)
- [Install Axion](#install-axion)
- [Usage](#usage)
- [Configuration](#configuration)
- [Operator console](#operator-console)
- [Management API](#management-api)
- [Architecture](#architecture)
- [Deployment and operations](#deployment-and-operations)
- [Security considerations](#security-considerations)
- [Development and testing](#development-and-testing)
- [Known limitations](#known-limitations)
- [Contributing](#contributing)
- [Documentation](#documentation)
- [License](#license)

## Key features

| Area | Capabilities |
|---|---|
| **Packet and flow pipeline** | Native AF_PACKET capture with `recvmmsg` batching, optional runtime-loaded libpcap, PCAP/PCAPNG replay and NFQUEUE L3 input; zero-copy packet parsing, bounded IPv4/IPv6 fragment reassembly, bidirectional flow tracking, TCP stream reassembly, a 16-datagram UDP window, atomic tuple reuse and finalized flow-instance records. |
| **Detection engine** | Shared protocol registry with stable IDs, exercised by labelled synthetic regression fixtures; parsers for SOCKS4/4a/5, HTTP/1 and CONNECT, TLS ClientHello/ServerHello pairing with JA3/JA3S/JA4, QUIC v1/v2 Initial decryption and CRYPTO reassembly, HTTP/2/gRPC hints, WebSocket, DNS, plaintext VLESS/Trojan, a bounded protocol-neutral `opaque-encrypted-stream` analyzer for encrypted proxy traffic, and structural VPN recognizers (WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH, ESP). |
| **Structured findings** | Every finding carries its own protocol, family, category, observed layer, direction, handshake stage, evidence strength, confidence/score, reason codes, limitation, first-seen time, auto-action eligibility and evidence. Confidence is never borrowed from an unrelated finding. |
| **Policy and enforcement** | Finding-scoped rule matching, global allow/block CIDRs, explicit `[[endpoint_policies]]` (IPv4/IPv6, destination CIDR/port, optional TCP/UDP transport selector, source scope, expiry, provenance, per-policy counters and rollback), optional rule expiry (`expires_ms`), non-mutating policy lint/simulation including endpoint-policy previews, live Decision Trace, dry-run mode, runtime monitor/enforce switching, emergency disarm and batched NFQUEUE verdicts. |
| **Operator console** | Embedded Svelte 5 UI with Overview answer cards, flows and Decision Trace, Detections quality imports and local false-positive feedback, Policy Studio, Capture & Enforcement, WireGuard, Integrations, PCAP Lab, Alerts, System diagnostics and Demo Lab. Works read-only without a token and authenticated with one. |
| **Observability and readiness** | Strict readiness states, a harmless bounded UDP visibility probe, configured/effective/restart-pending mode reporting, bounded telemetry counters, rate history, event ring, finalized-flow totals, audit trail, redacted diagnostics and SSE status streaming. |
| **Optional integrations** | Read-only Pi-hole v6 DNS visibility with bounded polling, backoff and DNS-to-flow correlation; built-in kernel WireGuard ingress with client config generation, peer management, optional nftables NAT and capture of decrypted client traffic. Both are disabled by default. |
| **Offline investigation** | `axion demo` replays embedded deterministic captures through the real engine with no privileges or network; `axion inspect --pcap FILE --serve` opens a loopback read-only workbench for any capture; JSON, JSONL and packet-header JSONL reports are available. |
| **Optional gateway** | Opt-in typed zones/interfaces (WAN, LAN, Guest, IoT, VPN, custom), stateful nftables/conntrack firewall with ordered allow/drop/reject rules, groups, counters, rate limits and bounded logs; IPv4 masquerade/SNAT/DNAT/port-range/hairpin NAT (IPv6 filtering/routing independent, no IPv6 NAT); deterministic compiler; privileged narrow-scope `axion-gateway-helper` with preview/diff, locked apply, `nft -c` validation, durable snapshot/journal, detached rollback watchdog, fresh-connection confirmation, drift/foreign-table refusal, startup recovery, manual/local emergency recovery and last-known-good restore; live conntrack view and rule counters |
| **History and devices** | Opt-in SQLite traffic history (bundled SQLite 3.55.0 with WAL-reset fix verified, nonblocking bounded handoff, allowlist metadata, hostname opt-in, indexes, deterministic cursor paging, retention/purge, bounded loss/failure metrics); opt-in passive device inventory from flows, zone context, neighbor table and Pi-hole hints with stable IDs, suspension on ambiguous reuse/late L2, persisted edits/groups, undo and gateway-armed scoped policies |
| **Multi-queue NFQUEUE** | Contiguous validated `firewall.queue_count` (1–64) with one socket and ordered worker per queue, bind-all-before-activate with partial-failure unwind, per-queue health/drops/errors/latency histogram, queue-count transitions/rollback, and reproducible inline benchmark harness |
| **Packaging and lifecycle** | Standalone `install.sh` with Quick Monitor defaults, generated token and loopback console, systemd unit with minimal capabilities, signed-release verification workflow, known-good snapshots and automatic rollback, update/repair/diagnostics/uninstall, x86_64/aarch64 release archives, an in-console update checker plus signed updater (Updates page) backed by a narrow root systemd helper, and an optional separate gateway helper unit |

## Detection coverage

The default auto-block threshold is `0.92`. It applies only to `proxy`
category findings with `auto_action_eligible = true`, meaning a positive,
deterministic, decoded direct-proxy handshake from a single finding. The
monitor threshold is `0.50`; weaker findings remain available to explicit rules
with a lower `min_confidence`. TLS mimicry, transports, opaque streams and VPN
metadata live in separate categories and cannot trigger the built-in auto-block
policy.

| Signal | What is observable | Typical confidence | Auto-block? |
|---|---|---:|---|
| SOCKS5 negotiation / request | Greeting, method/auth outcome, request/reply/established/refused stages | 0.97 for a complete request; weaker stages lower | Yes, complete request only |
| SOCKS4 / 4a | Validated user terminator, sentinel address, bounded hostname and command | 0.95 | Yes, complete request |
| HTTP CONNECT | Request line/headers, authority, IPv6/port, 2xx/407/refusal stages, inner TLS SNI | 0.97 | Yes, complete header block and valid authority only; truncated/incomplete is never eligible |
| HTTP forward proxy | Absolute-form request target; queries and credentials redacted | 0.42 structural | No |
| Plaintext VLESS | Version, UUID, command and target | 0.84–0.95 | Yes when complete and eligible |
| Plaintext Trojan | 56-hex password hash, command and target | 0.97 | Yes |
| TLS | ClientHello/ServerHello metadata, SNI, ALPN, offered vs negotiated version, JA3, JA3S and JA4 | 0.99 | No |
| QUIC Initial | Long header and reassembled CRYPTO/TLS ClientHello metadata | 0.84–0.99 | No |
| HTTP/1, HTTP/2, WebSocket, gRPC | Request/frame/handshake metadata | 0.80–0.99 | No |
| WebSocket / gRPC transport | Upgrade or content-type hint; inner payload opaque | 0.30–0.32 transport score | Explicit rule only |
| Opaque encrypted stream (VMess, Shadowsocks, encrypted VLESS/Trojan) | Protocol-neutral, port-independent bounded high-entropy TCP/UDP analysis; never attributed to VMess/Shadowsocks | 0.12–0.22 weak | No (explicit scoped rule or endpoint policy only) |
| REALITY / XTLS | TLS mimicry and long-flow heuristics | 0.15–0.28 / 0.15 | No |
| WireGuard, OpenVPN, IKEv2, DTLS, SSH, ESP | Structural handshake/banner/transport metadata only | Metadata only | No |
| V2Ray/Xray VMess, VLESS-TLS/REALITY/XTLS/WS/gRPC/XHTTP, Trojan-TLS; Shadowsocks AEAD-2017/2022 TCP+UDP | Encrypted/obscured: deterministic recognition is unavailable except observable plaintext VLESS/Trojan headers; transport/TLS metadata or `opaque-encrypted-stream` only | n/a | Explicit verified endpoint policy only |
| Enrolled endpoint policy | Operator-supplied destination CIDR/port, optional TCP/UDP transport, source scope, provenance and expiry; IPv4/IPv6; no protocol-detection credit | n/a; not a protocol finding | Explicit policy only (allows override by global allowlist/ALLOW rules) |

Traffic categories exposed to rules are `proxy`, `proxy_transport`,
`obfuscation`, `encrypted`, `http` and `dns`. Protocol IDs live in the shared
registry and are exposed live by `GET /api/v1/catalog` (including the
`proxy_coverage` matrix and `legacy_aliases` such as `vmess-suspected` →
`opaque-encrypted-stream`); the full list and the V2Ray/Xray/Shadowsocks
coverage matrix are in [docs/DETECTION.md](docs/DETECTION.md) and
[docs/RULES.md](docs/RULES.md). `vmess-suspected` is no longer emitted; legacy
rules referencing it continue to match the protocol-neutral opaque-stream
finding, and no unsubstantiated `shadowsocks-suspected` finding is emitted.

## Quick start

### Try the demo without root

The demo replays committed deterministic fixtures through the real parser, flow
tracker, classifier, rule engine and telemetry, then streams results to the
embedded console. It needs no capture capability, firewall rule, external
service or network access.

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked
./target/release/axion demo
```

Open <http://127.0.0.1:8787/> and choose a scenario. The demo binary forces
monitor-only mode, disables real integrations and WireGuard, and denies
production mutation routes.

### Inspect a capture offline

```bash
# Replay a pcap/pcapng and open the read-only loopback console workbench
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Offline JSON report or streaming finalized-flow JSONL
./target/release/axion inspect --pcap tests/fixtures/benign_tls.pcap --json
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --jsonl

# Decoded per-frame header metadata with parse status
./target/release/axion inspect --pcap tests/fixtures/packet_parse_status.pcap --packet-jsonl
```

## Install Axion

Supported release targets are Linux x86_64 and aarch64. Installation uses
Bash, curl, OpenSSL 3 and standard Linux utilities; automatic service startup
uses systemd. Building from source additionally requires Rust 1.95+ and a C
linker.

### From a release archive

Download an archive matching your architecture, verify its checksum, extract it
and try the binary:

```bash
VERSION=2.5.1
ARCH=x86_64   # or aarch64

curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/axion-v${VERSION}-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "axion-v${VERSION}-linux-${ARCH}.tar.gz"

./axion --version
./axion demo
```

The extracted archive contains the binary, installer, example configs, docs,
scripts and packaging assets. To install it system-wide with the Quick Monitor
configuration:

```bash
sudo ./install.sh --offline --binary ./axion
```

### From a source checkout

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked
sudo ./install.sh --offline --binary target/release/axion --yes
```

The checked-in console bundle means Node.js is not required to build or install
the Rust binary. Node 22.12+ is needed only to change the console source in
`web/`.

### Portable offline installer

From a Linux or WSL source checkout, create a single self-contained installer
for another host:

```bash
./install.sh --bundle axion-install.sh
# Copy axion-install.sh to the target host, then:
sudo bash ./axion-install.sh
```

`--bundle` prefers local signed release archives, or builds the current checkout
into the package when archives are not available (requires Rust 1.95+ and a C
linker on the build host). A locally built bundle carries a SHA-256 checksum but
no release signature. Transfer installers only over a trusted channel.

> **Release verification status.** The release workflow now **requires**
> successful `verify-tag`, `checks` and `binaries` jobs and signed manifest
> publication: the signing step fails before any draft is created when
> `AXION_RELEASE_SIGNING_KEY` is missing, malformed or does not match **both**
> trust anchors (`packaging/release-key.pub` and the key embedded in
> `install.sh`). It signs `manifest.json`/`manifest.json.sig` with the
> Ed25519 release key, verifies signature, version, architecture, filename,
> size and SHA-256 for both archives, runs the offline installer/updater smoke
> tests, verifies the staged asset set (including both manifest files) and only
> then promotes the draft. There is no unsigned publication branch. The
> historical v2.3.0 release was published before this requirement without
> signed manifest assets. Starting with v2.4.0, releases require
> `manifest.json`/`manifest.json.sig` and both archives verified against the
> committed trust anchors (see [docs/RELEASING.md](docs/RELEASING.md)).

### What Quick Monitor installs

On a fresh host, `install.sh` recommends **Quick Monitor**, shows the selected
interface and reason, dashboard access, footprint and that blocking is off, and
asks for one confirmation (or uses defaults with `--yes`). It does not inspect
traffic before consent.

- Writes `/etc/axion/axion.toml` (`0640 root:axion`) with
  `general.mode = "monitor"`, `dry_run = false`, `setup_wizard = false`,
  `capture.backend = "auto"`, the selected interface and a generated 256-bit
  management token.
- Stores the token only in that config and a root-only operator copy at
  `/etc/axion/axion.token` (`0600 root:root`). It is never printed, logged,
  placed in URLs or passed on command lines. Read it with
  `sudo cat /etc/axion/axion.token`.
- Binds the console privately to `127.0.0.1:8787` (or the next free loopback
  port) and prints the exact SSH forwarding command for remote hosts, for
  example `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>`.
- Installs `/usr/local/bin/axion`, `/etc/systemd/system/axion.service`,
  `/usr/local/share/man/man1/axion.1` and the `axion` user/group. It never
  installs OS packages or nftables/NFQUEUE rules.
- Runs a controlled visibility probe and readiness check, then prints a status
  card with version, configured/effective/restart-pending mode, interface,
  backend, readiness state, last packet, observed scope, console URL and next
  action. A live HTTP endpoint alone is never reported as ready.

The packaged unit runs
`ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start` with no
forced mode override, so a restart honors `general.mode`. Passive monitor units
grant only `CAP_NET_RAW`; `CAP_NET_ADMIN` is added only for enforcement or
WireGuard configurations. Browser setup is
still available through `--profile api-only` (alias `bootstrap`), which installs
the minimal bootstrap config (`setup_wizard = true`, `backend = "none"`) and
lets the console wizard finish setup from a direct loopback connection.

### Installer lifecycle

```bash
sudo bash ./install.sh --status          # state, mode, backups and readiness card
sudo bash ./install.sh --diagnostics     # redacted environment/installation diagnostics
sudo bash ./install.sh --update          # update/reinstall pinned release, keeps config/state
sudo bash ./install.sh --repair          # repair permissions, token copy and unit
sudo bash ./install.sh --rollback        # restore latest known-good snapshot
sudo bash ./install.sh --uninstall       # remove binary/unit/man, keep config/state
sudo bash ./install.sh --uninstall --purge --yes   # also remove config/state/snapshots/user after backup
```

Before replacing files, the installer writes root-only snapshots to
`/var/lib/axion-install-backups/<timestamp>/` (`0700 root:root`, validated
non-symlink, outside the service-writable state directory). Healthy snapshots
are marked `KNOWN_GOOD`; failed upgrades or interrupted installs restore the
previous state. `--uninstall --purge` first creates a root-only backup archive
under `/root/` and aborts if it cannot do so.

Other flags include `--yes`, `--non-interactive`, `--dry-run`,
`--interface IFACE`, `--version [VERSION]`, `--offline`, `--archive`,
`--manifest`, `--release-key`, `--destdir`, `--prefix`, `--config`,
`--force-config`, `--no-systemd`, `--no-enable`, `--start`/`--no-start`,
`--build`, `--no-build` and `--bundle`. Run `./install.sh --help` or see
[docs/UPGRADING.md](docs/UPGRADING.md) for the full reference.

## Usage

### CLI at a glance

```bash
axion start --interface eth0 --mode monitor       # live passive pipeline
axion start --interface eth0 --mode enforce       # requires NFQUEUE rules
axion start --inline --mode monitor               # inline backend, accept-all until switched
axion status [--json]                             # query a running instance
axion readiness [--json] [--allow-waiting]        # strict readiness; exits non-zero when not ready
axion rules list [--json]                         # compiled rules plus live hits
axion rules validate                              # compile config/rules without a daemon
axion rules reload                                # hot reload policy from disk
axion inspect --pcap sample.pcap [--json|--jsonl|--packet-jsonl]
axion inspect --pcap sample.pcap --serve          # loopback read-only console workbench
axion demo [--bind ADDR] [--max-sessions N]       # isolated embedded fixture replay
axion doctor [--json]                             # environment/deployment preflight checks
axion config example                              # print the documented sample config
axion config check                                # validate config and rules
axion gateway status|preview|apply|confirm|rollback|restore-last-good|counters|connections
axion history stats|query|daily|purge|retention   # persisted traffic history operations
axion devices list|show|edit|arm|undo             # passive inventory and scoped policy edits
axion gateway-helper --serve [--state-dir DIR] [--socket PATH]
axion gateway-helper --emergency-recover|--restore-last-good|--status
```

Global options are `--config FILE` and `--verbose`/`-v` (repeat for debug/trace);
`start` also accepts `--state-dir DIR`. When `--config` is omitted, Axion checks
`$AXION_CONFIG`, then `./axion.toml`, then `/etc/axion/axion.toml`.

### Demo scenarios

`axion demo` ships eight deterministic scenarios backed by the committed
fixtures:

| Scenario | What the real pipeline shows |
|---|---|
| Normal HTTPS Traffic | TLS 1.3 ClientHello, SNI, ALPN, cipher/extension counts, JA3 and allow verdict |
| SOCKS5 Proxy Detection | Complete SOCKS5 request, target, 0.97 finding and simulated drop |
| HTTP CONNECT Detection | CONNECT parsing, target extraction, 0.97 finding and simulated drop |
| VLESS and Trojan Detection | Field-validated plaintext headers; explicit reminder that TLS-wrapped variants are not decrypted |
| DNS and HTTP Inspection | DNS question and HTTP method/host/target surfaced through monitor rules |
| Traffic Enforcement | ALLOW, MONITOR, LOG and DROP rule evaluation with the real matched rule; drops are simulated |
| Mixed Traffic Simulation | Interleaved fixture families including out-of-order IPv4 fragments, charts, protocols, flows and events |
| Pi-hole DNS Correlation | Clearly labelled simulated Pi-hole v6 analytics correlated with a replayed DNS answer and TLS flow |

Each session owns a private monitor-only engine. No chart point is hardcoded;
see [docs/DEMOS.md](docs/DEMOS.md) for architecture, API and hosting boundaries.

### Passive monitoring and readiness

```bash
sudo axion --config /etc/axion/axion.toml start
sudo axion --config /etc/axion/axion.toml status
sudo axion --config /etc/axion/axion.toml readiness

# Query readiness with the root-only token without exposing it in argv:
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
```

Passive capture never drops traffic, even when rules return DROP. The
configured `general.mode` selects monitor or enforce; `--dry-run` evaluates
policy while accepting every packet. Readiness distinguishes `setup_pending`,
`waiting_for_traffic`, `monitoring`, `inline_dry_run`, `enforcing`, `api_only`,
`degraded`, `stopped` and `error`, and reports configured/effective/restart-
pending mode plus observed scope. A healthy HTTP endpoint alone is not treated
as ready.

### Inline enforcement

NFQUEUE decides which traffic reaches Axion. Install and inspect the
Axion-owned nftables helper before enabling enforcement:

```bash
sudo ./scripts/install-nfqueue.sh --preview
sudo ./scripts/install-nfqueue.sh --apply --mode fail-open --queue 0

# Timed arming for remote hosts: verify access from another session, then confirm
sudo ./scripts/install-nfqueue.sh --apply --mode fail-open --queue 0 --arm-timeout 120
sudo ./scripts/install-nfqueue.sh --confirm <token>
sudo ./scripts/install-nfqueue.sh --status
sudo ./scripts/install-nfqueue.sh --rollback
```

The helper manages only its named `inet axion*` table (default
`inet axion_dpi`), snapshots and rolls back exactly, refuses to overwrite
unrelated or modified tables, protects loopback and destination management
ports, and can start a detached watchdog that rolls back automatically unless
confirmed. It
never prints the confirmation token from `--status`. By default the forward
chain queues forwarded TCP/UDP in both directions with the nftables `bypass`
flag; pass `--hook all` only when you intend to inspect host-local traffic, and
bypass your SSH/API ports in both nftables and `firewall.bypass_tcp_ports`.

Start Axion in enforce mode or switch at runtime from the console:

```bash
sudo axion --config /etc/axion/axion.toml start --mode enforce
# or start monitor with NFQUEUE attached for runtime switching:
sudo axion --config /etc/axion/axion.toml start --inline --mode monitor
# dry-run inline example:
sudo axion --config config/axion.inline.example.toml start
```

`firewall.fail_open = true` sets the kernel NFQUEUE fail-open flag; `false`
(fail-closed) is independent of the separate Axion parser-error policy
(`firewall.parser_fail_open`, which inherits `fail_open` when unset). Both are
also independent of the nftables `bypass` flag (no-listener accept) used by
the gateway DPI queue chain. `firewall.queue_count` preserves single-queue
defaults at `1` and binds a contiguous range (`queue_num .. queue_num +
queue_count - 1`) with ordered per-queue workers; zero, >64, overflow beyond
65535 and queue-slot overcommit are rejected. REJECT rules are enforced as
DROP in standalone NFQUEUE (the managed gateway compiles real kernel reject
rules instead). Never enable enforcement on a host you need to keep reachable
without an out-of-band console and a tested rescue path. Read
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before enforcing.

## Configuration

Axion uses TOML with strict validation: unknown keys are rejected. Copy
[config/axion.example.toml](config/axion.example.toml) to
`/etc/axion/axion.toml` (or pass `--config`) and adjust it.
`axion config example` prints the documented sample; `axion config check` and
`axion rules validate` validate without starting capture.

| Section | Purpose |
|---|---|
| `[general]` | Mode, dry-run, workers, flow/reassembly/fragment limits, thresholds, log level, setup wizard flag |
| `[capture]` | Backend (`auto`, `af_packet`, `libpcap`, `none`), interface, snaplen, buffer/queue/batch sizing, optional `pcap_file` replay |
| `[api]` | Bind address, token, `allowed_hosts`, `cookie_secure`, request body limit, insecure-remote guard |
| `[telemetry]` | Sampling interval, rate-history duration, detection logging |
| `[firewall]` | NFQUEUE number/count (`queue_count`), max length, batch size, kernel fail-open and parser-error policy, management bypasses, reject emulation |
| `[gateway]` | Opt-in zones/interface bindings, host and zone policies, groups, rules, IPv4 NAT, DPI queue integration, confirmation timeout/forwarding opt-in |
| `[history]` | Opt-in SQLite traffic history path/retention/disk/channel/batch and hostname-retention settings |
| `[devices]` | Opt-in passive device inventory and bounded observation settings |
| `[detection]` | Master toggle, QUIC Initial, TLS fingerprints and heuristic toggles |
| `[policy]` | Default action, allow overrides, global allow/block CIDRs |
| `[integrations.pihole]` | Optional read-only Pi-hole v6 connector (disabled by default) |
| `[wireguard]` | Optional kernel WireGuard ingress (disabled by default) |
| `[[rules]]` | Ordered policy rules with match selectors, actions and optional `expires_ms` |
| `[[endpoint_policies]]` | Explicit enrolled-destination denies (IPv4/IPv6, CIDR/port, optional TCP/UDP transport, source scope, expiry, provenance), separate from protocol detection |

### Minimal monitor configuration

```toml
[general]
mode = "monitor"              # monitor | enforce
dry_run = false
auto_block_confidence = 0.92  # applies only to eligible proxy findings
monitor_confidence = 0.50

[capture]
backend = "auto"              # auto | af_packet | libpcap | none
interface = "eth0"

[api]
bind = "127.0.0.1:8787"
# token = "replace-with-a-long-random-token"  # min 12 chars; unset = read-only console/API
```

### Rules and endpoint policies

Rules support actions `allow`, `drop`, `reject`, `log` and `monitor`. Match
selectors include `src_cidrs`, `dst_cidrs`, `ports`, `src_ports`, `transports`,
`protocols`, `categories`, `sni`/`dns` globs, `direction`,
`min_confidence`/`max_confidence`, `min_bytes`, `min_duration_ms`, TLS/QUIC
fingerprint selectors and optional `expires_ms` (absolute Unix milliseconds).

```toml
[[rules]]
name = "drop-decoded-proxies"
description = "Block complete, decoded plaintext proxy handshakes only."
enabled = true
priority = 500
action = "drop"                 # allow | drop | reject | log | monitor
log = true
# expires_ms = 1798502400000   # optional Unix ms; expired rules are skipped with a trace step

[rules.match]
protocols = ["socks4", "socks5", "http-connect", "xray-vless", "trojan-plaintext"]
categories = ["proxy"]
min_confidence = 0.90
```

When `protocols` or `categories` are present, **one finding** must satisfy the
protocol selector, category selector and confidence range together. Rules
without selectors keep documented legacy flow-level-max semantics. Rules with
`expires_ms` enable temporary ALLOW exceptions without rewriting config.

Endpoint policies explicitly deny enrolled destinations and never create
protocol findings or earn detection credit:

```toml
[[endpoint_policies]]
id = "lab-dedicated-endpoint"
description = "Explicitly enrolled lab endpoint (not protocol detection)"
enabled = true
action = "drop"                 # drop | reject (reject maps to DROP in NFQUEUE)
dst_cidrs = ["198.51.100.40/32"]
dst_ports = [443]               # empty = all destination ports
transports = ["tcp"]            # optional tcp/udp; empty/omitted = any transport
src_cidrs = ["192.0.2.0/24"]    # empty = any client
source = "operator"
owner = "network-team"
scope = "lab-only"
created_ms = 1798416000000
expires_ms = 1798502400000      # optional absolute Unix ms
reason = "Reviewed dedicated endpoint enrollment"
```

**Precedence:** global allowlist CIDRs → global blocklist CIDRs → ALLOW rules
(when `allow_overrides = true`) → enabled, non-expired endpoint policies in
config order → remaining rules by descending priority → built-in automatic
policy → `policy.default_action`. The built-in auto-block requires a single
positive, `auto_action_eligible` `proxy` finding at or above
`auto_block_confidence`; a threshold of `0` with no eligible evidence never
blocks. Invalid config edits and reloads are rejected atomically and the prior
policy stays active. Policy, rules, thresholds, endpoint policies and detection
toggles hot-reload; capture, API bind, WireGuard runtime settings and telemetry
limits require a restart and are reported as `restart_required`.

### Environment variables

`.env.example` is reference only; there is no dotenv loader. Export variables
or pass CLI/config options.

| Variable | Purpose |
|---|---|
| `AXION_CONFIG` | Configuration path when `--config` is omitted |
| `AXION_API_TOKEN` | Overrides `api.token` |
| `AXION_API_BIND` | Overrides `api.bind` |
| `AXION_INTERFACE` | Overrides `capture.interface` |
| `AXION_PIHOLE_PASSWORD` | Overrides `integrations.pihole.password`; preferred secret source |
| `AXION_STATE_DIR` | Persistent state directory; default `$XDG_STATE_HOME/axion`, `~/.local/state/axion` or `/var/lib/axion` |
| `AXION_DEMO_TOKEN` | Optional request token for `axion demo` |
| `RUST_LOG` | Tracing filter override when set to a valid filter |
| `AXION_VERSION` | Installer target release override (same as `--version VERSION`) |

The nftables helper also reads `AXION_NFQUEUE_PORTS`,
`AXION_NFQUEUE_INTERFACES`, `AXION_MANAGEMENT_PORTS` and `AXION_STATE_DIR`.
Test and development tooling uses `AXION_REQUIRE_PRIVILEGED_TESTS`,
`AXION_BIN`, `AXION_E2E_NODE`, `AXION_E2E_CHANNEL` and `AXION_E2E_BROWSER`.

## Operator console

The console is a Svelte 5 + TypeScript + Vite application compiled into
`src/api/web/` and embedded with `rust-embed`. Production binaries need no
Node.js runtime, CDN, telemetry service or external asset. The full guide is in
[docs/CONSOLE.md](docs/CONSOLE.md).

| Policies: draft, lint, simulate, apply | Decision Trace: why this verdict? |
|---|---|
| ![Policy Studio](docs/assets/console-policies.png) | ![Flow decision trace](docs/assets/console-decision-trace.png) |
| **Detections and quality review** | **Demo Lab** |
| ![Detections](docs/assets/console-detections.png) | ![Demo Lab](docs/assets/console-demo-lab.png) |

- **Operator console**: first-screen answer cards for "Am I seeing traffic?", "What was
  detected?" and "What would happen if I enabled blocking?", followed by
  visibility checks, warnings, counters and configured/effective/restart-pending
  mode. Gateway (zones, preview/diff, apply/confirm/rollback, counters, live
  connections), Traffic History (filters, cursor paging, daily totals,
  retention, purge) and Devices (evidence, groups, scoped policy preview/undo)
  are included; all read-only views work without a token.
- **Flows and Decision Trace**: structured finding cards, handshake-stage
  timeline, action transitions, complete rule/precedence trace, enforcement
  provenance, endpoint-policy attribution and explicit "what this does not
  prove" notes. Both "Why allowed?" and "Why blocked?" are first-class.
- **Policy Studio**: edit drafts, lint, simulate against retained flows, an
  embedded sample or a PCAP job, inspect grouped collateral impact and diff,
  then apply atomically with optimistic concurrency, backups and audit. Includes
  time-limited rules and an Endpoint policies panel.
- **Capture & Enforcement**: preflight capabilities/interfaces, monitor → dry
  run → enforce ladder behind confirmation, emergency disarm (monitor +
  dry-run), and clear visibility when enforcement is not active.
- **Detections**: filter, export JSONL/CSV, import local sanitized detection
  quality summaries (including the two-VPS lab schema) and keep local-only
  false-positive feedback. Imported data is never uploaded.
- **PCAP Lab, Demo Lab and Reference**: replay uploads or embedded samples in
  an isolated monitor-only engine, run the deterministic demo scenarios, and
  inspect readiness, rules and protocol references.
- **Integrations, WireGuard and System**: optional Pi-hole views and
  correlation, WireGuard server/peer management with downloadable client
  configs, and logs, audit trail, backups, diagnostics, host memory/small-VPS
  profile and config editing safeguards.

### Console authentication

The console and API share one listener and default to `127.0.0.1:8787`.

- **Without `api.token`:** console/API are read-only. Queries, config
  validation, rule lint and policy simulation work; state-changing requests
  return `403 read_only`. The only exception is first-boot
  `POST /api/v1/setup/apply` while `general.setup_wizard = true`, accepted only
  from a direct loopback connection with loopback `Host` and no reverse-proxy
  forwarding headers.
- **With `api.token`:** the browser exchanges it for an
  `HttpOnly; SameSite=Strict` session cookie and CSRF token; scripts may send
  `X-Axion-Token` or `Authorization: Bearer`. Tokens must be at least 12
  characters. Quick Monitor generates a 256-bit token and stores it only in the
  restricted files described above.
- **Exposure:** non-loopback binds require a token unless
  `api.allow_insecure_remote = true` is explicitly set. Axion's HTTP server is
  plaintext; prefer SSH tunneling or an authenticated TLS reverse proxy. Set
  `api.allowed_hosts` for a proxy hostname and `api.cookie_secure = true` behind
  TLS.

## Management API

The API shares the console listener and returns a consistent error shape
`{error, code, details?}`. Static assets and `/api/health` are public; all other
`/api/*` routes enforce auth, host/origin checks and read-only/demo guards as
appropriate. Full schemas and examples are in [docs/API.md](docs/API.md).

| Area | Representative endpoints |
|---|---|
| Session and liveness | `GET /api/health`, `GET/POST/DELETE /api/v1/session` |
| First-boot setup | `GET /api/v1/setup`, `POST /api/v1/setup/apply` |
| Readiness | `GET /api/v1/readiness`, `POST /api/v1/readiness/test` |
| Query and export | `GET /api/v1/overview`, `/flows`, `/flows/{id}`, `/events`, `/events/{id}`, `/stream` (SSE), `/export/flows`, `/export/events` |
| Config and policy | `GET/PUT /api/v1/config`, config backups, `/api/v1/rules`, rule CRUD/toggle, `/api/v1/rules/lint`, `/api/v1/rules/simulate`, `/api/v1/policy`, `/api/v1/catalog`, `/api/v1/samples` |
| Endpoint policies | `GET/POST /api/v1/endpoint-policies`, `PUT/DELETE /api/v1/endpoint-policies/{id}` |
| Capture and enforcement | `/api/v1/capture` start/stop/restart/configure, `/api/v1/enforcement` start/stop/restart, `/mode`, `/dry-run`, `/disarm`, `/impact` |
| PCAP Lab | `/api/v1/pcap/jobs`, sample jobs, job detail/cancel/delete |
| Alerts | `GET /api/v1/alerts`, `/api/v1/alerts/config`, `/alerts/test`, `/alerts/{id}/ack`, `/alerts/ack-all` |
| Integrations | `/api/v1/integrations`, `/api/v1/integrations/pihole/{health,stats,queries,history,top,correlations,test,config,refresh}` |
| WireGuard | `GET /api/v1/wireguard`, `/config`, `/start`, `/stop`, `/restart`, `/peers`, `/peers/{id}`, `/peers/{id}/config` |
| System | `/api/v1/system/{about,doctor,interfaces,logs,audit,diagnostics}` |

Legacy endpoints remain available: `GET /api/status`, `/api/flows`,
`/api/events`, `/api/rules`, plus `POST /api/mode`, `/api/dry-run`,
`/api/rules/reload` and isolated `/api/demo/*` routes.

```bash
# Liveness
curl -sS http://127.0.0.1:8787/api/health

# Readiness with the token supplied via a stdin curl config (not argv)
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness

# Bearer-style mutation (no CSRF header needed)
curl -sS -X POST -H "Authorization: Bearer $AXION_API_TOKEN" \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:8787/api/v1/readiness/test
```

`axion status`, `axion readiness`, `axion rules list` and `axion rules reload`
read the token from the config file or `AXION_API_TOKEN`, or accept `--token`
(prefer config/env so the value is not exposed in process arguments).

## Architecture

```mermaid
flowchart TD
    A["Capture sources<br/>AF_PACKET, libpcap, PCAP/PCAPNG replay, NFQUEUE"] --> B["Bounded packet pipeline<br/>safe parsers, fragment cache, flow table, TCP/UDP reassembly"]
    B --> C["Protocol registry and classifier<br/>structured findings with per-finding evidence and limits"]
    C --> D["Policy engine<br/>global lists, rules, endpoint policies, built-in auto policy"]
    D --> E{"Runtime mode"}
    E -->|"passive monitor or dry-run"| F["Record verdict, events and Decision Trace"]
    E -->|"inline enforce"| G["NFQUEUE ACCEPT/DROP verdicts"]
    C --> H["Bounded telemetry<br/>counters, rate history, events, finalized flows"]
    H --> I["Axum HTTP API, SSE and embedded Svelte console"]
    H --> J["Alert worker and optional signed webhooks"]
    I --> K["Runtime control plane<br/>config apply/backup, capture/NFQUEUE supervisors, PCAP jobs, readiness"]
    K -.-> A
    I -.-> L["Optional read-only Pi-hole v6 integration<br/>bounded polling and DNS correlation"]
    K -.-> M["Optional kernel WireGuard ingress<br/>generic netlink, client configs, NAT"]
    M --> B
```

### Design principles

- **Synchronous hot path.** Packet parsing, reassembly, classification and
  verdicts run on worker threads without Tokio. Tokio serves the management
  API, SSE, signals and maintenance timers; API handlers operate on snapshots
  and never hold a flow lock while doing I/O.
- **Bounded resources everywhere.** Capture queues, flow tables, fragments,
  reassembly buffers, events, rate history, auth sessions, SSE streams, PCAP
  jobs, integrations, logs and audit storage have explicit caps and surface
  drops/truncations through counters rather than growing without bound.
- **Finding-scoped evidence.** Each finding is self-describing and carries its
  own confidence and limitation; rules select one finding, and the built-in
  auto-block cannot borrow confidence from another finding.
- **Safe policy changes.** Policy snapshots use `ArcSwap`; config edits
  validate, compile, back up, write atomically and audit. Failed writes or
  reloads keep the previous policy active. Invalid or partial changes are never
  silently applied.
- **Minimal runtime dependencies.** AF_PACKET, NFQUEUE and WireGuard use Linux
  interfaces directly; libpcap is optional and loaded at runtime. The console
  is embedded in the binary.

### Resource bounds

| Resource | Default / limit |
|---|---|
| Flows | `general.max_flows` (default 100,000); batched eviction to a 90% low watermark; atomic tuple-reuse reset |
| TCP reassembly | `general.max_reassembly_bytes` (default 256 KiB); classifier input capped at 64 KiB per direction |
| Pending out-of-order TCP | 64 segments per direction in addition to the byte budget |
| UDP retention | Bounded 16-datagram length window and flattened prefix per direction, capped at 64 KiB |
| Fragments | `general.max_fragment_sets` (4096) and `general.max_fragment_bytes` (16 MiB); conflicting overlaps discarded |
| Capture queue | `capture.queue_capacity` (2048 frames) with non-blocking send and counted drops |
| Events / finalized records | `general.event_capacity` (4096); finalized flow deque capped at 65,536 records |
| Parser input | 64 KiB per direction with bounded reanalysis runs |
| Auth / SSE | 64 in-memory sessions (8 h expiry); 32 concurrent SSE streams |
| Logs / audit | 2,000-entry log ring; audit trail rotates at 10 MiB |
| PCAP jobs | 20 retained, 2 running, ≤64 MiB per upload, 1 h expiry, 2,000-flow report cap |
| NFQUEUE queues | `firewall.queue_count` 1-64 contiguous from `queue_num` (default 1); total `queue_count * queue_max_len` <= 1,048,576 slots; per-queue stats/histograms bounded |
| Gateway helper | bounded 2 MiB request / 8 MiB response frames, 32 concurrent socket clients, token stored only as SHA-256 hash, 1 MiB rotating journal, 10-900 s confirmation window |
| Traffic history | bounded channel `history.channel_capacity` (default 8192), batch <=4096, age <=3650 days, disk cap `history.max_bytes_mb` (default 256 MiB), WAL auto-checkpoint 1000 pages and 4 MiB journal limit; SQLite 3.55.0 bundled (>=3.51.3 enforced) |
| Devices | `devices.max_devices` (default 4096), observations/device <=1024, hostnames <=32/device, bounded neighbor cache, 16-entry undo history, owner-only persisted `devices.json` |

### Technology stack

| Layer | Technology |
|---|---|
| Engine and CLI | Rust 1.95+ (edition 2021), synchronous workers, custom bounded parsers and reassembly, `dashmap`, `parking_lot`, `arc-swap` |
| Management plane | Tokio, Axum 0.8, SSE, `serde`, `toml`/`toml_edit`, `tracing` |
| Operator console | Svelte 5, TypeScript, Vite, IBM Plex UI assets, embedded with `rust-embed` |
| Capture and enforcement | Native Linux AF_PACKET with `recvmmsg`, optional runtime-loaded libpcap, PCAP/PCAPNG reader, direct netlink NFQUEUE client |
| WireGuard ingress | Linux kernel WireGuard generic netlink client, `ip`/`nft` integration via bounded helpers |
| Crypto and fingerprints | `aes`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `md-5`, `x25519-dalek`; JA3/JA3S/JA4 and QUIC Initial key derivation |
| Integrations | Rustls-backed HTTP client for read-only Pi-hole v6, optional HMAC-signed webhooks |
| Tooling | Cargo, Criterion, Svelte Check, Vitest, Playwright, ShellCheck, Python helpers, `cargo-fuzz`, independent SvelteKit site |

### Repository layout

```text
.
├── src/                    Rust library + CLI (packet, capture, flow, protocols, dpi, rules, engine, firewall, api, integrations, wireguard, demo)
│   └── api/web/            committed Vite/Svelte console build embedded in the binary (generated; do not hand-edit)
├── web/                    Svelte 5 + TypeScript console source and tests
├── tests/                  integration, CLI, quality, privileged tests and deterministic capture fixtures
├── benches/                Criterion packet and reassembly benchmarks
├── config/                 annotated example TOML configurations
├── docs/                   operator, API, architecture, detection, testing, security and release documentation
├── scripts/                fixture generator, NFQUEUE helper, smoke/installer/release helpers, differential and E2E drivers
├── packaging/              systemd unit, man page and release public key
├── install.sh              standalone verified installer (also builds/bundles from a checkout)
├── lab/                    developer-only two-VPS isolated real-traffic lab (not installed by install.sh)
├── fuzz/                   separate cargo-fuzz workspace
├── site/                   independent SvelteKit public website
├── CHANGELOG.md            release history
├── CONTRIBUTING.md         contribution workflow
├── SECURITY.md             vulnerability reporting policy
└── LICENSE                 GPL-3.0-only
```

## Deployment and operations

### Service and permissions

| Feature | Requirement |
|---|---|
| `inspect --pcap`, `inspect --serve`, `demo` | None; loopback-only console/API |
| Passive AF_PACKET capture | root or `CAP_NET_RAW` |
| libpcap capture | root or `CAP_NET_RAW` plus `libpcap.so` runtime |
| Inline NFQUEUE enforcement | root or `CAP_NET_ADMIN` plus nftables queue rules |
| WireGuard ingress | `CAP_NET_ADMIN` (+ `CAP_NET_RAW` to capture tunnel traffic), kernel `wireguard`, `ip`, `nft` when NAT is enabled |
| Optional Pi-hole integration | Outbound TCP to the configured Pi-hole endpoint; no extra capability |
| Management mutations | `api.token` plus writable config directory |

The packaged unit is in [packaging/axion.service](packaging/axion.service). It
runs as the dedicated `axion` user, uses `StateDirectory=axion`, grants only
`CAP_NET_RAW` in the default passive unit and relies on
`ReadWritePaths=/etc/axion` for console/config edits. Remove that path for
externally managed read-only deployments. The installer regenerates the unit
with `CAP_NET_ADMIN` only when the final config needs enforcement or
WireGuard, and sets `ProtectKernelTunables=false` only for WireGuard NAT.
Kernel prerequisites include AF_PACKET, `NETLINK_NETFILTER`,
`NETFILTER_XT_TARGET_NFQUEUE`/nftables `queue`, and optionally the `wireguard`
module. Run `axion doctor` to check capabilities, interfaces, libpcap, nftables,
queue support and WireGuard availability without changing anything.

### State, backups and diagnostics

- **Service state directory:** `$AXION_STATE_DIR`, otherwise
  `$XDG_STATE_HOME/axion`, `~/.local/state/axion` or `/var/lib/axion`
  (`0700`). Stores audit log, config backups, alert state, PCAP uploads and the
  owner-only `wireguard.json` key/peer file.
- **Installer snapshots:** root-only `/var/lib/axion-install-backups/`
  (`0700 root:root`, validated non-symlink, outside the service-writable state
  directory), containing previous binary/config/unit/man/state and
  `KNOWN_GOOD` markers.
- **nftables helper state:** root-only `/var/lib/axion-nft/` (`0700 root:root`)
  with owner records, snapshots and lock validation.
- **Diagnostics:** `axion doctor --json`, the System screen,
  `GET /api/v1/system/diagnostics` and `install.sh --diagnostics` produce
  redacted snapshots. Secret fields are removed, but event metadata (addresses,
  SNI/DNS) can still be sensitive; treat diagnostics and exports accordingly.

### Optional WireGuard ingress

Set `[wireguard] enabled = true` (or start it from the console/API) to let
Axion terminate kernel WireGuard clients and feed decrypted inner packets into
the ordinary DPI pipeline. Axion generates server/peer keys into the
owner-only state file, manages peers and client configs, optionally installs
its dedicated `inet axion_wireguard` NAT table, and restores/rolls back
interface and forwarding state transactionally. Private keys are never
returned by status/diagnostics APIs; later client-config downloads require
authenticated management access. See [docs/WIREGUARD.md](docs/WIREGUARD.md).

### Optional Pi-hole integration

Enable `[integrations.pihole]` for strictly read-only DNS visibility (summary,
top domains/clients, query types, upstreams, history, queries, version and
blocking state) with bounded asynchronous polling, timeouts, backoff, session
renewal and DNS-to-flow correlation. Failures never affect packet processing or
enforcement; correlation is display-only evidence and never triggers blocking.
Prefer `AXION_PIHOLE_PASSWORD` (or a systemd `EnvironmentFile=` with mode 0600)
over storing the password in the config. See
[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Security considerations

- **Loopback and plaintext by default.** The management server binds
  `127.0.0.1:8787` and has no built-in TLS. Use SSH tunneling or an
  authenticated TLS reverse proxy; set `api.allowed_hosts` and
  `api.cookie_secure = true` for a proxy host.
- **Single-operator authentication.** Tokens must be at least 12 characters;
  browser sessions are `HttpOnly; SameSite=Strict` cookies with per-session CSRF
  headers. Host/origin validation protects against DNS rebinding and CSRF; login
  attempts are rate limited; token comparison is constant-time; random IDs and
  sessions use the OS CSPRNG and fail closed.
- **Read-only and demo isolation.** Without a token, mutations are rejected;
  `axion inspect --serve` is loopback-only and read-only; `axion demo` is
  default-deny outside `/api/demo/*`; tokenless first-boot setup requires a
  direct loopback connection and restores the prior config if starting the
  selected data path fails.
- **Secrets stay out of logs and responses.** Config and diagnostic responses
  redact tokens, passwords, webhook secrets and WireGuard private keys.
  Classification never persists proxy auth values, SOCKS user IDs, VLESS
  identifiers, Trojan secrets, cookies, authorization headers, full URLs with
  queries or raw payloads. Webhook URLs reject userinfo/fragments and sanitize
  stored hosts/errors.
- **Defensive parsing and bounded state.** Parsers validate lengths before
  indexing, cap input and loops, discard conflicting fragments and bound
  capture/flow/reassembly/event/job/auth memory. `unsafe` is confined to OS FFI
  blocks with documented invariants.
- **Enforcement safety.** Passive mode never drops traffic. Inline mode uses
  batched NFQUEUE verdicts, supports dry-run and emergency disarm, exempts only
  destination management ports and loopback (not client-chosen source ports),
  and falls back to monitor with a readiness error if the verdict loop exits
  unexpectedly. Never assume a partial deployment is safe without an
  out-of-band access path and tested nftables rollback.
- **Detection limits are security boundaries.** Heuristic labels are not
  cryptographic identification; encrypted payloads stay opaque. Do not use
  heuristic categories or endpoint policies as proof of the inner protocol.

Report vulnerabilities privately through GitHub Security Advisories; see
[SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md). Never
include real secrets, production captures or personal traffic in issues,
fixtures or pull requests.

## Development and testing

### Prerequisites

- Linux (CI targets Ubuntu 24.04; offline inspection and console work on
  platforms supported by the crate).
- Rust 1.95+ with `rustfmt` and `clippy`; a C linker.
- Node.js 22.12+ and npm only for the console source in `web/`.
- Optional for full verification: `python3`, `shellcheck`, Playwright Chromium,
  root with nftables and libpcap for privileged tests, Docker for pinned
  differential engines.

### Build and run locally

```bash
cargo build --release --locked
./target/release/axion demo
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve
```

For an API-only development server without capture privileges, use the snippet
in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). The console dev server proxies
`/api` to `127.0.0.1:8787`:

```bash
cd web
npm ci
npm run dev
```

### Verification commands

CI expects this order and set:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
(cd web && npm ci && npm run check && npm test && npm run build)
git diff --exit-code -- src/api/web
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
bash -n install.sh && shellcheck install.sh
for file in scripts/*.sh; do bash -n "$file" && shellcheck "$file"; done
bash scripts/test-installer.sh
```

If you change `web/src/`, commit the regenerated `src/api/web/` bundle produced
by `npm run build`; never hand-edit it. CI rebuilds the bundle and fails on any
diff.

### Additional test suites

```bash
# Embedded console browser E2E (Playwright Chromium in web/node_modules)
(cd web && npx playwright install chromium)
bash scripts/console-e2e.sh target/release/axion

# Strict privileged tests: skips become failures
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test live_capture --locked -- --ignored --nocapture
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test enforcement --locked -- --ignored --nocapture

# Deterministic fixtures are generated, not hand-edited
python3 scripts/make-fixtures.py

# Offline parser compatibility (TShark fast set)
python3 -m unittest discover -s tests -p test_differential.py
cargo build --locked
python3 scripts/differential.py --axion target/debug/axion --engine tshark \
  --require-pinned --baseline tests/corpus/baseline.json \
  --report-dir target/differential-fast

# Parser fuzzing (separate workspace; pinned nightly and cargo-fuzz)
python3 fuzz/seed.py
for target in frames application capture reassembly; do
  cargo +nightly-2026-12-24 fuzz run --dev "$target" -- \
    -max_total_time=10 -timeout=5 -rss_limit_mb=1024 -max_len=65536
done
```

The Rust suite includes labelled synthetic fixture cases with exact
protocol/stage/disposition assertions plus port-independent opaque TCP/UDP
controls and segmented plaintext VLESS reassembly checks, no-secret checks,
replay determinism and bounded-input tests. These are regression guards, not Internet-wide accuracy
claims. Privileged tests exercise real AF_PACKET/libpcap capture and NFQUEUE
allow/drop verdicts. Offline differential tests pin external captures by
checksum and record field-level comparisons against TShark, Arkime, Zeek and
Suricata; see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). The developer-only
two-VPS lab under `lab/` runs real proxy/VPN/HTTP clients in isolated namespaces
and is never installed by `install.sh`; see
[docs/TESTING.md](docs/TESTING.md).

The independent public website in `site/` has its own lockfile and checks:

```bash
cd site
npm ci
npm run check
npm test
npm run build
npm run check:links
```

CI workflows are in `.github/workflows/`: `rust.yml` runs formatting, clippy,
tests, console checks, benchmarks, release build/smoke, installer checks,
Playwright E2E and the privileged capture/NFQUEUE job on Ubuntu 24.04;
`build.yml` packages Linux x86_64/aarch64 archives and the standalone installer;
`release.yml` verifies tags and releases artifacts; `differential.yml` runs
parser compatibility against pinned references; `fuzz.yml` runs AddressSanitizer
fuzz targets.

## Known limitations

- **No decryption of encrypted payloads.** TLS application data, ECH, DoH/DoT,
  VMess, VLESS/Trojan/REALITY/XTLS inside TLS, Shadowsocks and other encrypted
  tunnels are opaque without keys. QUIC is inspected only for Initial packets
  using public keys; Handshake/0-RTT/1-RTT payloads are not decrypted.
- **Heuristics never auto-block.** VMess, REALITY, XTLS, WebSocket/gRPC
  transport scores and VPN metadata can have false positives. Only complete,
  deterministic, `auto_action_eligible` `proxy` findings can trigger the
  built-in auto-block. HTTP absolute-form forwarding is structural evidence
  (`0.42`) because origins can legally receive absolute-form requests.
- **Parser depth limits.** HTTP/2 HPACK is not fully decoded (gRPC is a bounded
  literal hint). QUIC Initial reassembly is bounded. Fragmented QUIC, IPv6
  jumbograms and unsupported pcap link types are rejected or skipped rather than
  guessed; pcapng inputs are capped at 64 interface blocks.
- **VPN scope.** Structural recognizers report handshake/banner metadata only.
  WireGuard observed on a physical link stays opaque; only clients terminating
  on Axion's own optional WireGuard ingress yield decrypted traffic to the DPI
  pipeline.
- **Enforcement is per packet.** Early fragments or the first payload packet(s)
  may be accepted before reassembly/classification completes; subsequent packets
  in a blocked flow are dropped. Use conntrack/nftables defragmentation for
  strict fragment policy. NFQUEUE adds latency, this build uses one verdict loop,
  and it does not implement AF_XDP/eBPF acceleration.
- **Rule semantics.** Rules with protocol/category selectors match one finding;
  legacy rules without selectors compare confidence to the flow-level maximum.
  Confidence scores rank evidence and are not proof of malicious intent.
- **Restart-required settings.** Policy/rules/thresholds/endpoint policies and
  detection toggles hot-reload; capture, API bind, WireGuard runtime settings,
  telemetry and engine limits require a restart (reported as
  `restart_required`).
- **Single operator, plaintext HTTP.** No multi-user RBAC, TLS termination,
  seccomp or Landlock profile is built in; deploy behind SSH or a hardened TLS
  reverse proxy and add sandboxing for your environment if required.
- **Controlled evaluation scope.** The two-VPS lab and labelled fixtures are
  controlled evidence, not Internet-wide accuracy claims. P1/P2 families marked
  blocked or unsupported in `lab/scenarios.json` are explicit gaps.
- **Outbound traffic is opt-in.** Axion makes no telemetry calls. Release
  checking is off by default; a manual **Check for updates** in the console
  contacts `api.github.com` once, and periodic checks require
  `[updates] auto_check = true`. Applying an update is always an explicit,
  confirmed action. Other outbound integrations are operator-configured alert
  webhooks and the read-only Pi-hole connector.
- **Release signing gap (historical).** The v2.3.0 release does not include
  signed manifest assets because the signing secret was not configured then;
  v2.4.0 and later require signed manifests and verify both archives against
  the committed trust anchors. See the installation note above and
  [docs/RELEASING.md](docs/RELEASING.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
developer docs first, then keep pull requests focused and honest about
limitations.

- Run the full local verification set and ensure CI is green; include the
  console bundle when changing `web/src/`.
- Parser/detector changes need malformed/truncated-input tests, bounded loops and
  updated confidence/limitation documentation in
  [docs/DETECTION.md](docs/DETECTION.md).
- Config changes must update validation, `config/*.toml` examples,
  [docs/RULES.md](docs/RULES.md) and serialized config tests.
- API mutations must validate input with the shared error shape, audit state
  changes, respect read-only/demo guards and include unauthenticated/read-only/
  demo tests; update [docs/API.md](docs/API.md).
- UI changes should work read-only and authenticated with keyboard and
  screen-reader support, and include a screenshot or recording.
- Add a [CHANGELOG.md](CHANGELOG.md) entry for user-visible changes.
- Never commit secrets, real credentials, production captures or personal
  traffic data. Use synthetic fixtures generated by
  `python3 scripts/make-fixtures.py`. Report security issues privately as
  described in [SECURITY.md](SECURITY.md).

Contributions are licensed under GPL-3.0-only.

## Documentation

| Document | Contents |
|---|---|
| [docs/CONSOLE.md](docs/CONSOLE.md) | Console screens, setup/readiness, Decision Trace, detection quality, auth and frontend development |
| [docs/DETECTION.md](docs/DETECTION.md) | Findings, parsers, scoring, stages, evidence and limitations |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, pipeline, concurrency, bounds and extensibility |
| [docs/RULES.md](docs/RULES.md) | Complete configuration, rule, endpoint-policy and precedence reference |
| [docs/API.md](docs/API.md) | Management API, authentication, CSRF, readiness, endpoints and errors |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Permissions, nftables helper, timed arming, fail modes, WireGuard and operations |
| [docs/UPGRADING.md](docs/UPGRADING.md) | Upgrade, migration, verification and rollback notes |
| [docs/RELEASING.md](docs/RELEASING.md) | Release signing, manifests, installer flags and verification |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, redaction, privilege model, hardening and known gaps |
| [docs/TESTING.md](docs/TESTING.md) | Test layers, fixtures, privileged tests, compatibility, fuzzing, lab and benchmarks |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Local development, frontend workflow, debugging and conventions |
| [docs/DEMOS.md](docs/DEMOS.md) | Live Demo architecture, API, security boundaries and hosting |
| [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | Optional Pi-hole v6 integration, configuration, correlation and security |
| [docs/WIREGUARD.md](docs/WIREGUARD.md) | Optional WireGuard ingress, prerequisites, peer management, capture and NAT |
| [docs/GATEWAY.md](docs/GATEWAY.md) | Managed gateway zones, firewall compiler/hook order, IPv4 NAT, DPI queue integration, privileged helper, confirmation and recovery |
| [docs/HISTORY.md](docs/HISTORY.md) | Opt-in SQLite traffic history schema, retention, durability/loss window and queries |
| [docs/DEVICES.md](docs/DEVICES.md) | Opt-in passive device inventory, identity/suspension rules, edits and armed scoped policies |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Reproducible inline NFQUEUE benchmark harness, methodology and measured results |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Measured parser field comparisons and specification licensing |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Managed gateway, history, devices and multi-queue

- **Gateway (`[gateway]`, disabled by default):** typed zones (WAN/LAN/Guest/IoT/VPN/custom), explicit interface bindings with link state/addresses and unresolved/unassigned reporting, separate host input/output policy, validated zone-to-zone policies, deterministic nftables compiler with stable IDs, ordered allow/drop/reject rules, groups, chains/states, counters, rate limits, bounded logs, management-access preview, required IPv6 ND/PMTU rules. Hook order is DNAT (-100) -> filter (0) -> DPI queue (10) -> SNAT (100); filtering never follows a queue in one chain and DPI allows cannot override firewall denials. IPv4-only NAT: masquerade, SNAT, DNAT/port ranges, source scope, generated forward authorization and hairpin. Privileged work runs only in the narrow opt-in `axion gateway-helper` service (typed operations over a root:axion Unix socket, never raw rules/commands/root paths) with preview/diff -> lock/revision -> `nft -c -f` validation -> durable snapshot/journal -> detached watchdog -> single nftables batch (+ opt-in managed sysctls) -> verify -> fresh-connection single-use token confirmation or automatic/manual rollback, drift/foreign-table refusal, startup pending recovery, simulated-reboot last-known-good reapply and local emergency recovery. Unrelated tables are preserved and the global ruleset is never flushed. See [docs/GATEWAY.md](docs/GATEWAY.md).
- **Traffic history (`[history]`, disabled by default):** SQLite on local Linux storage using bundled SQLite 3.55.0 (runtime check requires >= 3.51.3 WAL-reset fix), WAL bounded/checkpointed, single batching writer, nonblocking bounded finalization handoff, explicit metadata allowlist (hostnames opt-in), indexed filters, deterministic cursor paging, daily totals from finalized records only, age/disk retention and purge, bounded backlog/loss/write-failure metrics. See [docs/HISTORY.md](docs/HISTORY.md).
- **Devices (`[devices]`, disabled by default):** passive flows, interface/zone context, local Linux neighbor entries (no active scanning) and Pi-hole cached hints; stable IDs, MAC grouping across IPv4/IPv6 privacy addresses, suspension of ambiguous reuse/late-MAC bindings with visible reasons, persisted edits/groups, undo and explicitly armed scoped policies merged into the next gateway apply+confirm. See [docs/DEVICES.md](docs/DEVICES.md).
- **Multi-queue NFQUEUE:** validated `firewall.queue_count` (default 1, 1-64 contiguous starting at `queue_num`, bounded total slots), one socket + ordered worker per queue, bind-all-before-activate with partial-failure unwind, coordinated stop/drain/restart/queue-count changes, per-queue health/stats/drops/errors/latency, independent nftables `bypass`, kernel fail-open and parser-error policies. Reproducible benchmark harness/results: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).
- **Packaging/release:** release publication now requires signed manifests and successful checks/binaries; provisioning the production signing secret and issuing a new signed release is a documented maintainer step (see [docs/RELEASING.md](docs/RELEASING.md)). The optional `packaging/axion-gateway-helper.service` unit is separate from the passive `axion.service` and is not installed automatically by Quick Monitor.

## License

Axion is licensed under **GPL-3.0-only**. See [LICENSE](LICENSE). Xray-core and
REALITY source trees are not part of this project. Axion implements JA3/JA3S
(Salesforce, BSD-3-Clause) and JA4 (FoxIO, BSD-3-Clause) from published format
descriptions; see [docs/DETECTION.md](docs/DETECTION.md#tls) and
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#specification-licensing).
