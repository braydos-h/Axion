<h1 align="center">Axion</h1>
<img width="2172" height="724" alt="Axion" src="https://github.com/user-attachments/assets/ce5664bb-f042-43da-a175-25e45dee9317" />

<p align="center"><strong>Rust-native passive deep packet inspection and detection, with an embedded operator console.</strong></p>

<p align="center">
  <a href="https://github.com/braydos-h/Axion/actions/workflows/rust.yml"><img src="https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main" alt="Rust CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue" alt="License: GPL-3.0-only"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95+"></a>
  <a href="https://opencode.ai"><picture><source media="(prefers-color-scheme: dark)" srcset="https://opencode.ai/brand/badges/opencode-built-with-g-dark-20.svg"><img alt="Built with OpenCode" src="https://opencode.ai/brand/badges/opencode-built-with-g-light-20.svg" height="20" /></picture></a>
</p>

> [!WARNING]
> **Axion is detection-only.** It is a passive DPI sensor, not a router, firewall,
> IPS or traffic-blocking engine. Capture never drops, rejects or alters packets.
> General-purpose routing, NAT, DHCP, DNS and firewall management remain the
> responsibility of the host system.

## Overview

Axion is a single Rust binary and reusable library. It captures packets
passively (native Linux AF_PACKET with `recvmmsg`, optional runtime-loaded
libpcap, or pcap/pcapng replay), parses them itself, tracks bidirectional
flows, reassembles TCP streams, classifies observable protocol metadata through
a shared protocol registry, emits structured findings with explicit evidence and
limitations, and evaluates **label-only** rules (`allow`, `log`, `monitor`). A
self-contained Svelte 5 operator console is embedded in the binary and served
from the same loopback listener as the HTTP management API.

> **Scope and honesty.** Encrypted traffic cannot be inspected without keys.
> Axion detects what is observable: decoded plaintext proxy handshakes,
> TLS/QUIC ClientHello metadata, HTTP metadata, DNS names, packet and flow
> behaviour, and structural VPN handshakes. VLESS, Trojan, VMess, REALITY, XTLS
> and Shadowsocks carried inside ordinary TLS are **not** decrypted. REALITY is
> designed to resemble normal TLS, so Axion exposes only low-confidence
> heuristics. See [Detection methodology](docs/DETECTION.md).

![Axion operator console - Overview](docs/assets/console-overview.png)

### Detects

**Proxies and tunnels:** SOCKS4, SOCKS4a, SOCKS5, SOCKS5 UDP shape, HTTP CONNECT, HTTP forward proxy, plaintext VLESS, plaintext Trojan

**Protocols and metadata:** TLS (SNI, ALPN, JA3, JA3S, JA4), QUIC, HTTP/1, HTTP/2, gRPC, WebSocket, DNS

**VPN and encrypted transports:** WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH, ESP

**Heuristics:** opaque encrypted streams (TCP/UDP), REALITY, XTLS

Encrypted payloads (TLS/QUIC data, VPN tunnels, Shadowsocks, VMess, TLS-wrapped VLESS/Trojan) are not decrypted. See [Detection coverage](#detection-coverage) for confidence levels and [detection methodology](docs/DETECTION.md) for limitations.

## Detection coverage

Axion is label-only: matched rules and the built-in monitor rule produce labels
and events, never packet actions. The built-in monitor threshold is
`general.monitor_confidence` (default `0.50`). When `detection.enabled = true`,
the built-in rule `builtin:monitor-suspicion` (reason code `builtin_monitor`)
labels the strongest `proxy`, `proxy_transport` or `obfuscation` finding at or
above that threshold as `monitor`. Findings in other categories or below the
threshold require explicit `monitor` or `log` rules. With no matching rule and
no built-in monitor hit, the default decision is `allow` with reason
"no rule matched; default allow applies" and reason code `default_allow`.

`auto_action_eligible` remains a finding metadata field. It is `true` only for
complete, positive, deterministic direct-proxy handshakes (for example a
complete SOCKS5 request or HTTP CONNECT request). It does not cause any
automatic action in this detection-only build; no packet is blocked.

| Signal | What is observable | Typical confidence | Built-in monitor (>= 0.50)? |
|---|---|---:|---|
| SOCKS5 negotiation / request | Greeting, method/auth outcome, request/reply/established/refused stages | 0.97 complete request; 0.72 other stages; 0.60 incomplete/invalid | Yes (all stages above 0.50) |
| SOCKS4 / 4a | Validated user terminator, sentinel address, bounded hostname and command | 0.97 complete request; 0.60–0.72 weaker stages | Yes (all stages above 0.50) |
| SOCKS5 UDP shape | SOCKS5 UDP request header shape only (`socks_udp_shape_only`); `auto_action_eligible = false` | 0.80 structural | Yes |
| HTTP CONNECT | Request line/headers, authority, IPv6/port, 2xx/407/refusal stages, inner TLS SNI | 0.97 | Yes; incomplete/truncated requests are never `auto_action_eligible` |
| HTTP forward proxy | Absolute-form request target; queries and credentials redacted | 0.42 structural | No (below threshold; explicit rule only) |
| Plaintext VLESS | Version, UUID, command and target | 0.84–0.95 | Yes |
| Plaintext Trojan | 56-hex password hash, command and target | 0.97 | Yes |
| TLS | ClientHello/ServerHello metadata, SNI, ALPN, offered vs negotiated version, JA3, JA3S and JA4 | 0.99 client hello; 0.94 server pairing; lower for partial/truncated records | No (category `encrypted`; metadata only) |
| QUIC Initial | Long header and reassembled CRYPTO/TLS ClientHello metadata | 0.40–0.99 | No (category `encrypted`; metadata only) |
| HTTP/1, HTTP/2, WebSocket, gRPC | Request/frame/handshake metadata | 0.80–0.99 | No (category `http`; metadata only) |
| WebSocket / gRPC transport | Upgrade or content-type hint; inner payload opaque | 0.30–0.32 transport hint | No (below threshold; explicit rule only) |
| Opaque encrypted stream (VMess, Shadowsocks, encrypted VLESS/Trojan) | Protocol-neutral, port-independent bounded high-entropy TCP/UDP analysis; never attributed to VMess/Shadowsocks | 0.12–0.22 weak | No (below threshold; explicit scoped rule only) |
| REALITY / XTLS | TLS mimicry and long-flow heuristics | 0.15–0.28 / 0.15 | No (below threshold) |
| WireGuard, OpenVPN, IKEv2, DTLS, SSH, ESP | Structural handshake/banner/transport metadata only | 0.72–0.97 structural | No (category `encrypted`; metadata only) |
| V2Ray/Xray VMess, VLESS-TLS/REALITY/XTLS/WS/gRPC/XHTTP, Trojan-TLS; Shadowsocks AEAD-2017/2022 TCP+UDP | Encrypted/obscured: deterministic recognition is unavailable except observable plaintext VLESS/Trojan headers; transport/TLS metadata or `opaque-encrypted-stream` only | n/a | No (explicit operator rule only; no protocol attribution) |

Traffic categories exposed to rules are `proxy`, `proxy_transport`,
`obfuscation`, `encrypted`, `http` and `dns`. Protocol IDs live in the shared
registry and are exposed live by `GET /api/v1/catalog` (including the
`proxy_coverage` matrix and `legacy_aliases` such as `vmess-suspected` ->
`opaque-encrypted-stream`); the full list and coverage matrix are in
[docs/DETECTION.md](docs/DETECTION.md) and [docs/RULES.md](docs/RULES.md).
`vmess-suspected` is no longer emitted; legacy rules referencing it continue to
match the protocol-neutral opaque-stream finding, and no unsubstantiated
`shadowsocks-suspected` finding is emitted.

## Quick start

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked

# Replay a capture through the real pipeline and open the read-only workbench
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Offline JSON report or streaming finalized-flow JSONL
./target/release/axion inspect --pcap tests/fixtures/benign_tls.pcap --json
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --jsonl

# Decoded per-frame header metadata with parse status
./target/release/axion inspect --pcap tests/fixtures/packet_parse_status.pcap --packet-jsonl

# Live passive capture (needs root or CAP_NET_RAW; never blocks traffic)
sudo ./target/release/axion --config /etc/axion/axion.toml start
```

`inspect --serve` is loopback-only, needs no privileges or token, and serves the
embedded console read-only for one capture. The checked-in console bundle means
Node.js is not required to build or install the Rust binary; Node 22.12+ is
needed only to change the console source in `web/`.

## Install Axion

Supported Linux targets are x86_64 and aarch64. Build from source with Rust
1.95+ and a C linker, or install a local prebuilt binary/archive. The installer
is passive and detection-only: it never installs nftables/NFQUEUE rules, never
grants `CAP_NET_ADMIN`, and never configures WireGuard or Pi-hole.

### From a source checkout

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release --locked
sudo ./install.sh --binary target/release/axion --interface eth0 --yes
```

`install.sh` accepts a local binary (`--binary FILE`), a local release archive
(`--archive FILE`), or builds from the checkout with Cargo when neither is
provided and `--offline` is not set. It does not download releases or installer
assets from the network.

### From a local archive or binary

```bash
sudo ./install.sh --offline --archive ./axion-linux-x86_64.tar.gz --interface eth0 --yes
# or
sudo ./install.sh --offline --binary ./axion --interface eth0 --yes
```

### Profiles

- **`quick-monitor` (default):** writes `/etc/axion/axion.toml` (`0640
  root:axion`) with `[capture] backend = "auto"`, the selected interface,
  `promiscuous = true`, `include_outgoing = true`, and `[api] bind =
  "127.0.0.1:8787"` with a generated 256-bit management token. The same token
  is stored in a root-only `/etc/axion/axion.token` (`0600 root:root`). The
  config sets `setup_wizard = false`. Read the token with
  `sudo cat /etc/axion/axion.token`; it is never printed, logged, placed in URLs
  or passed on command lines.
- **`api-only` (alias `bootstrap`):** writes the minimal bootstrap config
  (`general.setup_wizard = true`, `capture.backend = "none"`, loopback API, no
  token). Complete setup in the browser console at `http://127.0.0.1:8787/`;
  the wizard accepts only `interface`, `backend`, `promiscuous`, `api_bind` and
  `api_token`.

The installer writes `/usr/local/bin/axion`, `/etc/systemd/system/axion.service`,
`/usr/local/share/man/man1/axion.1` and the `axion` user/group when systemd is
available. The unit runs `axion --config /etc/axion/axion.toml start` with only
`CAP_NET_RAW`. Existing configurations are kept unless `--force-config` is
passed. Before replacing files, installer snapshots are written under
`/var/lib/axion-install-backups/<timestamp>/` (root-only).

### Console access and token

Quick Monitor binds the console to `127.0.0.1:8787`. For a remote host, tunnel
the port rather than exposing it:

```bash
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>
sudo cat /etc/axion/axion.token   # enter this token on the login screen
```

The management API is plaintext HTTP with no built-in TLS. Use SSH forwarding
or an authenticated TLS reverse proxy; see [Security](#security-notes).

### Installer lifecycle

```bash
sudo ./install.sh --status                 # installation, profile, config, token, service state
sudo ./install.sh --repair                 # repair ownership, permissions, token copy and unit
sudo ./install.sh --uninstall              # remove binary/unit/man; keep config, state and backups
sudo ./install.sh --uninstall --purge --yes # back up config/state under /root, then remove them + user
```

`--uninstall --purge` first writes a root-only `0600` archive
`/root/axion-purge-backup-<timestamp>.tar.gz` containing `/etc/axion` and
`/var/lib/axion` (when present) and refuses to purge if the backup cannot be
created. `--uninstall` without `--purge` keeps configuration, state and
installer snapshots.

Other options: `--interface IFACE`, `--profile quick-monitor|api-only`,
`--config FILE`, `--prefix DIR`, `--destdir DIR`, `--offline`, `--yes`,
`--non-interactive`, `--dry-run`, `--no-systemd`, `--no-enable`, `--no-start`,
`--version`, `--help`. `--version` prints the installer version.

## CLI

```bash
axion start [--interface IFACE] [--no-api] [--state-dir DIR]
axion status [--json]                          # query a running instance
axion rules list [--json]                      # compiled rules and live hits
axion rules reload                             # hot reload policy from disk
axion rules validate                           # compile config/rules without a daemon
axion inspect --pcap FILE [--json|--jsonl|--packet-jsonl]
axion inspect --pcap FILE --serve [--bind ADDR] # loopback read-only workbench
axion config example                           # print the annotated sample config
axion config check                             # validate config and rules
axion doctor [--json]                          # environment/deployment preflight
axion readiness [--json] [--allow-waiting]     # strict readiness; non-zero when not ready
```

Global options are `--config FILE` and `--verbose` (`-v` repeat for debug/trace).
When `--config` is omitted, Axion checks `$AXION_CONFIG`, then `./axion.toml`,
then `/etc/axion/axion.toml`. `start` also accepts `--state-dir DIR`. There are
no `demo`, `history` or `updater-helper` commands and no `--mode`, `--inline`
or `--dry-run` flags; the only mode is detection (`mode: "detect"`).

### Offline inspection

`axion inspect --pcap FILE` replays the capture through an isolated, label-only
engine and prints a summary by default. `--json` prints the full report
(flows, finalized flow records, events, metrics and bounded packet timeline);
`--jsonl` streams finalized flow-instance records; `--packet-jsonl` streams
decoded per-frame header metadata in capture order; `--limit N` bounds retained
flow/event output (max 100,000) while `finalized_total`/`finalized_dropped`
report complete totals. `--serve` replays the capture then serves the embedded
console read-only on loopback (`--bind` must be loopback).

## Configuration

Axion configuration is TOML with strict validation: unknown keys and removed
sections/keys are rejected. The only sections are `[general]`, `[capture]`,
`[api]`, `[telemetry]`, `[detection]`, `[policy]` and `[[rules]]`. Print the
complete annotated example with `axion config example`.

```toml
[general]
worker_threads = 0              # 0 = CPUs clamped to 8
max_flows = 100000
flow_idle_timeout_seconds = 120
fragment_timeout_seconds = 30
max_fragment_sets = 4096
max_fragment_bytes = 16777216
max_reassembly_bytes = 262144
event_capacity = 4096
monitor_confidence = 0.50       # built-in monitor labelling threshold
log_level = "info"
setup_wizard = false            # true only in the api-only bootstrap config

[capture]
backend = "auto"                # auto | af_packet | libpcap | none
interface = "eth0"
# pcap_file = "/path/to/capture.pcap"  # replay instead of live capture
snaplen = 2048
buffer_bytes = 8388608
batch_size = 64
queue_capacity = 2048
promiscuous = true
include_outgoing = true

[api]
enabled = true
bind = "127.0.0.1:8787"
# token = "replace-with-a-long-random-token"  # min 12 chars; unset = read-only
allow_insecure_remote = false
request_body_limit = 65536
allowed_hosts = []
cookie_secure = false

[telemetry]
sample_interval_ms = 1000
history_seconds = 120           # in-memory rate history window
log_detections = true

[detection]
enabled = true                  # built-in monitor labelling
enable_quic_initial = true
enable_tls_fingerprint = true
enable_heuristics = true

[policy]
allow_overrides = true
allowlist_cidrs = []
```

There is no `[general].mode`, `dry_run` or `auto_block_confidence`, no
`[policy].default_action` or `blocklist_cidrs`, no `[firewall]`,
`[integrations.*]`, `[wireguard]`, `[updates]`, `[history]` or
`[[endpoint_policies]]`. Removed keys are rejected.
`api.token` must be at least 12 characters; a non-loopback bind requires a token
unless `allow_insecure_remote = true` is set explicitly. Without a token the
console and API are read-only (GET plus validation/lint/simulation POSTs).

Rule actions are **label-only**: `allow`, `log` and `monitor`. Precedence is:
global `policy.allowlist_cidrs` -> `allow` rules first (when
`allow_overrides = true`) -> remaining rules by descending priority -> built-in
`builtin:monitor-suspicion` (if `detection.enabled`) -> default `allow` with
reason `no rule matched; default allow applies` (`default_allow`).

```toml
[[rules]]
name = "allow-office-sni"
priority = 1
action = "allow"
log = false
[rules.match]
sni = ["*.office.example"]

[[rules]]
name = "log-plaintext-proxies"
priority = 500
action = "log"
log = true
[rules.match]
protocols = ["socks5", "socks4", "http-connect", "xray-vless", "trojan-plaintext"]
min_confidence = 0.9

[[rules]]
name = "monitor-quic"
priority = 10
action = "monitor"
log = true
[rules.match]
protocols = ["quic"]
min_confidence = 0.8
```

With `protocols` and/or `categories` present, one finding must satisfy all
selectors and the confidence range together (finding-scoped matching). Rules
without protocol/category selectors compare confidence to the flow-level
maximum. Optional `expires_ms` is an absolute Unix-millisecond expiry evaluated
on the engine clock (capture timestamps during replay). SNI/DNS selectors use
case-insensitive `*`/`?` globs; `tls_ja3`, `tls_ja3s`, `tls_ja4` and `quic_ja4`
accept exact fingerprint values. See [docs/RULES.md](docs/RULES.md) for the
complete schema, precedence and examples.

Environment overrides: `AXION_CONFIG`, `AXION_API_TOKEN`, `AXION_API_BIND`,
`AXION_INTERFACE`, `AXION_STATE_DIR` and `RUST_LOG` (see `.env.example`).
`AXION_STATE_DIR` defaults to `$XDG_STATE_HOME/axion`,
`~/.local/state/axion` or `/var/lib/axion`.

## Operator console

The embedded Svelte 5 console works read-only without a token and authenticated
with one. Kept pages:

| Page | Purpose |
|---|---|
| **Overview** | Sensor health, capture/readiness state, traffic shape, recent flows/detections, live rate history. |
| **Flows** | Search/filter observed flows, inspect structured findings and the per-flow Decision Trace (why a label/rule matched). |
| **Detections** | Triage detection events with evidence, confidence, matched rule/protocol, filters, exports and local-only false-positive feedback. |
| **Detection Accuracy** | Import supported local evaluation summaries; aggregate outer-protocol observations, legacy policy-decision counters and limitations in browser memory. |
| **Visibility** | Snapshot of retained flows by encryption observation, evidence strength, protocol family and abstention reason; uses existing flow/catalog APIs. |
| **Policies** | Label-only rule editor (`allow`/`log`/`monitor`), lint, simulate against retained flows/sample/PCAP Lab job, diff and apply with backups; catalog/proxy coverage matrix. |
| **Capture** | Monitor-only passive capture controls: host preflight, interface/backend/promiscuous configuration, start/stop/restart. |
| **PCAP Lab** | Upload a capture (<=64 MiB) or run an embedded sample through an isolated label-only engine, with Packet Explorer. |
| **Reference** | Live protocol registry, finding fields, rule fields, shortcuts and limitations. |
| **System** | Raw config editor with validation/apply/backup restore, logs, audit trail, backups, small-VPS profile and redacted diagnostics. |
| **Setup** | First-boot wizard for `api-only` bootstrap: interface, backend, promiscuous, API bind and management token. |

Removed pages are not present: Demo Lab, WireGuard, Integrations, Alerts,
History and Updates. See [docs/CONSOLE.md](docs/CONSOLE.md).

## Management API

The HTTP API and embedded console share the listener (default
`127.0.0.1:8787`). See [docs/API.md](docs/API.md) for request/response shapes,
errors and examples.

| Area | Endpoints |
|---|---|
| Liveness/session | `GET /api/health`, `GET/POST/DELETE /api/v1/session` |
| Status/stream | `GET /api/status`, `GET /api/v1/overview`, `GET /api/v1/stream` (SSE) |
| Queries/exports | `GET /api/v1/flows`, `/api/v1/flows/{id}`, `/api/v1/events`, `/api/v1/events/{id}`, `/api/v1/export/flows`, `/api/v1/export/events`; legacy `GET /api/flows`, `/api/events` |
| Readiness/system | `GET /api/v1/readiness`, `POST /api/v1/readiness/test`, `GET /api/v1/system/about`, `/doctor`, `/interfaces`, `/logs`, `/audit`, `/operations`, `/diagnostics` |
| Capture (monitor-only) | `GET /api/v1/capture`, `POST /api/v1/capture/start`, `/stop`, `/restart`, `/configure` |
| Config/policy/rules | `GET/PUT /api/v1/config`, `POST /api/v1/config/validate`, `GET /api/v1/config/backups`, `POST /api/v1/config/backups/{name}/restore`, `GET/POST/PUT /api/v1/rules`, `POST /api/v1/rules/lint`, `POST /api/v1/rules/simulate`, `PUT/DELETE /api/v1/rules/{name}`, `POST /api/v1/rules/{name}/toggle`, `PUT /api/v1/policy`, `GET /api/v1/catalog`, `GET /api/v1/samples`; legacy `GET /api/rules`, `POST /api/rules/reload` |
| Setup | `GET /api/v1/setup`, `POST /api/v1/setup/apply` (body: `interface`, optional `backend`, `promiscuous`, `api_bind`, `api_token`) |
| PCAP Lab | `GET/POST /api/v1/pcap/jobs`, `GET/DELETE /api/v1/pcap/jobs/{id}`, `POST /api/v1/pcap/jobs/{id}/cancel`, `POST /api/v1/pcap/samples/{id}` |

Authentication: scripts send `X-Axion-Token: <token>` or
`Authorization: Bearer <token>`; the browser exchanges the token via
`POST /api/v1/session` for an `HttpOnly; SameSite=Strict` session cookie plus a
CSRF token required in `X-Axion-CSRF` on unsafe cookie requests. Every API
route (including `/api/v1/session`, except public `/api/health`) validates
`Host` against loopback names, the bind IP and `api.allowed_hosts`; `Origin`
must match for unsafe requests.
There is no built-in TLS, RBAC, demo mode, alert webhook, history, update or
enforcement API.

Response contract summary: `/api/status` and `/api/v1/overview` report
detection-only status with `mode: "detect"` and metrics without enforcement
fields; readiness states are only `setup_pending`, `error`, `api_only`,
`stopped`, `waiting_for_traffic`, `degraded` and `monitoring`; the catalog
exposes actions `allow`, `log`, `monitor`; policy/rules endpoints accept
optional `monitor_confidence` and `detection_enabled` only. Removed routes
(`/api/demo/*`, `/api/mode`, `/api/dry-run`, enforcement/integrations/
wireguard/history/alerts/updates/endpoint-policies) return `404`.

## Architecture

```text
AF_PACKET / libpcap / pcap replay (passive, read-only)
        |
        v
bounded capture queue -> worker threads
        |
        v
parse -> fragments -> flows -> TCP/UDP reassembly
        |
        v
classifier (shared protocol registry, structured findings)
        |
        v
label-only rules (allow / log / monitor) + built-in monitor label
        |
        v
bounded telemetry (counters, rate history, event ring, finalized flows)
        |
        v
Axum API + SSE + embedded Svelte console
```

The packet hot path is synchronous and lock-bounded per flow; Tokio serves the
management API, SSE, signals, offline PCAP jobs and maintenance timers. API
handlers read snapshots and never hold flow locks during I/O. Capture never
writes to the network and no verdict path exists. Policy/config edits validate,
compile, back up, write atomically and swap an `ArcSwap` policy snapshot; failed
writes or reloads keep the previous policy active. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Resource bounds

| Resource | Default / limit |
|---|---|
| Flows | `general.max_flows` (100,000 default); batched eviction to 90% low watermark; atomic tuple-reuse reset |
| TCP reassembly | `general.max_reassembly_bytes` (256 KiB default); classifier input capped at 64 KiB per direction |
| Pending out-of-order TCP | 64 segments per direction in addition to the byte budget |
| UDP retention | Bounded 16-datagram length window and flattened prefix per direction, capped at 64 KiB |
| Fragments | `general.max_fragment_sets` (4096), `general.max_fragment_bytes` (16 MiB); conflicting overlaps discarded |
| Capture queue | `capture.queue_capacity` (2048 frames); non-blocking send with counted drops |
| Events / finalized records | `general.event_capacity` (4096); finalized flow deque capped at 65,536 records |
| Parser input | 64 KiB per direction with bounded reanalysis runs |
| Auth / SSE | 64 in-memory sessions (8 h expiry); 32 concurrent SSE streams |
| Logs / audit | 2,000-entry log ring; 4,096-entry audit ring; `audit.jsonl` rotates at 10 MiB |
| PCAP jobs | 20 retained, 2 running/uploading, 64 MiB upload cap, 1 h TTL, 2,000-flow report cap, 1,000-packet timeline cap |
| Diagnostics bundle | Bounded redacted config/log/audit/doctor/metrics snapshot plus host memory/small-VPS profile |

Rate history is bounded by `telemetry.history_seconds` and
`telemetry.sample_interval_ms`. Capture queue overflow and kernel-reported drops
increment `capture_drops`; parser/reassembly/flow pressure is visible in
`parser_truncations`, `reassembly_truncations`, `ambiguities`,
`budget_exhaustions`, `flow_expirations`, `finalized_dropped`,
`events_dropped`, `fragment_drops` and `flow_reuses`.

### Technology stack

| Layer | Technology |
|---|---|
| Engine and CLI | Rust 1.95+ (edition 2021), synchronous workers, custom bounded parsers/reassembly, `dashmap`, `parking_lot`, `arc-swap` |
| Management plane | Tokio, Axum 0.8, SSE, `serde`, `toml`/`toml_edit`, `tracing` |
| Operator console | Svelte 5, TypeScript, Vite, IBM Plex UI assets, embedded with `rust-embed` |
| Capture | Native Linux AF_PACKET with `recvmmsg`, optional runtime-loaded libpcap, pcap/pcapng reader |
| Crypto/fingerprints | `aes`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `md-5`; JA3/JA3S/JA4 and QUIC Initial key derivation |
| Tooling | Cargo, Criterion, Svelte Check, Vitest, ShellCheck, `cargo-fuzz` |

### Repository layout

```text
.
├── src/                    Rust library + CLI (packet, capture, flow, protocols, dpi, rules, engine, api, runtime, inspect, telemetry)
│   └── api/web/            committed Vite/Svelte console build embedded in the binary (generated; do not hand-edit)
├── web/                    Svelte 5 + TypeScript console source and unit tests
├── tests/                  integration, CLI, detection quality, flow, replay, live capture and fixtures
├── benches/                Criterion packet and reassembly benchmarks
├── config/                 annotated example and bootstrap TOML configurations
├── docs/                   operator, API, architecture, detection, deployment, testing, security and research docs
├── scripts/                fixture generator, smoke test, installer test and differential helper
├── packaging/              systemd unit and man page
├── install.sh              standalone passive detection-only installer
├── fuzz/                   separate cargo-fuzz workspace
├── CHANGELOG.md            change history
├── CONTRIBUTING.md         contribution workflow
├── SECURITY.md             vulnerability reporting policy
└── LICENSE                 GPL-3.0-only
```

## Security notes

- **Detection-only by construction.** No packet verdict, firewall rule,
  NFQUEUE socket, NAT or traffic-blocking code exists in this build. Passive
  capture observes a copy of frames on the selected interface and never alters
  traffic.
- **Loopback and plaintext by default.** The management server binds
  `127.0.0.1:8787` and has no built-in TLS. Use SSH tunneling or an
  authenticated TLS reverse proxy; set `api.allowed_hosts` and
  `api.cookie_secure = true` for a proxy host. Avoid binding publicly.
- **Single-operator authentication.** Tokens must be at least 12 characters;
  browser sessions are `HttpOnly; SameSite=Strict` cookies with per-session CSRF
  headers. Host/Origin validation protects against DNS rebinding and CSRF; login
  attempts are rate limited; token comparison is constant-time; random IDs and
  sessions use the OS CSPRNG and fail closed. Without a token the console/API
  are read-only.
- **First-boot setup boundary.** Tokenless `POST /api/v1/setup/apply` is only
  accepted from a direct loopback connection while `general.setup_wizard` is
  true; it rejects forwarding headers and restores the prior config if the
  selected capture path fails. Setup accepts only interface/backend/promiscuous/
  api_bind/api_token.
- **Secrets stay out of logs and responses.** Config and diagnostic responses
  redact `api.token` (`__AXION_REDACTED__`). Classification never persists proxy
  auth values, SOCKS user IDs, VLESS identifiers, Trojan secrets, cookies,
  authorization headers, full URLs with queries or raw payloads. Diagnostics
  omit tokens but still contain addresses, SNI/DNS names and evidence; treat
  them as sensitive.
- **Defensive parsing and bounded state.** Parsers validate lengths before
  indexing, cap input and loops, discard conflicting fragments and bound
  capture/flow/reassembly/event/job/auth memory. `unsafe` is confined to OS FFI
  blocks with documented invariants.
- **Detection limits are security boundaries.** Heuristic labels are not
  cryptographic identification; encrypted payloads stay opaque. A confidence
  score ranks evidence and is not proof of malicious intent.

Report vulnerabilities privately through GitHub Security Advisories; see
[SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md). Never
include real secrets, production captures or personal traffic in issues,
fixtures or pull requests.

## Development and testing

Prerequisites: Linux (CI targets Ubuntu 24.04; offline inspection and console
work on platforms supported by the crate), Rust 1.95+ with `rustfmt` and
`clippy`, a C linker; Node.js 22.12+ and npm only for `web/`. Optional:
`python3`, `shellcheck`, `libpcap-dev`/root for privileged capture tests and the
pinned nightly/cargo-fuzz toolchain for fuzzing.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
(cd web && npm ci && npm run check && npm test && npm run build)
git diff --exit-code -- src/api/web
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
bash scripts/test-installer.sh
```

`cargo test --locked` covers unit tests plus `cli`, `detection_quality`, `flows`,
`replay` and ignored privileged `live_capture` integration tests. The console
source in `web/` builds into `src/api/web/`; commit the regenerated bundle with
console changes and never hand-edit it.

Optional extra checks:

```bash
# Privileged AF_PACKET/libpcap capture tests (skip unless root/CAP_NET_RAW)
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test live_capture --locked -- --ignored --nocapture

# Deterministic synthetic fixtures
python3 scripts/make-fixtures.py

# Offline parser compatibility (TShark fast set)
python3 -m unittest discover -s tests -p test_differential.py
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

Synthetic fixtures and benchmarks are regression guards, not Internet-wide
accuracy claims. See [docs/TESTING.md](docs/TESTING.md),
[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Known limitations

- **No decryption of encrypted payloads.** TLS application data, ECH, DoH/DoT,
  VMess, VLESS/Trojan/REALITY/XTLS inside TLS, Shadowsocks and other encrypted
  tunnels are opaque without keys. QUIC is inspected only for Initial packets
  using public keys; Handshake/0-RTT/1-RTT payloads are not decrypted.
- **Heuristics are weak evidence.** VMess, REALITY, XTLS, WebSocket/gRPC
  transport scores and VPN metadata can have false positives and stay below the
  built-in 0.50 monitor threshold. HTTP absolute-form forwarding is structural
  evidence (`0.42`) because origins can legally receive absolute-form requests.
- **Parser depth limits.** HTTP/2 HPACK is not fully decoded (gRPC is a bounded
  literal hint). QUIC Initial reassembly is bounded. Fragmented QUIC, IPv6
  jumbograms and unsupported pcap link types are rejected or skipped rather than
  guessed; pcapng inputs are capped at 64 interface blocks.
- **VPN scope.** Structural recognizers report handshake/banner metadata only.
  WireGuard observed on a physical link stays opaque; WireGuard as a detected
  protocol does not imply a VPN concentrator or decryption feature.
- **Rule semantics.** Rules with protocol/category selectors match one finding;
  legacy rules without selectors compare confidence to the flow-level maximum.
  Confidence scores rank evidence and are not proof of malicious intent.
- **Restart-required settings.** Policy/rules/thresholds/detection toggles/
  allowlist hot-reload; capture, API, telemetry sampling and engine limits
  require a restart (reported as `restart_required`). `SIGHUP` and
  `POST /api/rules/reload` reload from disk.
- **Observability scope.** A sensor only observes traffic traversing the
  selected interface/host; it does not see other hosts' traffic unless the host
  forwards or mirrors it. Readiness is per-host and does not prove coverage of
  paths that never reach the interface.
- **Single operator, plaintext HTTP.** No multi-user RBAC, TLS termination,
  seccomp or Landlock profile is built in. No telemetry is sent anywhere and
  Axion makes no outbound network calls.
- **Controlled evaluation scope.** Synthetic fixtures, research summaries and
  archived measurements are controlled evidence, not Internet-wide accuracy
  claims.
- **No published releases claimed.** This detection-only working tree uses
  version 2.4.3 in `Cargo.toml`/the console and installer version 2.5.0; it is
  referred to as the 2.5.0 detection-only trim and does not imply a published
  release.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
developer docs first, then keep pull requests focused and honest about
limitations.

- Run the full local verification set (cargo fmt/clippy/test, console
  check/test/build and bundle diff, smoke test and installer test) and keep CI
  green.
- Parser/detector changes need malformed/truncated-input tests, bounded loops and
  updated confidence/limitation documentation in
  [docs/DETECTION.md](docs/DETECTION.md).
- Config changes must update validation, `config/*.toml` examples,
  [docs/RULES.md](docs/RULES.md) and serialized config tests.
- API mutations must validate input with the shared error shape, audit state
  changes, respect read-only behavior and include unauthenticated/read-only
  tests; update [docs/API.md](docs/API.md).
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
| [docs/CONSOLE.md](docs/CONSOLE.md) | Console pages, setup/readiness, Decision Trace, auth and frontend development |
| [docs/DETECTION.md](docs/DETECTION.md) | Findings, parsers, scoring, stages, evidence and limitations |
| [docs/DETECTION-ACCURACY.md](docs/DETECTION-ACCURACY.md) | Local evaluation summary import, metrics, intervals and limits |
| [docs/VISIBILITY.md](docs/VISIBILITY.md) | Live-snapshot visibility aggregation and interpretation |
| [docs/PACKET-EXPLORER.md](docs/PACKET-EXPLORER.md) | Offline PCAP Packet Explorer metadata timeline and redacted field map |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Module map, pipeline, concurrency, bounds and extensibility |
| [docs/RULES.md](docs/RULES.md) | Configuration schema, label-only rules, precedence and examples |
| [docs/API.md](docs/API.md) | Management API, authentication, CSRF, readiness, endpoints and errors |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Passive capture, `CAP_NET_RAW`, installer lifecycle, operations and troubleshooting |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, redaction, privilege model, hardening and known gaps |
| [docs/TESTING.md](docs/TESTING.md) | Test layers, fixtures, privileged tests, compatibility, fuzzing and benchmarks |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Local development, frontend workflow, debugging and conventions |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Criterion packet and reassembly benchmarks and methodology |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Measured parser field comparisons and specification licensing |
| [docs/RESEARCH-METHODOLOGY.md](docs/RESEARCH-METHODOLOGY.md) | Evaluation design, independence and statistical limits |
| [CHANGELOG.md](CHANGELOG.md) | Change history |

## License

Axion is licensed under **GPL-3.0-only**. See [LICENSE](LICENSE).
Xray-core and REALITY source trees are not part of this project. Axion
implements JA3/JA3S (Salesforce, BSD-3-Clause) and JA4 (FoxIO, BSD-3-Clause)
from published format descriptions; see [docs/DETECTION.md](docs/DETECTION.md)
and [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#specification-licensing).
