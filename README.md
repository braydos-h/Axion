# Axion DPI

[![Rust CI](https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/braydos-h/Axion/actions/workflows/rust.yml)
[![Release](https://img.shields.io/github/v/release/braydos-h/Axion?sort=semver)](https://github.com/braydos-h/Axion/releases)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

Axion is a Rust-native deep packet inspection (DPI) and Linux traffic
enforcement engine with a self-contained operator console. It parses packets
itself, tracks bidirectional flows, reassembles TCP streams, classifies
protocols, extracts TLS/QUIC/HTTP/DNS metadata, scores proxy-like behaviour,
evaluates its own rule engine, and can accept or drop packets inline through
NFQUEUE.

It is **not** a wrapper around Xray-core, REALITY, Suricata or nDPI. The
analysis, flow tracking, detection scoring, rule evaluation, capture pipeline,
NFQUEUE client, runtime control plane and console are implemented in this
repository. Xray-core and REALITY were removed as submodules and are not build
or runtime dependencies.

![Axion operator console — Overview](docs/assets/console-overview.png)

> **Scope and honesty.** Encrypted traffic cannot be inspected without keys.
> Axion detects what is observable: plaintext proxy handshakes, TLS/QUIC
> ClientHello metadata, HTTP metadata, DNS names, packet/flow behaviour and
> transport patterns. VLESS/Trojan/VMess/REALITY carried inside ordinary TLS are
> not decrypted. REALITY is designed to look like normal TLS, so Axion only
> exposes low-confidence heuristics for it and never auto-blocks on those
> heuristics alone. See [docs/DETECTION.md](docs/DETECTION.md).

## Install

Requirements: Linux (x86_64 or aarch64), Rust 1.95+ and a C linker when
building from source. Live capture also needs `CAP_NET_RAW`; inline NFQUEUE
enforcement needs `CAP_NET_ADMIN` and nftables queue rules. The optional
WireGuard ingress needs the kernel `wireguard` module, `ip`, `CAP_NET_ADMIN`
(and `CAP_NET_RAW` for tunnel capture), nftables when NAT is enabled and a
writable state directory; see [docs/WIREGUARD.md](docs/WIREGUARD.md).

Build and install from a source checkout:

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
sudo ./install.sh
```

Or install from a release archive (`axion-vX.Y.Z-linux-x86_64.tar.gz` or
`-aarch64` from [Releases](https://github.com/braydos-h/Axion/releases)):

```bash
mkdir axion-vX.Y.Z && tar -xzf axion-vX.Y.Z-linux-x86_64.tar.gz -C axion-vX.Y.Z
cd axion-vX.Y.Z
sudo ./install.sh
```

`install.sh` builds the release binary when run from a source checkout (or
uses the prebuilt binary in an archive), then installs:

| Path | Contents |
|---|---|
| `/usr/local/bin/axion` | release binary |
| `/etc/axion/axion.toml` | first-boot bootstrap config, kept if it already exists (`--force-config` backs up and replaces it) |
| `/etc/systemd/system/axion.service` | hardened systemd unit, enabled at boot in monitor mode |
| `/usr/local/share/man/man1/axion.1` | man page |

It also creates the `axion` system user/group and reloads systemd. On a fresh
install the service is started with a minimal bootstrap config (API only, no
capture), and all remaining setup happens in the browser:

```bash
# install.sh starts the service on a fresh install; otherwise:
sudo systemctl start axion
sudo systemctl status axion
# Open http://127.0.0.1:8787/ and follow the setup wizard
```

The wizard configures the capture interface/backend, management token, run
mode, optional WireGuard ingress and optional Pi-hole integration, writes
`/etc/axion/axion.toml`, and starts inspecting traffic. No TOML editing is
required. An already running service is restarted to pick up the new binary
(`--no-start` skips that); `./install.sh --help` lists all options
(`--prefix`, `--binary`, `--no-systemd`, `--no-start`, `--destdir` for staging,
`--uninstall`, ...). Inline enforcement remains opt-in: install NFQUEUE rules
first with `sudo scripts/install-nfqueue.sh fail-open 0` — see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Highlights

- **Operator console** — self-hosted Svelte 5 UI embedded in the binary:
  Overview, Flows with Decision Trace, Detections triage, Policy Studio with
  lint/simulation/diff/atomic apply, Capture & Enforcement, WireGuard,
  Integrations, PCAP Lab, Alerts, System (config/logs/audit/backups/
  diagnostics), Demo Lab and Reference.
- **Browser-first setup** — the installer drops a minimal bootstrap config and
  starts the service; a guided console wizard configures the capture interface,
  management token, run mode, WireGuard and Pi-hole, then starts the data path.
  Setup mutations are accepted only from loopback until a token exists.
- **Optional Pi-hole v6 integration** — read-only external DNS visibility
  (totals, blocked percentage, top queried/blocked domains, active clients,
  query history/types, upstream stats, version) with bounded asynchronous
  polling, timeouts/backoff, session renewal and DNS-to-flow correlation
  evidence (`confirmed` vs `inferred`). Completely optional; failures never
  affect packet processing or enforcement, and correlation never triggers
  automatic blocking. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).
- **Built-in WireGuard ingress** — optional kernel WireGuard server managed
  from the console/API: generate client configs, manage peers, start/stop the
  tunnel, and inspect decrypted client traffic with the same DPI pipeline
  (optional nftables NAT for client Internet access). Private keys stay in the
  owner-only state directory. See [docs/WIREGUARD.md](docs/WIREGUARD.md).
- **Control plane** — atomic validated TOML writes with backups, rule CRUD,
  non-mutating policy simulation, capture/NFQUEUE supervision, bounded PCAP
  analysis jobs, redacted diagnostics bundle, audit trail, alert inbox and
  opt-in signed webhooks, SSE status stream.
- **Single-operator auth** — token-to-`HttpOnly` session cookie + CSRF header,
  host/origin checks, rate-limited login, constant-time token comparison,
  read-only server without a token, and a default-deny demo-only router.
- **Zero-privilege investigation** — `axion inspect --serve --pcap FILE` opens
  a loopback read-only workbench for any capture; `axion demo` replays
  embedded deterministic fixtures through the real engine.
- **Real detection pipeline** — TLS ClientHello/JA3, QUIC Initial decryption,
  HTTP/1, CONNECT, WebSocket, HTTP/2/gRPC hints, DNS, SOCKS4/5, plaintext
  VLESS/Trojan, with confidence scoring, evidence and explicit limitations.
- **Safe inline enforcement** — NFQUEUE with batched verdicts, fail-open
  kernel flag, dry-run, runtime monitor/enforce switching, emergency disarm,
  management bypasses, and no modification of your existing firewall rules
  by Axion itself (optional WireGuard NAT manages only its own dedicated
  table).
- **Production packaging** — single static-ish Linux binary, systemd unit with
  capability bounding and persistent state directory, x86_64/aarch64 release
  archives with checksums, smoke tests and CI.

## Quick start

Requirements: Linux (x86_64 or aarch64), Rust 1.95+ and a C linker for
building. `CAP_NET_RAW` is required for live passive capture; `CAP_NET_ADMIN`
is required for NFQUEUE. nftables is required to install queue rules.

```bash
git clone https://github.com/braydos-h/Axion.git
cd Axion
cargo build --release
```

### Try it without root

```bash
# Replay a pcap yourself and open the read-only console workbench
./target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Offline JSON report
./target/release/axion inspect --pcap tests/fixtures/benign_tls.pcap --json

# Isolated Live Demo server with embedded fixtures (no capture, no firewall)
./target/release/axion demo
# Open http://127.0.0.1:8787/
```

### Passive monitoring on a live interface

```bash
sudo mkdir -p /etc/axion
sudo cp config/axion.example.toml /etc/axion/axion.toml
sudo setcap cap_net_raw,cap_net_admin+eip target/release/axion

# Without api.token the console is served read-only. Generate a token to unlock
# policy editing, capture controls and configuration changes:
openssl rand -hex 32   # put into [api] token = "..." and restart

sudo target/release/axion --config /etc/axion/axion.toml start \
  --interface eth0 --mode monitor
# Open http://127.0.0.1:8787/  or: axion status
```

Passive capture never blocks traffic, even if rules return DROP. Inline
enforcement requires nftables queue rules:

```bash
sudo scripts/install-nfqueue.sh fail-open 0
sudo target/release/axion --config /etc/axion/axion.toml start --mode enforce
```

Read [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before enforcing on a remote
host. The installer hooks the `forward` chain and bypasses SSH and the console
port by default.

### CLI at a glance

```bash
axion start --interface eth0 --mode monitor       # live passive pipeline
axion start --interface eth0 --mode enforce       # requires NFQUEUE rules
axion start --inline --mode monitor               # inline backend, accept-all until switched
axion status                                      # query a running instance
axion status --json
axion rules list                                  # compiled rules + match summary
axion rules validate                              # compile config without a daemon
axion rules reload                                # hot reload policy from disk
axion inspect --pcap sample.pcap                  # offline analysis
axion inspect --pcap sample.pcap --serve          # loopback read-only console workbench
axion demo                                        # isolated embedded fixture replay
axion doctor                                      # environment/deployment preflight
axion config example                              # print documented sample config
axion config check                                # validate config + rules
```

`--config FILE`, `--verbose/-v` and `--state-dir DIR` are global options;
`AXION_CONFIG`, `AXION_API_TOKEN`, `AXION_API_BIND`, `AXION_INTERFACE`,
`AXION_PIHOLE_PASSWORD`, `AXION_STATE_DIR` and `RUST_LOG` are also honoured.
See [.env.example](.env.example).

## Operator console

The console is compiled into `src/api/web/` with Vite/Svelte and embedded via
`rust-embed`, so production binaries have no Node or external asset dependency.
The full guide, auth model and screenshots are in
[docs/CONSOLE.md](docs/CONSOLE.md); the HTTP API is documented in
[docs/API.md](docs/API.md).

| Policies — draft, lint, simulate, apply | Decision Trace — why this verdict? |
|---|---|
| ![Policy Studio](docs/assets/console-policies.png) | ![Flow decision trace](docs/assets/console-decision-trace.png) |
| **Detections** | **Demo Lab** |
| ![Detections](docs/assets/console-detections.png) | ![Demo Lab](docs/assets/console-demo-lab.png) |

Key workflows:

- **Why did this flow get blocked?** Click a flow to see the complete
  precedence trace, evidence, metadata, enforcement provenance and explicit
  "what this does not prove" notes.
- **Change policy safely.** Edit a draft, lint it, simulate it against retained
  flows, an embedded fixture or a PCAP job, inspect the diff, then apply
  atomically. Every successful apply backs up the previous config; stale
  concurrent edits are rejected.
- **Enforce deliberately.** Preflight capabilities/interfaces, observe in
  monitor mode, turn on dry-run, then switch to enforce behind a confirmation
  icon. Emergency disarm returns to monitor + dry-run in one click.
- **Investigate captures.** PCAP Lab replays uploads or embedded samples in an
  isolated monitor-only engine; `inspect --serve` gives a zero-privilege local
  workbench.
- **Bring traffic in.** The WireGuard page (Control → WireGuard) starts an
  optional kernel WireGuard server, generates downloadable client configs and
  points passive capture at the tunnel so decrypted client traffic is
  inspected like any other interface.

## Live Demos

Axion ships with an interactive, isolated demonstration mode. One command
replays embedded deterministic pcap/pcapng fixtures through the **real** Axion
parser, flow tracker, DPI classifier, confidence scoring and rule engine, then
streams live results to the embedded console. No root, capture capability,
NFQUEUE, firewall rule, external service or network access is required.

```bash
cargo build --release
./target/release/axion demo
# or with a custom port / public-demo config:
./target/release/axion demo --bind 127.0.0.1:9000
./target/release/axion --config config/axion.demo.example.toml demo --bind 127.0.0.1:8787
```

| # | Demonstration | What the real pipeline shows |
|---|---|---|
| 1 | Normal HTTPS Traffic | TLS 1.3 ClientHello parsing, SNI `www.example.com`, ALPN `h2`/`http/1.1`, cipher/extension counts, JA3-style fingerprint, allow verdict. |
| 2 | SOCKS5 Proxy Detection | Complete SOCKS5 connect request, target `example.com:443`, 0.97 proxy confidence and drop verdict (simulated). |
| 3 | HTTP CONNECT Detection | CONNECT request-line/header parsing, target extraction, 0.97 proxy finding (simulated drop). |
| 4 | VLESS and Trojan Detection | Field-validated plaintext VLESS and Trojan headers, explicit reminders that TLS-wrapped variants are not decrypted. |
| 5 | DNS and HTTP Inspection | DNS question plus HTTP method/host/target surfaced through real monitor rules. |
| 6 | Traffic Enforcement | ALLOW, MONITOR, LOG and DROP rule evaluation with the real matched rule; drops are simulated. |
| 7 | Mixed Traffic Simulation | All fixture families interleaved, including out-of-order IPv4 fragments, with live charts, protocol distribution, flows and events. |
| 8 | Pi-hole DNS Correlation | Simulated, clearly labelled Pi-hole v6-format DNS analytics correlated with a replayed DNS answer and TLS flow (`confirmed` observation). No Pi-hole installation or network call required. |

Every chart point is a sampled counter from the demo engine; there are no
hardcoded measurements or fabricated detections. Demo engines are private,
monitor-only and bounded (concurrent sessions, frames, event ring, rate history
and session TTL). See [docs/DEMOS.md](docs/DEMOS.md) for architecture, API,
security boundaries and public-hosting guidance.

## Detection matrix

| Signal | What is actually visible | Typical confidence | Auto-block? |
|---|---|---:|---|
| SOCKS5 request | Full plaintext connect/associate request | 0.97 | Yes |
| SOCKS4/4a request | Full plaintext request | 0.95 | Yes |
| HTTP CONNECT | Full request line/headers | 0.97 | Yes |
| Plaintext VLESS | Version, UUID, command, target | 0.84–0.95 | Yes |
| Plaintext Trojan | 56-hex password hash + command + target | 0.97 | Yes |
| TLS | Client/ServerHello metadata, SNI, ALPN, fingerprint | 0.99 | No (encrypted app) |
| QUIC Initial | Header plus decrypted TLS ClientHello | 0.84–0.99 | No (encrypted app) |
| HTTP/1, HTTP/2, WebSocket, gRPC | Request/frame/handshake metadata | 0.80–0.99 | No by themselves |
| WebSocket transport | HTTP upgrade is visible; inner payload is not | 0.32 transport score | Only via explicit rule |
| gRPC transport | HTTP/2 + `application/grpc` hint | 0.30 transport score | Only via explicit rule |
| VMess | Opaque high-entropy stream heuristic only | 0.16–0.20 | No |
| REALITY | TLS mimics ordinary browsing; uTLS-like traits | 0.15–0.28 | No |
| XTLS | TLS 1.3 long-flow heuristic | 0.15 | No |
| TLS-wrapped VLESS/Trojan/VMess/Xray | Not decryptable | n/a | n/a |

The default auto-block threshold is `0.92` and only applies to the **proxy**
category (decoded handshakes). TLS mimicry, WebSocket/gRPC transports and
opaque streams live in separate categories and cannot auto-block. The monitor
threshold is `0.50`; weaker findings remain in per-flow metadata and can be
matched by explicit rules with any `min_confidence`.

Traffic categories exposed to rules: `proxy`, `proxy_transport`,
`obfuscation`, `encrypted`, `http`, `dns`.

## Configuration and rules

See [config/axion.example.toml](config/axion.example.toml),
[config/axion.inline.example.toml](config/axion.inline.example.toml),
[config/axion.demo.example.toml](config/axion.demo.example.toml) and
[docs/RULES.md](docs/RULES.md). Main sections:

```toml
[general]      # mode, thresholds, limits, timeouts, workers
[capture]      # backend, interface, snaplen, queue size, batching, optional pcap_file
[api]          # bind, token, allowed_hosts, cookie_secure, body limit
[telemetry]    # sampling/event history
[firewall]     # queue number, max length, fail-open, bypasses
[detection]    # parser/heuristic toggles
[policy]       # default action, allow/block overrides
[integrations.pihole]  # optional read-only DNS integration (disabled by default)
[wireguard]    # optional WireGuard ingress feeding the DPI pipeline (disabled by default)
[[rules]]      # name, priority, action, match, log
```

Optional Pi-hole integration configuration (see
[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)):

```toml
[integrations.pihole]
enabled = false
url = "https://pihole.example.local"
poll_interval_seconds = 10
request_timeout_seconds = 5
max_cached_queries = 10000
# Prefer AXION_PIHOLE_PASSWORD in the environment over storing a password here.
```

Optional WireGuard ingress configuration (see
[docs/WIREGUARD.md](docs/WIREGUARD.md)):

```toml
[wireguard]
enabled = false
interface = "axion-wg"
address = "10.66.0.1/24"
listen_port = 51820
endpoint_host = ""          # public hostname/IP clients dial
nat = true                  # inet axion_wireguard forwarding + masquerade
capture_traffic = true      # point passive capture at the tunnel
```

Rule actions: `allow`, `drop`, `reject`, `log`, `monitor`. Matching supports
`src_cidrs`, `dst_cidrs`, `ports`, `src_ports`, `transports`, `protocols`,
`categories`, `sni`/`dns` globs, `direction`, `min_confidence`,
`max_confidence`, `min_bytes` and `min_duration_ms`.

Higher priority wins. With `allow_overrides = true` (default), ALLOW rules are
evaluated before all other rules. Global allowlist CIDRs are a hard override;
global blocklist CIDRs are next. Invalid configuration or reloads are rejected
atomically and the prior policy stays active. Policy, rules, thresholds and
detection toggles can be hot-reloaded with `SIGHUP`, `POST /api/rules/reload`,
or applied atomically through the console/API; capture, API bind and telemetry
settings require a restart.

## API, security and runtime state

Default bind is `127.0.0.1:8787`. The console and API share one listener.

- **Without `api.token`:** console/API are read-only; queries, config
  validation, lint and policy simulation work, while state-changing requests
  return `403 read_only`.
- **With `api.token`:** browser login exchanges the token for an `HttpOnly;
  SameSite=Strict` cookie and CSRF token; scripts may use
  `X-Axion-Token`/`Authorization: Bearer`. No token is stored in browser storage.
- **Exposure:** non-loopback binds require a token unless
  `api.allow_insecure_remote = true` is explicitly set. Prefer SSH tunneling
  or an authenticated TLS reverse proxy; Axion's HTTP server is plaintext.
- **Headers/limits:** CSP without inline scripts, `X-Frame-Options: DENY`,
  `nosniff`, `no-referrer`, no CORS, request body limit, login rate limit.
- **State:** audit log, config backups, alert inbox and PCAP temp uploads live
  in `$AXION_STATE_DIR` (default `$XDG_STATE_HOME/axion`,
  `~/.local/state/axion` or `/var/lib/axion`). The sample systemd unit creates
  `/var/lib/axion` with `StateDirectory=axion`.

Full endpoint list and auth details: [docs/API.md](docs/API.md). Threat model
and hardening notes: [docs/SECURITY.md](docs/SECURITY.md).

Legacy endpoints remain: `GET /api/status`, `/api/flows`, `/api/events`,
`/api/rules`, plus `POST /api/mode`, `/api/dry-run`, `/api/rules/reload`, and
the isolated `/api/demo/*` routes.

## Architecture

```text
AF_PACKET / libpcap / pcap file / NFQUEUE
        │
        ▼
safe parsers ──► IP fragment cache ──► L4 parser
        │
        ▼
bounded flow table ──► TCP reassembly ──► DPI classifier
                                              │
                                   protocol findings + scores
                                              │
                                              ▼
                                       rule engine
                                              │
                    ALLOW / LOG / MONITOR / DROP / REJECT
                                              │
                         passive: verdict recorded only
                         NFQUEUE: ACCEPT or DROP batched verdict
                                              │
Runtime control plane ◄──► axum API + embedded Svelte console
(capture/NFQUEUE supervisors, atomic config, audit, alerts, PCAP jobs)
```

Hot-path packet processing uses synchronous worker threads, not Tokio. Tokio
serves the management API, signals, SSE and maintenance timers. Per-flow state
is behind a per-flow mutex; the flow map is a sharded DashMap. TCP payloads are
retained only up to `max_reassembly_bytes` (default 256 KiB) per flow; capture
queues, flows, fragments, event/rate histories, auth sessions, alerts, PCAP
jobs and diagnostics are bounded. Conflicting fragment overlaps are discarded
to avoid IDS/IPS overlap evasion. More detail:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Testing and measurement

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
(cd web && npm ci && npm run check && npm test && npm run build)
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion

# privileged, optional:
sudo -E cargo test --test live_capture -- --ignored --nocapture
sudo -E cargo test --test enforcement -- --ignored --nocapture
```

Fixtures are deterministic and generated by `scripts/make-fixtures.py`; they are
committed under `tests/fixtures/`. The quality test measures precision/recall on
the eight labelled fixtures (TP=4, FP=0, TN=4, FN=0, precision=1.000,
recall=1.000). This small set contains synthetic plaintext proxy and benign
TLS/HTTP/DNS/fragmented DNS captures only; REALITY/VMess/TLS-wrapped cases are
not claimed as detected. Synthetic fixtures are regression guards, not evidence
of Internet-wide accuracy.

CI checks formatting, clippy, all unit/integration/CLI tests, embedded console
constraints, frontend typecheck/unit tests + bundle reproducibility, benchmarks,
release build + smoke test, and (in a privileged job with nftables) real
AF_PACKET/libpcap capture and NFQUEUE allow/drop enforcement. See
[docs/TESTING.md](docs/TESTING.md).

### Measured locally

Environment: Linux 6.8 x86_64, Rust 1.99.1, release benchmark profile,
`cargo bench -- --quick` (short single-run samples). Re-run on your hardware.

| Benchmark | Time |
|---|---:|
| Ethernet+IPv4+TCP+TLS frame parse | 28.2 ns |
| TLS ClientHello parse (incl. JA3 MD5) | 2.11 µs |
| HTTP/1 request parse | 380 ns |
| SOCKS5 request parse | 106 ns |
| DNS query parse | 176 ns |
| Existing-flow engine packet processing (no capture I/O) | 289 ns |
| TCP reassembly, 64×1460 B in order | 3.15 µs |
| TCP reassembly, 64×1460 B out of order | 13.0 µs |
| 10-rule priority match | 140 ns |

The 289 ns pipeline figure corresponds to ~3.46 Mpps on one core in this
synthetic test; the arithmetic at 1500-byte frames is ~41.5 Gbps, but that is
**not** an end-to-end Gbps claim. Real throughput depends on NIC, kernel,
packet size, rule count, analysis mix and enforcement mode. The repository
includes no invented line-rate results.

## Limitations

- TLS 1.3 application data, VMess, Trojan/VLESS inside TLS, REALITY, XTLS,
  Shadowsocks and other encrypted tunnels are opaque without keys.
- Encrypted ClientHello (ECH), DNS-over-HTTPS and DNS-over-TLS hide names.
- QUIC Handshake/0-RTT/1-RTT packets are not decrypted; only Initial packets use
  public initial keys.
- HTTP/2 HPACK is not fully decoded; gRPC detection is a bounded literal hint.
- VMess detection is a weak entropy heuristic. It never auto-blocks.
- REALITY/XTLS heuristics have false positives (ordinary browsers can look
  similar) and never auto-block.
- NFQUEUE adds latency and must be sized/queued carefully; this build uses one
  verdict loop and does not implement AF_XDP/eBPF acceleration.
- Inline verdicts are per packet. A blocked flow drops subsequent packets, but
  the first payload packet(s) before classification may already be accepted.
  IP fragments are reassembled for analysis, yet earlier fragments may have been
  accepted; use conntrack/nftables defragmentation for strict fragment policy.
- Fragmented QUIC, IPv6 jumbograms, IPsec ESP and unsupported pcap link types
  are rejected/skipped rather than guessed.
- Policy hot-reload replaces policy/rule settings from the config file; capture,
  API bind, telemetry and engine limit changes require a restart (reported in
  the API response and console).
- Alert webhooks and the optional Pi-hole integration are the only
  operator-configured outbound integrations; review destinations and secrets
  before enabling. Pi-hole is read-only, disabled by default and never affects
  packet processing/enforcement. No automatic update or telemetry call exists.
- DNS-to-flow correlation is supporting evidence only and never triggers
  automatic blocking; resolved IP evidence comes only from DNS answers observed
  by Axion, not fabricated from Pi-hole query records.

## Documentation

- [docs/CONSOLE.md](docs/CONSOLE.md) — console screens, auth/read-only workflow, frontend development.
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) — optional Pi-hole v6 integration, configuration, correlation, security and troubleshooting.
- [docs/WIREGUARD.md](docs/WIREGUARD.md) — optional built-in WireGuard ingress, client configs, capture, NAT and troubleshooting.
- [docs/API.md](docs/API.md) — complete management API, auth, CSRF, errors and examples.
- [docs/DEMOS.md](docs/DEMOS.md) — Live Demo architecture, API, security and hosting.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — modules, buffering, concurrency, control plane.
- [docs/DETECTION.md](docs/DETECTION.md) — each detector, evidence, scoring, limits.
- [docs/RULES.md](docs/RULES.md) — complete rule/config schema and precedence.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — capabilities, nftables, systemd, operations.
- [docs/SECURITY.md](docs/SECURITY.md) — threat model and hardening notes.
- [docs/TESTING.md](docs/TESTING.md) — fixtures, test layers, metrics, benchmarks.
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — local development, frontend, debugging.
- [docs/RELEASING.md](docs/RELEASING.md) — release checklist and verification.
- [docs/UPGRADING.md](docs/UPGRADING.md) — upgrade notes from 0.1.x to 1.0.
- [CHANGELOG.md](CHANGELOG.md) — release history.

## License

GPL-3.0-only. See [LICENSE](LICENSE). Axion is an independent implementation;
the removed Xray-core/REALITY source trees are not part of this project.
