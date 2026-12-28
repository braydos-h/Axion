# Axion DPI

[![Rust CI](https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main)](https://github.com/braydos-h/Axion/actions/workflows/rust.yml)
[![Release](https://img.shields.io/github/v/release/braydos-h/Axion?sort=semver)](https://github.com/braydos-h/Axion/releases)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

Axion is a Rust-native deep packet inspection (DPI) and Linux traffic
enforcement engine with a self-contained operator console. It parses packets
itself, tracks bidirectional flows, reassembles TCP streams, classifies
observable protocols through a shared protocol registry, emits structured
findings, scores observable proxy evidence, evaluates its own rule and endpoint
policy engine, reports strict readiness, and can accept or drop packets inline
through NFQUEUE.

It is **not** a wrapper around Xray-core, REALITY, Suricata or nDPI. The
analysis, flow tracking, detection scoring, rule evaluation, capture pipeline,
NFQUEUE client, runtime control plane and console are implemented in this
repository. Xray-core and REALITY were removed as submodules and are not build
or runtime dependencies.

![Axion operator console - Overview](docs/assets/console-overview.png)

> **Scope and honesty.** Encrypted traffic cannot be inspected without keys.
> Axion detects what is observable: plaintext proxy handshakes, TLS/QUIC
> ClientHello metadata, HTTP metadata, DNS names, packet/flow behaviour,
> structural VPN/DNS/proxy handshakes and transport patterns. VLESS/Trojan/
> VMess/REALITY carried inside ordinary TLS are not decrypted. REALITY is
> designed to look like normal TLS, so Axion only exposes low-confidence
> heuristics for it and never auto-blocks on those heuristics alone. An enrolled
> endpoint policy denies a verified destination; it earns no protocol-detection
> credit. See [docs/DETECTION.md](docs/DETECTION.md).

> **Release status.** The source tree, installer, configs and docs target
> **Axion 2.0.0**, which is **prepared but not yet published**. The latest
> published GitHub release is still **v1.0.0**. Do not run the v2.0.0 release
> URLs until the release page shows v2.0.0; use the offline candidate path
> below to test a local build or the prepared artifact before release.

## Install

### One-file installer (prepared for v2.0.0; not yet published)

Axion 2.0 makes `install.sh` the entire user-facing installer. One downloaded
script contains the pinned release version and embedded release public key,
resolves `linux-x86_64` or `linux-aarch64`, downloads `manifest.json`,
`manifest.json.sig`, `SHA256SUMS` and the release archive, verifies the Ed25519
signature and version/architecture/size/SHA-256, validates archive members and
the ELF binary, then installs. It never builds Rust on your host unless you
explicitly use the source-development path.

Once v2.0.0 is published (check that the release page exists first), the
pinned workflow is:

```bash
# Prepared for the v2.0.0 release. Only run after the release is published.
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.0.0/install.sh
# Verify the downloaded script against the release SHA256SUMS:
gh release download v2.0.0 --pattern install.sh --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo bash ./install.sh
```

`SHA256SUMS` covers integrity only. The signed manifest establishes release
identity; the installer checks it with the embedded key (also in
`packaging/release-key.pub`), or you can verify it separately before or after
download:

```bash
openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
# or with the release-manifest helper in a source checkout:
bash scripts/release-manifest.sh verify --manifest manifest.json \
  --signature manifest.json.sig --public-key packaging/release-key.pub \
  --archive axion-v2.0.0-linux-x86_64.tar.gz --version 2.0.0
```

The installer fails non-zero before changing the system on a bad signature,
digest, version, architecture, filename, size, unsafe archive member or
non-ELF/wrong-architecture binary.

### Test a local candidate now (offline, no network)

Use the exact offline command to exercise a local binary or release archive
before publication (release manifest signatures do not apply to an explicit
`--binary`, but ELF/architecture, `--version` and SHA-256 are still checked and
logged):

```bash
sudo bash ./install.sh --offline --binary ./axion
# or verify a local archive with a signed manifest:
sudo bash ./install.sh --offline \
  --archive ./axion-v2.0.0-linux-x86_64.tar.gz \
  --manifest ./manifest.json --release-key ./release-key.pub
# unprivileged staging root for CI or an empty throwaway directory:
bash ./install.sh --offline --binary ./axion --destdir /tmp/axion-stage --yes
```

### What Quick Monitor installs

A fresh interactive install recommends **Quick Monitor**, shows the selected
interface and why, the dashboard URL/access, disk footprint and that blocking
is off, and asks for one confirmation. It detects OS, architecture, glibc,
RAM/disk, init system, dependencies, interface candidates and port conflicts;
it does not silently inspect traffic before consent.

- Writes a real passive monitor configuration to `/etc/axion/axion.toml`
  (`0640 root:axion`) with `general.mode = "monitor"`, `dry_run = false`,
  `capture.backend = "auto"`, the selected interface, and a generated 256-bit
  management token. Blocking is off.
- Stores the token only in `/etc/axion/axion.toml` and a root-only operator
  copy at `/etc/axion/axion.token` (`0600 root:root`). It is never printed,
  logged, placed in URLs or passed on command lines. Read it with
  `sudo cat /etc/axion/axion.token`.
- Keeps the dashboard private on loopback `127.0.0.1:8787` (or the next free
  loopback port on a conflict). For a remote host, the installer and status
  card print the exact SSH forwarding command, for example
  `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>`; use another local port
  such as `18787` if 8787 is busy locally.
- Installs `/usr/local/bin/axion`, `/etc/systemd/system/axion.service`,
  `/usr/local/share/man/man1/axion.1` and the `axion` system user/group. It
  never installs nftables/NFQUEUE rules or OS packages.
- The packaged unit starts with
  `ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start` and no
  `--mode` override, so a restart honors `general.mode`. Passive monitor units
  grant only `CAP_NET_RAW`; `CAP_NET_ADMIN` is added only for configurations
  needing inline enforcement or WireGuard. `ProtectKernelTunables=false` is set
  only when WireGuard ingress is enabled (for runtime NAT forwarding control).
- Verifies service-context permissions, config validity, `/api/health`,
  `POST /api/v1/readiness/test` and `GET /api/v1/readiness`, then prints an
  honest status card (version, configured/effective/restart-pending mode,
  interface, backend, readiness state, last packet, observed scope, console URL
  and next action). A running HTTP endpoint alone is not reported as ready.
- Browser setup remains available with `--profile api-only` (alias
  `--profile bootstrap`): installs the minimal bootstrap config
  (`config/axion.bootstrap.toml`, `general.setup_wizard = true`,
  `capture.backend = "none"`), starts loopback-only and hands off to the
  console wizard. The Quick Monitor path fixes the earlier
  `backend = "none"` wizard bug; intentional `backend = "none"` configs are
  never silently replaced.

Lifecycle and rescue:

```bash
sudo bash ./install.sh --status          # installed state, configured/effective/restart-pending mode
sudo bash ./install.sh --diagnostics     # redacted environment/installation diagnostics
sudo bash ./install.sh --update          # update/reinstall pinned release, keeps config/state
sudo bash ./install.sh --repair          # repair permissions, token copy and unit
sudo bash ./install.sh --rollback        # restore latest known-good snapshot
sudo bash ./install.sh --uninstall       # remove binary/unit/man, keep config/state
sudo bash ./install.sh --uninstall --purge --yes   # also remove config/state/user (backup first)
```

Before swapping, the installer backs up the previous binary, config, token
copy, unit, man page, state and version to
`/var/lib/axion/install-backups/<timestamp>/` (root-only). Healthy snapshots
are marked `KNOWN_GOOD`; failed health checks or interrupted upgrades restore
the snapshot and restart the previous service. `--rollback` restores the latest
known-good snapshot. `--uninstall` keeps config and state unless `--purge` is
explicitly confirmed (interactive `purge` or `--yes`); purge first writes a
root-only `0600` backup archive under `/root/`.

Full flag reference, verification and release workflow:
[docs/RELEASING.md](docs/RELEASING.md) and
[docs/UPGRADING.md](docs/UPGRADING.md). `sudo bash ./install.sh --help` lists
all flags, including `--yes`, `--non-interactive`, `--dry-run`,
`--interface IFACE`, `--version [VERSION]`, `--offline`, `--archive`,
`--manifest`, `--release-key`, `--destdir`, `--prefix`, `--config`,
`--force-config`, `--no-systemd`, `--no-start`/`--start`, `--build` and
`--no-build`.

Requirements for live capture: Linux (x86_64 or aarch64), `CAP_NET_RAW`;
inline NFQUEUE enforcement needs `CAP_NET_ADMIN` and nftables queue rules. The
optional WireGuard ingress needs the kernel `wireguard` module, `ip`,
`CAP_NET_ADMIN` (and `CAP_NET_RAW` for tunnel capture), nftables when NAT is
enabled and a writable state directory; see
[docs/WIREGUARD.md](docs/WIREGUARD.md). Building from source additionally
needs Rust 1.95+ and a C linker.

### Try it without root

```bash
# Replay a pcap yourself and open the read-only console workbench
./axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Offline JSON or streaming finalized-flow JSONL report
./axion inspect --pcap tests/fixtures/benign_tls.pcap --json
./axion inspect --pcap tests/fixtures/proxy_socks5.pcap --jsonl

# Isolated Live Demo server with embedded fixtures (no capture, no firewall)
./axion demo
# Open http://127.0.0.1:8787/
```

### Passive monitoring and inline enforcement manually

```bash
sudo axion --config /etc/axion/axion.toml start
# The configured general.mode/interface are used; the console listens on
# http://127.0.0.1:8787/ by default. `axion status` and `axion readiness` query it.

# Preview/apply Axion-owned nftables NFQUEUE rules (all forwarded TCP/UDP by default,
# management ports and loopback bypassed, fail-open with `bypass`, exact rollback):
sudo ./scripts/install-nfqueue.sh --preview
sudo ./scripts/install-nfqueue.sh --apply --mode fail-open --queue 0 --arm-timeout 120
# confirm from a working management session before the timeout to cancel rollback:
sudo ./scripts/install-nfqueue.sh --confirm <token>
# or roll back explicitly:
sudo ./scripts/install-nfqueue.sh --rollback
```

Then start Axion with `general.mode = "enforce"` or use the console's
Capture & Enforcement ladder (monitor -> dry run -> enforce behind
confirmation; emergency disarm returns to monitor + dry-run). Passive capture
never blocks traffic, even if rules return DROP. Inline enforcement requires
attached NFQUEUE rules and `CAP_NET_ADMIN`. The helper only owns its named
`inet axion*` table, validates atomic changes, snapshots the previous state and
refuses to overwrite unrelated rules; `--arm-timeout` starts a detached
watchdog that rolls back automatically unless confirmed. Read
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before enforcing on a remote host.

### CLI at a glance

```bash
axion start --interface eth0 --mode monitor       # live passive pipeline (mode from config if omitted)
axion start --interface eth0 --mode enforce       # requires NFQUEUE rules
axion start --inline --mode monitor               # inline backend, accept-all until switched
axion status                                      # query a running instance
axion status --json
axion readiness                                   # strict readiness; exits 2 when not ready
axion readiness --json [--allow-waiting]
axion rules list                                  # compiled rules + match summary
axion rules validate                              # compile config without a daemon
axion rules reload                                # hot reload policy from disk
axion inspect --pcap sample.pcap                  # offline analysis
axion inspect --pcap sample.pcap --jsonl          # finalized flow-instance records
axion inspect --pcap sample.pcap --serve          # loopback read-only console workbench
axion demo                                        # isolated embedded fixture replay
axion doctor [--json]                             # strict preflight, non-zero on failures
axion config example                              # print documented sample config
axion config check                                # validate config + rules
```

`--config FILE`, `--verbose/-v` and `--state-dir DIR` are global options;
`AXION_CONFIG`, `AXION_API_TOKEN`, `AXION_API_BIND`, `AXION_INTERFACE`,
`AXION_PIHOLE_PASSWORD`, `AXION_STATE_DIR` and `RUST_LOG` are also honoured.
See [.env.example](.env.example).

## Highlights

- **One-file, verified installer and Quick Monitor** - pinned release
  resolution, Ed25519 signed-manifest verification, standalone/offline
  candidate installs, exact ownership/modes, status/update/repair/rollback/
  diagnostics/uninstall and automatic rollback after failed health checks.
- **Honest readiness and visibility** - `GET /api/v1/readiness`,
  `POST /api/v1/readiness/test`, `axion readiness`, configured vs effective vs
  restart-pending mode, observed scope, last packet/counters, gateway and
  WireGuard warnings, and a harmless UDP visibility probe. Quick Monitor and
  the dashboard show whether packets actually reach the engine instead of
  treating a live HTTP endpoint as proof.
- **Structured, finding-scoped evidence** - every finding carries a stable
  protocol ID from the shared registry, family, category, observed layer,
  direction, handshake stage, evidence strength, per-finding confidence/score,
  reason codes, limitation, first-seen time, auto-action eligibility and
  evidence. Findings flow through flows, events, webhooks, Decision Trace,
  simulation and APIs. Rule matching requires the same finding to satisfy
  protocol/category/confidence selectors; legacy rules without selectors keep
  documented flow-level semantics.
- **Safe automatic policy** - built-in auto-block requires positive,
  `auto_action_eligible` direct proxy evidence from a single finding; weak,
  correlated or aggregated findings cannot borrow confidence. A threshold of
  `0` with no eligible evidence does not trigger a block.
- **Endpoint policies** - explicit, time-bound deny of enrolled destinations
  (`[[endpoint_policies]]`, `/api/v1/endpoint-policies`), with scope/source/
  owner/expiry/reason, Decision Trace provenance (`endpoint:<id>`,
  `endpoint_policy`), audited enrollment/rollback and no protocol-detection
  credit. Explicit allow rules keep precedence when `allow_overrides` is on.
- **Bounded incremental classification** - short/split second flights,
  one-byte terminators, SOCKS4/4a/5 validation, HTTP/1 framing and CONNECT
  stages, TLS record pairing and offered vs negotiated versions, QUIC Initial
  metadata, bounded 16-datagram UDP windows, structural VPN recognizers
  (WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH, ESP) and capture-timestamp replay
  with deterministic handling of missing/backwards/identical timestamps.
- **Operator console** - self-hosted Svelte 5 UI embedded in the binary:
  Quick Monitor/Advanced setup, Overview visibility check and warnings,
  Flows with structured findings, Decision Trace timeline and "Why allowed?"/
  "Why blocked?", Detections with detection-quality JSON import and local
  false-positive feedback review, Policy Studio with lint/simulation/diff/
  grouping/collateral preview and an Endpoint policies panel, Capture &
  Enforcement, WireGuard, Integrations, PCAP Lab, Alerts, System with
  config/logs/audit/backups/diagnostics and small-VPS profile, Demo Lab and
  Reference.
- **Optional Pi-hole v6 integration** - read-only external DNS visibility
  (totals, blocked percentage, top queried/blocked domains, active clients,
  query history/types, upstream stats, version) with bounded asynchronous
  polling, timeouts/backoff, session renewal and DNS-to-flow correlation
  evidence (`confirmed` vs `inferred`). Completely optional; failures never
  affect packet processing or enforcement, and correlation never triggers
  automatic blocking. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).
- **Built-in WireGuard ingress** - optional kernel WireGuard server managed
  from the console/API: generate client configs, manage peers, start/stop the
  tunnel, and inspect decrypted client traffic with the same DPI pipeline
  (optional nftables NAT for client Internet access). Private keys stay in the
  owner-only state directory. See [docs/WIREGUARD.md](docs/WIREGUARD.md).
- **Control plane** - atomic validated TOML writes with backups, rule and
  endpoint-policy CRUD, non-mutating policy simulation, capture/NFQUEUE
  supervision, bounded PCAP analysis jobs, redacted diagnostics bundle, audit
  trail, alert inbox and opt-in signed webhooks, SSE status stream.
- **Single-operator auth** - token-to-`HttpOnly` session cookie + CSRF header,
  host/origin checks, rate-limited login, constant-time token comparison,
  read-only server without a token, loopback-only first-boot setup and a
  default-deny demo-only router.
- **Zero-privilege investigation** - `axion inspect --serve --pcap FILE` opens
  a loopback read-only workbench for any capture; `axion demo` replays
  embedded deterministic fixtures through the real engine.
- **Real detection pipeline** - shared protocol registry, TLS ClientHello/
  ServerHello pairing and JA3, QUIC Initial decryption/reassembly, HTTP/1
  forward/CONNECT/HTTPS proxy stages, WebSocket, HTTP/2/gRPC hints, DNS, SOCKS4/
  4a/5/5h, plaintext VLESS/Trojan, WireGuard/OpenVPN/IKEv2/DTLS/SSH/ESP
  structural recognizers, with per-finding confidence, evidence and explicit
  limitations.
- **Developer-only real-traffic lab** - two-VPS isolated network-namespace
  runner with real gost/Xray/sing-box/Caddy/curl/Python clients, the pinned
  VLESS+REALITY+Vision installer profile, endpoint-policy/trusted-context
  separation, inline NFQUEUE enforcement and sanitized reports; not installed
  by `install.sh`. See [docs/TESTING.md](docs/TESTING.md).
- **Safe inline enforcement** - NFQUEUE with batched verdicts, fail-open
  kernel flag, dry-run, runtime monitor/enforce switching, emergency disarm,
  management bypasses, Axion-owned nftables helper with preview/arm-timeout/
  confirm/rollback, and no modification of unrelated firewall rules by Axion
  itself (optional WireGuard NAT manages only its own dedicated table).
- **Production packaging** - Linux binary, systemd unit with capability
  bounding and persistent state directory, x86_64/aarch64 release archives with
  checksums, signed manifest, smoke tests and CI. The prepared 2.0.0 artifact
  is built with `cargo-zigbuild` for glibc 2.28 so it runs on Ubuntu 24.04.

## Parse, detection and enforcement model

| Signal | What is actually visible | Typical confidence | Auto-block? |
|---|---|---:|---|
| SOCKS5 request / negotiation | Greeting, method/auth outcome (no secrets), request/reply/established/refused stages | 0.97 request; weaker stages lower | Yes, complete request only |
| SOCKS4/4a request | Validated user terminator, sentinel address, bounded hostname, command fields | 0.95 | Yes (complete request) |
| HTTP CONNECT | Request line/headers, authority/IPv6/port, 2xx/407/refusal stages, inner TLS SNI | 0.97 | Yes (CONNECT attempt) |
| HTTP forward proxy | Absolute-form request target, query/credentials redacted | 0.42 structural | No (origin can receive it) |
| Plaintext VLESS | Version, UUID, command, target | 0.84-0.95 | Yes if complete and eligible |
| Plaintext Trojan | 56-hex password hash + command + target | 0.97 | Yes |
| TLS | ClientHello/ServerHello metadata, SNI, ALPN, offered vs negotiated version, JA3-style fingerprint | 0.99 | No (encrypted app) |
| QUIC Initial | Header plus reassembled CRYPTO/TLS ClientHello metadata | 0.84-0.99 | No (encrypted app) |
| HTTP/1, HTTP/2, WebSocket, gRPC | Request/frame/handshake metadata | 0.80-0.99 | No by themselves |
| WebSocket/gRPC transport | Upgrade/content-type hint; inner payload opaque | 0.30-0.32 transport score | Only via explicit rule |
| VMess | Opaque high-entropy stream heuristic only | 0.16-0.20 | No |
| REALITY | TLS mimics ordinary browsing; uTLS-like traits | 0.15-0.28 | No |
| XTLS | TLS 1.3 long-flow heuristic | 0.15 | No |
| WireGuard/OpenVPN/IKEv2/DTLS/SSH/ESP | Structural handshake/banner/transport metadata only | metadata only | No |
| TLS-wrapped VLESS/Trojan/VMess/REALITY/Shadowsocks | Not decryptable | n/a | n/a |
| Enrolled endpoint policy | Operator-supplied destination/port/scope decision | n/a (not a protocol finding) | Explicit policy only |

The default auto-block threshold is `0.92`; it only applies to the `proxy`
category findings that are `auto_action_eligible` (positive, deterministic,
decoded direct proxy evidence). TLS mimicry, WebSocket/gRPC transports, opaque
streams and VPN metadata live in separate categories and cannot auto-block.
The monitor threshold is `0.50`; weaker findings remain in per-flow metadata and
can be matched by explicit rules with any `min_confidence`.

Traffic categories exposed to rules: `proxy`, `proxy_transport`,
`obfuscation`, `encrypted`, `http`, `dns`. Protocol IDs are listed in
[docs/RULES.md](docs/RULES.md) and exposed live by `/api/v1/catalog`.

## Operator console

The console is compiled into `src/api/web/` with Vite/Svelte and embedded via
`rust-embed`, so production binaries have no Node or external asset dependency.
The full guide, auth model and screenshots are in
[docs/CONSOLE.md](docs/CONSOLE.md); the HTTP API is documented in
[docs/API.md](docs/API.md).

| Policies - draft, lint, simulate, apply | Decision Trace - why this verdict? |
|---|---|
| ![Policy Studio](docs/assets/console-policies.png) | ![Flow decision trace](docs/assets/console-decision-trace.png) |
| **Detections** | **Demo Lab** |
| ![Detections](docs/assets/console-detections.png) | ![Demo Lab](docs/assets/console-demo-lab.png) |

Key workflows:

- **First boot / Quick Monitor** - Setup offers one recommended path with the
  selected interface reason, dashboard/SSH access and "blocking off" status,
  plus Advanced and Cancel. An explicit API-only choice works without
  inheriting `backend = "none"` into a real monitor config. The applied status
  card shows readiness checks, observed scope, last packet, console URL/SSH
  forwarding and next action; a live HTTP endpoint alone is never shown as
  ready.
- **What am I seeing?** - Overview shows a visibility check with harmless UDP
  probe guidance/recovery, dropped/truncated counters, gateway and WireGuard
  warnings, and configured/effective/restart-pending mode.
- **Why was this allowed or blocked?** - Click a flow to see structured
  findings (protocol, family, layer, direction, stage, evidence strength,
  per-finding confidence, reason codes, limitation, first seen), action
  transitions, complete precedence trace, enforcement provenance and explicit
  "what this does not prove" notes. "Why allowed?" and "Why blocked?" are both
  first-class.
- **Change policy safely.** Edit a draft, lint it, simulate it against retained
  flows, an embedded fixture or a PCAP job, inspect grouping/collateral and the
  diff, then apply atomically. Preview groups affected services and likely
  collateral impact; Endpoint policies panel enrolls/updates/removes time-bound
  denies with explicit audit/rollback. Every successful apply backs up the
  previous config; stale concurrent edits are rejected.
- **Check detection quality.** Detections imports a local sanitized summary
  JSON (baseline vs candidate, misses/false alarms, explicit data-source
  labels/warnings) and reviews local-only false-positive feedback (pending
  review, confirm/dismiss, never sent to the server or used as training data).
- **Enforce deliberately.** Preflight capabilities/interfaces, observe in
  monitor mode, turn on dry-run, then switch to enforce behind a confirmation
  icon. Emergency disarm returns to monitor + dry-run in one click. The System
  page shows a small-VPS profile with memory/flow/reassembly utilization,
  saturation/degraded-visibility warnings and repair advice.
- **Investigate captures.** PCAP Lab replays uploads or embedded samples in an
  isolated monitor-only engine; `inspect --serve` gives a zero-privilege local
  workbench.
- **Bring traffic in.** The WireGuard page (Control -> WireGuard) starts an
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
./axion demo
# or with a custom port / public-demo config:
./axion demo --bind 127.0.0.1:9000
./axion --config config/axion.demo.example.toml demo --bind 127.0.0.1:8787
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

## Configuration and rules

See [config/axion.example.toml](config/axion.example.toml),
[config/axion.bootstrap.toml](config/axion.bootstrap.toml) (the
`--profile api-only` browser-setup config),
[config/axion.inline.example.toml](config/axion.inline.example.toml),
[config/axion.demo.example.toml](config/axion.demo.example.toml),
[docs/RULES.md](docs/RULES.md) and [docs/API.md](docs/API.md). Main sections:

```toml
[general]      # mode, thresholds, limits, timeouts, workers, setup_wizard
[capture]      # backend, interface, snaplen, queue size, batching, optional pcap_file
[api]          # bind, token, allowed_hosts, cookie_secure, body limit
[telemetry]    # sampling/event history
[firewall]     # queue number, max length, fail-open, bypasses
[detection]    # parser/heuristic toggles
[policy]       # default action, allow/block overrides
[integrations.pihole]  # optional read-only DNS integration (disabled by default)
[wireguard]    # optional WireGuard ingress feeding the DPI pipeline (disabled by default)
[[rules]]      # name, priority, action, match, log
[[endpoint_policies]] # explicit enrolled destination deny (separate from detection)
```

Endpoint policies keep operator enrollment distinct from protocol detection:

```toml
[[endpoint_policies]]
id = "lab-vless-endpoint"
description = "Dedicated lab REALITY endpoint"
enabled = true
action = "drop"              # drop or reject (reject maps to DROP in NFQUEUE)
dst_cidrs = ["198.51.100.40/32"]
dst_ports = [443]            # empty = all destination ports
src_cidrs = ["192.0.2.0/24"] # empty = any client
source = "operator"
owner = "network-team"
scope = "lab-only"
created_ms = 1798416000000   # epoch milliseconds (capture clock during replay)
expires_ms = 1798502400000   # optional absolute expiry; omit for no expiry
reason = "Enrolled dedicated endpoint; reviewed by operator"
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
`max_confidence`, `min_bytes` and `min_duration_ms`. When `protocols` or
`categories` are present, one finding must satisfy the protocol selector,
category selector and min/max confidence together (a weak REALITY finding
cannot borrow a TLS 0.99 confidence). Rules without protocol/category selectors
compare confidence to the flow-level maximum, documented as legacy flow-level
semantics.

Precedence: global allowlist CIDRs -> global blocklist CIDRs -> ALLOW rules
first when `allow_overrides = true` -> enabled endpoint policies in config order
(disabled/expired entries are trace-only) -> remaining rules by descending
priority -> built-in automatic policy -> `policy.default_action`. Endpoint
policies require enabled, not expired and matching source/destination/port;
they appear in Decision Trace as `endpoint:<id>` with source `endpoint_policy`
and reason code `no_protocol_detection_credit`. Enrolling/removing them is
available in the console and via `/api/v1/endpoint-policies`; removal is
audited as `endpoint_policy.rollback`.

Invalid configuration or reloads are rejected atomically and the prior policy
stays active. Policy, rules, thresholds, endpoint policies and detection
toggles can be hot-reloaded with `SIGHUP`, `POST /api/rules/reload`, or applied
atomically through the console/API; capture, API bind, WireGuard runtime
settings and telemetry settings require a restart (reported as
`restart_required`).

## API, security and runtime state

Default bind is `127.0.0.1:8787`. The console and API share one listener.

- **Without `api.token`:** console/API are read-only; queries, config
  validation, lint and policy simulation work, while state-changing requests
  return `403 read_only`. The loopback-only first-boot setup exception applies
  only while `general.setup_wizard` is true.
- **With `api.token`:** browser login exchanges the token for an `HttpOnly;
  SameSite=Strict` cookie and CSRF token; scripts may use
  `X-Axion-Token`/`Authorization: Bearer`. No token is stored in browser
  storage. Quick Monitor stores the generated token only in
  `/etc/axion/axion.toml` (`0640`) and `/etc/axion/axion.token` (`0600`).
- **Exposure:** non-loopback binds require a token unless
  `api.allow_insecure_remote = true` is explicitly set. Prefer SSH tunneling
  or an authenticated TLS reverse proxy; Axion's HTTP server is plaintext.
- **Readiness and findings:** `GET /api/v1/readiness` and
  `POST /api/v1/readiness/test` report configured/effective/restart-pending
  mode, observation path, last packet, scope, warnings, checks and a harmless
  bounded visibility probe. Flow/event/Decision Trace/simulation/webhook
  payloads carry structured findings with
  `protocol`, `family`, `category`, `observed_layer`, `direction`,
  `handshake_stage`, `evidence_strength`, `confidence`, `score`,
  `reason_codes`, `limitation`, `time_first_seen_ms`, `auto_action_eligible`
  and `evidence`. Metrics include `parser_truncations`,
  `reassembly_truncations`, `flow_expirations`, `ambiguities`,
  `budget_exhaustions`, `finalized_flows`, `flow_reuses` and `last_packet_ms`.
- **Endpoint policies:** `GET/POST /api/v1/endpoint-policies` and
  `PUT/DELETE /api/v1/endpoint-policies/{id}` validate, back up, apply and
  audit enrolled destination denies; list responses include computed
  `active`/`expired`/`disabled` state.
- **Headers/limits:** CSP without inline scripts, `X-Frame-Options: DENY`,
  `nosniff`, `no-referrer`, no CORS, request body limit, login rate limit.
- **Redaction:** config responses/diagnostics omit tokens, passwords, webhook
  secrets and WireGuard private keys. Classification/logging never persists
  proxy auth values, SOCKS user IDs, VLESS UUIDs, Trojan secrets, cookies,
  authorization headers, full URLs with queries or raw payloads.
- **State:** audit log, config backups, alert inbox and PCAP temp uploads live
  in `$AXION_STATE_DIR` (default `$XDG_STATE_HOME/axion`,
  `~/.local/state/axion` or `/var/lib/axion`). Installer snapshots live under
  `/var/lib/axion/install-backups`. The sample systemd unit creates
  `/var/lib/axion` with `StateDirectory=axion`.

Full endpoint list and schemas: [docs/API.md](docs/API.md). Threat model and
hardening notes: [docs/SECURITY.md](docs/SECURITY.md).

Legacy endpoints remain: `GET /api/status`, `/api/flows`, `/api/events`,
`/api/rules`, plus `POST /api/mode`, `/api/dry-run`, `/api/rules/reload`, and
the isolated `/api/demo/*` routes.

## Architecture

```text
AF_PACKET (recvmmsg batch) / libpcap / pcap file / NFQUEUE
        |
        v
safe parsers --> IP fragment cache --> L4 parser
        |
        v
bounded flow table --> TCP reassembly / 16-datagram UDP window
        |                     (bounded incremental reanalysis)
        v
shared protocol registry --> classifier --> structured findings
        |                                  (protocol, family, layer, direction,
        |                                   stage, strength, confidence, score,
        |                                   reason codes, limitation, first seen,
        |                                   auto-action eligibility, evidence)
        v
rule engine (global lists, allow rules, endpoint policies, rules,
             built-in auto policy, default action)
        |
        v
ALLOW / LOG / MONITOR / DROP / REJECT
        |
        +--> passive: verdict recorded only
        +--> NFQUEUE: ACCEPT or DROP batched verdict
        |
runtime control plane <--> axum API + embedded Svelte console
(capture/NFQUEUE supervisors, atomic config, audit, alerts, PCAP jobs,
 readiness/visibility, endpoint policies, flows/events/finalized records)
```

Hot-path packet processing uses synchronous worker threads, not Tokio. Tokio
serves the management API, signals, SSE and maintenance timers. Per-flow state
is behind a per-flow mutex; the flow map is a sharded DashMap. TCP payloads are
retained only up to `max_reassembly_bytes` (default 256 KiB) per flow; UDP
retains a bounded 16-datagram window per direction within parser caps. Capture
queues, flows, fragments, event/rate histories, auth sessions, alerts, PCAP
jobs and diagnostics are bounded. Conflicting fragment overlaps are discarded
to avoid IDS/IPS overlap evasion. Offline replay uses capture timestamps
(clamped monotonic; missing inherits the previous capture time; backwards are
clamped; identical are allowed) and finalizes a record per flow instance on
close, timeout, eviction, tuple reuse or EOF. More detail:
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
bash -n install.sh
bash scripts/test-installer.sh

# Developer-only two-VPS isolated lab (not installed by install.sh):
pwsh -File .\lab\run.ps1 -Suite smoke
pwsh -File .\lab\run.ps1 -Suite full -Action run -Resume

# Platform site:
(cd site && npm ci && npm run check && npm test && npm run build && npm run check:links)
```

The Rust test suite includes 25 labelled synthetic fixture cases with exact
protocol/stage/disposition checks, no-secret assertions, TLS version pairing,
tuple reuse, multi-datagram DNS and deterministic finalized-flow replay; these
are regression guards, not evidence of Internet-wide accuracy. The real-traffic
lab exercises gost 3.3.3, Xray 26.3.27, sing-box 1.14.11 and Caddy 2.11.9 with
real curl/Python clients, including SOCKS4/4a/5/5h/auth, HTTP forward/CONNECT/
HTTPS proxy, plaintext VLESS, installer-generator REALITY+Vision with real
transfers, passive/known-endpoint/trusted-context separation and isolated
inline NFQUEUE dry-run/armed/same-port benign/disarm/nft rollback. Sanitized
reports live under `lab/reports/`; `lab/scenarios.json` records supported,
blocked and unsupported P1/P2 families honestly. The lab is developer-only and
is not installed by the installer.

The existing WSL build used Rust 1.101 and Node 24.24; the prepared Linux
x86_64 artifact was built with `cargo-zigbuild` for glibc 2.28 for Ubuntu 24.04
compatibility. See [docs/TESTING.md](docs/TESTING.md) for the full matrix,
privileged tests, fixtures, lab commands and evidence layout. CI checks
formatting, clippy, all unit/integration/CLI tests, embedded console
constraints, frontend typecheck/unit tests + bundle reproducibility, installer
tests, benchmarks, release build + smoke test, and (in a privileged job with
nftables) real AF_PACKET/libpcap capture and NFQUEUE allow/drop enforcement.

### Measured locally

Environment: Linux 6.8 x86_64, Rust 1.99.1, release benchmark profile,
`cargo bench -- --quick` (short single-run samples). Re-run on your hardware.

| Benchmark | Time |
|---|---:|
| Ethernet+IPv4+TCP+TLS frame parse | 28.2 ns |
| TLS ClientHello parse (incl. JA3 MD5) | 2.11 us |
| HTTP/1 request parse | 380 ns |
| SOCKS5 request parse | 106 ns |
| DNS query parse | 176 ns |
| Existing-flow engine packet processing (no capture I/O) | 289 ns |
| TCP reassembly, 64x1460 B in order | 3.15 us |
| TCP reassembly, 64x1460 B out of order | 13.0 us |
| 10-rule priority match | 140 ns |

The 289 ns pipeline figure corresponds to ~3.46 Mpps on one core in this
synthetic test; the arithmetic at 1500-byte frames is ~41.5 Gbps, but that is
**not** an end-to-end Gbps claim. Real throughput depends on NIC, kernel,
packet size, rule count, analysis mix and enforcement mode. The repository
includes no invented line-rate results.

## Limitations

- TLS 1.3 application data, VMess, Trojan/VLESS inside TLS, REALITY, XTLS,
  Shadowsocks and other encrypted tunnels are opaque without keys. Generic TLS
  or REALITY heuristic findings never auto-block; a known dedicated endpoint
  policy denies the endpoint without claiming to identify the inner protocol.
- Encrypted ClientHello (ECH), DNS-over-HTTPS and DNS-over-TLS hide names.
- QUIC Handshake/0-RTT/1-RTT packets are not decrypted; only Initial packets use
  public initial keys. QUIC Initial metadata reassembly is bounded.
- HTTP/2 HPACK is not fully decoded; gRPC detection is a bounded literal hint.
- HTTP absolute-form forwarding is structural evidence (0.42) because origins
  can legally receive absolute-form requests.
- VMess detection is a weak entropy heuristic. It never auto-blocks.
- REALITY/XTLS heuristics have false positives (ordinary browsers can look
  similar) and never auto-block. The lab's REALITY+Vision passive evaluation
  reports abstentions, not identification.
- VPN recognizers (WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH, ESP) report
  structural metadata only; negotiation is not proof of an established data
  path and inner traffic remains encrypted. WireGuard observed on a physical
  link stays opaque unless it terminates on Axion's own ingress.
- NFQUEUE adds latency and must be sized/queued carefully; this build uses one
  verdict loop and does not implement AF_XDP/eBPF acceleration.
- Inline verdicts are per packet. A blocked flow drops subsequent packets, but
  the first payload packet(s) before classification may already be accepted.
  IP fragments are reassembled for analysis, yet earlier fragments may have been
  accepted; use conntrack/nftables defragmentation for strict fragment policy.
- Fragmented QUIC, IPv6 jumbograms and unsupported pcap link types are
  rejected/skipped rather than guessed.
- Rule evidence is finding-scoped; legacy rules without protocol/category
  selectors keep flow-level-max confidence semantics. A confidence score ranks
  evidence until calibrated and is not proof of malicious intent.
- Policy hot-reload replaces policy/rule/endpoint-policy settings from the
  config file; capture, API bind, telemetry and engine limit changes require a
  restart (reported in API/console/status as restart-pending).
- Alert webhooks and the optional Pi-hole integration are the only
  operator-configured outbound integrations; review destinations and secrets
  before enabling. Pi-hole is read-only, disabled by default and never affects
  packet processing/enforcement. No automatic update or telemetry call exists.
- DNS-to-flow correlation is supporting evidence only and never triggers
  automatic blocking; resolved IP evidence comes only from DNS answers observed
  by Axion, not fabricated from Pi-hole query records.
- The developer lab is limited evidence from two small shared VPSs, not an
  Internet-wide accuracy claim. P1/P2 families marked blocked/unsupported in
  `lab/scenarios.json` are explicit gaps.

## Documentation

- [docs/CONSOLE.md](docs/CONSOLE.md) - console screens, setup/readiness, Decision Trace, detection quality, auth/read-only workflow, frontend development.
- [docs/DETECTION.md](docs/DETECTION.md) - findings, parsers, scoring/stages, evidence and limits.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - modules, flow/finding/readiness pipeline, concurrency, bounds.
- [docs/RULES.md](docs/RULES.md) - complete rule, endpoint-policy and config schema, semantics and precedence.
- [docs/API.md](docs/API.md) - management API, auth, CSRF, readiness, endpoint policies, errors and examples.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) - installer/unit, capabilities, nftables helper, timed arming/rollback, operations.
- [docs/UPGRADING.md](docs/UPGRADING.md) - upgrade, migration, verification and rollback notes.
- [docs/RELEASING.md](docs/RELEASING.md) - release signing, manifests, installer flags and verification.
- [docs/SECURITY.md](docs/SECURITY.md) - threat model, redaction, install/verification and hardening.
- [docs/TESTING.md](docs/TESTING.md) - fixtures, test layers, real-traffic lab, metrics, benchmarks.
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) - local development, frontend, debugging.
- [docs/DEMOS.md](docs/DEMOS.md) - Live Demo architecture, API, security and hosting.
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) - optional Pi-hole v6 integration, configuration, correlation, security.
- [docs/WIREGUARD.md](docs/WIREGUARD.md) - optional built-in WireGuard ingress, client configs, capture, NAT.
- [docs/RELEASE_NOTES_v2.0.0.md](docs/RELEASE_NOTES_v2.0.0.md) - prepared 2.0.0 release notes (not published).
- [CHANGELOG.md](CHANGELOG.md) - release history.

## License

GPL-3.0-only. See [LICENSE](LICENSE). Axion is an independent implementation;
the removed Xray-core/REALITY source trees are not part of this project.
