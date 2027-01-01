<h1 align="center">Axion</h1>

<p align="center"><strong>Passive, detection-only deep packet inspection and network monitoring with an embedded operator console.</strong></p>

<p align="center">
  <a href="https://github.com/braydos-h/Axion/actions/workflows/rust.yml"><img src="https://github.com/braydos-h/Axion/actions/workflows/rust.yml/badge.svg?branch=main" alt="Rust CI"></a>
  <a href="https://github.com/braydos-h/Axion/releases"><img src="https://img.shields.io/github/v/release/braydos-h/Axion?sort=semver" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--only-blue" alt="License: GPL-3.0-only"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95+"></a>
  <a href="https://opencode.ai"><picture><source media="(prefers-color-scheme: dark)" srcset="https://opencode.ai/brand/badges/opencode-built-with-g-dark-20.svg"><img alt="Built with OpenCode" src="https://opencode.ai/brand/badges/opencode-built-with-g-light-20.svg" height="20" /></picture></a>
</p>

## Quick install

Install Axion v2.5.2 on Linux (x86-64 or ARM64) using the published installer,
binary archive and SHA256 checksums. Run the following in Bash.

```bash
(
  set -euo pipefail
  case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
  esac
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  version=2.5.2
  base="https://github.com/braydos-h/Axion/releases/download/v${version}"
  archive="axion-v${version}-linux-${arch}.tar.gz"
  for asset in install.sh "$archive" SHA256SUMS; do
    curl -fsSLO "$base/$asset"
  done
  for asset in install.sh "$archive"; do
    awk -v asset="$asset" '$2 == asset { print }' SHA256SUMS | sha256sum --check -
  done
  sudo bash install.sh --offline --archive "$archive" --yes
)
```

Quick Monitor selects the default-route interface, configures passive capture,
and binds the console to `127.0.0.1:8787`. It enables and starts the service
when systemd is available. Read the generated management token with
`sudo cat /etc/axion/axion.token`. For a remote sensor, use the SSH forwarding
command printed by the installer.

On a systemd host, you can opt in to an authenticated OpenTunnel HTTPS route.
Replace the final command inside the Quick install block with
`sudo bash install.sh --archive "$archive" --opentunnel --yes`. OpenTunnel
requires network access to provision and serve the route.
See [OpenTunnel setup](docs/DEPLOYMENT.md#optional-opentunnel-remote-console).

## What Axion does

Axion is a Rust binary and library that observes packets on a selected
interface or in a capture file. It tracks bidirectional flows, reassembles
bounded IP fragments and TCP streams, and emits findings with evidence,
confidence and limitations. Rules label observations as `allow`, `log` or
`monitor`. Live capture leaves network traffic unmodified.

- **Capture and replay.** Linux AF_PACKET with batched reads, optional
  runtime-loaded libpcap, and offline PCAP/PCAPNG replay. The capture queue,
  flow table, reassembly and telemetry buffers are bounded.
- **Detection.** SOCKS4/4a/5 and SOCKS5 UDP, HTTP CONNECT and forward proxies,
  plaintext VLESS and Trojan, HTTP/1, HTTP/2, gRPC, WebSocket, DNS, TLS and QUIC
  handshake metadata, and structural metadata for WireGuard, OpenVPN,
  IKEv2/NAT-T, DTLS, SSH and ESP. Axion also identifies FTP, SMTP, IMAP, POP3,
  NTP, DHCP, TFTP, SNMP, SMB, RDP, VNC, Telnet, SIP, RTSP, MQTT, Redis,
  Memcached, MySQL, PostgreSQL and STUN.
- **Evidence and rules.** TLS JA3/JA3S/JA4 and QUIC JA4 when handshake evidence
  is available, finding-scoped matching, an allowlist, rule expiry, live
  reload, and a Decision Trace that explains the selected label.
- **Operations.** Strict readiness checks, a bounded UDP visibility probe,
  telemetry and rate history, SSE, JSONL/CSV exports, audit and log buffers,
  and redacted diagnostics.
- **Investigation.** An embedded Svelte console for flow and event triage,
  encryption visibility, validated TOML editing, passive capture controls,
  and isolated PCAP Lab jobs with samples and a Packet Explorer. The local
  console is read-only without a management token.

Encrypted application payloads remain opaque. Axion can observe metadata such
as visible TLS SNI and ALPN, QUIC Initial handshake data and plaintext proxy
headers. REALITY, XTLS and opaque encrypted-stream findings are heuristics.
See the [detection methodology](docs/DETECTION.md), [visibility
limits](docs/VISIBILITY.md) and [evaluation methodology](docs/DETECTION-ACCURACY.md).

## Install Axion

Use the [Quick install](#quick-install) command for the published release.
For offline installation, transfer the verified installer and matching
archive together, then run:

```bash
sudo bash install.sh --offline --archive ./axion-v2.5.2-linux-x86_64.tar.gz --yes
# Or use a local prebuilt executable.
sudo bash install.sh --offline --binary ./axion --interface eth0 --yes
```

Use the `linux-aarch64` archive on ARM64. Add `--no-systemd` for a manual
installation and start the executable yourself. Live capture requires root or
`CAP_NET_RAW`. The systemd unit runs as a dedicated user with `CAP_NET_RAW`.

To install from source with Rust 1.95 or later and a C linker:

```bash
cargo build --release --locked
sudo bash install.sh --binary target/release/axion --interface eth0 --yes
```

The embedded console is included in the build. For the full installer
reference, service setup, backup paths and lifecycle commands, see
[Deployment and operations](docs/DEPLOYMENT.md).

## Usage

```text
axion start [--interface IFACE] [--no-api] [--state-dir DIR]
axion status [--json] [--api ADDR] [--token TOKEN]
axion readiness [--json] [--allow-waiting] [--api ADDR] [--token TOKEN]
axion rules list [--json] [--api ADDR] [--token TOKEN]
axion rules reload [--api ADDR] [--token TOKEN]
axion rules validate
axion inspect --pcap FILE [--json | --jsonl | --packet-jsonl] [--limit N]
axion inspect --pcap FILE --serve [--bind ADDR]
axion config example
axion config check
axion doctor [--json]
```

Use global `--config FILE` to select a config and `-v` or `-vv` for debug or
trace logging. Without an explicit path, Axion checks `AXION_CONFIG`, then
`./axion.toml`, then `/etc/axion/axion.toml`. Prefer a configuration file or
`AXION_API_TOKEN` to supplying a secret on the command line.

### Inspect a capture offline

```bash
axion inspect --pcap tests/fixtures/proxy_socks5.pcap
axion inspect --pcap tests/fixtures/proxy_socks5.pcap --jsonl
axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve
```

Offline inspection needs no capture privileges. `--json` prints a report,
`--jsonl` streams finalized flow records, and `--packet-jsonl` streams decoded
frame headers. `--serve` opens a read-only loopback workbench. The live
console's PCAP Lab can also analyze uploaded captures and embedded samples.
See [Packet Explorer](docs/PACKET-EXPLORER.md).

### Verify live monitoring

```bash
sudo axion --config /etc/axion/axion.toml readiness
curl -fsS http://127.0.0.1:8787/api/health
```

Readiness distinguishes `monitoring`, `waiting_for_traffic`, `degraded`,
`api_only`, `stopped` and `error`. The health endpoint checks that the API is
responding. Readiness and the console visibility probe help confirm that
packets actually reach the engine on the selected interface.

## Configuration

The [annotated example](config/axion.example.toml) and
[configuration and rule reference](docs/RULES.md) cover the strict TOML schema.
Use `axion config example` to print the sample and
`axion --config FILE config check` to validate a file before starting the service.
Supported sections are `[general]`, `[capture]`, `[api]`, `[telemetry]`,
`[detection]`, `[policy]` and `[[rules]]`.

```toml
[capture]
backend = "auto"
interface = "eth0"

[api]
bind = "127.0.0.1:8787"

[[rules]]
name = "monitor-socks"
action = "monitor"

[rules.match]
protocols = ["socks4", "socks5"]
min_confidence = 0.90
```

The built-in monitor label uses `general.monitor_confidence` (default `0.50`)
for security-relevant findings when detection is enabled. Unmatched flows
receive the `allow` label. Use `capture.backend = "none"` to run the API only,
or set `capture.pcap_file` to replay with capture timestamps.

## Operator console and API

The embedded console provides **Overview**, **Flows**, **Detections**,
**Visibility**, **Policies**, **Capture**, **PCAP Lab** and **System**.
With a management token, the browser exchanges the token for an HTTP-only
session cookie and uses CSRF protection on mutations. API clients can use
`X-Axion-Token` or `Authorization: Bearer`. Use SSH forwarding or authenticated
HTTPS for remote access.

These screenshots show Axion 2.5.2 replaying synthetic traffic from the
repository’s packet capture fixtures.

![Overview showing traffic counts, detected protocols and recent findings](docs/assets/readme/console-overview.png)

| Detections | Decision Trace |
|---|---|
| ![Detection events with protocol findings, labels and confidence scores](docs/assets/readme/console-detections.png) | ![Decision Trace showing the matched rule and handshake evidence for a SOCKS5 flow](docs/assets/readme/console-decision-trace.png) |
| **Encrypted traffic visibility** | **PCAP Lab Packet Explorer** |
| ![Visibility summary showing observed encryption layers and evidence strength](docs/assets/readme/console-visibility.png) | ![Offline Packet Explorer showing capture-order playback and a packet’s recorded decision](docs/assets/readme/console-packet-explorer.png) |

- [Operator console](docs/CONSOLE.md)
- [Management API reference](docs/API.md)
- [Security and deployment hardening](docs/SECURITY.md)

## Architecture

```text
AF_PACKET / libpcap / PCAP replay
  -> bounded capture queue and workers
  -> packet parsing, fragment and flow reassembly
  -> protocol findings and label-only rules
  -> telemetry and retained flow/event records
  -> Axum API, SSE and embedded Svelte console
```

See the [architecture reference](docs/ARCHITECTURE.md) for packet ordering,
memory limits and the control plane.

## Development and testing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
(cd web && npm ci && npm run check && npm test && npm run build)
git diff --exit-code -- src/api/web
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
bash scripts/test-installer.sh target/release/axion
```

See [Development](docs/DEVELOPMENT.md), [Testing](docs/TESTING.md),
[Benchmarks](docs/BENCHMARKS.md), [Parser compatibility](docs/COMPATIBILITY.md)
and the [contribution guide](CONTRIBUTING.md).

## License

[GPL-3.0-only](LICENSE).
