# Testing and measurement

## Local/CI commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
(cd web && npm ci && npm run check && npm test && npm run build)
git diff --exit-code -- src/api/web
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
```

Privileged tests are ignored by default and skip if capabilities/kernel support
are absent:

```bash
sudo -E cargo test --test live_capture -- --ignored --nocapture
sudo -E cargo test --test enforcement -- --ignored --nocapture
```

- `live_capture` opens AF_PACKET (and libpcap when available) on `lo`, sends a
  UDP datagram, and asserts a frame is captured. It also binds/unbinds an
  NFQUEUE and verifies the nfnetlink config acknowledgements.
- `enforcement` creates a uniquely named nftables table, queues two loopback TCP
  ports, starts the real NFQUEUE loop, verifies an allowed handshake completes
  through a real NFQUEUE `ACCEPT` verdict and a SYN matching a DROP rule does
  not, checks non-zero dropped-packet and zero enforcement-error counters, then
  removes the table in a guard. It skips if not root, if `nft` is missing, or if
  nfnetlink_queue cannot bind. This test catches UAPI/ABI regressions (for
  example wrong `NFQA_*` attribute numbers) that unit tests cannot.

The privileged job runs after the checks job in `.github/workflows/rust.yml` on
Ubuntu 24.04 with nftables and libpcap installed.

## Test layers

| Layer | Location | What it covers |
|---|---|---|
| Parser units | `src/**/tests` | Ethernet/VLAN, IPv4/IPv6, extension headers, TCP/UDP/ICMP, truncation, malformed lengths |
| Fragment/reassembly | `src/packet/fragment.rs`, `src/flow/reassembly.rs` | out-of-order, overlaps, wrap, caps, expiry, IPv4+IPv6 fragments |
| Protocol units | `src/protocols/*` | TLS SNI/ALPN/fingerprint, HTTP, WebSocket, H2/gRPC hint, DNS pointers, SOCKS4/5, VLESS/Trojan, QUIC decryption |
| Classifier/scoring | `src/dpi`, `src/detection` | categories, noisy-OR, custom detector trait, event gating/fingerprints |
| Rules | `src/rules` | priority, allow override, CIDR/SNI/direction, auto-block, monitor |
| Engine/runtime/API | `src/engine`, `src/runtime`, `src/api`, `src/alerts`, `src/audit`, `src/logbuf`, `src/pcap_jobs`, `src/diagnostics` | multi-packet flows, bypass, auth/session/CSRF, host/origin checks, read-only/demo guards, CSP, config apply/backup/rollback, redaction, PCAP jobs, alerts, mode switching, demo endpoints |
| Demo playback | `src/demo` | embedded fixtures, real classifier output, lifecycle, speed bounds, session limits, isolation, labelled simulated Pi-hole scenario and confirmed correlation |
| Integrations | `src/integrations` | local mock Pi-hole HTTP server: successful auth, auth failure, passwordless, session expiry/renewal, malformed summary/JSON, missing version endpoint, redirects, oversized responses, unavailable instance, timeouts, bounded history/query parsing, URL validation, manager polling/reconfigure/failure/backoff/recovery, correlation accuracy/ambiguity/shared IP/NAT/cache/blocked, simulated labelling, credential redaction |
| Integration API | `src/api/integrations.rs`, `src/api/mod.rs` | disabled/read-only/authenticated access, stats/queries/top/history/correlations, connection test, runtime config update, config/diagnostics redaction, demo simulated endpoints/correlations |
| WireGuard | `src/wireguard` | X25519 key generation/RFC 7748 vector, generic-netlink encoding/parsing, peer lifecycle with private `wireguard.json` permissions, subnet/peer allocation and validation, config rendering, ownership/adoption rules, state-dir unavailability, candidate-config validation against persisted peers |
| WireGuard runtime/API | `src/runtime.rs`, `src/api/mod.rs`, `src/api/wireguard.rs` | capture override/pcap replacement, restart-required reporting, config apply rejecting subnet changes that orphan peers, status redaction, auth-gated client config download, peer CRUD, loopback endpoint fallback rejection, config update TOML write, full-runtime requirement |
| First-boot setup | `src/api/setup.rs`, `src/api/mod.rs` | bootstrap config status, loopback-only apply exception in read-only mode, token installed in the running API, validated TOML write, setup flag cleared, post-setup rejection |
| CLI/API E2E | `tests/cli.rs` | inspect pcap/pcapng, read-only `inspect --serve` workbench, config round-trip, live API-only daemon, console bundle, token, status/rules CLI, hot reload, `axion demo`, SIGTERM |
| Flow E2E | `tests/flows.rs` | SYN+out-of-order TCP reassembly, SNI rule drop, reverse-direction verdict, benign TLS no-block |
| Quality | `tests/detection_quality.rs` | precision/recall on labelled fixtures |
| Console static/bundle | `tests/web-ui.cjs` | committed asset presence, no legacy dashboard files, console source/API route markers, CSP/no inline scripts/external assets |
| Console unit/typecheck | `web/src/lib/*.test.ts`, `npm run check` | format helpers, rule reorder semantics, setup token/capability helpers, Svelte/TS diagnostics |
| Privileged | `tests/live_capture.rs`, `tests/enforcement.rs` | real AF_PACKET/libpcap capture, NFQUEUE bind/unbind and actual allow/drop verdicts |

Kernel WireGuard operations (interface creation, key push, peer handshakes,
NAT) need `CAP_NET_ADMIN` and are not exercised by unprivileged CI: their unit
tests cover netlink encoding, key derivation, persistence, allocation and
validation, while the kernel-facing calls are isolated behind small helpers.
Run a manual end-to-end check on a host with the `wireguard` module and
`ip`/`nft` before deploying WireGuard (see [WIREGUARD.md](WIREGUARD.md)).

## Integration testing with the mock Pi-hole server

No CI test requires a real Pi-hole installation or external network access.
`src/integrations/test_support.rs` starts a local loopback HTTP mock that
implements the Pi-hole v6 endpoints used by the connector and supports
injected failure modes (authentication rejection, malformed summary, missing
version endpoint, redirect, oversized response, timeout, session expiry). All
requests are bound to `127.0.0.1:0`; tests assert only read-only `GET` and
`POST /api/auth` are issued and that passwords/SIDs never appear in outputs or
request URLs.

## Console bundle reproducibility

The console source in `web/` builds into `src/api/web/` (committed and embedded
with `rust-embed`). CI runs `npm ci`, `npm run check`, `npm test`, `npm run
build` and fails if the working tree differs from `src/api/web/`. If you modify
`web/src/` or `web/package*.json`, run `npm run build` in `web/` and commit the
rebuilt assets together with the source change.

## Fixtures

Generated reproducibly with:

```bash
python3 scripts/make-fixtures.py
```

| Fixture | Label | Expected |
|---|---|---|
| `benign_tls.pcap` / `.pcapng` | benign | TLS + SNI, no security event |
| `benign_http.pcap` | benign | HTTP/1, no security event |
| `benign_dns.pcap` | benign | DNS query, no security event |
| `ipv4_fragmented_dns.pcap` | benign | out-of-order fragments reassemble to DNS |
| `dns_response.pcap` | benign | DNS query + answer `www.example.com → 198.51.100.20` for correlation/demo |
| `proxy_socks5.pcap` | proxy | SOCKS5 request, 0.97, auto-block decision |
| `proxy_http_connect.pcap` | proxy | CONNECT, 0.97 |
| `proxy_vless_plaintext.pcap` | proxy | VLESS request, 0.95 |
| `proxy_trojan_plaintext.pcap` | proxy | Trojan request, 0.97 |

The quality test reports:

```text
synthetic fixtures: TP=4 FP=0 TN=4 FN=0 precision=1.000 recall=1.000
```

This is a regression set, not a representative Internet corpus. It contains no
encrypted VLESS/Trojan/VMess/REALITY positives because those are not observable
without keys. A real-world evaluation needs a labelled, privacy-reviewed capture
corpus; no such accuracy is claimed here.

## Benchmarks

```bash
cargo bench --bench packet
cargo bench --bench reassembly
```

Criterion writes HTML reports under `target/criterion/`. Benchmarks measure
CPU-only parser/classifier/reassembly/rule costs, not line rate.

Measured on Linux 6.8 x86_64, Rust 1.99.1, release benchmark profile,
`--quick` short samples:

| Benchmark | Time |
|---|---:|
| `parse_ethernet_ipv4_tcp_tls` | 28.2 ns |
| `tls_client_hello` | 2.11 µs |
| `http_request` | 380 ns |
| `socks5_request` | 106 ns |
| `dns_query` | 176 ns |
| `engine_packet_existing_flow` | 289 ns |
| `tcp_reassembly_in_order_64x1460` | 3.15 µs |
| `tcp_reassembly_out_of_order_64x1460` | 13.0 µs |
| `rules_10_priority_match` | 140 ns |

Derived single-core estimate for the synthetic existing-flow benchmark:
`1 / 289 ns ≈ 3.46 Mpps`; at 1500-byte frames the arithmetic upper bound
(3.46M × 12,000 bits) is ~41.5 Gbps, excluding NIC, kernel capture, NFQUEUE,
locking contention and analysis mix. It is included to make the measurement
interpretable, not as a claimed end-to-end rate. Quick-mode samples vary with
CPU frequency and host load; rerun for publication numbers.

TLS ClientHello parsing is slower than the other parsers because it builds
metadata vectors and computes an MD5 JA3-style fingerprint. It runs only for new
TLS flows, not every packet.

A separate offline replay measurement used a generated 50,000-record pcap with
49,999 distinct TLS flows (each flow forces classification and persistent flow
state), `max_flows = 100000`:

```text
/usr/bin/time -v axion inspect --pcap /tmp/axion-replay.pcap --json
records: 50000  active_flows: 49999  parse_errors: 0
Elapsed: 0:00.86  User: 0.72s  System: 0.13s  Maximum resident set: 299776 KiB
```

That is ~58.1k packets/s single-core for a worst-case new-flow TLS replay and
~6.0 KiB peak RSS per live flow (including process baseline) in this build;
user+system CPU was 0.85s over 0.86s wall (~one core busy). It is an offline
file-processing measurement, not NIC/NFQUEUE throughput. Real flow mix and
stream reassembly change memory use; budget for `max_flows` accordingly.

## Reporting

When publishing results, include:

- hardware, NIC, kernel, MTU, packet size mix;
- build flags and Rust version;
- rules/detector configuration and capture backend;
- pcap or generator and labelled ground truth;
- pps/Gbps/latency/CPU/RSS and error/drop counters;
- precision/recall definition (flow-level vs event-level).

Do not compare the synthetic benchmarks above with hardware line-rate claims.
