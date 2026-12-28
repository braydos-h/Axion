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
bash -n install.sh
bash scripts/test-installer.sh
(cd site && npm ci && npm run check && npm test && npm run build && npm run check:links)
# Browser E2E when Playwright Chromium is installed:
(cd site && npm run test:e2e)
```

The WSL build used native Rust 1.101 and Node 24.24. The prepared Linux x86_64
artifact was built with `cargo-zigbuild` targeting glibc 2.28 for Ubuntu 24.04
compatibility; verify `file`, `ldd`/`readelf` and `axion --version` on each host
and keep native x86_64/aarch64 release CI. `scripts/test-installer.sh` covers
standalone/offline staging, signed-manifest/signature/digest/version rejection,
repeat installs, backups, rollback restore and uninstall logic without root or
systemd; real systemd/ELF/API readiness checks and auto-rollback are exercised on
disposable Linux hosts/VPSs.

Current candidate checks (candidate binary at `lab/artifacts/axion`, version
2.0.0) can validate every example config without starting a daemon:

```bash
for cfg in config/axion.example.toml config/axion.bootstrap.toml \
  config/axion.inline.example.toml config/axion.demo.example.toml; do
  ./axion --config "$cfg" config check || exit 1
done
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
| Protocol units | `src/protocols/*` | TLS multi-record/pairing/offered vs negotiated/GREASE/ECH/PSK/HRR, HTTP/1 framing/authority/IPv6/redaction/CONNECT stages, WebSocket, H2/gRPC hint, DNS pointers/multi-datagram, SOCKS4/4a/5 validation/auth outcome/no secrets/UDP shape, VLESS/Trojan, QUIC v1/v2 Initial decryption/reassembly, WireGuard/OpenVPN/IKEv2/NAT-T/DTLS/SSH/ESP structures, shared protocol registry invariants |
| Classifier/scoring | `src/dpi`, `src/detection` | structured finding fields/metadata, per-finding scores (no confidence borrowing), categories, noisy-OR display aggregation, custom detector trait, event gating/fingerprints |
| Rules | `src/rules` | priority, allow override, CIDR/SNI/direction, finding-scoped protocol/category/min-max matching, legacy flow-level semantics, threshold-0/no-evidence, endpoint policy match/expiry/rollback/audit/no-protocol-credit, built-in auto-block, monitor |
| Flow/replay | `src/flow`, `tests/replay.rs`, `tests/detection_quality.rs` | bounded incremental reanalysis, UDP 16-datagram window, bounded prefixes, tuple reuse finalization, replay capture timestamps (missing/backwards/identical), 10,000+ mixed-flow replay identical at different speeds, finalized totals independent of event ring |
| Engine/runtime/API | `src/engine`, `src/runtime`, `src/api`, `src/alerts`, `src/audit`, `src/logbuf`, `src/pcap_jobs`, `src/diagnostics` | multi-packet flows, bypass, auth/session/CSRF, host/origin checks, read-only/demo guards, CSP, config apply/backup/rollback, redaction, PCAP jobs, alerts, mode switching, configured/effective/restart-pending, readiness/readiness-test, endpoint policy CRUD/validation, demo endpoints |
| Demo playback | `src/demo` | embedded fixtures, real classifier output, lifecycle, speed bounds, session limits, isolation, labelled simulated Pi-hole scenario and confirmed correlation |
| Integrations | `src/integrations` | local mock Pi-hole HTTP server: successful auth, auth failure, passwordless, session expiry/renewal, malformed summary/JSON, missing version endpoint, redirects, oversized responses, unavailable instance, timeouts, bounded history/query parsing, URL validation, manager polling/reconfigure/failure/backoff/recovery, correlation accuracy/ambiguity/shared IP/NAT/cache/blocked, simulated labelling, credential redaction |
| Integration API | `src/api/integrations.rs`, `src/api/mod.rs` | disabled/read-only/authenticated access, stats/queries/top/history/correlations, connection test, runtime config update, config/diagnostics redaction, demo simulated endpoints/correlations |
| WireGuard | `src/wireguard` | X25519 key generation/RFC 7748 vector, generic-netlink encoding/parsing, peer lifecycle with private `wireguard.json` permissions, subnet/peer allocation and validation, config rendering, ownership/adoption rules, state-dir unavailability, candidate-config validation against persisted peers |
| WireGuard runtime/API | `src/runtime.rs`, `src/api/mod.rs`, `src/api/wireguard.rs` | capture override/pcap replacement, restart-required reporting, config apply rejecting subnet changes that orphan peers, status redaction, auth-gated client config download, peer CRUD, loopback endpoint fallback rejection, config update TOML write, full-runtime requirement |
| First-boot setup | `src/api/setup.rs`, `src/api/mod.rs`, `web/src/lib/setup.ts` | bootstrap vs Quick Monitor backend selection (backend-none bug fixed), config status, loopback-only apply exception in read-only mode, token installed in the running API, validated TOML write, setup flag cleared, post-setup rejection |
| CLI/API E2E | `tests/cli.rs` | inspect pcap/pcapng/jsonl, read-only `inspect --serve` workbench, config round-trip, live API-only daemon, console bundle, token, status/readiness/rules CLI, hot reload, `axion demo`, SIGTERM |
| Flow E2E | `tests/flows.rs` | SYN+out-of-order TCP reassembly, split ClientHello reanalysis, SNI rule drop, reverse-direction verdict, benign TLS no-block, CONNECT enforce verdict |
| Quality | `tests/detection_quality.rs` | 25 labelled fixtures checked by exact protocol/stage/disposition (not merely event existence), no-secret/redaction, TLS pairing, CONNECT auth challenge, tuple reuse, multi-datagram DNS, finalized-flow replay determinism |
| Installer | `scripts/test-installer.sh`, `.github/workflows/build.yml`/`release.yml` | standalone/offline `install.sh` staging, signed manifest create/verify, bad signature/digest/version rejection, repeat install/backup/rollback/uninstall, empty-directory release install |
| Console static/bundle | `tests/web-ui.cjs` | committed asset presence, no legacy dashboard files, console source/API route markers, CSP/no inline scripts/external assets |
| Console unit/typecheck | `web/src/lib/*.test.ts`, `npm run check` | format/finding/readiness/setup/quality/feedback/VPS helpers, rule reorder semantics, setup token/capability helpers, Svelte/TS diagnostics |
| Public site | `site/tests/unit`, `site/tests/e2e`, `site/scripts/prepare-content.mjs` | guides generated from `docs/`, release normalization/verification commands, docs/links build checks, Playwright journeys, axe/layout/a11y, prepared v2.0.0 status honesty; tests never call GitHub |
| Privileged | `tests/live_capture.rs`, `tests/enforcement.rs` | real AF_PACKET/libpcap capture, NFQUEUE bind/unbind and actual allow/drop verdicts |
| Developer lab | `lab/run.ps1`, `lab/run.py`, `lab/vps_lab.py`, `lab/scenarios.json` | two-VPS isolated netns sessions with real pinned gost/Xray/sing-box/Caddy/curl/Python, installer-generator REALITY+Vision, endpoint-policy/trusted-context separation, inline NFQUEUE dry-run/armed/same-port benign/disarm/nft rollback, cleanup verification, sanitized reports |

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

The committed fixtures now cover exact protocol/stage/control cases:

| Fixture group | Files | Expected |
|---|---|---|
| Benign controls | `benign_tls.pcap`/`.pcapng`, `benign_tls_pair.pcap`, `benign_http.pcap`, `benign_http_absolute.pcap`, `benign_http_incomplete.pcap`, `benign_dns.pcap`, `ipv4_fragmented_dns.pcap`, `dns_multi_datagram.pcap` | TLS metadata/no security event; HTTP/1 metadata or low-confidence `http-forward` (no block); DNS/out-of-order fragments/multi-datagram retained, no block; TLS pairing records offered TLS 1.3 vs negotiated TLS 1.2 with `tls_version_paired` |
| Benign VPN/SSH metadata | `benign_wireguard.pcap`, `benign_ikev2.pcap`, `benign_ssh.pcap` | Structural `wireguard`/`ikev2`/`ssh` metadata only, no security event/block |
| Direct proxy controls | `proxy_socks4_ipv4.pcap`, `proxy_socks4a_hostname.pcap`, `proxy_socks5.pcap`, `proxy_socks5_split.pcap`, `proxy_socks5_auth.pcap`, `proxy_http_connect.pcap`, `proxy_http_connect_success.pcap`, `proxy_http_connect_refused.pcap`, `proxy_http_forward.pcap`, `proxy_vless_plaintext.pcap`, `proxy_trojan_plaintext.pcap` | Exact protocol IDs/stages (`request`, `connect_established`, `connect_auth_required`, `absolute_form_request`, ...); direct proxy cases auto-block (simulated in `inspect`); `http-forward` stays low-confidence/non-blocking; auth/query secrets absent from reports |
| Negative/control cases | `negative_socks4_unterminated_user.pcap`, `proxy_socks5_udp_only.pcap` | Incomplete SOCKS4 user ID (`userid_incomplete`) and isolated SOCKS5 UDP shape (`socks5-udp`, `socks_udp_shape_only`) are reported without blocking |
| Lifecycle | `tcp_tuple_reuse.pcap` | Finalized record with reason `tuple_reuse` plus the new flow record; CONNECT still evaluated correctly |
| Correlation/demo | `dns_response.pcap` | DNS query + answer `www.example.com → 198.51.100.20` for optional Pi-hole correlation/demo |

The exact fixture quality test reports case/family/auto-block/control totals
(for example `synthetic exact fixture suite: cases=25 families=...`), asserts
every case's protocol/stage/disposition, and fails on any wrong protocol,
missing stage, leaked secret or unexpected block. This is a regression set, not
a representative Internet corpus. It contains no encrypted VLESS/Trojan/VMess/
REALITY positives because those are not observable without keys. A real-world
evaluation needs a labelled, privacy-reviewed capture corpus; real lab session
evidence lives separately under `lab/reports/` and no Internet-wide accuracy is
claimed here.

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

## Developer-only real-traffic lab

`lab/` is a separate developer tool, never installed by `install.sh` and never
used by normal CI. It drives two owner-authorized VPSs (`ssh vps` and
`ssh oracle`) with isolated network namespaces, swapping server/client roles
between runs. The cross-host peer link is recorded as **blocked** on these
small shared hosts; isolated on-host namespaces are used instead and that
coverage gap is reported explicitly.

```powershell
pwsh -File .\lab\run.ps1 -Suite smoke
pwsh -File .\lab\run.ps1 -Suite full -Action run -Resume
pwsh -File .\lab\run.ps1 -Action preflight
pwsh -File .\lab\run.ps1 -Action deploy
pwsh -File .\lab\run.ps1 -Action collect
pwsh -File .\lab\run.ps1 -Action replay
pwsh -File .\lab\run.ps1 -Action compare -BaselineRunId <id>
pwsh -File .\lab\run.ps1 -Action verify-cleanup
pwsh -File .\lab\run.ps1 -Action cleanup
# Or directly from Python (same actions):
python3 lab/run.py --action run --suite smoke
```

Pinned tools are recorded in `lab/tools.json`: gost 3.3.3, Xray 26.3.27,
sing-box 1.14.11, Caddy 2.11.9, curl/Python clients, and the installer reference
at revision `25cda283bf0cb64d14fb015ecc5b30f823d53fa3`
(`lab/artifacts/xray_reality_bootstrap_25cda28.sh`, SHA-256 pinned). The runner
preflights resources/occupied ports without reading existing production
credentials, deploys versioned candidate artifacts to a per-run directory,
enforces per-run timeouts/cleanup watchdogs, and verifies route/listener/nft/
service cleanup is restored. Test listeners are private; unrelated host services
and firewall rules are left intact. One heavy scenario runs at a time with
memory/CPU/disk/capture budgets; raw captures and credentials are not committed.

The machine-readable scenario manifest is `lab/scenarios.json` (families,
variants, client/server stacks, observation point, expected evidence, disallowed
claims, enforcement expectation, address families, status/reason/next step).
Supported P0 coverage includes SOCKS4/4a/5/5h (local/proxy resolution, IPv4/IPv6/
domain, auth success/failure/method refusal, CONNECT/BIND/UDP ASSOCIATE, split
flights, refusal/truncation), HTTP forward/absolute-form/407/refusal/ordinary
origin, HTTP CONNECT (2xx/407/403/incomplete/IPv6/nonstandard port/inner TLS),
HTTPS proxy (TLS to proxy, outer TLS only), plaintext VLESS, the installer-
generator VLESS+REALITY+XTLS Vision profile (real xray/sing-box transfers and an
alternate listener; compatible profile with lab substitutions recorded), and
baseline HTTP/HTTPS/TLS/DNS/curl/HTTP2/download controls. P1/P2 families
(WireGuard, OpenVPN, IPsec, Shadowsocks/Trojan/VMess, SSH sessions, modern web
variants, QUIC proxies/VPNs, extra VPNs/privacy tools) are explicitly marked
blocked/unsupported with reasons/next steps, not relabelled as passes.

Reports are sanitized derivatives under `lab/reports/<run-id>/`: `report.md`,
`summary.json` and per-case `cases.jsonl` (with `summary.json` containing
passive protocol tables, binary default-block confusion matrix, VLESS+REALITY+
Vision passive abstentions, known dedicated endpoint-policy pre/post/rollback
and collateral, trusted-context results, inline enforcement dry-run/armed/
same-port benign/disarm/nft rollback, cleanup confirmation and shortfalls).
Known-dedicated-endpoint enforcement is reported separately from passive
protocol identification and earns no protocol-detection credit. Full-suite
default targets (100 P0 sessions per family and 3,000 benign sessions) were not
reached in the bounded shared-VPS run; the shortfall counts are recorded in
`summary.json`/`remaining failures` of the report rather than hidden. Repeated
replays do not increase sample size.

## Reporting

When publishing results, include:

- hardware, NIC, kernel, MTU, packet size mix;
- build flags and Rust version;
- rules/detector configuration and capture backend;
- pcap or generator and labelled ground truth;
- pps/Gbps/latency/CPU/RSS and error/drop counters;
- precision/recall definition (flow-level vs event-level);
- explicit data origin (synthetic fixture vs controlled lab session vs
  permissioned external dataset), run/session IDs, sample counts and blocked/
  unsupported/abstained cases.

Do not compare the synthetic benchmarks above with hardware line-rate claims,
and do not present a two-host shared-VPS lab as Internet-wide accuracy.
