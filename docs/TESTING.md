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
shellcheck install.sh
for file in scripts/*.sh; do
  bash -n "$file"
  shellcheck "$file"
done
bash scripts/test-installer.sh
# Embedded console browser E2E (Playwright Chromium in web/node_modules):
(cd web && npx playwright install chromium)   # or --with-deps on minimal Linux
bash scripts/console-e2e.sh target/release/axion
# Site:
(cd site && npm ci && npm run check && npm test && npm run build && npm run check:links)
# Site browser E2E when Playwright Chromium is installed:
(cd site && npm run test:e2e)
```

The two-VPS smoke/full report records per-session records with a deterministic
alternating `dataset_split` (`calibration` / `held_out`), confusion counts,
precision, recall, F1, false-positive rate, abstention rate, time to first
finding/decision, per-policy blocked-flow counters, CPU/RSS samples and curl
latency percentiles. The classifier is not trained on either cohort; the split
is reported separately so identical sessions are never reused as both
calibration and held-out evidence. Real traffic generation uses pinned Xray
26.3.27, sing-box 1.14.11, Caddy 2.11.9, gost 3.3.3, curl, Python, OpenSSH and
the installer-generator REALITY reference; no browser runtime (Chrome/Firefox)
is available on the minimal shared VPSs and those families are recorded as
blocked rather than claimed. The prepared Linux x86_64
artifact was built with `cargo-zigbuild` targeting glibc 2.28 for Ubuntu 24.04
compatibility; verify `file`, `ldd`/`readelf` and `axion --version` on each host
and keep native x86_64/aarch64 release CI. `scripts/test-installer.sh` covers
standalone/offline staging, signed-manifest/signature/digest/version rejection,
repeat installs, backups outside the service state directory, rollback restore,
symlinked backup-dir refusal, setuid/setgid stripping and uninstall logic
without root or systemd; real systemd/ELF/API readiness checks and auto-rollback
are exercised on disposable Linux hosts/VPSs.

Current candidate checks (candidate binary at `lab/artifacts/axion`, version
2.4.0, run inside WSL/Linux because it is a Linux ELF binary) validate every
example config without starting a daemon:

```bash
AXION_BIN="${AXION_BIN:-lab/artifacts/axion}"
for cfg in config/axion.example.toml config/axion.bootstrap.toml \
  config/axion.inline.example.toml config/axion.demo.example.toml; do
  "$AXION_BIN" --config "$cfg" config check || exit 1
done
```

CI runs `bash -n` and `shellcheck` over `install.sh` and every
`scripts/*.sh` file, and validates the example configs with the built candidate
in the Rust test suite/CLI coverage.

### Browser E2E for the embedded console

`scripts/console-e2e.sh [binary]` starts real Axion daemons on loopback in a
temporary directory and drives `tests/console-e2e.mjs` with Playwright
Chromium:

1. **Setup phase** starts `axion start` with the bootstrap (first-boot) config
   and covers the setup wizard/API-only path, token validation, sign-in error
   and recovery, command palette, route failure + Retry, flows/Decision Trace
   focus trap and Escape, policy preview/collateral/read-only behaviour,
   keyboard navigation, light/dark contrast and mobile 390 px navigation/drawer.
2. **Inspect phase** starts
   `axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve` and covers
   the real capture workbench flows, Decision Trace, policy preview, keyboard
   access and mobile layout.

Requirements: Node with the `web/node_modules` Playwright package,
Playwright Chromium (`cd web && npx playwright install chromium`, or
`--with-deps` on a minimal Linux host) and `python3` to pick free loopback
ports. Optional knobs: `AXION_E2E_NODE`, `AXION_E2E_CHANNEL=chrome`,
`AXION_E2E_BROWSER=/path/to/chrome`. CI runs this after installing Chromium.

### Privileged tests

Privileged tests are ignored by default and skip when capabilities/kernel
support are absent. Setting `AXION_REQUIRE_PRIVILEGED_TESTS=1` makes a skip
**fail** (panic with "required privileged test skipped: ...") instead of
silently passing; the CI privileged job sets it so a skipped required path
fails the job.

```bash
# Lenient local run (prints skip reason when unavailable):
sudo -E cargo test --test live_capture --locked -- --ignored --nocapture
sudo -E cargo test --test enforcement --locked -- --ignored --nocapture

# Strict local/CI run (skip = failure):
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test live_capture --locked -- --ignored --nocapture
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test enforcement --locked -- --ignored --nocapture

# From Windows, run inside the WSL2 Ubuntu distro (needs nftables/libpcap-dev):
wsl -d Ubuntu -- bash -lc 'cd /mnt/c/Users/BH/Documents/GitHub/Axion && \
  sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 cargo test --test live_capture --locked -- --ignored --nocapture && \
  sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 cargo test --test enforcement --locked -- --ignored --nocapture'
```

- `live_capture` opens AF_PACKET (and libpcap when available) on `lo`, sends a
  UDP datagram, and asserts a frame is captured. It also binds/unbinds an
  NFQUEUE and verifies the nfnetlink config acknowledgements.
- `enforcement` creates uniquely named nftables tables, queues loopback TCP and
  UDP ports, starts the real NFQUEUE loop, and verifies: an allowed TCP
  handshake completes through a real `ACCEPT` verdict; a TCP SYN matching a
  DROP rule does not; endpoint policies block TCP IPv4, UDP IPv4 and UDP IPv6
  traffic while transport scoping lets a same-port control through; blocked
  flows increment per-policy counters, dropped-packet counters are non-zero
  and enforcement-error counters stay zero. Tables are removed in guards. The
  tests skip if not root, if `nft` is missing, or if nfnetlink_queue cannot
  bind (or fail when strict mode is enabled). This catches UAPI/ABI regressions
  (for example wrong `NFQA_*` attribute numbers) that unit tests cannot.

The privileged job runs after the checks job in `.github/workflows/rust.yml` on
Ubuntu 24.04 with nftables and libpcap installed and
`AXION_REQUIRE_PRIVILEGED_TESTS=1`.

## Test layers

| Layer | Location | What it covers |
|---|---|---|
| Parser units | `src/**/tests` | Ethernet/VLAN, IPv4/IPv6, extension headers, TCP/UDP/ICMP, truncation, malformed lengths |
| Fragment/reassembly | `src/packet/fragment.rs`, `src/flow/reassembly.rs` | out-of-order, overlaps, wrap, caps, expiry, IPv4+IPv6 fragments |
| Protocol units | `src/protocols/*` | TLS multi-record/pairing/offered vs negotiated/GREASE/ECH/PSK/HRR, HTTP/1 framing/authority/IPv6/redaction/CONNECT stages, WebSocket, H2/gRPC hint, DNS pointers/multi-datagram, SOCKS4/4a/5 validation/auth outcome/no secrets/UDP shape, VLESS/Trojan, QUIC v1/v2 Initial decryption/reassembly, WireGuard/OpenVPN/IKEv2/NAT-T/DTLS/SSH/ESP structures, shared protocol registry invariants |
| Classifier/scoring | `src/dpi`, `src/detection` | structured finding fields/metadata, per-finding scores (no confidence borrowing), categories, noisy-OR display aggregation, custom detector trait, event gating/fingerprints |
| Rules | `src/rules` | priority, allow override, CIDR/SNI/direction, finding-scoped protocol/category/min-max matching, legacy flow-level semantics, threshold-0/no-evidence, endpoint policy match/expiry/rollback/audit/no-protocol-credit, built-in auto-block, monitor |
| Flow/replay | `src/flow`, `tests/replay.rs`, `tests/detection_quality.rs` | bounded incremental reanalysis (64 KiB/direction cap, 256-run bound), UDP 16-length window without payload duplication, 64 pending out-of-order segments, tuple reuse finalization, batched capacity eviction/GC freshness, replay capture timestamps (missing/backwards/identical), runtime `pcap_file` replay clock, 10,000+ mixed-flow replay identical at different speeds, finalized totals/dropped independent of event ring |
| Engine/runtime/API | `src/engine`, `src/runtime`, `src/api`, `src/alerts`, `src/audit`, `src/logbuf`, `src/pcap_jobs`, `src/diagnostics` | multi-packet flows, direction-aware management bypass, fail-closed malformed L3 drop, token 12-char validation, first-boot direct loopback Host/forwarding-header rejection and config restore, auth/session/CSRF, `/api/v1/session` Host validation, host/origin checks, read-only/demo guards, CSP, config apply/backup/rollback, redaction, webhook URL validation/error sanitization, PCAP jobs/report bounds/Arc detail, alerts, audit in-process rotation, mode switching, configured/effective/restart-pending, readiness/readiness-test, memory/small-VPS profile, endpoint policy CRUD/validation, demo endpoints |
| Demo playback | `src/demo` | embedded fixtures, real classifier output, lifecycle, speed bounds, session limits, isolation, labelled simulated Pi-hole scenario and confirmed correlation |
| Integrations | `src/integrations` | local mock Pi-hole HTTP server: successful auth, auth failure, passwordless, session expiry/renewal, malformed summary/JSON, missing version endpoint, redirects, oversized responses, unavailable instance, timeouts, bounded history/query parsing, URL validation, manager polling/reconfigure/failure/backoff/recovery, correlation accuracy/ambiguity/shared IP/NAT/cache/blocked, simulated labelling, credential redaction |
| Integration API | `src/api/integrations.rs`, `src/api/mod.rs` | disabled/read-only/authenticated access, stats/queries/top/history/correlations, connection test, runtime config update, config/diagnostics redaction, demo simulated endpoints/correlations |
| WireGuard | `src/wireguard` | X25519 key generation/RFC 7748 vector, generic-netlink encoding/parsing, peer lifecycle with private `wireguard.json` permissions, subnet/peer allocation and validation, config rendering, ownership/adoption rules, state-dir unavailability, candidate-config validation against persisted peers |
| WireGuard runtime/API | `src/runtime.rs`, `src/api/mod.rs`, `src/api/wireguard.rs` | capture override/pcap replacement, restart-required reporting, config apply rejecting subnet changes that orphan peers, status redaction, auth-gated client config download, peer CRUD, loopback endpoint fallback rejection, config update TOML write, full-runtime requirement |
| First-boot setup | `src/api/setup.rs`, `src/api/mod.rs`, `web/src/lib/setup.ts` | bootstrap vs Quick Monitor backend selection (backend-none bug fixed), config status, loopback-only apply exception in read-only mode, proxy Host/forwarding-header rejection, token minimum, validated TOML write, setup flag cleared, prior-config restore on data-path failure, post-setup rejection, setup UI result heading/accessibility |
| CLI/API E2E | `tests/cli.rs` | inspect pcap/pcapng/jsonl, read-only `inspect --serve` workbench, config round-trip, live API-only daemon, console bundle, token, status/readiness/rules CLI, hot reload, `axion demo`, SIGTERM |
| Flow E2E | `tests/flows.rs` | SYN+out-of-order TCP reassembly, split ClientHello reanalysis, SNI rule drop, reverse-direction verdict, benign TLS no-block, CONNECT enforce verdict |
| Quality | `tests/detection_quality.rs` | Labelled fixtures checked by exact protocol/stage/disposition (not merely event existence), no-secret/redaction, TLS pairing, CONNECT auth challenge, tuple reuse, multi-datagram DNS, opaque TCP/segmented/UDP protocol-neutral controls (port-independent, no VMess/Shadowsocks attribution, never auto-blocked), segmented plaintext VLESS reassembly, finalized-flow replay determinism |
| Installer | `scripts/test-installer.sh`, `.github/workflows/build.yml`/`release.yml` | standalone/offline `install.sh` staging, signed manifest create/verify, bad signature/digest/version rejection, repeat install/backup location outside service state dir, rollback restore, symlinked backup-dir refusal, setuid/setgid strip, uninstall, empty-directory release install |
| Console static/bundle | `tests/web-ui.cjs` | committed asset presence, no legacy dashboard files, console source/API route markers, CSP/no inline scripts/external assets |
| Console unit/typecheck | `web/src/lib/*.test.ts`, `npm run check` | format/finding/readiness/setup/quality/feedback/VPS/config-change-risk helpers, lab summary schema import, rule reorder/expiry serialization, setup token/capability helpers, Svelte/TS diagnostics |
| Console browser E2E | `scripts/console-e2e.sh`, `tests/console-e2e.mjs` | real daemon + Playwright Chromium: bootstrap setup wizard/API-only, token validation/sign-in error+recovery, command palette focus trap, route failure+Retry, flows/Decision Trace focus/Escape, policy preview/collateral/read-only, keyboard, light/dark WCAG AA contrast, mobile 390 px sidebar/drawer |
| Public site | `site/tests/unit`, `site/tests/e2e`, `site/scripts/prepare-content.mjs` | guides generated from `docs/`, release normalization/verification commands, docs/links build checks, Playwright journeys, axe/layout/a11y, honest snapshot/live/prepared release status; tests never call GitHub |
| Privileged | `tests/live_capture.rs`, `tests/enforcement.rs` | real AF_PACKET/libpcap capture, NFQUEUE bind/unbind and actual allow/drop verdicts (including TCP/UDP IPv4/IPv6 endpoint-policy enforcement and transport scoping); strict `AXION_REQUIRE_PRIVILEGED_TESTS=1` fails rather than skips |
| Developer lab | `lab/run.ps1`, `lab/run.py`, `lab/vps_lab.py`, `lab/scenarios.json` | two-VPS isolated netns sessions with real pinned gost/Xray/sing-box/Caddy/curl/Python/OpenSSH, installer-generator REALITY+Vision, sequential VMess/VLESS-Xray/Shadowsocks AEAD-2017/2022/WS/TLS/UDP variants, benign controls (HTTP/2, WebSocket, streaming, large/high-entropy downloads, SSH/SFTP, DNS, UDP echo), endpoint-policy (TCP/UDP transport scope, expiry/collateral/rollback) and trusted-context separation, inline NFQUEUE dry-run/armed/same-port benign/disarm/nft rollback, calibration/held-out metrics, cleanup verification, sanitized reports |

Kernel WireGuard operations (interface creation, key push, peer handshakes,
NAT) need `CAP_NET_ADMIN` and are not exercised by unprivileged CI: their unit
tests cover netlink encoding, key derivation, persistence, allocation and
validation, while the kernel-facing calls are isolated behind small helpers.
Run a manual end-to-end check on a host with the `wireguard` module and
`ip`/`nft` before deploying WireGuard (see [WIREGUARD.md](WIREGUARD.md)).

## Offline parser compatibility

Run the fast set against a locally installed TShark, or use the pinned
container from `tests/corpus/Dockerfile.tshark`.

```bash
cargo build --locked
python3 -m unittest discover -s tests -p test_differential.py
python3 scripts/differential.py --axion target/debug/axion --engine tshark \
  --require-pinned --baseline tests/corpus/baseline.json \
  --report-dir target/differential-fast
```

Use repeatable `--engine`, `--protocol` and `--fixture` options to narrow a run.
The runner accepts either Axion's JSON flow report or `--axion-output jsonl`.
It also uses `axion inspect --packet-jsonl` to compare observable link, IP,
transport and fragmentation fields by capture record where the reference
provides packet-level data. The packet projection streams without payloads.
When using a native Arkime executable instead of the pinned container, point
`AXION_DIFF_ARKIME_PARSERS` at the installed Arkime parsers directory; the
adapter fails with an execution error if that directory is missing instead of
treating Arkime's empty session output as successful observations.
See `--list-fixtures` and `--help` for the current selectors.

```bash
docker build -f tests/corpus/Dockerfile.tshark \
  -t axion-differential-tshark:4.4.19 tests/corpus
python3 scripts/differential.py --axion target/debug/axion --tier extended --download \
  --engine tshark --docker tshark --engine arkime --docker arkime \
  --engine zeek --docker zeek --engine suricata --docker suricata \
  --require-pinned --baseline tests/corpus/baseline.json \
  --report-dir target/differential-extended
```

The [corpus manifest](../tests/corpus/manifest.json) pins each external fixture
by repository, commit, path and SHA-256. It records the fixture's licence or
licence status and review limits. Axion stores downloaded captures in the
local cache and verifies their checksums before use. External captures are
used offline and kept out of the release and Git history. The local synthetic
fixtures can be regenerated with `python3 scripts/make-fixtures.py`.

The adapters emit common flow identities and normalize values only where
reporting semantics align. Packet and flow observations are keyed
independently. The runner distinguishes matches, confirmed Axion
discrepancies, reference disagreements, unsupported fields, known semantic
differences, invalid or incomplete captures and execution failures. A missing
reference field contributes no agreement, and reference votes need supporting
evidence before a discrepancy is confirmed. TCP retransmissions, flow
orientation and packet versus application byte counts can prevent comparison.
The manifest can record an exclusion for a specific fixture and reference
version when the reference cannot consume that fixture. This appears as an
unsupported comparison. An unexpected reference process failure fails the run.

Keep the full report private because it can include flow identifiers and
protocol values. Use `compatibility.json` or `--format sanitized` for
aggregate reporting and console import. CI uploads sanitized artifacts.
Check the observed field outcomes when editing the reviewed baseline. The
runner reports regressions and has no automatic baseline writer.
See the [measured compatibility report](COMPATIBILITY.md) for the recorded
reference versions and field outcomes.

## Parser fuzzing

The separate fuzz workspace calls native parsers and reassemblers with
libFuzzer and AddressSanitizer. The targets check parser progress and output
invariants for link and transport frames, TLS, QUIC, DNS, HTTP, proxy and VPN
handshakes, PCAP/PCAPNG, TCP reassembly and IPv4/IPv6 fragments. Seed from
synthetic fixtures before an initial run. Only the fuzz workspace depends on
libFuzzer.

```bash
rustup toolchain install nightly-2026-12-24 --profile minimal
cargo install cargo-fuzz --version 0.13.1 --locked
cargo +nightly-2026-12-24 fetch --locked --manifest-path fuzz/Cargo.toml
python3 fuzz/seed.py
for target in frames application capture reassembly; do
  cargo +nightly-2026-12-24 fuzz run --dev "$target" -- \
    -max_total_time=120 -timeout=5 -rss_limit_mb=1024 -max_len=65536 || break
done
```

Increase `-max_total_time` for longer campaigns. Re-run a failing input by
passing its path after the target and minimize it with `cargo fuzz tmin`.
Keep an original or minimized input in a focused regression test once
reviewed for fixture safety. CI stores per-target logs and any failing
artifact. Cap and timeout checks cover the selected fuzz inputs and budgets.

## Passive monitoring evaluations

`lab/soak.py` reads a running passive daemon or repeatedly inspects an offline
fixture. It writes aggregate-only `samples.jsonl` and `summary.json` into a
new private directory. It exits nonzero on API failures, a daemon restart,
capture interruption, an insufficient packet count, or a short measurement.
Use the same Axion build and capture settings when comparing runs.

```bash
python3 lab/soak.py replay --origin synthetic --duration 10 --interval 1 \
  --pcap tests/fixtures/benign_tls_pair.pcap --output lab/runs/soak-fixture
```

Replay records the child process CPU, peak RSS and processing time. Each
iteration opens a new engine and reprocesses the full capture. A replay is
useful for repeatability. Long-lived flow table and capture reliability
require a running daemon. Use `--interval` to set the replay cadence and
`--min-packets` to specify the minimum traffic volume for either mode.

For a real-network evaluation, select an authorized interface and start
Axion in passive monitor mode. Confirm readiness and traffic scope, and
record the build, capture backend, snap length, worker count, hardware,
traffic window and expected packet volume. Keep the API on loopback and
run the sampler on the same host or through a local SSH forward. Set
`AXION_SOAK_TOKEN` from the operator's token store if authentication is
configured.

| Requested period | `--duration` | Example sampling interval |
|---|---:|---:|
| 24 hours | 86400 | 60 s |
| 72 hours | 259200 | 60 s |
| Seven days | 604800 | 60 s |

```bash
python3 lab/soak.py live --url http://127.0.0.1:8787 --origin real-network \
  --duration 86400 --interval 60 --min-packets 1 --output lab/runs/monitor-24h
```

For a controlled network lab, use `--origin laboratory`. Keep those
measurements distinct from synthetic fixture replay, simulated console data
and real-network monitoring. The sampler uses GET requests and never arms
enforcement or modifies capture or firewall settings. Compare resident
memory and interval CPU across the run, and inspect changes in throughput,
flow occupancy and eviction rates, capture/queue losses, errors, truncation,
and finalized primary protocol counts alongside readiness and uptime. An
optional `--feedback FILE` attaches console review counts without notes or
identifiers. Record operator-confirmed errors with their ground-truth scope.
Treat incomplete and interrupted runs as partial and publish only the
observed duration.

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
| Opaque encrypted-stream controls | `opaque_tcp_nonstandard.pcap`, `opaque_tcp_segmented.pcap`, `opaque_udp.pcap`, `opaque_low_entropy.pcap` | High-entropy TCP/segmented/UDP raises only protocol-neutral `opaque-encrypted-stream` (0.12–0.22, port-independent, never auto-blocked, never `vmess-suspected`/`shadowsocks-suspected`); low-entropy control emits nothing |
| Segmented plaintext VLESS | `proxy_vless_split.pcap` | Out-of-order reassembled VLESS header remains deterministic (`xray-vless`, auto-action eligible) |
| Direct proxy controls | `proxy_socks4_ipv4.pcap`, `proxy_socks4a_hostname.pcap`, `proxy_socks5.pcap`, `proxy_socks5_split.pcap`, `proxy_socks5_auth.pcap`, `proxy_http_connect.pcap`, `proxy_http_connect_success.pcap`, `proxy_http_connect_refused.pcap`, `proxy_http_forward.pcap`, `proxy_vless_plaintext.pcap`, `proxy_trojan_plaintext.pcap` | Exact protocol IDs/stages (`request`, `connect_established`, `connect_auth_required`, `absolute_form_request`, ...); direct proxy cases auto-block (simulated in `inspect`); `http-forward` stays low-confidence/non-blocking; auth/query secrets absent from reports |
| Negative/control cases | `negative_socks4_unterminated_user.pcap`, `proxy_socks5_udp_only.pcap` | Incomplete SOCKS4 user ID (`userid_incomplete`) and isolated SOCKS5 UDP shape (`socks5-udp`, `socks_udp_shape_only`) are reported without blocking |
| Lifecycle | `tcp_tuple_reuse.pcap` | Finalized record with reason `tuple_reuse` plus the new flow record; CONNECT still evaluated correctly |
| Correlation/demo | `dns_response.pcap` | DNS query + answer `www.example.com → 198.51.100.20` for optional Pi-hole correlation/demo |

The console **Detection quality** panel imports the real Axion two-VPS lab
summary schema in addition to generic baseline/candidate summaries:
`hosts.<host>.evaluations.binary_default_block` is summed into aggregate
TP/FP/TN/FN, `hosts.<host>.evaluations.families` is rendered as per-family
notes (`expected_protocol_present`, `client_success`, `origin_success`,
`unintended_block` against totals), `baseline_comparison.confusion` and
`baseline_comparison.families.<family>.baseline` populate the baseline side, and
`regressions` are split into misses and false alarms (`unintended_auto_block`,
`false_positive` and `false_alarm` kinds are false alarms). The UI warns that
this is a controlled two-VPS lab sample, not Internet-wide accuracy, and infers
source `lab` when absent. The parser/UI behavior is unit-tested in
`web/src/lib/quality.test.ts`; the browser E2E does not require a live lab.

The exact fixture quality test reports case/family/auto-block/control totals
(for example `synthetic exact fixture suite: cases=25 families=...`) plus
dedicated opaque TCP/segmented/UDP protocol-neutral controls (never attributed
to VMess/Shadowsocks, never auto-blocked) and segmented plaintext VLESS
reassembly checks, asserts every case's protocol/stage/disposition, and fails
on any wrong protocol, missing stage, leaked secret or unexpected block. This
is a regression set, not a representative Internet corpus. It contains no
encrypted VLESS/Trojan/VMess/REALITY positives because those are not observable
without keys. A real-world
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

Protocol-neutral opaque-stream overhead measured with the same release bench
profile (`cargo bench --bench packet -- -- opaque_stream --quick`, Linux 6.8
x86_64, Rust 1.101):

| Benchmark | Time |
|---|---:|
| `opaque_stream_analyze_4096_tcp` (worst-case bounded sample both directions) | 3.9 µs |
| `opaque_stream_small_prefix_tcp` (256-byte single direction) | 0.71 µs |

Offline mixed-workload comparison against the v1.2.0 baseline artifact
(`lab/artifacts/axion-baseline`) using a generated 5,000-flow pcap (2,500
high-entropy opaque TCP flows + 2,500 TLS ClientHello flows, one packet each)
and `axion inspect --pcap ... --json > /dev/null` (three runs, WSL Linux,
single core):

| Binary | Wall time | User + sys | Max RSS |
|---|---:|---:|---:|
| baseline v1.2.0 | 0.11–0.12 s | 0.08–0.09 s | 45.4–46.0 MiB |
| candidate 2.1 | 0.15–0.17 s | 0.12–0.13 s | 77.7–77.9 MiB |

The candidate is ~0.04 s slower on this classification-heavy offline replay
(about 33k vs 42k flows/s) and uses about 32 MiB more peak RSS at 5,000 retained
flow records. This comparison includes all structured-finding/flow-record
changes since v1.2.0 rather than only the opaque analyzer; in the live
two-VPS smoke lab the candidate daemon's sampled RSS was 10.5–12.4 MiB
(VmHWM 11.9–12.4 MiB). Re-run on the target host for deployment-specific
numbers; these are not line-rate claims.

The historical TLS sample predates the JA3 correction and JA3S/JA4 support.
Current parsing and hashing costs depend on the observed hello messages and
are incurred during handshake classification.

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
claims, enforcement expectation, address families, status/reason/next step),
with narrative status and next steps in `lab/coverage.md`. Supported P0
coverage includes SOCKS4/4a/5/5h (empty/nonempty userid, local/proxy resolution,
IPv4/IPv6/domain, auth success/failure/method refusal, CONNECT, BIND refusals on
gost and xray with no BIND data-path claim, real UDP ASSOCIATE datagrams via
xray socks inbound + UDP echo origin, split flights, refusal/truncation), HTTP
forward (absolute-form GET/POST, persistent connection, 407 auth retry with
redaction, closed-upstream refusal, ordinary origin absolute-form), HTTP
CONNECT (2xx/407/403/refusal/incomplete/IPv6 authority/nonstandard port/inner
TLS), HTTPS proxy (TLS to proxy, outer TLS only), plaintext VLESS, the
installer-generator VLESS+REALITY+XTLS Vision profile (real xray/sing-box
transfers and an alternate listener; compatible profile with lab substitutions
recorded), encrypted P1 Trojan-over-TLS, VLESS-over-TLS and Shadowsocks AEAD
transfers via pinned Xray (client+origin verified; passive honestly abstains or
stays opaque with weak non-blocking `reality-suspected`/`opaque-encrypted-stream`
observations only, never `vmess-suspected`), and baseline HTTP/HTTPS/TLS 1.2/
TLS 1.3/DNS/curl/HTTP2/WebSocket/streaming/high-entropy-download/UDP/SSH/SFTP
controls. Newer V2Ray/Xray/Shadowsocks extensions in the same harness start real Xray
pairs sequentially and stop them after each transfer: VMess AEAD TCP/TLS/WS/
gRPC, VLESS WS/gRPC/XHTTP, Shadowsocks AEAD-2017 (AES-128-GCM, AES-256-GCM,
ChaCha20-IETF-Poly1305), AEAD-2022 (AES-128/256-GCM), Shadowsocks WS/TLS
wrappers, TCP/UDP relays, benign WebSocket/streaming/high-entropy HTTP+HTTPS/
high-entropy UDP, isolated SSH/SFTP, and UDP endpoint-policy enforcement.
WireGuard, OpenVPN, IPsec, QUIC proxies/VPNs, browser Chrome/Firefox sessions
and other extra VPN/privacy tools remain explicitly blocked, unsupported or
partial with reasons/next steps, not relabelled as passes.

Reports are sanitized derivatives under `lab/reports/<run-id>/`: `report.md`,
`summary.json` and per-case `cases.jsonl` (with `summary.json` containing
passive protocol tables, binary default-block confusion matrix, VLESS+REALITY+
Vision passive abstentions, encrypted-proxy results, resource/latency samples,
known dedicated endpoint-policy pre/post/rollback and collateral,
trusted-context results, inline enforcement dry-run/armed/same-port benign/
disarm/nft rollback, cleanup confirmation and shortfalls). Known-dedicated-
endpoint enforcement is reported separately from passive protocol
identification and earns no protocol-detection credit.

Final real-traffic evidence from this cycle:

- Candidate full run `axion2-full-expanded-20261229T015359Z` (v2.0.0 binary
  sha256 `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`):
  both hosts completed 3,743 cases, cleanup verified (no namespaces/processes
  remaining, host routes/nft/ssh and pre-existing oracle xray unchanged), zero
  flagged regressions. Requested full-extension targets were met on both hosts:
  100 sessions for each of the 7 direct-P0 families and 3,000 benign sessions
  (1,500 HTTP, 750 HTTPS, 750 DNS), plus expanded smoke/extra scenarios.
  Binary default-block confusion per host: TP=416 FP=0 TN=3324 FN=0. Expected
  direct-proxy auto-blocks are tracked separately as `auto_blocked_expected`
  (100/family/host); `unintended_block` is 0 for each host.
- Baseline full run `axion2-baseline-full-20261228T235338Z` (v1.2.0 binary
  sha256 `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`,
  3,724 cases/host, `--baseline-settle-ms 800` because v1.2.0 lacks
  `MSG_WAITFORONE`): readiness/export/endpoint-policy/enforcement-arm APIs are
  absent and recorded as `unsupported_baseline`. Scenario-name-intersection
  comparison over 33 common scenarios (20 candidate-only expanded scenarios /
  40 cases reported separately, no baseline-only scenarios) gives aggregate
  both-host baseline TP=811 FP=0 TN=6628 FN=3 and candidate TP=814 FP=0
  TN=6628 FN=0, with no regressions; candidate improvements are HTTP forward
  proxy absolute-form/control findings and several missed baseline benign/
  HTTP/DNS sessions. This is controlled two-VPS evidence, not Internet-wide
  accuracy; each scenario is a single controlled transfer/refusal.
- Expanded smoke run `axion2-smoke-expanded-20261229T014901Z` on the final
  binary: 43 cases/host, zero regressions, cleanup ok, all new SOCKS/HTTP/TLS/
  encrypted-proxy controls and enforcement/endpoint/trusted-context checks
  passed on both hosts.
- V2Ray/Xray/Shadowsocks smoke run `20261229T105010Z-d37ce7` (candidate 2.1
  binary sha256 `e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33`):
  66 cases/host, cleanup ok on both hosts, zero flagged regressions. Real Xray
  transfers passed and abstained honestly for VMess AEAD TCP/TLS/WS/gRPC, VLESS
  WS/gRPC/XHTTP, Shadowsocks AEAD-2017 (AES-128-GCM, AES-256-GCM,
  ChaCha20-IETF-Poly1305), AEAD-2022, WS/TLS wrappers and UDP relays; direct
  opaque streams produced only weak `opaque-encrypted-stream` (never
  `vmess-suspected`, never `shadowsocks-suspected`, never auto-blocked);
  VMess-over-TLS/WS/gRPC and Shadowsocks-over-TLS/WS reported only outer
  transport metadata. Benign HTTP/2, TLS 1.2/1.3, WebSocket, streaming,
  high-entropy HTTP/HTTPS downloads, high-entropy UDP, DNS, SSH and SFTP all
  succeeded with no unintended block. Binary default-block confusion per host:
  TP=16 FP=0 TN=47 FN=0; calibration 33 cases (TP=7 FP=0 TN=25 FN=0) and
  held-out 33 cases (TP=9 FP=0 TN=22 FN=0) reported separately (no training
  performed); time-to-detection mean ~2.5 ms (n=62), abstention rate ~0.30
  across all cases including documented encrypted abstentions. Endpoint-policy
  TCP deny/rollback and UDP transport-scoped deny/rollback passed with
  `blocked_flows=1, hits=1, matched_flows=1, would_block_flows=0` and a
  non-matching TCP control unaffected; NFQUEUE dry-run/armed/disarm/nft
  rollback passed. Sampled Axion RSS was 10.8–12.0 MiB (VmHWM max 12.0 MiB).
  This controlled real-traffic smoke matrix is not an Internet-wide accuracy
  claim; browser Chrome/Firefox sessions remain unavailable on the minimal VPS
  hosts and are recorded as blocked.
- Full-suite extension run `20261229T105436Z-1ebde4` (same candidate binary,
  `--p0-target 20 --benign-target 200`): 406 cases/host, both hosts completed
  with cleanup verified (no namespaces/processes left; routes/nft/ssh and
  pre-existing oracle xray untouched), zero flagged regressions, requested
  bounded targets met on both hosts (20 sessions for each of 7 P0 families and
  200 benign controls: 100 HTTP, 50 HTTPS, 50 DNS) plus the expanded
  VMess/VLESS/Shadowsocks/SSH/SFTP/UDP/WebSocket controls. Per host binary
  default-block confusion: TP=96 FP=0 TN=307 FN=0, precision/recall/F1=1.0/1.0/
  1.0, false-positive rate 0, abstention rate 4.7%; calibration cohort 203
  cases (TP=47 FP=0 TN=155 FN=0) and held-out cohort 203 cases (TP=49 FP=0
  TN=152 FN=0) reported separately with no training. Time-to-detection mean
  ~2.0–2.3 ms (max 30–82 ms) across 401 observed findings. All 15 sequential
  real proxy variant pairs, UDP relays, honest abstentions, benign controls,
  endpoint-policy TCP/UDP deny+rollback and NFQUEUE dry-run/armed/disarm/nft
  rollback passed; sampled daemon RSS was ~10–12 MiB (VmHWM max ~15 MiB);
  curl wall-clock latency p50 ~15–19 ms, p95 ~4 s including intentional
  endpoint-policy/blocked-connection timeouts (not pure network RTT).
- Final-build verification smoke run `20261229T110858Z-5e958f` on the final
  release binary sha256
  `347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583`:
  66 cases/host, both hosts completed, cleanup ok, zero regressions, TP=16
  FP=0 TN=47 FN=0 per host (calibration 33: TP=7 FP=0 TN=25 FN=0; held-out
  33: TP=9 FP=0 TN=22 FN=0) with all VMess/VLESS/Shadowsocks variants, SSH/SFTP,
  benign high-entropy controls, UDP endpoint-policy enforcement and
  dry-run/armed/disarm/nft rollback passing.
- Resource observations in the final full candidate run: Axion process RSS
  roughly 11–39 MiB and VmHWM ~36–39 MiB on the ~1 GiB VPSs; curl wall-clock
  latency (including intentional failures/blocks) p50 ~14–18 ms, p95 ~25–53 ms,
  p99 ~4 s due to the endpoint-policy timeout and enforcement phases. These are
  small-shared-VPS observations, not line-rate or pure-network-RTT claims.

Repeated replays do not increase sample size. Sanitized `cases.jsonl` per-case
files for the final full runs are large and may be kept local/ignored rather
than committed; `summary.json`/`report.md` are the compact review artifacts.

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

## Gateway, history, devices and multi-queue tests

- Rust unit/integration coverage: `src/gateway` (deterministic compiler,
  isolation/defaults, management preview, IPv6 ND/PMTU, NAT validation/DNAT/
  hairpin/filter authorization, counter parsing, normalized hash, diff,
  helper threshold/state/token/conntrack/parsing), `src/history` (allowlist
  projection/no hostnames unless opted in, SQLite >=3.51.3 check, migrations/
  future-schema refusal, WAL/schema, cursor paging/identical timestamps,
  filters/totals/daily definition, age/disk retention/purge, corrupt/unavailable
  DB bounded drops, full-disk write error path, slow channel/graceful shutdown,
  finalization listener exactly-once for tuple reuse/GC/eviction/shutdown),
  `src/devices` (multi-address MAC grouping, IPv4 reuse suspension and policy
  non-transfer, IPv6 privacy addresses/randomized MAC detection, routed/no-L2
  separation, late-MAC suspension, overlapping zones, stale/incomplete
  neighbors, edits/groups/policies/undo persistence, Pi-hole hint uniqueness,
  JSON/ARP parsing, disabled/bounds), `src/config` (queue_count bounds/overflow/
  slot budget/parser policy, gateway zones/bindings/rules/groups/NAT/conflicts,
  history/devices opt-in validation).
- Live Linux namespace suite: `scripts/lab-gateway-test.py --binary PATH`
  creates only disposable namespaces (`gw/src-like lan1/lan2/guest/iot/vpn/
  mgmt/wan`), veths and bridges, private RFC 5737/3849 addresses and a sentinel
  unrelated nftables table. It verifies management reachability, WAN/Guest/IoT/
  VPN isolation, LAN egress, explicit drop vs kernel reject timing, rate limit
  rule compilation, bounded log chain, IPv6 filtering/ND/PTU pass+counter,
  masquerade/SNAT source translation at endpoints, DNAT port/range/source scope/
  hairpin, conntrack view, manual rollback, stale/duplicate confirmation, lock
  refusal, drift/foreign refusal+repair, watchdog timeout, helper SIGKILL
  watchdog survival, startup pending recovery, confirmed service restart,
  simulated reboot reapply, emergency local recovery, DPI monitor/enforce/
  missing-listener bypass/disarm/off transitions, multi-queue 1/2/4 binding/
  distribution/NAT/IPv6/fragments/ordering/health, history/devices live API and
  sentinel preservation. Cleanup removes namespaces/processes/files and fails
  on leftovers. Run inside root/WSL and both VPS hosts; prebuilt ignored tests
  `tests/live_capture.rs` and `tests/enforcement.rs` also run inside disposable
  namespaces with `AXION_REQUIRE_PRIVILEGED_TESTS=1` (skips are failures).
- Inline benchmark: `scripts/bench-inline.py --axion NEW --baseline OLD
  --helper TARGET/release/examples/inline_bench --queues 1,2,4 ...` uses
  isolated namespaces, warmups, >=3 repeats, one/many address pairs, small/
  large UDP packets, TCP streams, history off/on, RTT latency definition,
  per-queue distribution, drops/correctness, CPU and peak RSS. See
  [BENCHMARKS.md](BENCHMARKS.md).
