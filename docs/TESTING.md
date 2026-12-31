# Testing and measurement

## Local/CI commands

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
bash -n install.sh
shellcheck install.sh
for file in scripts/*.sh; do
  bash -n "$file"
  shellcheck "$file"
done
bash scripts/test-installer.sh
```

`cargo test --locked` covers 192+ unit tests plus `cli`, `detection_quality`,
`flows`, `replay` and ignored privileged `live_capture` integration tests. The
synthetic fixtures and fixtures generator are committed under `tests/fixtures/`
and `scripts/make-fixtures.py`. There is no browser E2E script or two-VPS lab in
this detection-only tree.

`scripts/smoke-test.sh` runs without root: binary `--version`/`--help`,
bootstrap config validation, offline pcap inspection assertions, starts an
API-only instance (`capture.backend = "none"`), verifies the embedded console
bundle contains no removed pages/features, checks `/api/status` and
`/api/v1/overview` report `mode: "detect"` with no enforcement fields, confirms
tokenless mutations return `403`, exercises CLI `status`/`rules list`, checks a
SOCKS5 detection fixture reports `monitor` without a `blocked` field, and shuts
down cleanly.

`scripts/test-installer.sh` stages installs with `--destdir` and never modifies
the host: syntax/`--version`/`--help`, `--dry-run` writes nothing, staged
Quick Monitor install writes binary/config/token/man, config has no removed
sections/keys, token matches config with `0600`, unit grants only
`CAP_NET_RAW` (no `CAP_NET_ADMIN`), reinstall preserves existing config,
`--force-config` replaces, `--status` reports detection-only, `--repair`,
`--uninstall` keeps config, `--uninstall --purge` removes config/state, and
`api-only` writes bootstrap config (`setup_wizard = true`, `backend = "none"`)
without a token.

## Privileged tests

Privileged capture tests are ignored by default and skip cleanly when
capabilities/kernel support are absent. Setting
`AXION_REQUIRE_PRIVILEGED_TESTS=1` makes a skip **fail** (panic with "required
privileged test skipped: ...") instead of silently passing; the CI privileged
job sets it so a skipped required path fails the job.

```bash
# Lenient local run (prints skip reason when unavailable):
sudo -E cargo test --test live_capture --locked -- --ignored --nocapture

# Strict local/CI run (skip = failure):
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test live_capture --locked -- --ignored --nocapture
```

`tests/live_capture.rs` opens AF_PACKET on `lo`, sends UDP datagrams and asserts
frames are captured; it also exercises the optional runtime-loaded libpcap
backend when available. From Windows, run inside WSL2 Ubuntu with `libpcap-dev`
installed. The CI privileged job runs after the checks job in
`.github/workflows/rust.yml` on Ubuntu 24.04 with `libpcap-dev` and
`AXION_REQUIRE_PRIVILEGED_TESTS=1`.

## Test layers

| Layer | Location | What it covers |
|---|---|---|
| Parser units | `src/**/tests` | Ethernet/VLAN, IPv4/IPv6, extension headers, TCP/UDP/ICMP, truncation, malformed lengths |
| Fragment/reassembly | `src/packet/fragment.rs`, `src/flow/reassembly.rs` | out-of-order, overlaps, wrap, caps, expiry, IPv4+IPv6 fragments |
| Protocol units | `src/protocols/*` | TLS multi-record/pairing/offered vs negotiated/GREASE/ECH/PSK/HRR, HTTP/1 framing/authority/IPv6/redaction/CONNECT stages, WebSocket, H2/gRPC hint, DNS pointers/multi-datagram, SOCKS4/4a/5 validation/auth outcome/no secrets/UDP shape, VLESS/Trojan, QUIC v1/v2 Initial decryption/reassembly, WireGuard/OpenVPN/IKEv2/NAT-T/DTLS/SSH/ESP structures, shared protocol registry invariants |
| Classifier/scoring | `src/dpi`, `src/detection` | structured finding fields/metadata, per-finding scores (no confidence borrowing), categories, noisy-OR display aggregation, custom detector trait, event gating/fingerprints |
| Rules | `src/rules` | priority, allow override, CIDR/SNI/direction, finding-scoped protocol/category/min-max matching, legacy flow-level semantics, threshold-0/no-evidence, built-in monitor (`builtin:monitor-suspicion`, `builtin_monitor`), default allow (`default_allow`), rule expiry |
| Flow/replay | `src/flow`, `tests/replay.rs`, `tests/detection_quality.rs` | bounded incremental reanalysis (64 KiB/direction cap, 256-run bound), UDP 16-length window without payload duplication, 64 pending out-of-order segments, tuple reuse finalization, batched capacity eviction/GC freshness, replay capture timestamps (missing/backwards/identical), runtime `pcap_file` replay clock, mixed-flow replay independent of speed, finalized totals/dropped independent of event ring |
| Engine/runtime/API | `src/engine`, `src/runtime`, `src/api`, `src/audit`, `src/logbuf`, `src/pcap_jobs`, `src/diagnostics` | multi-packet flows, detection-only labels, token 12-char validation, first-boot direct loopback Host/forwarding-header rejection and config restore, setup request validation, auth/session/CSRF, `/api/v1/session` Host validation, host/origin checks, read-only guards, CSP, config apply/backup/rollback, redaction, PCAP jobs/report bounds/Arc detail, audit in-process rotation, readiness/readiness-test, memory/small-VPS profile |
| First-boot setup | `src/api/setup.rs`, `src/api/mod.rs`, `web/src/lib/setup.ts` | bootstrap vs Quick Monitor backend selection, config status, loopback-only apply exception in read-only mode, proxy Host/forwarding-header rejection, token minimum, validated TOML write, setup flag cleared, prior-config restore on data-path failure, post-setup rejection, setup UI helpers |
| CLI/API E2E | `tests/cli.rs` | inspect pcap/pcapng/json/jsonl/packet-jsonl, read-only `inspect --serve` workbench, non-loopback bind rejection, config round-trip, live API-only daemon, embedded console, token, status/readiness/rules CLI, hot reload, SIGTERM |
| Flow E2E | `tests/flows.rs` | SYN+out-of-order TCP reassembly, split ClientHello reanalysis, SNI log rule, fingerprint rule on complete hello, benign TLS not built-in monitored, plaintext CONNECT built-in monitor label |
| Quality | `tests/detection_quality.rs` | labelled fixtures checked by exact protocol/stage/built-in-monitor disposition (must monitor / must not monitor, no blocking labels), no-secret/redaction, TLS pairing, CONNECT auth challenge, tuple reuse, multi-datagram DNS, opaque TCP/segmented/UDP protocol-neutral controls (port-independent, no VMess/Shadowsocks attribution, never built-in monitored), segmented plaintext VLESS reassembly, finalized-flow replay determinism |
| Installer | `scripts/test-installer.sh` | staged `install.sh` Quick Monitor/api-only profiles, detection-only config/unit, token permissions, config preservation/force-config, status/repair/uninstall/purge |
| Console static/bundle | `tests/web-ui.cjs` | committed asset presence, no legacy dashboard files/removed pages, console source/API route markers, no removed feature strings, CSP/no inline scripts/external assets |
| Console unit/typecheck | `web/src/lib/*.test.ts`, `npm run check` | format/finding/readiness/setup/quality/feedback/VPS/config-change-risk helpers, accuracy/visibility/packet projections, rule reorder/expiry serialization, setup token/capability helpers, Svelte/TS diagnostics |
| Privileged | `tests/live_capture.rs` | real AF_PACKET/libpcap passive capture on loopback; strict `AXION_REQUIRE_PRIVILEGED_TESTS=1` fails rather than skips |

There is no enforcement test suite, demo playback suite, WireGuard or
integration suite in this tree.

## Offline parser compatibility

The fast set runs against a locally installed TShark or the pinned container
from `tests/corpus/Dockerfile.tshark`.

```bash
cargo build --locked
python3 -m unittest discover -s tests -p test_differential.py
python3 scripts/differential.py --axion target/debug/axion --engine tshark \
  --require-pinned --baseline tests/corpus/baseline.json \
  --report-dir target/differential-fast
```

Use repeatable `--engine`, `--protocol` and `--fixture` options to narrow a run
(see `--help` and `--list-fixtures`). The runner accepts Axion's JSON flow
report or `--axion-output jsonl` and uses `axion inspect --packet-jsonl` to
compare observable link, IP, transport and fragmentation fields by capture
record where the reference provides packet-level data. The packet projection
streams without payloads. Extended runs support pinned TShark, Arkime, Zeek and
Suricata containers.

The [corpus manifest](../tests/corpus/manifest.json) pins each external fixture
by repository, commit, path and SHA-256 and records licensing/review limits.
Downloaded captures are kept in a local cache, verified by checksum, and used
offline. Local synthetic fixtures are regenerated with
`python3 scripts/make-fixtures.py`.

The adapters emit common flow identities and normalize values only where
reporting semantics align. Packet and flow observations are keyed
independently. The runner distinguishes matches, confirmed Axion discrepancies,
reference disagreements, unsupported fields, known semantic differences,
invalid or incomplete captures and execution failures. A missing reference
field contributes no agreement, and reference votes need supporting evidence
before a discrepancy is confirmed. TCP retransmissions, flow orientation and
packet vs application byte counts can prevent comparison. An unexpected
reference process failure fails the run.

Keep full reports private because they can include flow identifiers and
protocol values. Use `compatibility.json` or `--format sanitized` for aggregate
reporting and console import. CI uploads sanitized artifacts. The runner reports
regressions and has no automatic baseline writer. See
[COMPATIBILITY.md](COMPATIBILITY.md) for recorded reference versions and field
outcomes.

## Parser fuzzing

The separate fuzz workspace calls native parsers and reassemblers with libFuzzer
and AddressSanitizer. Targets check parser progress and output invariants for
link and transport frames, TLS, QUIC, DNS, HTTP, proxy and VPN handshakes,
PCAP/PCAPNG, TCP reassembly and IPv4/IPv6 fragments. Seed from synthetic
fixtures before an initial run. Only the fuzz workspace depends on libFuzzer.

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
passing its path after the target and minimize it with `cargo fuzz tmin`. Keep
an original or minimized input in a focused regression test once reviewed for
fixture safety. CI stores per-target logs and any failing artifact.

## Console bundle reproducibility

The console source in `web/` builds into `src/api/web/` (committed and embedded
with `rust-embed`). CI runs `npm ci`, `npm run check`, `npm test`, `npm run
build` and fails if the working tree differs from `src/api/web/`. If you modify
`web/src/` or `web/package*.json`, run `npm run build` in `web/` and commit the
rebuilt assets together with the source change. `node tests/web-ui.cjs` checks
the committed bundle/source markers and security constraints.

## Fixtures

Generated reproducibly with:

```bash
python3 scripts/make-fixtures.py
```

The committed fixtures cover exact protocol/stage/disposition cases:

| Fixture group | Files | Expected |
|---|---|---|
| Benign controls | `benign_tls.pcap`/`.pcapng`, `benign_tls_pair.pcap`, `benign_http.pcap`, `benign_http_absolute.pcap`, `benign_http_incomplete.pcap`, `benign_dns.pcap`, `ipv4_fragmented_dns.pcap`, `dns_multi_datagram.pcap` | TLS/HTTP/DNS metadata only; no built-in monitor event at default thresholds; TLS pairing records offered TLS 1.3 vs negotiated TLS 1.2 with `tls_version_paired`; `http-forward` stays at 0.42 below threshold |
| Benign VPN/SSH metadata | `benign_wireguard.pcap`, `benign_ikev2.pcap`, `benign_ssh.pcap` | Structural `wireguard`/`ikev2`/`ssh` metadata in category `encrypted`; no built-in monitor event |
| Opaque encrypted-stream controls | `opaque_tcp_nonstandard.pcap`, `opaque_tcp_segmented.pcap`, `opaque_udp.pcap`, `opaque_low_entropy.pcap` | High-entropy TCP/segmented/UDP raises only protocol-neutral `opaque-encrypted-stream` (0.12–0.22, port-independent, `auto_action_eligible=false`, never `vmess-suspected`/`shadowsocks-suspected`, never built-in monitored); low-entropy control emits nothing |
| Segmented plaintext VLESS | `proxy_vless_split.pcap` | Out-of-order reassembled VLESS header remains deterministic (`xray-vless`, `auto_action_eligible=true` metadata) |
| Direct proxy controls | `proxy_socks4_ipv4.pcap`, `proxy_socks4a_hostname.pcap`, `proxy_socks5.pcap`, `proxy_socks5_split.pcap`, `proxy_socks5_auth.pcap`, `proxy_http_connect.pcap`, `proxy_http_connect_success.pcap`, `proxy_http_connect_refused.pcap`, `proxy_http_forward.pcap`, `proxy_vless_plaintext.pcap`, `proxy_trojan_plaintext.pcap` | Exact protocol IDs/stages (`request`, `connect_established`, `connect_auth_required`, `absolute_form_request`, ...); complete direct proxy cases hit `builtin:monitor-suspicion` with action `monitor`; `http-forward` stays low-confidence/non-monitored; auth/query secrets absent from reports; no blocking labels |
| Negative/control cases | `negative_socks4_unterminated_user.pcap`, `proxy_socks5_udp_only.pcap` | Incomplete SOCKS4 user ID (`userid_incomplete`) not monitored; isolated SOCKS5 UDP shape (`socks5-udp`, `socks_udp_shape_only`, `auto_action_eligible=false`) reported |
| Lifecycle | `tcp_tuple_reuse.pcap` | Finalized record with reason `tuple_reuse` plus the new flow record |
| DNS answer | `dns_response.pcap` | DNS query + answer `www.example.com -> 198.51.100.20` retained for rules/Visibility |
| Packet projection | `packet_parse_status.pcap` | `inspect --packet-jsonl` and Packet Explorer decoded header metadata/status |

The exact fixture quality test reports case/family/built-in-monitor/control
totals and asserts every case's protocol, stage and disposition, failing on a
wrong protocol, missing stage, leaked secret, unexpected built-in monitor or any
blocking label. It is a regression set, not a representative Internet corpus;
it contains no encrypted VLESS/Trojan/VMess/REALITY positives because those are
not observable without keys. A real-world evaluation needs a labelled,
privacy-reviewed capture corpus. See [DETECTION-ACCURACY.md](DETECTION-ACCURACY.md)
and [RESEARCH-METHODOLOGY.md](RESEARCH-METHODOLOGY.md).

## Benchmarks

```bash
cargo bench --bench packet
cargo bench --bench reassembly
```

Criterion writes HTML reports under `target/criterion/`. `packet` measures
parsing/classification/opaque-stream analysis/engine existing-flow/rules costs;
`reassembly` measures in-order and out-of-order TCP reassembly and rule matching.
These measure CPU-only costs, not line rate. See
[BENCHMARKS.md](BENCHMARKS.md) for the benchmark inventory and methodology.

## Reporting

When publishing results, include:

- hardware, NIC, kernel, MTU, packet size mix;
- build flags and Rust version;
- rules/detector configuration and capture backend;
- pcap or generator and labelled ground truth;
- pps/Gbps/latency/CPU/RSS and error/drop counters;
- precision/recall definition (flow-level vs event-level);
- explicit data origin (synthetic fixture vs controlled workload vs permissioned
  external dataset), run/session IDs, sample counts and unsupported/abstained
  cases.

Do not compare synthetic benchmarks with hardware line-rate claims, and do not
present controlled laboratory or fixture results as Internet-wide accuracy.
