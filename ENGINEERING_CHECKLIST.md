# Axion DPI — engineering continuation checklist and final verification record

Continuation of the previous agent's work on branch `work` at commit
`44cad91f3b43f4d84895fe4be6bec1f32b35d266`. This is a development record
kept outside `docs/` so it is not published as a public guide.

## 1. Recovered state

- Repository: `/workspace/Axion`, branch `work`, HEAD `44cad91f3b43f4d84895fe4be6bec1f32b35d266`.
- The previous agent's uncommitted work was present and recovered:
  73 modified tracked files and 25 untracked paths (before this continuation).
- Previous artifacts recovered in `/workspace/scratch`: Rust/Node toolchains,
  native reference tools (TShark 4.4.19, Arkime 5.8.1, Zeek 7.0.8,
  Suricata 7.0.10), logs, differential reports, fuzz logs, and a draft report
  with three unfinished placeholders (`BENCH_RESULT`, `SITE_BUILD_RESULT`,
  `SITE_BROWSER_RESULT`).
- `axion-bench-compile.log` showed benchmark compilation had completed; it was
  reconfirmed against the current tree.
- No release, push, deployment or production firewall change was performed.

## 2. Requirement status by phase

### Phase 1 — TLS fingerprinting correctness: **Implemented and independently verified**
- JA3 excludes all 16 GREASE values from cipher suites, extension IDs and
  supported groups; original order and empty fields preserved (`src/protocols/tls.rs`,
  `all_grease_values_are_filtered_only_from_canonical_lists`, `ja3_no_extensions_keeps_all_empty_fields`).
- Raw GREASE metadata retained (`tls_grease_count`, `tls_grease` in JSON/API);
  CLI/JSON/JSONL test asserts exact values.
- ClientHello multi-record fragmentation at every byte boundary, TCP split and
  out-of-order reassembly, incomplete/malformed suppression tests pass.
- JA3S and JA4 match TShark 4.4.19, Salesforce JA3/JA3S canonical MD5 values,
  and the documented FoxIO JA4 vector; QUIC v2 JA4 matches TShark and the
  pinned RFC 9369/Zeek expectation.
- JA3S is now withheld for HelloRetryRequest (`hello_retry_request_is_flagged_without_ja3s`).
- Licensing verified: JA3/JA3S are Salesforce BSD-3-Clause; JA4 TLS client
  fingerprinting is FoxIO BSD-3-Clause (`LICENSE-JA4`); other JA4+ methods
  (JA4S, JA4H, JA4X, JA4T, etc.) are FoxIO License 1.1 and are not
  implemented. Documented in `docs/DETECTION.md`, `docs/COMPATIBILITY.md`,
  `CHANGELOG.md`.
- Exposure verified: human CLI, JSON, JSONL, API flow snapshots and simulation
  input, rule selectors/validation/evaluation, Decision Trace flow input, and
  console FlowDrawer/PCAP Lab/RuleEditor (browser E2E checks JA3/3S/JA4).
- Backwards compatibility documented (field names preserved, CSV unchanged,
  changed JA3 hashes and rule review guidance in API/DETECTION/RULES/README/CHANGELOG).

### Phase 2 — Automated differential testing: **Implemented and independently verified**
- Four offline adapters (TShark, Arkime, Zeek, Suricata) + Axion JSON/JSONL and
  packet projection; pinned versions with `--require-pinned`.
- Seven classifications present; report fields include fixture/unit/field/
  expected/actual/engine/reason; text, full JSON, sanitized JSON outputs;
  single command supports `--engine`, `--protocol`, `--fixture`, `--format`,
  `--tier`, `--axion-output`.
- Normalization audited: bidirectional flow keys, Decimal millisecond
  timestamps, protocol ID mapping, packet/flow separation, retransmission and
  byte-accounting limits explicit. No permissive match suppression found.
- Fixed in this continuation:
  - `baseline_regressions` no longer hard-codes `current: unsupported_field`;
    it reports the observed failure/category (with failure-engine detection).
  - The Arkime adapter now fails with an execution error when its parser
    directory is missing. Previously a missing directory produced an empty
    `sessions3` with exit 0, silently turning all Arkime rows into unsupported.
    The previous fast/extended snapshots had this defect and were refreshed.
- Unit tests: 11 passed (`tests/test_differential.py`), including new baseline
  and missing-parser-directory regressions.
- Fast and extended runs executed against native pinned engines (see §4).

### Phase 3 — External PCAP regression corpus: **Implemented and independently verified**
- Manifest documents source repository, pinned 40-hex commit, upstream path,
  SHA-256, licence/redistribution status, protocols, reference versions,
  expected fields where reviewed, and limitations for all 21 fixtures
  (10 local synthetic, 11 downloadable external from Arkime, Zeek,
  Suricata Verify and Malcolm).
- `corpus.py` validates manifest IDs/paths/commits, downloads only with
  `--download`, bounds size at 16 MiB, verifies SHA-256 on download and cache.
  All 21 fixture checksums verified; external captures stay download-only.
- Fixture generator reproduces all 28 `tests/fixtures` files byte-for-byte in
  an isolated directory.
- Coverage mapped: normal traffic (`benign_http`, TLS pair/PCAPNG, TLS 1.3,
  Arkime DNS), unknown protocols (OSPF envelope, ARP Ethernet/VLAN, reserved
  IP protocol), truncated/malformed (`packet_parse_status.pcap`), IPv4
  out-of-order fragments, IPv6 fragments, out-of-order TCP + retransmission
  (`arkime_retransmission`, TShark flags out-of-order frame), split TLS
  ClientHello, GREASE, QUIC v2 Initial, DNS compression, multiple DNS answers
  and CNAMEs, VLAN/QinQ, proxy/VPN handshakes, benign encrypted traffic.
- Confirmed defects have dedicated regression tests (QUIC padding/v2 keys,
  PCAPNG timestamp/section/snaplen, TCP pending budget, fragment conflict,
  HRR JA3S, TLS fragmentation/GREASE).

### Phase 4 — Continuous integration: **Implemented; workflow syntax verified, hosted run not executed (Blocked)**
- `rust.yml`: fmt, clippy all-targets/all-features with `-D warnings`, tests,
  web checks/build reproducibility, benchmark compile, release build+smoke,
  operational sampler replay smoke, shell lint, console Playwright E2E, strict
  privileged capture/enforcement job.
- `differential.yml`: PR fast TShark suite with reviewed baseline and pinned
  TShark 4.4.19 container; scheduled/manual extended four-engine suite with
  pinned image digests, corpus cache, checksum downloads, artifacts.
- `fuzz.yml`: pinned nightly 2026-12-24, cargo-fuzz 0.13.1, ASan, per-target
  logs/artifacts, PR 10s and scheduled/manual 120s bounded runs.
- Missing tools/reference failures create `test_execution_failure` rows and
  nonzero exit; missing Arkime parser directory now also fails clearly.
- `actionlint 1.7.7` passed on all three amended/new workflows. Hosted GitHub
  Actions execution was not possible (local environment, no GitHub auth).

### Phase 5 — Console usability: **Implemented and independently verified**
- Compact/Standard/Advanced display modes, per-view Expand all/Collapse all,
  native `<details>/<summary>` keyboard disclosure, customizable columns for
  Overview/Flows/Detections/PCAP Lab, reset defaults, persistent preferences
  in `localStorage` (`axion.display.v1`, layout only, no packet data).
- Flow detail ordered as summary, findings, transport, application metadata,
  fingerprints, Decision Trace, advanced parser details, raw structured
  evidence, with critical warnings/readiness/enforcement/uncertainty outside
  collapsed sections (Overview/PCAP/Lab warnings remain visible).
- Console `npm run check` 0 errors/0 warnings; 51 unit tests passed; production
  build byte-identical to embedded `src/api/web`; `node tests/web-ui.cjs` passed.
- Browser E2E: 90 checks passed (31 setup + 59 inspect), including display
  persistence, compatibility import, mobile 390 px layout, keyboard/focus,
  contrast, read-only restrictions, and PCAP Lab fingerprint rendering.
- Public site: typecheck 0 errors, 52 unit tests, build, link check (26 HTML,
  2,830 references, 808 fragments), browser E2E 54 passed (INP 96 ms, max
  paint 71.1 ms). Earlier failures were reproduced as CPU contention during
  the previous benchmark compilation; isolated rerun passed.

### Phase 6 — Operational reliability: **Implemented and independently verified (short laboratory runs only)**
- `/api/v1/system/operations` exposes aggregate counters, capture queue
  high-water/drops, kernel vs user-space drops, flow occupancy/evictions,
  finalized primary protocol distribution, unclassified/other counts,
  parser/truncation/reassembly/fragment counters, uptime, CPU/RSS/pps/bps
  samples; bounded 1,440 operation samples and configured history.
- Console feedback counts export (pending/confirmed/dismissed, no notes) and
  soak `--feedback` attachment; passive scope guard requires monitor mode,
  `passive_live`, running capture and no enforcement.
- Soak unit tests 3 passed. Replay smoke (5.009 s, 12 packets, 6 TLS flows,
  zero errors/drops, peak child RSS 19,206,144 B) and isolated 10.001 s
  AF_PACKET loopback run (1,188 packets, 123,190 B, zero capture/kernel/queue
  drops, zero parse/reassembly/truncation errors, peak RSS 8,724,480 B, peak
  interval CPU 4.01% of one core, peak 104.26 pps, queue high-water 10/2048;
  988 UDP budget-window exhaustions reported separately, not packet loss)
  executed.
- Passive default, no automatic blocking/firewall writes; 24-hour, 72-hour and
  seven-day real-network procedures documented in `docs/TESTING.md`. Those
  long-duration real-network runs were **not executed (Blocked: no authorized
  long-running network target)** and are not claimed.

### Phase 7 — Parser fuzzing: **Implemented and independently verified (bounded campaigns)**
- Four libFuzzer/ASan targets cover: link frames (Ethernet, raw IP, SLL, SLL2,
  Null, Loop, IPv4/IPv6/TCP/UDP/fragments), application parsers (DNS, SOCKS,
  SOCKS pair, HTTP/1, HTTP/2, VLESS, Trojan, TLS, QUIC ClientHello, QUIC
  Initial, WireGuard, OpenVPN, IKEv2, DTLS, SSH, ESP), PCAP/PCAPNG readers, and
  TCP reassembly + IPv4/IPv6 fragment cache with budget/invariant assertions.
- CI bounded campaigns (PR 10 s, scheduled/manual 120 s) and longer-campaign
  docs/minimization workflow documented. Seed corpus generated by `fuzz/seed.py`;
  crash corpora are ignored; no crash artifacts exist.
- Rerun bounded 10 s/target campaigns on final source: frames 168,840 runs,
  application 20,508, capture 136,638, reassembly 24,328 (11 s each; 350,314
  total), zero crashes/artifacts. (Workspace overlay was full, so the fuzz
  target dir was symlinked to `/tmp` during the run; symlink removed after.)

### Phase 8 — Detection quality and compatibility reporting: **Implemented and independently verified**
- Console Detection Quality → Parser compatibility imports sanitized
  `compatibility.json` (2 MiB limit, schema validation, totals consistency),
  shows tested protocols, compared-field matrix, all seven outcomes, corpus
  provenance/licence/checksums/limitations, engine versions, baseline metadata,
  regression rows, and six-run in-page history; keeps parser agreement separate
  from labelled detection quality; warnings outside collapsed sections remain
  visible; no notes/payloads in localStorage preference key. Browser E2E checks
  import, invalid-report rejection, history review and visibility.
- Public `docs/COMPATIBILITY.md` and generated site guide were regenerated and
  verified programmatically against the refreshed sanitized reports (fast and
  extended totals, regressions, protocol table, fixture count and engine list).
  No accuracy percentages or universal-correctness claims added.

### Phase 9 — Documentation: **Implemented and independently verified**
- Updated README, TESTING, DETECTION, CONSOLE, COMPATIBILITY, API, RULES,
  SECURITY, CHANGELOG, man page and generated public guide content.
- Documents corrected JA3/GREASE behavior and changed historical hashes,
  JA3S/JA4/QUIC JA4, specification licensing, differential architecture and
  local reproduction (including Arkime native parser-dir requirement), corpus
  provenance/licensing/download-only policy, fuzz campaigns, passive sampler
  and 24h/72h/7d real-network procedures, console display controls, known
  limitations/unsupported features, encrypted-payload key requirement, and
  that fingerprint matches do not prove malicious activity.

## 3. Defects discovered and corrected in this continuation

1. **HelloRetryRequest JA3S mismatch** — docs said JA3S is omitted for HRR,
   code emitted it. `parse_server_hello` now requires `!hello_retry_request`;
   regression test `hello_retry_request_is_flagged_without_ja3s`.
2. **Baseline regression reporting** — `current` was hard-coded to
   `unsupported_field`; now derived from observed categories (or engine
   execution failure). Unit test expanded.
3. **Silent Arkime empty observations** — missing `AXION_DIFF_ARKIME_PARSERS`
   caused Arkime to exit 0 with empty `sessions3`; previous 101/4,883 snapshots
   excluded all Arkime comparisons. Adapter now validates parser directory and
   raises `EngineError`; unit test added. Both differential suites rerun with
   Arkime active; snapshots/docs/site updated (113/4,961 matches, 12/32
   reference disagreements, 115/781 unsupported, 0 confirmed discrepancies).
4. **Documentation licensing gap** — added verified Salesforce BSD-3-Clause
   (JA3/JA3S) and FoxIO BSD-3-Clause (JA4 TLS client) attribution and clarified
   other JA4+ methods are FoxIO License 1.1 and not implemented.
5. Reconfirmed (previous-agent fixes present): QUIC v2 key labels + padding
   budget, PCAPNG validation/timestamps/snaplen, TCP pending byte budget,
   IP fragment same-offset conflict, JA3 GREASE filtering/raw metadata,
   incomplete/malformed fingerprint suppression.

## 4. Validation results (actual commands)

Environment: Debian 13 trixie, Linux 6.18.64 x86_64, Intel Xeon Platinum 8573C
(3 vCPUs), Rust 1.101.0 / Cargo 1.101.0, Node 24.22.3 / npm 11.19.1,
Python 3.13.5, TShark 4.4.19, Arkime 5.8.1, Zeek 7.0.8, Suricata 7.0.10.

| Command / suite | Exit | Result |
|---|---:|---|
| `cargo fmt --all -- --check` (+ fuzz workspace) | 0 | passed |
| `cargo clippy --all-targets --all-features --locked -- -D warnings` | 0 | passed, no warnings |
| `cargo test --locked` | 0 | 281 passed, 0 failed, 4 ignored (3 live capture, 1 enforcement) |
| Strict privileged tests in `unshare -Urn` with isolated nft/libpcap (`AXION_REQUIRE_PRIVILEGED_TESTS=1`) | 0 | 3 live capture + 1 enforcement passed (`packets=6 dropped=1 blocked_flows=1 enforcement_errors=0`) |
| `cargo build --release --locked` | 0 | passed |
| `cargo bench --no-run --locked` | 0 | passed |
| `cargo bench --locked --bench packet --bench reassembly -- --quick` | 0 | measured (see §5) |
| `bash scripts/smoke-test.sh target/release/axion` | 0 | 12 smoke checks passed |
| `axion --config FILE config check` (all 4 config files) | 0 | all valid |
| `bash scripts/test-installer.sh` | 0 | 114 passed, 0 failed |
| `bash -n install.sh scripts/*.sh`; `shellcheck` | 0 | passed |
| `actionlint .github/workflows/*.yml` | 0 | passed (3 workflows) |
| Web: `npm run check`; `npm test`; `npm run build`; `node tests/web-ui.cjs` | 0 | 0 errors/warnings; 51 unit tests; byte-identical bundle; static validator passed |
| Console E2E `AXION_E2E_BROWSER=/usr/bin/chromium bash scripts/console-e2e.sh target/release/axion` | 0 | 90 checks passed (31 setup + 59 inspect) |
| Site: `npm run prepare:content`; `npm run check`; `npm test`; `npm run build`; `npm run check:links` | 0 | 17 guides/242 sections; 0 errors; 52 unit tests; build ok; 26 HTML/2,830 refs/808 fragments ok |
| Site E2E `node scripts/run-e2e.mjs --workers=1` (isolated) | 0 | 54 passed (INP 96 ms, max paint 71.1 ms) |
| Python `tests/test_differential.py` | 0 | 11 passed |
| Python `lab/test_soak.py` | 0 | 3 passed |
| Fast differential (4 engines, JSONL, baseline, pinned) | 0 | 113 matches, 0 discrepancies, 12 disagreements, 115 unsupported, 10 semantic, 0 invalid, 0 failures, 0 regressions |
| Extended differential (4 engines, 21 fixtures, baseline, pinned, cache) | 0 | 4,961 matches, 0 discrepancies, 32 disagreements, 781 unsupported, 78 semantic, 23 invalid, 0 failures, 0 regressions |
| Corpus SHA-256 verification | 0 | 21/21 match manifest |
| Isolated fixture generator comparison | 0 | 28/28 files byte-identical |
| Bounded fuzz (4 targets, ASan, 10 s each) | 0 | frames 168,840; application 20,508; capture 136,638; reassembly 24,328 runs; 0 artifacts |
| Soak replay 5 s with feedback counts | 0 | 12 packets, 6 TLS flows, 0 drops/errors, peak child RSS 19,206,144 B |
| Isolated AF_PACKET loopback soak 10 s | 0 | 1,188 packets, 123,190 B, 0 drops/errors, peak RSS 8,724,480 B, peak CPU 4.01%, 104.26 pps |

Not executed / blocked:
- Hosted GitHub Actions workflows (local actionlint only; no GitHub auth).
- Docker-based differential containers (no running Docker daemon in this
  container); native pinned reference executables were used instead, with
  `--require-pinned` version checks and the same 4.4.19/5.8.1/7.0.8/7.0.10
  versions. Dockerfiles/workflow syntax validated.
- 24 h / 72 h / 7-day real-network monitoring (no authorized long-running
  network target; procedures documented, not claimed).
- Owner VPS two-host lab rerun (VPS access not available in this environment;
  previous sanitized reports retained under `lab/reports/` as historical
  evidence, not independently re-run here).
- Release archive rebuild/re-sign (external signing key and release publication
  are owner-only; no tag/push/release was performed).

## 5. Performance and operational measurements

Benchmarks (`cargo bench --locked --bench packet --bench reassembly -- --quick`,
Criterion quick single-run range medians, x86_64 Debian 13, Xeon 8573C, Rust 1.101.0):

| Benchmark | Measured |
|---|---:|
| `parse_ethernet_ipv4_tcp_tls` | 28.4 ns [28.02–28.55] |
| `tls_client_hello` | 4.22 µs [4.21–4.27] |
| `http_request` | 566.8 ns [545.5–572.1] |
| `socks5_request` | 105.2 ns [100.9–106.3] |
| `dns_query` | 153.1 ns [149.8–154.0] |
| `engine_packet_existing_flow` | 383.3 ns [381.1–391.9] |
| `tcp_reassembly_in_order_64x1460` | 3.51 µs [3.38–3.54] |
| `tcp_reassembly_out_of_order_64x1460` | 14.92 µs [14.88–14.93] |
| `rules_10_priority_match` | 512.6 ns [510.9–519.7] |

These are short CPU-only `--quick` samples, not line-rate claims; earlier
historical docs table uses different hardware/Rust and predates JA3S/JA4 costs.

Operational measurements:
- Synthetic replay (release binary, 5.009 s): 12 packets / 2,268 B, 6 finalized
  TLS flows, 0 parse/reassembly/drop errors, peak child RSS 19,206,144 B (~18.3 MiB).
- Laboratory passive live loopback (AF_PACKET `lo`, one worker, isolated
  user+network namespace, 10.001 s): 1,188 packets / 123,190 B, 0 capture,
  kernel, queue, parse or reassembly errors; peak RSS 8,724,480 B (~8.3 MiB);
  peak interval CPU 4.01% of one core; peak 104.26 pps / 58,385 bps; capture
  queue high-water 10/2048; 9 unclassified finalized flows; 988 reported UDP
  bounded-window budget exhaustions (not packet loss). Not a long-duration or
  real-network measurement.

## 6. Differential compatibility statistics (refreshed actual reports)

Engines: TShark 4.4.19, Arkime 5.8.1, Zeek 7.0.8, Suricata 7.0.10, Axion 2.0.0.
Fast corpus 3 captures; extended 21 captures (10 local synthetic + 11 external).
Fast used JSON+JSONL agreement (`--axion-output jsonl`).

| Outcome | Fast | Extended |
|---|---:|---:|
| Exact matches | 113 | 4,961 |
| Confirmed Axion discrepancies | 0 | 0 |
| Reference-engine disagreements | 12 | 32 |
| Unsupported fields | 115 | 781 |
| Expected semantic differences | 10 | 78 |
| Invalid or incomplete observations | 0 | 23 |
| Test execution failures | 0 | 0 |
| Reviewed baseline regressions | 0 | 0 |

Extended protocol breakdown (matches / confirmed discrepancies / disagreements):
capture 1,297/0/0; dns 36/0/0; ethernet 432/0/0; flow 234/0/1;
fragmentation 18/0/0; http 12/0/12; icmp 18/0/0; ip 1,687/0/0; proxy 1/0/1;
quic 5/0/1; tcp 1,085/0/0; tls 50/0/16; udp 52/0/0; vlan 32/0/0; vpn 2/0/1.

Unresolved reference disagreements are documented: TShark/Arkime GREASE
signature-algorithm JA4 difference on `tls-grease-sigalg.pcap` (Axion matches
pinned upstream/FoxIO expectation), local Arkime split-ClientHello differences
(Axion matches pinned upstream expectation), missing reference HTTP/TLS fields
on midstream/incomplete/synthetic captures, and a fragment packet-count
difference. Parser field agreement is kept separate from detection metrics;
no detection precision/recall/FPR is claimed.

## 7. Remaining limitations and next steps

- Run the workflows on GitHub Actions and rebuild/sign release archives from
  the final tree before publishing (owner authorization required; never commit
  the signing key).
- Execute real-network 24 h / 72 h / 7-day monitoring on authorized networks
  and label outcomes for detection rates.
- Run the Docker-based differential CI path where a daemon is available
  (native pinned engines were used here); optionally extend corpus fixtures
  where references export additional equivalent fields.
- Resolve or retain reference disagreements by reference-version review when
  upstream engines change GREASE/split-assembly behavior.
- Keep encrypted application inspection out of scope without session keys;
  do not treat fingerprints as proof of malice.
- Previous two-host VPS lab evidence remains historical under `lab/reports/`
  and was not rerun in this continuation.

## 8. Final repository state

Branch `work`, HEAD `44cad91f3b43f4d84895fe4be6bec1f32b35d266`; all changes
remain uncommitted in the working tree (per instruction not to publish/push
main). See `git status --short`; modified files include the previous agent's
73 tracked files, and this continuation added/updated the files described in
the final engineering report (notably TLS HRR fix, differential Arkime fix,
baseline reporting fix, refreshed sanitized reports, documentation/site
content, and this checklist). No release/tag/push was performed.
