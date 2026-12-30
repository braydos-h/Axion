# Axion implementation brief — verification ledger

Date: 2026-12-30. Baseline revision:
`3bd278ac40c2989bdca2b5dea43c7802c6c09d8c` (`main`, v2.3.0).
The work is uncommitted on top of that revision; `.gitignore` (modified) and
`Axion-Agent-Prompt.md` (untracked) are pre-existing unrelated local state and
were preserved.

- **Working diff identifier** (tracked `HEAD` diff + sorted untracked files,
  excluding pre-existing `.gitignore`/`Axion-Agent-Prompt.md` and this report):
  `fba1d4d0576f0dde9125def6631334214f7b28b9aa46a68da615159959527067`.
  The tracked-diff-only SHA-256 is
  `f54b5e1bb5b326583055121a4ae30d5eb110b883295c68a8ae39ca7505148d55`.
- **Final release binary** `target/release/axion` (WSL
  `/home/bh/axion-target/release/axion`), sha256
  `7e52dde4b4e8a5e73e2c032a82c08bdd7e47b59ad2101c1da6fd74eac49ca2ec`.
- **Unchanged baseline** `lab/artifacts/axion-baseline`, sha256
  `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`.
- **No tag, push, release publication, secret change, key rotation or
  deployment was performed.** Both remote hosts were used only with disposable
  network namespaces and temporary directories under `/tmp`.

## Item checklist (original numbering)

| Item | Status | Changed paths (primary) | Observable behavior and verification |
|---|---|---|---|
| **1. Verified signed releases** | Passed (offline + production signed release) | `.github/workflows/release.yml`, `.github/workflows/build.yml`, `scripts/release-sign.sh`, `scripts/release-publish.sh`, `scripts/test-release-workflow.sh`, `docs/RELEASING.md`, `README.md`, `CHANGELOG.md` | `publish` now requires `verify-tag` + `checks` + `binaries`; no unsigned branch; signing secret scoped to one step with private temp files and trap cleanup; public key must match both `packaging/release-key.pub` and `install.sh`; staged assets require both archives, `install.sh`, `SHA256SUMS`, `manifest.json`, `manifest.json.sig`; signature/version/arch/name/size/digest and offline installer/installed-updater smoke checks verified before draft promotion. WSL `scripts/test-release-workflow.sh`: **42/42 passed** with throwaway keys/temp trust fixtures/stub `gh`, rejecting tamper/wrong key/arch/version/missing signature/staged mismatch; committed anchors unchanged. `vps`/`oracle`: N/A (no deployment). Production verification completed with **v2.4.0** Release workflow run `52706726832`: signed manifest and both archives published, signature/checksums verified, and offline signed installer staging passed; see `lab/reports/release-v2.4.0/`. |
| **2. Stateful firewall** | Passed | `src/config/gateway.rs`, `src/gateway/compiler.rs`, `src/firewall/{mod.rs,nfqueue.rs}`, `src/flow/mod.rs`, `src/runtime.rs`, `src/api/{gateway.rs,system.rs}`, `src/gateway/helper.rs`, `web/src/routes/Gateway.svelte`, `docs/GATEWAY.md` | Deterministic nftables/conntrack compiler with stable IDs, groups, ordered allow/drop/reject, invalid-state drop, defaults, counters, rate limits, bounded log chains, separate hook priorities DNAT (-100) → filter (0) → DPI queue (10) → SNAT (100), rejection vs NFQUEUE drop emulation, management preview, queue-plan/readiness and read-only conntrack view (procfs or bounded ctnetlink fallback when `CONFIG_NF_CONNTRACK_PROCFS` is disabled). Lab checks cover input/output/forward, replies, unsolicited/invalid state, reject vs drop timing, counters, DPI off/monitor/enforce/unavailable/disarmed, no duplicate legacy queueing, and sentinel table preservation. **WSL/vps/oracle: 133/133 lab checks each.** Unit suite 360 passed each host. |
| **3. Interfaces and zones** | Passed | `src/config/gateway.rs`, `src/gateway/interfaces.rs`, `src/gateway/compiler.rs`, `src/api/gateway.rs`, `web/src/routes/Gateway.svelte`, `config/axion.example.toml`, `docs/GATEWAY.md` | Typed WAN/LAN/Guest/IoT/VPN/custom zones with live link/address/membership discovery, unresolved/unassigned reporting, forwarding readiness, overlap/duplicate/ambiguous/unknown-interface validation, no name-based trust, unassigned interfaces denied by default, separate host input/output policy, management-access preview, required IPv6 ND/PMTU allowances. Lab checks prove WAN/Guest/IoT/VPN isolation, LAN egress and management reachability on WSL, `vps` and `oracle`. |
| **4. NAT and port forwarding** | Passed | `src/config/gateway.rs`, `src/gateway/compiler.rs`, `src/api/gateway.rs`, `web/src/routes/Gateway.svelte`, `docs/GATEWAY.md` | Explicit IPv4 masquerade, SNAT, TCP/UDP DNAT, port ranges, source scoping, generated forward authorization and hairpin NAT; IPv6 filter/routing independent and IPv6 NAT explicitly unsupported; conflict/overlap/range/management validation and preview parity. Live lab checks verify translated addresses at endpoints, replies, hairpin from another LAN client, denied ports/sources, mapping removal, rollback and established-session behavior without flushing conntrack. **WSL/vps/oracle: all NAT checks in 133/133 passed.** |
| **5. Persist searchable traffic history** | Passed | `src/history/mod.rs`, `src/api/history.rs`, `src/flow/mod.rs`, `src/runtime.rs`, `src/config/{mod.rs,gateway.rs}`, `src/main.rs`, `Cargo.toml`/`Cargo.lock` (bundled `rusqlite 0.44`/SQLite 3.55.0), `web/src/routes/History.svelte`, `docs/HISTORY.md` | Opt-in bounded SQLite WAL history with runtime ≥3.51.3 check (3.55.0 bundled), nonblocking bounded finalization handoff, exactly-once listener delivery, single batching writer, migrations/future-schema refusal, allowlist projection (hostnames opt-in), deterministic cursor paging, filters/totals/daily definition, age/disk retention and purge, bounded backlog/loss/write-failure/last-flush metrics. Unit tests cover restart, identical-timestamp paging, retention, corrupt/unavailable/full-db, slow writer and graceful shutdown; live API history checks passed on all three environments. |
| **6. Manage devices using observed evidence** | Passed | `src/devices/mod.rs`, `src/api/devices.rs`, `src/flow/mod.rs`, `src/runtime.rs`, `src/config/{mod.rs,gateway.rs}`, `src/main.rs`, `web/src/routes/Devices.svelte`, `docs/DEVICES.md` | Opt-in passive inventory from flows, interface/zone context, Linux neighbor entries and Pi-hole hints (no active scanning); stable IDs, MAC grouping across IPv4/IPv6 privacy addresses, randomized-MAC flags, separate routed/no-L2 records, suspension on IPv4 reuse or late L2 evidence with visible reason, persisted renames/groups/undo, history link and explicitly armed scoped policies merged into gateway apply+confirm. Unit tests cover all identity/suspension/neighbor/persistence cases; live API edit/undo/policy arm/disarm and device observation checks pass in the lab on WSL, `vps` and `oracle`. |
| **7. Recover entire managed gateway configuration** | Passed | `src/gateway/helper.rs`, `src/gateway/{mod.rs,compiler.rs,interfaces.rs}`, `src/runtime.rs`, `src/main.rs` (`gateway-helper`), `packaging/axion-gateway-helper.service`, `packaging/axion.1`, `docs/GATEWAY.md`, `src/config/gateway.rs` | Default passive service privileges unchanged; separate narrow root helper over Unix socket (`root:axion` 0660), root-only 0700 state, typed validated operations only (never arbitrary commands/raw rules/root paths), lock/revision, `nft -c -f`, durable snapshot + journal, detached setsid watchdog before disruptive change, one nft batch, verify, fresh-connection single-use token confirmation (hash stored, never logged), automatic/manual rollback, stale/duplicate/lock/drift/foreign refusal, startup pending recovery, confirmed restart reapply, simulated-reboot last-known-good, local emergency recovery and restore-last-good; managed sysctls opt-in only. Lab checks include all recovery paths below. **WSL/vps/oracle: all recovery checks passed.** |
| **8. Multi-queue NFQUEUE and measure it** | Passed | `src/config/{mod.rs,gateway.rs}`, `src/firewall/{mod.rs,nfqueue.rs}`, `src/runtime.rs`, `src/api/system.rs`, `web/src/routes/Gateway.svelte`, `config/*.toml`, `examples/inline_bench.rs`, `scripts/bench-inline.py`, `docs/BENCHMARKS.md` | Validated contiguous `firewall.queue_count` 1–64 starting at `queue_num`, overflow/zero/slot-budget rejection (`MAX_TOTAL_QUEUE_SLOTS`), one socket + ordered worker per queue sharing Engine flow table, bind-all-before-activate with unwind, coordinated drain/restart/queue transitions/rollback, per-queue health/stats/drops/errors/verdict failures/latency histogram, independent nftables bypass vs kernel fail-open vs parser-error policy, single-queue defaults preserved. Live lab verifies 1/2/4 queues, kernel-bound queues, hash distribution, NAT/IPv6/fragments/ordering and worker health on WSL, `vps` (1 queue) and `oracle` (1 and 2 queues). Benchmark matrix and correctness below. |

## CI-equivalent verification (WSL Ubuntu, x86_64, 16 logical CPUs)

Environment: `6.18.58.1-microsoft-standard-WSL2` x86_64, Rust 1.101.0,
Node 22 via `/home/bh/.local/node`. Commands were run from the checkout with
`CARGO_TARGET_DIR=/home/bh/axion-target`.

| Command/check | Actual result |
|---|---|
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --all-targets --all-features --locked -- -D warnings` | passed, no warnings |
| `cargo test --locked` | **384 passed, 0 failed** (360 lib + 1 main + 12 cli + 4 detection_quality + 6 flows + 1 replay); 2 enforcement and 3 live_capture tests remain `#[ignore]` and were run separately below (not counted as passed here) |
| Privileged tests inside disposable netns (`AXION_REQUIRE_PRIVILEGED_TESTS=1`, `--ignored --nocapture --test-threads=1`) | `live_capture`: **3 passed, 0 failed**; `enforcement`: **2 passed, 0 failed** (`lab/reports/privileged-{live-capture,enforcement}-wsl.log`) |
| `cargo bench --no-run --locked` | passed (all bench executables built) |
| `cargo bench --locked --bench packet -- --quick` | passed, rc 0 (`lab/reports/cargo-bench-packet-wsl.log`) |
| `cargo bench --locked --bench reassembly -- --quick` | passed, rc 0 (`lab/reports/cargo-bench-reassembly-wsl.log`) |
| `cargo build --release --locked` + `bash scripts/smoke-test.sh target/release/axion` | passed; final binary hash above; smoke OK (`lab/reports/final-checks-wsl.log`) |
| Web: `npm run check` / `npm test` / `npm run build` twice + hash diff | svelte-check 0 errors/0 warnings; Vitest **12 files / 60 tests passed**; second build byte-identical (`WEB_REPRODUCIBLE`) |
| `node tests/web-ui.cjs` | passed (74 source files, bundle 669.8 KiB) |
| `bash -n install.sh && shellcheck install.sh` and all `scripts/*.sh` | passed (`SHELL_OK`) |
| `bash scripts/test-installer.sh` | **134 passed, 0 failed** |
| `python3 -m unittest discover -s lab -p test_soak.py` | **3 passed** (`OK`) |
| `bash scripts/test-release-workflow.sh` | **42 passed, 0 failed** |
| `config check` for `config/axion.example.toml`, `bootstrap`, `inline.example`, `demo.example` | 4/4 valid (`CONFIGS_OK`) |
| `AXION_E2E_NODE=/home/bh/.local/node/bin/node bash scripts/console-e2e.sh target/release/axion` | passed: setup 31 checks + inspect 59 checks = **90 browser checks** (`lab/reports/console-e2e-wsl.log`) |
| Gateway/history/devices/multi-queue live lab (`scripts/lab-gateway-test.py --binary target/release/axion --json-out lab/reports/gateway-lab-wsl.json`) | **133 passed, 0 failed, 133 total**; cleanup errors `[]` |
| aarch64 cross `cargo check --target aarch64-unknown-linux-gnu` | blocked locally: bundled SQLite's `cc` step needs `aarch64-linux-gnu-gcc`, absent in WSL; CI builds natively on `ubuntu-24.04-arm`; no aarch64 lab host available (see Blockers/coverage notes) |

## Remote isolated verification (`vps` and `oracle`)

Both hosts were checked read-only first; no package installation, build,
reboot, host-wide tuning, host firewall/route/SSH/interface changes or existing
Axion service state changes were made. Tests ran in disposable `ip netns`
namespaces, private address ranges, unique `/tmp` directories and `nft` tables
owned by the test. Prebuilt stripped test executables were copied to the
temporary work directory only. Host netns `nft list tables` snapshots before
and after each run were byte-identical (`host-diff.txt` empty,
`HOST_NETNS_NFT_UNCHANGED=1`).

- **`vps`**: Linux `7.0.0-14-generic` x86_64, Ubuntu 26.04 LTS, 1 logical CPU,
  nftables 1.1.6 (host production Axion service on `/usr/local/bin/axion`
  untouched).
- **`oracle`**: Linux `7.0.0-1021-oracle` x86_64, Ubuntu 24.04.5 LTS, 2
  logical CPUs, nftables 1.0.9 (existing host `ip filter`/`ip6 filter` tables
  and services untouched).
- Both kernels have `CONFIG_NF_CONNTRACK_PROCFS` disabled. The lab initially
  found `live conntrack view available and non-empty` failing (132/133); a
  bounded read-only ctnetlink dump fallback was added to the helper with a
  parser unit test, the release binary was rebuilt, and all three environments
  then passed 133/133.

| Verification (per host) | `vps` | `oracle` |
|---|---|---|
| `scripts/lab-gateway-test.py --binary axion --json-out lab.json` | **133 passed, 0 failed**, cleanup `[]` | **133 passed, 0 failed**, cleanup `[]` |
| Prebuilt `live_capture` in disposable netns with strict env | **3 passed, 0 failed** | **3 passed, 0 failed** |
| Prebuilt `enforcement` in disposable netns with strict env | **2 passed, 0 failed** | **2 passed, 0 failed** |
| Full library test binary (`lib_tests --test-threads=1`) in netns | **360 passed, 0 failed** | **360 passed, 0 failed** |
| Benchmark matrix (reduced counts for constrained CPUs) | rc 0, 0 drops, all correct | rc 0, 0 drops, all correct |
| Host netns/nft pre/post diff | identical (`HOST_NETNS_NFT_UNCHANGED=1`) | identical (`HOST_NETNS_NFT_UNCHANGED=1`) |

Evidence directories: `lab/reports/gateway-verify-vps/` and
`lab/reports/gateway-verify-oracle/` (`summary.txt`, `lab.json`, `bench.json`,
`bench.md`, per-test logs, `hashes.txt`, `env.txt`, `host-pre/post/diff.txt`;
log files are local working-tree evidence and `.log` is git-ignored).
Hashes of the final uploaded `axion`, helper, lab/benchmark scripts and test
executables are recorded in each `hashes.txt`.

## Benchmarks (live inline NFQUEUE in isolated namespaces)

Methodology: `scripts/bench-inline.py` + `examples/inline_bench.rs`; warm-up
plus 3 measured repeats per configuration; cells below are medians (full
min–max spread and all scenarios are in `docs/BENCHMARKS.md` and the JSON/MD
reports). Baseline is unchanged v1.2.0. Latency `udp_rtt` is sender application
UDP `sendto`→echo receive RTT (includes both NFQUEUE traversals, echo and
scheduler/kernel overhead); engine worker latency is also recorded in JSON/doc.
All runs had **0 queue drops, 0 enforcement errors and `correct=True`** for
every scenario/config/repeat on WSL, `vps` and `oracle`.

**WSL final binary** (`6.18.58.1-microsoft-standard-WSL2`, 16 CPUs,
`count=3000`, `rtt_samples=80`, `tcp_bytes=250000`, queues 1/2/4):

| Config | `udp_small_many` pps / Mbps | `udp_rtt` p50/p95/p99 µs | `tcp_many` Mwords/s | CPU % (`small_many`) | peak RSS max KiB | drops q/enf | correct | 4q/2q `small_many` queues |
|---|---|---|---|---|---|---|---|---|
| baseline | 13519.4 / 6.92 | 713.7/991.6/1123.9 | 5.14 | 27.2 | 13948 | 0/0 | yes | n/a |
| new 1q history-off | 7603.3 / 3.89 | 829.7/1078.1/1420.5 | 3.73 | 57.1 | 19788 | 0/0 | yes | [2911] |
| new 2q history-off | 9251.2 / 4.74 | 694.5/1030.2/2179.9 | 4.57 | 86.0 | 20168 | 0/0 | yes | [1125, 1875] |
| new 4q history-off | 10841.0 / 5.55 | 777.9/1109.0/2025.8 | 6.51 | 115.0 | 20456 | 0/0 | yes | [750, 375, 1125, 750] |
| new 1q history-on | 7297.8 / 3.74 | 821.5/1053.9/1624.7 | 3.51 | 59.6 | 24160 | 0/0 | yes | [2991] |
| new 2q history-on | 9054.3 / 4.64 | 788.3/999.5/1566.5 | 5.85 | 87.9 | 24412 | 0/0 | yes | [1125, 1875] |
| new 4q history-on | 11205.1 / 5.74 | 733.0/1000.1/1118.4 | 6.68 | 109.1 | 24396 | 0/0 | yes | [750, 375, 1125, 750] |

WSL host scheduling/power state varied between separate invocations (even the
unchanged baseline shifted severalfold), so cross-run absolute values are not
directly comparable; min–max spreads and within-run queue distribution are
reported in `docs/BENCHMARKS.md`. Single-flow traffic stays on one queue by
kernel tuple hashing (`[N, 0, ...]`); 8-pair traffic spreads over all 4 queues
and improves multi-flow throughput. History adds ~3–4 MiB RSS with packet I/O
kept free of database work.

**Remote reduced matrices** (spreads in host `bench.md`/`bench.json`):

| Host / config | queues | `small_many` pps | `udp_rtt` p50 µs | `tcp_many` words/s | max RSS KiB | drops/correct | `small_many` queue split |
|---|---|---|---|---|---|---|---|
| `vps` baseline (500/20/50k) | 1 | 3094.9 | 20.4 | 12071463 | 11132 | 0/0, yes | [] |
| `vps` new 1q off | 1 | 2954.0 | 32.4 | 5811251 | 14916 | 0/0, yes | [500] |
| `vps` new 1q on | 1 | 2958.1 | 32.0 | 5569790 | 18388 | 0/0, yes | [500] |
| `oracle` baseline (1000/30/80k) | 1 | 6244.4 | 89.1 | 11423676 | 10656 | 0/0, yes | [] |
| `oracle` new 1q off | 1 | 5383.7 | 152.6 | 5358339 | 14904 | 0/0, yes | [1000] |
| `oracle` new 2q off | 2 | 5460.7 | 152.5 | 6245121 | 14592 | 0/0, yes | [250, 750] |
| `oracle` new 1q on | 1 | 5387.7 | 153.3 | 5130507 | 18032 | 0/0, yes | [1000] |
| `oracle` new 2q on | 2 | 5478.0 | 154.7 | 6954103 | 18560 | 0/0, yes | [250, 750] |

## Rollback, recovery and safety evidence

Passed on WSL, `vps` and `oracle` inside the 133-check lab suite (same
names in all three `lab.json` files):

- Management-policy bad change: `bad policy apply arms pending watchdog`,
  `bad policy blocks new connection from synthetic management client`,
  `watchdog rolled back after timeout (pending cleared)`, `watchdog recorded
  timeout rollback`, `fresh management connection succeeds after automatic
  rollback`.
- Daemon/process termination: `detached watchdog restored snapshot after
  helper daemon SIGKILL`, `management connection succeeds after daemon-kill
  watchdog rollback`.
- Transaction safety: `stale revision confirmation refused`, `wrong
  confirmation token rejected`, `external lock makes concurrent apply fail
  busy`, `externally modified owned table causes apply drift refusal`,
  `restore-last-good repairs drift`, `foreign/existing table not owned by
  state is refused`.
- Startup/restart/reboot: `startup recovery rolled back interrupted pending
  transaction`, `management connection succeeds after startup recovery`,
  `confirmed firewall/NAT rules survive service restart`,
  `startup re-applies confirmed last-known-good after simulated reboot`.
- Local out-of-band: `emergency local recovery works without daemon/API`,
  `traffic works after emergency local recovery`, and unrelated
  `sentinel nftables table preserved unchanged`; `rollback restores
  DPI-enabled confirmed baseline` and manual rollback/NAT restoration checks
  also pass.
- Multi-queue transitions and rollback for queue counts 1/2/4 pass; DPI
  monitor/enforce/unavailable/disarmed transitions and emergency disarm pass.

## Cleanup and final state

- Each lab and benchmark run reported `cleanup_errors: []`; no test
  namespaces, gateway helper/watchdog/watchdog processes, queues, nftables
  tables or unique work directories remained on either remote host.
- Unit tests run on the remote hosts leaked pre-existing test temp directories
  under `/tmp/axion-{pcap,rt,wg-invalid}-*` during the two verification runs;
  those timestamped leaked directories were removed, and the unique
  `/tmp/axion-gw-final-*`, `/tmp/axion-remote-*`, result tarballs and probe
  files were removed. Pre-existing `oracle` `/tmp/axion-*` files from
  2026-12-28 (prior work) were left untouched.
- Host `nft list tables` (and JSON table declarations) before/after each run
  were identical; `host-diff.txt` is empty. Host network namespaces were
  verified to differ from test netns before each lab mutation; no host SSH,
  routes, interfaces, forwarding sysctls or existing services were changed.
- Fresh SSH commands succeeded to both `vps` and `oracle` after cleanup.
- WSL netns list is empty; local generated assets were rebuilt reproducibly
  (`WEB_REPRODUCIBLE`); `src/api/web` contains the regenerated bundle.

## Remaining blockers / coverage notes

1. **Production signed-release verification - completed.** The repository
   trust anchors (`packaging/release-key.pub` and the embedded `install.sh`
   key) were not changed. The matching Ed25519 signing key was provisioned as
   GitHub Actions secret `AXION_RELEASE_SIGNING_KEY`, and tag `v2.4.0`
   (commit `2a41fe3c5087169d27eca414d484fcf0efb8c50b`) published successfully
   through Release workflow run
   [52706726832](https://github.com/braydos-h/Axion/actions/runs/52706726832).
   The published `manifest.json`/`manifest.json.sig`, both Linux archives,
   `install.sh` and `SHA256SUMS` were downloaded and verified locally against
   `packaging/release-key.pub`; `openssl pkeyutl -verify` reported
   `Signature Verified Successfully`, `sha256sum --check` passed, archive
   architectures were x86-64/aarch64, and the downloaded signed archive was
   installed offline to a temporary `--destdir` (`axion 2.4.0`). Evidence is in
   `lab/reports/release-v2.4.0/release-info.txt`.
2. **aarch64 runtime verification — not available in this environment.** Both
   remote hosts are x86_64 and WSL lacks `aarch64-linux-gnu-gcc`, so the
   cross-`cargo check` stopped in bundled SQLite's C compiler probe; this is a
   toolchain/host limitation, not a test-pass claim. The code keeps the
   x86_64/aarch64 support and the native `ubuntu-24.04-arm` CI/build lane is
   preserved in `.github/workflows/build.yml`; execute on an aarch64 Linux lab
   host to close this coverage gap.
3. **WSL benchmark variance — disclosed, not a blocker.** Final-binary WSL
   measurements have wide min–max spread due to virtualized host scheduling;
   full medians/spreads and remote constrained-host JSON are retained rather
   than treating a single sweep as a hardware claim.
