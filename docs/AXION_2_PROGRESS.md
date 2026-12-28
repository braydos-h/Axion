# Axion 2.0 progress checkpoint

Last updated: 2026-12-28 (checkpoint before resuming on native WSL 2 Ubuntu 24.04).

## Branch and baseline

- Branch: `feat/axion-2.0` (created from `main` at `b8b7bd0`, version `1.2.0`).
- Baseline: `b8b7bd0` ("Merge pull request #11 from braydos-h/feat/first-boot-web-setup"),
  version `1.2.0`. No tracked local patches existed at start; only untracked
  `AXION_2_MEGA_PROMPT.md` (prompt artifact, intentionally untracked).
- Published release snapshot in repository data remains `v1.0.0`.
- Current HEAD at checkpoint: `4ebc209` (plus pending installer/packaging work).
- Checkpoint debug Linux binary (local `cargo-zigbuild` cross-build, Ubuntu 24.04
  glibc-compatible): `target/x86_64-unknown-linux-gnu/debug/axion`,
  sha256 `80b81663c7e79bc760da7a5732b7f94287b06cf6791a19371afe3ad7f1682ea4`.
  This is a development binary, not a release artifact; version still `1.2.0`.

## Commits completed

1. `2b54548` feat(engine): structured findings, finding-scoped policy and deterministic replay clock.
2. `2bb392b` fix(protocols): bounded SOCKS/HTTP/TLS/VPN parsers, UDP window and flow finalization.
3. `8b67305` feat(policy,api,cli): endpoint policies, readiness, visibility check and nftables helper.
4. `47efc7e` test(quality): exact protocol/stage fixture suite, 10k-flow replay determinism and flow snapshot evidence.
5. `4ebc209` feat(console): quick monitor setup, readiness visibility check, structured findings, endpoint policies and quality import.

## Implemented so far (with evidence)

### Build environment and test execution

- Host WSL is currently unavailable (no installed distro; virtualization disabled).
  Exact blocker: `wsl.exe --status` reports WSL 2 cannot start because virtualization is
  disabled, and `wsl.exe --list --verbose` reports no installed distributions.
- Workaround used for this cycle: local Windows Rust 1.100 with LLVM-MinGW/WinLibs
  and Zig 0.15.1 via `cargo-zigbuild`, cross-compiling Linux test/binaries locally and
  executing them on `oracle` (Ubuntu 24.04, glibc older than `vps` 26.04). No builds
  were run on the VPSs. WSL 2 Ubuntu 24.04 is being enabled by the user; switch to
  native WSL compilation/testing on resume.
- Test harness detail: Linux test binaries were run from a temporary mirror on
  `oracle` with the Windows compile-time paths symlinked so integration tests could
  locate fixtures/embedded assets. This is a workaround for cross-compiling from
  Windows, not needed under native WSL.

### Engine, evidence and policy

- Shared protocol registry `src/protocols/registry.rs` (protocol ID, family, observed
  layer, category, evidence strength, limitation, auto-action eligibility);
  `/api/v1/catalog` now returns the registry and finding/match semantics.
- `Finding` now carries stable protocol/family/layer/direction/handshake stage/
  evidence strength/score/reason codes/limitation/first-seen timestamp/
  auto-action eligibility, propagated through `FlowSnapshot`, `DetectionEvent`,
  webhooks, Decision Trace steps, policy simulation and APIs.
- Finding-scoped rule matching: protocol/category/min-max confidence must be
  satisfied by the same finding. Regression tests cover TLS 0.99 + REALITY 0.20
  against a 0.90 rule in live evaluation/simulation paths. Legacy rules without
  selectors retain documented flow-level confidence semantics.
- Built-in auto-block requires positive, eligible direct-proxy evidence from one
  finding; threshold 0 without evidence no longer blocks; weak heuristics/categories
  never auto-block and noisy-OR aggregation cannot promote them.
- Endpoint policies (`[[endpoint_policies]]`): explicit deny with scope, source,
  owner, expiry, action and rollback/removal; CRUD `/api/v1/endpoint-policies`;
  audit-logged; no protocol-detection credit; explicit allow rules still take
  precedence under `allow_overrides`. Unit tests cover denial, expiry, port/source
  scope, allow precedence and no detection credit.
- Max-flow table and finalized flow records are deterministic (sorted by flow ID)
  for replay; tuple reuse on a new SYN starts a new flow instance and finalizes the
  old one with reason `tuple_reuse`.

### Protocol/flow work

- Replaced reanalysis growth gates: short handshakes/split flights re-evaluate on new
  bytes up to 4 KiB; incomplete parsers re-evaluate on 1 byte including terminators;
  stable long flows retain bounded thresholds.
- SOCKS4/4a validation (terminated user field, sentinel/zero address rules, bounded
  hostname, commands/ports, replies). Unterminated user/hostname is no longer a
  request and cannot auto-block.
- SOCKS5 state tracking across greeting, method selection, RFC 1929 auth outcome
  without retaining secrets, request validation (CONNECT/BIND/UDP ASSOCIATE),
  reply/refusal, and connect/bind/UDP-associate established stages. UDP-only shape
  stays non-auto-block; UDP datagrams retain a bounded 16-datagram window per
  direction plus flattened prefix and drop/truncation counters.
- HTTP/1 framing/header/authority/port/bracketed IPv6 validation, response codes,
  redirect/407 challenge detection, Proxy-Authorization presence without storing
  credentials, absolute-form forwarding as low-confidence structural evidence,
  CONNECT request/success/refusal/inner-TLS stages. Query strings, fragments,
  userinfo, credentials and full sensitive values are stripped from stored targets
  and evidence.
- TLS: multi-record ClientHello/ServerHello parsing, offered vs negotiated version
  fields, GREASE-safe version selection, ALPN/ECH/PSK/HelloRetryRequest metadata,
  pairing of ClientHello + ServerHello, length/truncation guards. Legacy 0x0303
  alone no longer claims TLS 1.3 heuristics.
- Added bounded structural recognition and tests for WireGuard (types 1-4),
  OpenVPN control/data structure, IKEv2/NAT-T, DTLS, SSH banner, ESP.
- Flow snapshots include findings, action transitions, first finding/decision
  timestamps, UDP retention counters and TLS offered/negotiated metadata.
- Replay clock: capture timestamps drive flow duration, reanalysis gates, event
  timestamps, fragment expiry and GC during offline replay; live uses a monotonic
  wall-anchored clock. Missing timestamps inherit previous capture time; backwards
  timestamps clamp monotonically; identical timestamps are valid.
- Streaming evaluator finalizes one record per flow instance on close, idle timeout,
  eviction, tuple reuse and EOF; JSONL export via `axion inspect --jsonl`.
- Telemetry counters exposed for parser truncation, reassembly truncation, flow
  expiration, tuple reuse, ambiguities, budget exhaustion, finalized flows.

### API, CLI, readiness and enforcement helper

- `GET /api/v1/readiness` strict machine-readable readiness (state, ready,
  configured vs effective mode, restart-pending, interface/backend/scope, gateway
  and tunnel visibility warnings, last packet, drops/saturation/errors, checks,
  limitations, SSH forwarding command, next action).
- `POST /api/v1/readiness/test`: harmless UDP visibility probe (loopback
  discard or RFC 5737 TEST-NET-1 destination) reporting packets delta and recovery
  guidance; permitted as safe read-only POST.
- `GET /api/v1/overview` and `/api/status` include configured/effective mode,
  restart-pending reasons, last packet time and new counters.
- `axion doctor` now exits non-zero on failures; new `axion readiness` CLI
  (JSON/text, strict exit) and `axion inspect --jsonl`.
- `inspect --serve` clears `setup_wizard` and uses replay clock/finalizes flows.
- `scripts/install-nfqueue.sh` rewritten: Axion-owned named table with owner record
  and hash conflict detection; preview, validated atomic apply, exact snapshots,
  rollback, remove, status; queues both directions (all TCP/UDP ports by default)
  and optional port ranges; management bypass in both directions incl. custom
  management ports; loopback bypass; optional explicit host-local hooks; fail-open
  default; optional timed arming with detached rollback watchdog and confirm token;
  kernel queue/table counters in status.
- Setup API no longer inherits bootstrap `backend="none"` when omitted.

### Console (embedded `web/`, rebuilt into `src/api/web/`)

- Fixed Setup backend inheritance bug; Quick Monitor primary path with interface
  explanation, SSH forward command/copy, honest token storage copy, Advanced/Cancel,
  post-apply readiness card and visibility check.
- Overview Visibility Check panel, state badges, observed scope/gateway warnings,
  drops/saturation counters, next action, configured/effective mode and
  restart-pending banner.
- Structured findings + handshake/action timeline in FlowDrawer/Detections;
  Decision Trace shows per-step finding protocol/confidence/stage/direction/
  evidence/limitation and “Why allowed?” / “Why blocked?”.
- Policies preview grouped affected flows/service, collateral warning, endpoint
  policy enroll/list/toggle/expiry/rollback UI.
- Detection Quality local JSON import (baseline vs candidate, confusion matrices,
  misses/false alarms, source labels) and local false-positive feedback review
  queue; clearly marked local, not ground truth.
- System small-VPS profile (RSS, flow utilization, budget/reassembly estimates,
  degraded visibility) and redacted diagnostics preserved.

## Verified results at checkpoint

All Rust tests were executed on `oracle` (Ubuntu 24.04.5, x86_64, kernel 7.0.0)
from locally cross-compiled test binaries:

- `axion-lib`: **235 passed, 0 failed** (includes new finding/policy/SOCKS/HTTP/TLS/
  VPN/endpoint-policy/readiness counter/flow tests).
- `flows-test`: **4 passed, 0 failed**.
- `detection_quality-test`: **2 passed, 0 failed**; exact fixture suite **25 cases,
  15 families, auto-block 11/11, control-no-drop 14/14, precision 1.000,
  control accuracy 1.000**. This is a synthetic regression suite, not a real-traffic
  generalization claim.
- `replay-test`: **1 passed**; mixed replay of **10,050+ flow instances** at two
  wall-clock speeds produced identical finalized records/events/protocol counts;
  finalized_total 10,051, zero finalized drops; only 101 direct SOCKS5 flows had
  would-block decisions.
- `cli-test`: **10 passed, 0 failed** (inspect, pcapng, demo isolation, live API,
  read-only workbench, CLI status/rules).
- Web console: `npm run check` 0 errors/0 warnings; `npm test` **8 files, 37 tests
  passed**; `npm run build` succeeded and regenerated `src/api/web/`;
  `node tests/web-ui.cjs` passed (1 JS + 1 CSS asset, 55 source files, bundle
  517.6 KiB).
- `scripts/install-nfqueue.sh`: `bash -n` passed (syntax only; nft behavior not yet
  tested on a kernel).

## Confirmed defects fixed against baseline

- Weak REALITY finding borrowing TLS 0.99 confidence in rule matching.
- Threshold 0 without evidence triggering built-in drop/monitor.
- Short second SOCKS5 flight missing reanalysis threshold.
- UDP first-datagram-only retention.
- SOCKS4 unterminated user reaching request stage/auto-eligible.
- Wall-clock replay non-determinism and clamped active-flow/recent-event reporting.
- Unit forced `--mode monitor` (packaging change completed by installer subagent,
  not yet committed at time of writing).
- Setup inheriting `backend="none"`.
- Weak any-event quality scoring replaced by exact protocol/stage/disposition checks.
- Port-only/loopback SYN enforcement test replaced by new helper (kernel proof still
  pending; see below).

## Active subagent status / pending uncommitted work

- Installer/packaging/signing subagent (`ses_d43c4e695ffe09Nh9bct0kx3lA`) was asked
  to checkpoint. At file inspection it had updated `packaging/axion.service`,
  `packaging/axion.1` and added `scripts/release-manifest.sh`; `install.sh` rewrite
  and installer tests were still in progress. Those changes are **uncommitted** at
  this checkpoint and must be reviewed/completed first on resume.
- Web console subagent (`ses_d43c3f033ffeCTqoEu3LTWbJgu`) completed and its work is
  committed in `4ebc209`.

## Outstanding tasks (not yet done)

1. **WSL switch (user is enabling WSL 2 Ubuntu 24.04, username `bh`)**: on resume
   verify `wsl.exe --status` / `wsl.exe -d Ubuntu-24.04`, install/verify Rust 1.95+,
   build-essential, Node/npm, rustfmt/clippy, shellcheck; copy/sync working tree to
   WSL ext4 while preserving changes; use WSL for all subsequent builds/tests and
   Linux artifacts. Do not store credentials in repo/logs.
2. **Finish installer/packaging/release signing**: complete standalone `install.sh`
   rewrite (embedded assets, signature/manifest verification, Quick Monitor,
   lifecycle/rollback/update/uninstall, lock/private temp, status card, controlled
   traffic test, noninteractive flags), installer tests, `.github` workflow updates,
   docs `RELEASING.md`/`UPGRADING.md`; run `bash -n` and `shellcheck`.
3. **Release signing test**: test manifest generation/signature/verification with
   test keys; public release key is in `packaging/release-key.pub`; private signing
   key generated outside repo at `C:\Users\BH\.axion-release\release-signing-key.pem`
   (protect/rotate; never commit). Release artifacts/manifest/checksums not yet built.
4. **Version 2.0.0**: bump consistently in Cargo.toml/Cargo.lock/web/package.json/man/
   docs/site data/changelog only when ready; currently still 1.2.0.
5. **Lab runner and two-VPS validation**: implement `lab/run.ps1` (preflight, deploy,
   collect, replay, compare, verify-cleanup, cleanup, suites smoke/full, run IDs,
   resumable state, budgets, cleanup watchdog), machine-readable scenario manifest +
   coverage table (P0/P1/P2), real pinned proxy/VPN clients/servers in isolated network
   namespaces on both VPSs with role swap and private peer link if feasible.
   Preflight facts: both hosts root x86_64; `vps` Ubuntu 26.04, 1 CPU, 956 MiB,
   public IP 43.224.183.73; `oracle` Ubuntu 24.04, 2 CPUs, 952 MiB, existing active
   `xray.service` on 443 and `/usr/local/bin/xray` wrapper (do not disturb), public
   egress 158.179.26.62; both have `ip netns`, `nft`, `curl`, `openssl`, `python3`,
   `jq`, `nc`; no `gcc`/`make`/`socat`/`wg`; netns and nft create/delete probes passed;
   oracle->vps UDP works, vps->oracle arbitrary UDP did not arrive (port 22 TCP reachable
   from vps); kernel module/`ip link` WireGuard path still needs verification or use
   isolated on-host namespaces with cross-host marked blocked per prompt allowance.
6. **Flagship VLESS + REALITY + XTLS Vision evaluation**: obtain pinned Xray/3proxy/
   gost/sing-box binaries (lab-only, outside repo), reproduce exact installer-generated
   profile at pinned revision `25cda28` in isolated instance (record lab substitutions),
   real transfer + paired controls, passive/known-endpoint-policy/trusted-context
   evaluations side by side; keep labels isolated; report honest abstentions/recall.
7. **Real enforcement proof**: run rewritten `scripts/install-nfqueue.sh` on VPS in
   isolated forwarded veth/netns path with Axion inline NFQUEUE, protocol-triggered
   deny (e.g. SOCKS5/HTTP CONNECT), same-port benign control, pre/post-block, queue and
   nft counters, monotitor/dry-run/enforce/disarm/rollback/reload/restart/absent
   listener/queue saturation; update `tests/enforcement.rs` + `tests/live_capture.rs`
   (fail when privileged env requires and skips); verify real traffic prevention vs
   timeout. Not yet executed on kernel.
8. **Detection quality / corpus**: real controlled lab sessions (targets: >=100 P0
   sessions/family and >=3,000 benign sessions subject to budget), streaming evaluator
   reports `report.md`/`summary.json`/CSV/JSONL/confusion matrices, baseline vs
   candidate comparison on same captures/policy/holdout, performance metrics
   (latency/CPU/RSS/throughput/loss/queue drops), sanitized evidence paths and
   retention/cleanup; P1/P2 families with explicit blocked/skipped/unsupported reasons.
9. **Docs/site/man/README**: update first screen install command, example config
   (including endpoint_policies), architecture/detection limitations/deployment/
   troubleshooting/API/testing/upgrading/release notes/changelog, man page;
   regenerate site content/data; run site `npm ci/check/test/build/check:links/e2e`;
   verify site claims against engine catalog.
10. **Quality gates still to run**: `cargo fmt --check`, `cargo clippy --all-targets
    --locked -- -D warnings`, `cargo test --locked` native, `cargo bench --no-run
    --locked`, `cargo build --release --locked`, `scripts/smoke-test.sh`, `bash -n`
    and `shellcheck install.sh`, site checks, privileged tests requiring root, browser
    E2E for embedded console, baseline vs candidate release artifact build metadata
    (version/revision/compiler/archive digest/flags) and `--version`/ELF dynamic
    dependency checks on both VPSs. Clippy may flag new warnings (e.g. `family` field,
    unused helpers were cleaned; rerun).
11. **Push/PR**: branch local only; `gh` CLI not authenticated and no push made.
    `AXION_2_MEGA_PROMPT.md` remains untracked.

## Current test failures / known caveats

- No failures in executed Rust/Web suites at checkpoint.
- Not yet run: fmt/clippy/bench/release native build, installer integration tests,
  site suite, privileged enforcement/live capture tests, real lab/VPS tests,
  browser E2E. These are open verification gaps, not passes.
- `scripts/install-nfqueue.sh` nft syntax has only passed `bash -n`; kernel parsing
  of comments/queue flags/port sets and snapshot rollback must be validated on VPS.
- Synthetic fixture precision 1.000 is a deterministic regression suite only; real
  traffic accuracy, REALITY passive detection, collateral rates and performance are
  not yet measured.
