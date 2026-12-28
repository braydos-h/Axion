# Axion 2.0 progress, verification ledger and handover

Last updated: 2026-12-29 (overnight autonomous implementation and validation).

## Release state

- Branch: `feat/axion-2.0`, based on `main` at `b8b7bd0` (v1.2.0).
- Version: **2.0.0 prepared, not published**. `Cargo.toml`/console/config/docs
  identify the build as 2.0.0; the public site's latest-published snapshot
  remains v1.0.0 until the owner tags and publishes a release.
- No tag, push, merge, public dashboard exposure or production enforcement
  change was performed. `gh` is unauthenticated in this environment, so no PR
  was opened by the agent.
- Final release archive/manifest/checksums and exact hashes are recorded in
  `dist/` (git-ignored) and in the final handover message. The signing key
  remains outside the repository at
  `C:\Users\BH\.axion-release\release-signing-key.pem`; `packaging/release-key.pub`
  matches it.

## Verification ledger (actual results)

Commands were run in WSL 2 Ubuntu with native Rust/Node toolchains and Linux
artifacts stored on the Linux filesystem.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --all-targets --locked -- -D warnings` | passed (no warnings) |
| `cargo test --locked` | passed: 243 lib + 1 main + 10 `cli` + 2 `detection_quality` + 4 `flows` + 1 `replay`; privileged-ignored tests `enforcement` 1 and `live_capture` 3 are run separately below |
| Privileged WSL tests (`AXION_REQUIRE_PRIVILEGED_TESTS=1`) | `live_capture`: 3 passed; `enforcement`: 1 passed (real AF_PACKET/libpcap/NFQUEUE; strict mode fails rather than skips) |
| `cargo bench --no-run --locked` | passed |
| `cargo build --release --locked` + `scripts/smoke-test.sh` | passed (embedded console, offline pcap inspect, detection fixture, API/read-only checks) |
| Linux release cross-builds (`cargo zigbuild --target ...gnu.2.28`) | x86_64 binary sha256 `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`; aarch64 binary sha256 `c35bd848c830170b649e7beba98cc50943d225843330403a48dba73cf26fc440` |
| Web console | `npm run check` 0 errors/0 warnings; `npm test` 9 files/41 tests passed; WSL build reproduced `src/api/web` byte-identically; `node tests/web-ui.cjs` passed |
| Public site (`site/`) | `npm ci`; `prepare:content` 16 guides/232 search sections; `npm run check` 0 errors/0 warnings; `npm test` 52 passed; `npm run build`; `check:links` 25 HTML files/2,697 internal references/776 fragments; `npm run test:e2e` 54 passed; manual browser review 69/69 passed before final doc-only wording edits (content regenerated and rechecked for final docs) |
| Console browser E2E (`scripts/console-e2e.sh lab/artifacts/axion`) | setup 25 checks + inspect 47 checks passed, including raw-config arming confirmation, Detection Quality lab-summary import, keyboard/focus trap, WCAG AA contrast and 390 px mobile navigation/drawer |
| Shell scripts | `bash -n` and `shellcheck install.sh scripts/*.sh` passed |
| Installer tests (`scripts/test-installer.sh`) | 93 passed, 0 failed (standalone offline staging, archive signature/digest rejection, rollback, symlink/ownership hardening, setuid/world-write stripping, purge behavior) |
| Live WSL systemd lifecycle | actual install (systemd active, loopback-only `127.0.0.1:8787`, config `0770 root:axion`, binary `0755`, token `0600`, readiness/visibility probe), API config PUT (backup + hot apply), update preserving config, rollback restoring/restarting, uninstall/purge removing user/config/state/installer snapshots, cleanup verified |
| Signed release packaging + archive live WSL test | final x86_64/aarch64 archives built and hashed, Ed25519 `manifest.json`/`.sig` signed with the external release key and verified against `packaging/release-key.pub`, `SHA256SUMS` verified, archive smoke tests (`axion --version`, `config example`, `doctor --json`, arm ELF check) passed, standalone offline archive install into a temp `--destdir` passed with token never printed, and live WSL systemd archive install (signed-manifest verification, active service, loopback-only `127.0.0.1:8787`, readiness/visibility probe, config writable, embedded console, `--uninstall --purge` cleanup) passed. Exact hashes and source commit are in `lab/reports/release-v2.0.0/release-info.txt`; files are under git-ignored `dist/` and committed evidence `lab/reports/release-v2.0.0/` |
| Real-traffic two-VPS lab | see below; final candidate full run recorded in `lab/reports/` and `lab/coverage.md` |

### Real-traffic two-VPS evidence

Both owner-authorized VPSs (`vps` Ubuntu 26.04, `oracle` Ubuntu 24.04.5 with
existing production xray on 443 untouched) ran isolated network namespaces
(client -> gateway -> server/origin) with pinned gost 3.3.3, Xray 26.3.27,
sing-box 1.14.11, Caddy 2.11.9, curl/Python and the pinned installer-generator
REALITY reference. Cross-host private peer link remains blocked (no pinned
WireGuard tools; vps->oracle arbitrary UDP unreachable); on-host isolation is
used on both hosts and cleanup verified after every run (no namespaces/processes
left, routes/nft/ssh/existing xray unchanged).

- **Baseline full run** `axion2-baseline-full-20261228T235338Z` (baseline v1.2.0
  binary sha256 `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e`,
  3,724 cases/host, `--baseline-settle-ms 800` because v1.2.0 lacks
  `MSG_WAITFORONE`): both hosts completed, cleanup ok. Baseline binary default
  block confusion matrix TP=405/406, FP=0, TN=3314, FN=2/1 per host; v1.2.0
  lacks readiness/export/endpoint-policy/enforcement arm APIs, recorded as
  `unsupported_baseline` rather than silent passes. Baseline `http_proxy`
  detection finds only 2/206 aggregate common sessions vs candidate 206/206.
- **Expanded smoke run** `axion2-smoke-expanded-20261229T014901Z` (final
  candidate binary `b9760fe...`): both hosts 43 cases, completed, cleanup ok,
  0 regressions, TP=16 FP=0 TN=24 FN=0 per host. New real-traffic cases passed:
  SOCKS4 nonempty userid/refusal/truncated control; SOCKS5 method refusal,
  IPv6 target, gost/xray BIND refusals, UDP ASSOCIATE + real UDP echo datagrams;
  HTTP forward persistent/refusal/407 auth retry (no credential leak); CONNECT
  407/refusal/bracketed IPv6/incomplete control; TLS 1.2; VLESS TLS, Trojan
  TLS and Shadowsocks AEAD transfers (client+origin verified) with honest
  abstention/opaque behaviour; enforcement dry/armed/same-port benign/disarm/
  nft exact rollback; endpoint-policy deny/rollback/no-protocol-credit/collateral
  and trusted-context correlation + missing-data control all passed.
- **Final candidate full run** `axion2-full-expanded-20261229T015359Z` (final
  binary `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d`):
  both hosts completed 3,743 cases each, cleanup verified (no namespaces/
  processes left, host routes/nft/ssh and oracle existing xray unchanged),
  zero flagged regressions. Requested full-extension targets were met on both
  hosts (100 sessions per each of 7 direct-P0 families + 3,000 benign =
  1,500 HTTP/750 HTTPS/750 DNS), plus 43 expanded smoke scenarios per host.
  Binary default-block confusion per host TP=416 FP=0 TN=3324 FN=0; expected
  direct-proxy auto-blocks 100/family/host in `auto_blocked_expected`, with
  zero `unintended_block`. Endpoint-policy pre/deny/rollback/no-protocol-credit/
  collateral, trusted-context 3 correlated + missing-data control, dry-run,
  armed NFQUEUE actual drop/recovery, same-port benign pass, disarm and exact
  nft rollback all passed on both hosts.
- **Baseline comparison** (scenario-name intersection across 33 common
  scenarios; 20 candidate-only expanded scenarios / 40 cases reported
  separately): aggregate both hosts baseline TP=811 FP=0 TN=6628 FN=3,
  candidate TP=814 FP=0 TN=6628 FN=0; no regressions; improvements in HTTP
  forward proxy/control and a few baseline benign/HTTP/DNS misses. Final
  resource observations: Axion RSS ~11–39 MiB (VmHWM ~36–39 MiB) on the ~1 GiB
  VPSs; curl latency p50 ~14–18 ms, p95 ~25–53 ms, p99 ~4 s including the
  intentional endpoint-policy timeout. Reports: `lab/reports/axion2-full-expanded-20261229T015359Z/`,
  `lab/reports/axion2-smoke-expanded-20261229T014901Z/`,
  `lab/reports/axion2-baseline-full-20261228T235338Z/`; summary in
  `lab/coverage.md`.

Detailed scenario coverage, blocked/unsupported families, next steps and
resource/latency observations are in `docs/TESTING.md` and `lab/coverage.md`;
machine-readable variants are in `lab/scenarios.json`.

## Implemented changes in this overnight cycle (on top of the earlier 2.0 work)

### Security, installer and release hardening

- Installer backups/snapshots moved outside the service-writable state dir to
  root-only `/var/lib/axion-install-backups` (0700 root:root, symlink/owner/mode
  validation, staged rollback checks); fresh install sets `/etc/axion`
  `0770 root:axion` for console editing while staged/read-only installs remain
  `0750`; installed binary is always sanitized `0755` (no setuid/setgid/sticky/
  world-write); purge archives (0600) and removes config, state and installer
  snapshots; failed fresh install removes its directories/user/group; readiness
  JSON helpers are safe under `set -euo pipefail` with null/missing fields.
- `scripts/install-nfqueue.sh`: root-only default state `/var/lib/axion-nft`
  with ownership/symlink/permission checks, empty owner hash rejected, snapshot
  validation, `--status` hides tokens, management bypass only destination
  management ports (no `tcp sport` exemption).
- Engine management bypass is flow-direction aware (only server/destination
  TCP management ports plus bypass CIDRs); malformed/unsupported L3 payloads
  fail closed in NFQUEUE enforce mode and are counted; dead verdict loop revokes
  enforcement capability, returns to monitor and reports readiness error;
  incomplete HTTP CONNECT headers are never auto-action eligible; setup requires
  loopback Host + loopback peer and rejects forwarding headers, restoring prior
  config on failure; `/api/v1/session` validates Host.
- Webhook URL validation rejects userinfo/fragments and redacts transport
  errors/URLs; CSPRNG uses OS getrandom and fails closed; API token minimum 12
  chars enforced; audit log rotates in-process past 10 MiB; release workflow
  removes staged signing key; docs use token-safe examples and document the
  token/capability/backup limitations.

### Performance, reliability and correctness

- Classification reanalysis bounded to 64 KiB per direction and bounded runs;
  UDP retains a length window without duplicate byte copies; TCP reassembly
  pending-segment cap/budget; fragment expiry throttled and counters wired.
- Non-blocking capture queue sends with immediate drops and kernel
  AF_PACKET/pcap drop counters; capture buffers reused without per-packet zero
  fill; batched flow eviction to 90% low watermark with freshness checks,
  atomic tuple-reuse reset and reuse/eviction metrics; small-VPS profile from
  `/proc/meminfo` in readiness, diagnostics and System UI (advisory, pinned
  max flows/reassembly/queue/event/history recommendations and warning).
- Readiness/API expose finalized flow/event/fragment/reuse/drop counters;
  `pcap_file` runtime uses replay clock and single worker; PCAP Lab reports cap
  flows/flow_records by limit, pcapng interfaces cap 64, job detail shares
  `Arc<InspectReport>`; `decode_chunked` guards integer overflow/invalid sizes.
- Live status SSE stream count capped; Pi-hole correlation skipped when empty;
  flow snapshots limited where possible. Remaining honest limitation: full
  flow/event list/export still snapshot the bounded in-memory table and sort in
  a blocking task (not streamed), and rule hot-path allocation cleanup /
  config apply blocking remain future optimizations.

### Console UX/accessibility/quality

- Overview first-screen answer cards ("Am I seeing traffic?", "What was
  detected?", "What would happen if I enabled blocking?"), visibility result
  moved near top, SSE `connected` no longer conflated with HTTP polling.
- Raw TOML apply now requires a confirmation modal listing changed sections and
  risk, with a dedicated danger "Confirm and arm enforcement" path.
- Rule `expires_ms` (time-limited rules; expired rules skipped with Decision
  Trace "rule expired") in backend, config, API and RuleEditor/Policies UI.
- Detection Quality parser/UI imports real Axion two-VPS lab summaries (hosts,
  baseline comparison, family notes, regressions); local false-positive
  feedback review + JSON export; PCAP Lab read-only dropzone guards/ARIA tabs.
- Accessibility/UX: WCAG AA dark/light contrast tokens, mobile sidebar
  visibility/focus/Escape/aria-expanded, command-palette focus trap/restore,
  Setup accessible switches/mode buttons/result heading/retry sign-in, Policies
  dirty-refresh/beforeunload/live backup refresh/inline apply errors/stale
  simulation source, Flows/Detections filters and generation sequencing,
  Detections drawer detail-only/retry, FlowDrawer handshake stage timeline and
  strongest-evidence callout, System/PcapLab ARIA tabs, Integrations stale
  test state, Support bundle/format helpers.

### Lab, docs and site

- Expanded two-VPS harness: baseline compatibility (legacy flow/event API
  fallback, legacy finding synthesis, `--baseline-settle-ms`, unsupported
  API status), SOCKS4/5 raw clients/refusals/IPv6/BIND/UDP, HTTP variants,
  TLS 1.2, VLESS TLS/Trojan/Shadowsocks via pinned Xray, IPv6/UDP origins,
  alternate REALITY scenario, resource/latency samples, full-extension counts
  vs targets, scenario-name-intersection baseline comparison with candidate-only
  scenarios separated, regression reproduction list, cleanup verification.
- `lab/scenarios.json` and `lab/coverage.md` document supported/partial/
  blocked/unsupported families and next steps; `docs/TESTING.md`, API/RULES/
  CONSOLE/DEPLOYMENT/SECURITY/UPGRADING/RELEASING/RELEASE_NOTES/README/
  CHANGELOG/config examples/man page/site regenerated for 2.0.0 with honest
  prepared-not-published status.

## Confirmed defects fixed against baseline

- Weak REALITY finding borrowing TLS confidence; threshold 0 without evidence;
  short split-flight SOCKS/HTTP reanalysis; UDP first-datagram-only retention;
  SOCKS4 unterminated user request/eligibility; wall-clock replay
  non-determinism; forced CLI unit mode; setup inheriting `backend="none"`;
  weak detection-quality scoring; port-only enforcement proof replaced with
  kernel NFQUEUE/nft helper proof; quick-config loopback bind/default config dir
  mode/readiness null JSON edge cases; read-only/non-root service health;
  management bypass via client source ports; fail-open malformed L3 in enforce;
  webhook URL leakage; setup reverse-proxy bypass; audit/backup/nft state trust
  boundaries; incomplete CONNECT auto-block; chunked overflow panic; and the
  console/accessibility issues listed above.

## Known limitations and blockers

- Cross-host private peer link and WireGuard/OpenVPN/IPsec/VMess/SSH/modern-web
  variants are blocked/unsupported as detailed in `lab/coverage.md`; no claims
  are made for them. SOCKS5 BIND data path is not implemented by pinned servers
  (only refusal handling tested).
- Encrypted VLESS/REALITY/Trojan/Shadowsocks inner protocols are not decrypted;
  passive classification honestly abstains with weak non-blocking heuristics
  only (`reality-suspected`, high-entropy `vmess-suspected`). Known-dedicated
  endpoint policy and trusted-context correlation are reported separately and
  earn no passive protocol-credit.
- Browser-controlled P0 traffic clients cannot run on the minimal shared VPSs;
  local Playwright console E2E is separate from real traffic generation.
- `gh` is unauthenticated: tag `v2.0.0`, push branch, open/merge PR and publish
  release require owner credentials/approval. The release workflow expects the
  Axion signing key secret matching `packaging/release-key.pub`; never commit
  the private key.
- Final release archives/manifest/signature/checksums for the final commit are
  recorded under `dist/` (ignored) and `lab/reports/release-v2.0.0/` with exact
  hashes in that directory's `release-info.txt`. The release workflow was not
  triggered; no tag/push/release was created.
- Remaining perf optimizations noted above (streaming exports, rule hot-path
  allocations, config apply blocking) are not required for the validated
  lab/test behavior but should be considered before very high-flow production
  deployments.

## Cleanup / next steps

- WSL live service was uninstalled/purged after lifecycle tests; temporary
  release/signing materials in `/tmp` are removed; no production VPS service
  or firewall state was changed; `lab/run.py` cleanup removed run directories
  and verified host routes/nft/ssh/xray state after each run.
- Before publishing: final docs/site/lab/release evidence is committed on
  `feat/axion-2.0`, all local gates and both VPS lab runs passed, and final
  archives/manifest/checksums were rebuilt from the final source commit and
  verified offline/live. The owner can review the branch, tag `v2.0.0`, push,
  open/merge the PR and run the Release workflow (which re-checks, signs the
  manifest, smoke-tests the archive and publishes the assets). No tag, push,
  PR or publication was performed by this agent.
