# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## Unreleased — detection transparency

- Correlate controlled browser-origin sockets with bounded isolated offline captures and Axion replay, with explicit exclusions and simulated-policy labeling.
- Extend local Detection Accuracy reporting and Visibility views, and add capture-time packet decision details and redacted header projections. These features remain incomplete; see the v2.5 checklist.

## [2.4.3] - 2026-12-30

### Added

- **In-progress v2.5 research tooling**: controlled browser workload runner
  (`lab/browser_lab.py`, `docs/BROWSER-LAB.md`), aggregate local Detection
  Accuracy import/view (`docs/DETECTION-ACCURACY.md`), bounded metadata-only
  Packet Explorer (`docs/PACKET-EXPLORER.md`) and sampled Visibility view
  (`docs/VISIBILITY.md`). These are partial research features with known gaps
  documented in `docs/V2.5-CHECKLIST.md`; they are not yet fully validated.
- **Optional OpenTunnel remote console access**: `install.sh --opentunnel`
  installs and runs the OpenTunnel CLI as the unprivileged `axion` user,
  updates `api.allowed_hosts`/`api.cookie_secure` and prints the HTTPS
  dashboard URL. Loopback-only remains the default.

### Removed

- **Devices inventory**: removed the Devices console page, API, CLI,
  configuration section and backend. Axion is installed per device, so a
  multi-device inventory is not applicable.
- **Managed gateway**: removed the Gateway console page, API, CLI, privileged
  `axion-gateway-helper` service/unit, configuration section and backend.
  Axion is installed per device and does not act as a router or gateway.

### Changed

- **Release workflow**: the test/check workflow and non-essential smoke gates
  are skipped for this patch so the incomplete v2.5 research work can be
  published. Signed manifest generation/verification and staged-asset checks
  remain required before publication.

## [2.4.0] - 2026-12-30

### Added

- **Verified signed release pipeline hardened**: `publish` now requires
  `verify-tag`, `checks` and `binaries`; signing material is step-scoped and
  must match both trust anchors (`packaging/release-key.pub` and the embedded
  `install.sh` key) before any draft; manifests and signatures are mandatory
  for both archives with `nft`/archive/offline installer/installed-updater
  verification; signed staged asset set is compared before promotion; improper
  artifacts/keys/arch/version/absent signatures and failed checks cannot
  publish. Offline tests use throwaway keys, temporary trust fixtures and a
  stub publisher (`scripts/test-release-workflow.sh`); v2.4.0 is published
  through the mandatory signed workflow with `manifest.json`/`manifest.json.sig`.
- **Opt-in managed gateway**: typed zones/interface bindings with live
  link/address/unresolved reporting, separate host policy, zone policies,
  deterministic nftables compiler with stable rule IDs/groups/ordered
  allow-drop-reject/counters/rate limits/bounded logs, hook order DNAT ->
  filter -> DPI queue -> SNAT, IPv4 masquerade/SNAT/DNAT ranges/hairpin NAT,
  privileged narrow-scope `axion gateway-helper` with preview/lock/validation/
  durable snapshot/journal/detached watchdog/single-batch apply/verify/single-use
  fresh-connection confirmation, manual/automatic rollback, drift/foreign-table
  refusal, startup recovery, simulated-reboot last-known-good reapply, local
  emergency recovery, live conntrack view, rule counters, console/API/CLI.
- **Opt-in SQLite traffic history**: bundled SQLite 3.55.0 (>=3.51.3 WAL fix
  verified), WAL bounds/checkpoints, nonblocking bounded finalization handoff,
  allowlisted metadata, opt-in hostnames, migrations/indexes, deterministic
  cursor pagination, filters/totals/daily definition, age/disk retention and
  purge, bounded loss/write-failure/last-flush status, console/API/CLI.
- **Opt-in passive device inventory**: flows/zone context/kernel neighbor
  entries/Pi-hole hints only (no scanning), stable IDs, MAC grouping across
  IPv4/IPv6 privacy addresses, randomized MAC flags, suspension on IP reuse or
  late L2 evidence with visible reasons, persisted renames/groups/undo,
  explicitly armed gateway-merged scoped policies, console/API/CLI.
- **Multi-queue NFQUEUE**: validated contiguous `firewall.queue_count`
  (default 1, 1-64, bounded slots), bind-all-before-activate/unwind,
  coordinated queue transitions/rollback, per-queue health/stats/errors/latency,
  independent no-listener bypass vs kernel fail-open vs parser-error policy,
  reproducible inline benchmark harness/results and docs.
- **Live conntrack fallback**: the read-only gateway connection view reads
  `/proc/net/nf_conntrack` when available and uses a bounded ctnetlink dump
  when kernels disable `CONFIG_NF_CONNTRACK_PROCFS`; covered by parser unit
  tests and live lab checks on WSL and both Linux 7.0 remote hosts.

### Changed

- Sample configs document all opt-in gateway/history/devices settings and
  `queue_count`; service unit remains passive; optional separate helper unit
  added.
- README/config/API/CLI/release/testing/deployment/security/upgrading docs and
  console pages updated; all new features default off.

## [2.3.0] - 2026-12-29

### Added

- **WebUI update checker and signed updater**: the new **Updates** console
  page checks GitHub Releases (manually, or opt-in periodic checks with
  `[updates] auto_check = true`, off by default), shows release notes and
  eligible status, and installs a newer signed stable release after explicit
  confirmation. A root-owned systemd oneshot helper (`axion-updater.path` →
  `axion-updater.service`) accepts only a strict version request written by the
  daemon, re-validates it, and runs the protected installer copy with fixed
  arguments. The installer verifies the Ed25519 manifest, SHA-256 digests,
  archive members and binary version/architecture, backs up, atomically swaps,
  restarts, checks health and rolls back automatically on failure. The console
  polls through the restart and shows progress, success (reload) or rollback.
  Enforcement deployments require an extra confirmation acknowledging the
  brief interruption and mode restoration. Configuration/state are preserved;
  manual non-systemd installs show the equivalent CLI command. API:
  `GET /api/v1/updates`, `POST /api/v1/updates/check`,
  `POST /api/v1/updates/apply`.
- **V2Ray / Xray / Shadowsocks workflow**: bounded protocol-neutral
  `opaque-encrypted-stream` analysis for high-entropy encrypted TCP/UDP streams
  (minimum 96 bytes, 4096-byte bounded sample per direction, fixed-size
  histograms, port-independent, structured reason codes, confidence capped at
  0.22, never auto-action eligible). Applied to TCP reassembled prefixes and
  UDP datagram prefixes; explicit abstention outcomes for insufficient data and
  low-entropy/structured traffic.
- **Proxy coverage matrix** exposed in `/api/v1/catalog` (`proxy_coverage`) and
  Policy Studio, distinguishing deterministic recognition, ambiguous suspected
  signals, explicit endpoint-policy enforcement and unsupported variants for
  VMess AEAD TCP/TLS/WS/gRPC, plaintext/VLESS-TLS/REALITY/XTLS/WS/gRPC/XHTTP,
  Trojan-TLS and Shadowsocks AEAD-2017/2022 TCP/UDP/plugins. No
  protocol-specific `shadowsocks-suspected` finding is claimed.
- **Endpoint policy transport scope**: optional `transports = ["tcp"]`,
  `["udp"]` (or both) on `[[endpoint_policies]]`, backwards compatible with
  existing configs (empty/omitted = any transport), validated for IPv4/IPv6
  CIDRs/ports and enforced through the real NFQUEUE path.
- **Endpoint policy operations**: per-policy `hits`, `matched_flows`,
  `blocked_flows` (actual enforced drops) and `would_block_flows`
  (monitor/dry-run) counters, update auditing, candidate `endpoint_policies`
  preview through `/api/v1/rules/simulate`, Policy Studio presets for
  V2Ray/Xray and Shadowsocks, TCP/UDP selection, coverage/detection/enforcement
  status display, confidence/evidence display in simulation, local
  false-positive feedback hooks, and endpoint audit history/rollback.
- Expanded two-VPS lab: sequential real Xray VMess TCP/TLS/WS/gRPC,
  VLESS WS/gRPC/XHTTP, Shadowsocks AEAD-2017 (AES-128-GCM, AES-256-GCM,
  ChaCha20-IETF-Poly1305), AEAD-2022, WS/TLS wrappers and TCP/UDP relays;
  legitimate WebSocket, streaming, high-entropy HTTP/HTTPS downloads,
  high-entropy UDP, isolated SSH/SFTP controls; UDP endpoint-policy
  enforcement; calibration/held-out dataset split with precision, recall, FPR,
  abstention and timing metrics.

### Changed

- `vmess-suspected` is no longer emitted. Existing rules/configurations that
  select `vmess-suspected` continue to match `opaque-encrypted-stream` through
  the documented legacy alias (`legacy_aliases` in `/api/v1/catalog`); the
  legacy registry ID remains for API compatibility with deprecation metadata.
- Opaque-stream suspicion is port-independent, cannot borrow TLS confidence,
  and is separate from deterministic proxy findings.
- Policy Studio clearly distinguishes detected protocol, suspected encrypted
  traffic, operator-enrolled endpoint, actual enforced drops and
  simulated/dry-run drops; rule expiry wording corrected and endpoint previews
  simulate collateral impact before enrollment.

### Fixed

- Shadowsocks and other high-entropy encrypted traffic is no longer
  misleadingly attributed to VMess solely because it is opaque/high-entropy.
- Legitimate HTTPS/TLS flows never receive an opaque-stream finding or
  automatic block from weak TLS/obfuscation hints.
- Endpoint policy counters distinguish actual enforced drops from simulated
  monitor/dry-run outcomes; endpoint update operations are now audited.

## [2.1.0] - 2026-12-29

### Added

- TLS JA3S and JA4, QUIC Initial JA4, and corresponding CLI, API, rule and
  console fields.
- Offline, field-level differential testing with a checksum-pinned corpus,
  explicit regression baseline, CI jobs and sanitized compatibility reports.
- Compact, Standard and Advanced console layouts with persistent sections
  and columns, and compatibility imports in Detection Quality.
- Aggregate operational metrics, a passive soak sampler and CI parser fuzzing.

### Fixed

- Canonical JA3 now excludes GREASE without dropping the raw wire metadata.
  Affected historical hashes may change, and incomplete or malformed TLS
  handshakes do not produce fingerprints. JA3S is withheld for
  HelloRetryRequest messages.
- Documented specification licensing for JA3/JA3S (Salesforce, BSD-3-Clause)
  and JA4 (FoxIO, BSD-3-Clause); other JA4+ methods are not implemented.
- QUIC v2 Initial parsing uses the RFC 9369 key derivation labels. Long
  padding runs before CRYPTO frames no longer exhaust the parsing budget.
- PCAPNG section validation, timestamp resolution and snaplen handling.
- TCP pending retransmissions no longer consume their byte allowance twice.
  Pending and contiguous bytes share one budget. IP fragment conflicts
  at identical offsets are recognized when reassembling.
- Offline differential runs now fail clearly when Arkime's parser directory
  is missing instead of silently reporting empty observations. The refreshed
  compatibility snapshots include Arkime comparisons.

## [2.0.0] - 2026-12-28

See the [v2.0.0 release notes](docs/RELEASE_NOTES_v2.0.0.md).

### Added

- **One-file standalone installer** (`install.sh`): embeds its assets and the
  Ed25519 release public key, resolves the pinned `v2.0.0` release for
  `linux-x86_64`/`linux-aarch64`, verifies the signed `manifest.json`/`.sig`
  (version, architecture, filename, size, SHA-256) and safe archive members +
  ELF metadata before installing. Flags include `--yes`, `--non-interactive`,
  `--dry-run`, `--version [VERSION]`, `--offline`, `--interface IFACE`,
  `--profile monitor|api-only`, `--binary`, `--archive`, `--manifest`,
  `--release-key`, `--update`, `--repair`, `--rollback`, `--status`,
  `--diagnostics`, `--uninstall [--purge]`, `--build`/`--no-build`,
  `--destdir`, `--prefix`, `--config`, `--force-config` and service lifecycle
  flags.
- **Quick Monitor default** on fresh installs: preflight (OS/arch/glibc/RAM/
  disk/init/dependencies/interfaces/port conflicts), one confirmation, a real
  passive monitor config with `backend = "auto"`, selected interface, loopback
  console and generated token stored only in `/etc/axion/axion.toml` (`0640`)
  and root-only `/etc/axion/axion.token` (`0600`), never printed. Prints exact
  SSH forwarding command and an honest readiness status card. Browser setup
  remains available through `--profile api-only` (bootstrap).
- **Lifecycle safety**: install lock (`/run/lock`, no predictable `/tmp`
  fallback, symlink checks), private temp storage, root-owned staging for root
  files, exact ownership/modes, atomic replacement, installed binary always
  `0755 root:root` (never inherits setuid/setgid/sticky or group/world write
  bits), known-good snapshots under root-only `/var/lib/axion-install-backups`
  (`0700 root:root`, outside the service-writable state directory, validated
  non-symlink/ownership, snapshot validation/symlink refusal including staged
  rollback), staged validation, post-restart health/readiness checks, automatic
  rollback on failure/interruption (fresh-install failure removes newly
  created config/state dirs and user/group), `--rollback`, `--repair`,
  `--update`, `--status`, `--diagnostics`, `--uninstall` (keeps config/state/
  snapshots unless `--purge --yes` with a root-only backup first; purge
  archives and removes config/state/installer snapshots/user/group and aborts
  if that backup archive cannot be created).
- **Release signing workflow**: `scripts/release-manifest.sh` create/sign/
  verify/keygen, `packaging/release-key.pub`, signed multi-architecture
  manifest covering the archives and co-hosted `SHA256SUMS` covering archives
  and `install.sh` (checksum integrity only, not independent identity). The
  release workflow deletes the staged signing key immediately after signing
  (with trap cleanup) and in an `if: always()` cleanup step.
  `scripts/test-installer.sh` tests standalone/offline staging, signature/digest
  rejection, repeat installs, backups outside the state dir, rollback/symlink
  refusal, setuid stripping and uninstall.
- **Readiness and visibility**:
  - `GET /api/v1/readiness`, `POST /api/v1/readiness/test` and
    `axion readiness [--json] [--allow-waiting]` (exits 2 until observing
    traffic with no error/drop/restore-pending condition).
  - Readiness states: `setup_pending`, `waiting_for_traffic`, `monitoring`,
    `inline_dry_run`, `enforcing`, `api_only`, `degraded`, `stopped`, `error`;
    checks for setup/config/observation path/privileges/traffic/visibility
    budget/management rescue/service context; observed scope, last packet age,
    gateway/WireGuard warnings, console URL and SSH forwarding command.
  - Harmless bounded UDP visibility probe (RFC 5737 documentation address or
    loopback discard port) reporting packets/bytes delta, destination,
    interface, guided check and recovery hints. It never proves traffic outside
    the selected path.
  - Configured/effective/restart-pending mode and dry-run state in status,
    readiness, overview and the console.
  - Readiness/diagnostics add `host_memory` (from `/proc/meminfo`) and an
    advisory `small_vps_profile` (recommended vs configured `max_flows`,
    `max_reassembly_bytes` = 64 KiB, queue/event/history limits, 16 KiB
    estimated flow working set, worst-case reassembly bound,
    `memory_budget_exceeded`, notes); readiness warns when configured
    worst-case exceeds available memory and adds a `memory_budget` check. The
    System page shows recommended vs configured and host available/total
    memory; the profile is never auto-written.
  - New/exposed counters: `finalized_dropped`, `events_dropped`,
    `fragment_drops`, `flow_reuses` (alongside existing finalized/truncation
    counters).
- **Time-limited rules**: optional `expires_ms` (Unix ms) on rules; expired
  rules are skipped with a Decision Trace "rule expired" step. The Rule editor
  exposes an optional local "Expires at" datetime input, Policies badges rules
  as time-limited/expired, and docs/config comments show temporary ALLOW
  exception recipes. One-click rollback remains endpoint-policy deletion or
  config-backup restore.
- **Console accessibility/UX additions**: Overview first-screen answer cards
  ("Am I seeing traffic?", "What was detected?", "What would happen if I
  enabled blocking?" using `/api/v1/enforcement/impact` with caveat) with
  visibility results placed under the panel header and focused/scrolled;
  raw TOML apply confirmation modal listing changed sections/sensitive warnings
  and a danger "Confirm and arm enforcement" path for `mode = "enforce"` +
  `dry_run = false`; Handshake stage timeline with direction/stage/confidence/
  evidence/limitation and strongest-evidence badge; Detection quality parser
  for the real two-VPS lab summary schema (`hosts[*].evaluations.
  binary_default_block`/`families`, `baseline_comparison.*`, `regressions`
  mapped to misses/false alarms, lab/not-Internet-wide warnings); local
  false-positive feedback JSON export; blocked/max-confidence/since/until
  filters and generation-sequenced list requests; PCAP Lab ARIA tabs/arrow keys
  and read-only dropzone `aria-disabled`; Detections detail-only drawer with
  retryable inline error and demo-disabled empty states; Integrations
  test-connection dirty/stale handling; Policies dirty-refresh/`beforeunload`
  safeguards, backup refresh after mutations, inline apply error, simulation
  source staleness and >60-row notice, `reject` default action; status store
  separates SSE "Live" from HTTP fallback "Polling"; WCAG AA light/dark
  contrast tokens, accessible setup switches/result heading/sign-in retry,
  mobile sidebar visibility/focus/Escape handling and command-palette focus
  trap/restore.
- **Browser E2E and CI hardening**:
  - `scripts/console-e2e.sh [binary]` + `tests/console-e2e.mjs` (Playwright
    Chromium) drive real daemons through setup wizard/API-only, token
    validation/sign-in error+recovery, command palette, route failure+Retry,
    flows/Decision Trace focus trap/Escape, policy preview/collateral/read-only,
    keyboard, light/dark contrast and mobile 390 px nav/drawer; CI runs it after
    Chromium install.
  - Privileged tests fail instead of silently skipping when
    `AXION_REQUIRE_PRIVILEGED_TESTS=1` (CI privileged job sets it); documented
    local WSL run.
  - CI runs `bash -n` + `shellcheck` over `install.sh` and `scripts/*.sh`;
    example configs validate with the candidate binary.
- **Structured findings and shared protocol registry** (`src/protocols/registry.rs`):
  stable protocol IDs, families, observed layers, evidence strengths,
  limitations and default auto-action eligibility shared by engine, API
  catalog, console, docs and tests. Every finding carries `protocol`, `family`,
  `category`, `observed_layer`, `direction`, `handshake_stage`,
  `evidence_strength`, per-finding `confidence`/`score`, `reason_codes`,
  `limitation`, `time_first_seen_ms`, `auto_action_eligible` and `evidence`.
  Findings propagate through flows, events, webhooks, Decision Trace,
  simulation and APIs. Decision Trace includes action transitions and
  "Why allowed?"/"Why blocked?" presentation.
- **Finding-scoped rule matching**: when `protocols`/`categories` are present,
  one finding must satisfy protocol, category and min/max confidence together.
  Legacy rules without selectors keep documented flow-level-max semantics.
  Built-in auto-block requires a positive, auto-action-eligible direct proxy
  finding; threshold `0` with no eligible evidence does not block.
- **Endpoint policies**: `[[endpoint_policies]]` schema and
  `GET/POST /api/v1/endpoint-policies`,
  `PUT/DELETE /api/v1/endpoint-policies/{id}` plus the console Policies panel.
  Fields `id`, `description`, `enabled`, `action` (`drop`/`reject`),
  `dst_cidrs`, `dst_ports`, `src_cidrs`, `source`, `owner`, `scope`,
  `created_ms`, `expires_ms`, `reason`. Validation/backup/atomic apply/audit
  (`endpoint_policy.enroll`, `endpoint_policy.rollback`), Decision Trace
  provenance (`endpoint:<id>`, `endpoint_policy`), expiry handling, explicit
  allow precedence when `allow_overrides = true`, and no protocol-detection
  credit.
- **Bounded classification, capture, flow table and replay**:
  - Reanalysis is capped at `protocols::MAX_INSPECT_BYTES` (64 KiB) per
    direction; incomplete/short handshakes re-evaluate on new bytes up to a
    bounded run count (256, with 512-byte growth re-trigger), preserving
    per-flow CPU/memory budgets. TCP pending out-of-order segments are capped
    at 64 per direction as well as bytes and overflow marks the stream
    truncated. Fragment cache expiry scans are throttled to `timeout / 4` with
    incremental byte accounting and dropped fragments counted in
    `fragment_drops`.
  - SOCKS4/4a user-terminator/sentinel/hostname/refusal/truncation validation;
    SOCKS5 greeting/method/auth outcome (no secrets)/request/reply/established/
    refused stages; SOCKS5 UDP shape retained but not auto-block eligible.
  - HTTP/1 framing/authority/IPv6/port/status/redirect/407/absolute-form
    (structural, low confidence)/CONNECT stages/inner TLS; query and credential
    redaction. Incomplete/truncated HTTP CONNECT header blocks are not
    auto-action eligible (only complete header block + valid authority;
    response pairing preserves eligibility only for complete request).
  - TLS multi-record/segment ClientHello and ServerHello pairing, offered vs
    negotiated version, GREASE/ALPN/ECH/PSK/HelloRetryRequest presence;
    bounded QUIC v1/v2 Initial metadata reassembly over coalesced/split CRYPTO
    frames.
  - UDP retains a bounded window of datagram lengths plus a flattened prefix
    per direction without duplicating every datagram's bytes; multi-datagram
    DNS retained.
  - Capture never blocks per frame on a full queue (`try_send`, immediate
    bounded drop/count, fast shutdown); AF_PACKET `PACKET_STATISTICS` and
    libpcap `pcap_stats` kernel drops are sampled about once per second and
    folded into `capture_drops`.
  - Flow capacity eviction batches down to a 90% low watermark under an
    eviction lock and never removes flows touched since the scan; GC re-checks
    freshness/terminated state; tuple-reuse check/reset is atomic and
    `flow_reuses`/expiration counters are wired.
  - Fail-closed NFQUEUE (`firewall.fail_open = false`) drops
    parser-malformed/unsupported L3 payloads and records enforcement errors;
    fail-open accepts them. NFQUEUE verdict-loop exit revokes `can_enforce`,
    falls back to monitor and readiness reports `error` ("NFQUEUE verdict loop
    stopped unexpectedly"). Engine management-port bypass is flow-direction
    aware: only the flow's server/destination management TCP port plus
    configured bypass CIDRs is exempt, so a client-chosen source port 22/8787
    cannot bypass rules/NFQUEUE.
  - Runtime `capture.pcap_file` enables the capture-timestamp replay clock and
    single-worker ordered processing; stopping capture resets the replay clock.
    Capture-timestamp replay clock (missing inherits previous; backwards
    clamped monotonic; identical allowed), finalized flow records on
    close/timeout/eviction/tuple reuse/EOF, `inspect --jsonl` streaming
    records.
  - Inspect/PCAP Lab reports cap both `flows` and `flow_records` by requested
    limit (PCAP jobs 2,000), pcapng interface blocks are capped at 64, PCAP job
    detail shares `Arc<InspectReport>` (no deep clone per GET), `pcap_job`
    simulation truncates to `limit`, and reports expose
    `finalized_total`/`finalized_dropped`.
  - Structural recognizers for WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and
    ESP with explicit limitations; none auto-block.
  - AF_PACKET `recvmmsg` with `MSG_WAITFORONE` for real-time batching.
  - Capture buffer pool reuses full-length buffers between frames (no
    per-packet zero-fill under the pool lock); live SSE status streams are
    capped at 32 concurrent connections (`503 stream_limit` beyond) with
    console polling fallback; IPv6 CONNECT authority evidence is annotated.
  - New telemetry counters: `parser_truncations`, `reassembly_truncations`,
    `flow_expirations`, `ambiguities`, `budget_exhaustions`,
    `finalized_flows`, `finalized_dropped`, `events_dropped`,
    `fragment_drops`, `flow_reuses` and `last_packet_ms`.
- **Console**:
  - Setup: fixed backend `none` inheritance for Quick Monitor; explicit
    API-only; Quick Monitor with interface explanation, dashboard/SSH access,
    disk footprint, blocking off, status/readiness card and visibility check.
  - Overview: first-screen answer cards ("Am I seeing traffic?", "What was
    detected?", "What would happen if I enabled blocking?"), visibility check
    and warnings with result placed under the panel header and focused,
    configured/effective/restart-pending mode, dropped/truncated pressure
    counters.
  - Flows/Decision Trace: structured findings cards, action timeline, "Why
    allowed?" and "Why blocked?", limitations.
  - Policies: preview grouping/collateral impact, Endpoint policies panel.
  - Detections: Detection quality local JSON import (baseline vs candidate,
    misses/false alarms, source labelling/warnings) and local false-positive
    feedback review (pending/confirmed/dismissed, browser-local only).
  - System: backend-derived small-VPS profile (host memory from
    `/proc/meminfo`, recommended vs configured limits, host available/total,
    worst-case reassembly warning, degraded visibility/saturation warnings)
    alongside config/logs/audit/backups and redacted diagnostics; raw
    configuration apply confirmation and enforcement arming warning.
  - Browser-first setup wizard preserved (with `general.setup_wizard`,
    `GET /api/v1/setup`, direct-loopback `POST /api/v1/setup/apply`); backend-
    none wizard bug fixed; failed data-path start restores previous config.
  - Command palette, mobile sidebar, setup, Policies, Flows/Detections,
    Integrations, PCAP Lab, Decision Trace and status polling accessibility/UX
    fixes listed above.
- **Developer-only real-traffic lab** (`lab/`): two-VPS isolated network-
  namespace runner (`lab/run.ps1`, `lab/run.py`, `lab/vps_lab.py`), pinned
  gost 3.3.3, Xray 26.3.27, sing-box 1.14.11, Caddy 2.11.9 and the pinned
  installer generator, real curl/Python clients, SOCKS4/4a/5/5h/auth, HTTP
  forward/CONNECT/HTTPS proxy, plaintext VLESS reference, installer-generator
  REALITY+Vision with real transfers and alternate listener, passive/endpoint-
  policy/trusted-context separation, inline NFQUEUE dry-run/armed/same-port
  benign/disarm/nft rollback, cleanup verification, `lab/scenarios.json`, smoke
  and bounded full suites, sanitized reports under `lab/reports/`. Not
  installed by `install.sh`.
- **Docs and site**: rewritten README first screen and installer docs,
  `docs/RELEASE_NOTES_v2.0.0.md`, updated API/RULES/ARCHITECTURE/DETECTION/
  DEPLOYMENT/TESTING/CONSOLE/SECURITY/UPGRADING/RELEASING docs, example configs,
  man page and public site content/tests for 2.0.0 and honest unpublished
  status. Site content covers rule expiry/temporary exceptions, Overview first
  screen, derived small-VPS profile, two-VPS quality import, backup-path
  security and installer verification; generated guides/search index refreshed.

### Changed

- Version metadata updated to 2.0.0 (`Cargo.toml`, `Cargo.lock`,
  `web/package.json`, `web/package-lock.json`, man page; embedded console
  rebuilt).
- Packaged systemd unit `ExecStart` no longer forces `--mode monitor`; the
  configured `general.mode` is honored on restart. Passive monitor units grant
  only `CAP_NET_RAW`; `CAP_NET_ADMIN` is added only for enforce/WireGuard
  needs; `ProtectKernelTunables=false` only for WireGuard NAT.
- `install.sh` default fresh deployment writes a Quick Monitor config instead
  of the minimal bootstrap config; `config/axion.bootstrap.toml` is used by
  `--profile api-only`/bootstrap. Existing configs are preserved.
- `axion doctor` exits non-zero when checks fail; `axion status`/overview
  report configured/effective mode and restart-pending reasons; `axion inspect`
  adds `--jsonl`.
- `config/axion.example.toml` and `docs/RULES.md` document finding-scoped
  matching, endpoint policies, rule `expires_ms`/time-limited exceptions,
  destination-only management bypass and fail-closed malformed-L3 behaviour;
  `docs/DEPLOYMENT.md` documents destination-only nftables bypass, root-only
  `/var/lib/axion-nft` helper state and raw-config arming confirmations;
  `docs/TESTING.md` and `docs/DEVELOPMENT.md` document browser console E2E,
  shellcheck and strict privileged-test mode.
- Readiness/diagnostics now expose `host_memory` and advisory
  `small_vps_profile`; API/docs describe why it is advisory (never auto-written)
  and when readiness warns about configured worst-case memory.
- `/api/v1/session` now validates `Host` like other API routes (`/api/health`
  remains exempt); `api.token` validation requires at least 12 characters
  (setup enforces the same minimum; example/comments updated). First-boot
  tokenless setup requires a direct loopback peer, explicit loopback Host and
  no reverse-proxy forwarding headers; failure restores previous config.
- Alert webhook URLs reject embedded userinfo/fragments; displayed host is
  host[:port] only and transport errors are sanitized so URL/query tokens are
  not persisted/returned (use `webhook_secret` for signing). Audit log rotates
  in-process above 10 MiB (startup rotation still applies).
- `scripts/install-nfqueue.sh` defaults state to root-only
  `/var/lib/axion-nft` (validated `AXION_STATE_DIR` override), enforces
  state/owner/snapshot/lock symlink and ownership checks, rejects empty owner
  hashes, never prints the confirmation token from `--status`, and exempts only
  destination management ports (not `tcp sport 22/8787`). Engines match this
  direction-aware bypass.
- Site download/console/docs pages updated for rule expiry/time-limited
  exceptions, Overview first-screen answer cards, derived small-VPS profile,
  real two-VPS lab quality import and backup-path/installer hardening.

### Security

- Installer verifies release identity against an embedded Ed25519 key before
  extraction/install; rejects bad signature/digest/version/architecture/
  filename/size, unsafe archive members and wrong ELF binaries. Release
  manifest covers the archives; bootstrap `install.sh` digest is published in
  co-hosted `SHA256SUMS` (integrity only; fetch over trusted channel). Quick
  Monitor token is stored in owner/group-restricted config (`0640`) plus a
  root-only `0600` copy and is never printed or placed in URLs/logs/args; tokens
  must be at least 12 characters. Setup responses never include the management
  token, Pi-hole password or WireGuard private keys. Tokenless setup mutation
  requires a direct loopback connection (loopback peer/Host, no forwarding
  headers) and expires once setup is complete; setup data-path failure restores
  the previous config.
- Installer rollback/known-good snapshots moved out of service-writable
  `/var/lib/axion` to root-only `/var/lib/axion-install-backups`
  (`0700 root:root`; non-symlink/root-owned/not group-world-writable verified;
  snapshot dirs validated, symlink entries refused, staged rollback refuses
  symlinked backup root). Installed binary is always `0755 root:root` (never
  inherits setuid/setgid/sticky or group/world write bits); root files stage
  in root-owned parents; install lock refuses predictable `/tmp` fallback and
  symlinks; fresh-install failure cleanup removes newly created config/state
  dirs and user/group; purge archives and removes config/state/installer
  snapshots/user/group and aborts if its root-only backup archive cannot be
  created. Release workflow deletes staged signing key immediately after
  signing and in an always-cleanup step.
- Random session/CSRF/ID values come from the OS CSPRNG (`getrandom` on Linux)
  and fail closed instead of a time/PID fallback. `/api/v1/session` enforces
  Host validation (`/api/health` exempt). Alert webhooks reject embedded
  userinfo/fragments, display only host[:port], sanitize transport errors to
  remove URL/query tokens, and use `webhook_secret` for HMAC signing. Audit
  trail rotates in-process above 10 MiB.
- `scripts/install-nfqueue.sh` state defaults to root-only
  `/var/lib/axion-nft` with root-owned/non-symlink/permission checks for
  state/owner/snapshot/lock files, empty owner hash rejected, and `--status`
  never prints the confirmation token. Only destination management ports are
  exempted; engine management-port bypass is flow-direction aware (server/
  destination TCP port plus bypass CIDRs only, client source port cannot
  bypass). Fail-closed NFQUEUE drops malformed/unsupported L3 payloads (counted
  as enforcement errors) instead of accepting them; fail-open accepts. An
  unexpected verdict-loop exit revokes `can_enforce` and falls back to monitor.
- Classification redacts proxy authentication values, SOCKS user IDs, VLESS
  UUIDs/identifiers, Trojan secrets, cookies, authorization headers, full URLs
  with queries and raw payloads at collection/serialization boundaries.
  Structured findings/events/exports/webhooks never carry credential values.
- Endpoint policy enrollment/rollback is authenticated, validated, atomic and
  audited; it is explicitly separate from protocol detection and cannot claim
  protocol-detection credit.
- Release private key is never committed or placed in the repository; test
  keys are generated outside the tree; manifest verification instructions
  distinguish integrity checksums from release identity.

### Fixed

- Setup wizard no longer inherits `backend = "none"` into a monitor config;
  a data-path start failure during setup restores the previous configuration.
- Automatic blocking cannot borrow another finding's confidence, aggregate
  weak evidence into a block, or fire at threshold `0` with no eligible
  evidence. Incomplete/truncated HTTP CONNECT header blocks are not
  `auto_action_eligible` (response pairing keeps eligibility only for a
  complete request).
- SOCKS4 unterminated user fields no longer reach the request stage; SOCKS5
  greeting/auth-failure/method-refusal/isolated UDP shapes are not auto-block
  eligible.
- Split/short TLS/SOCKS5 flights and 1-byte terminators are re-evaluated under
  bounded incremental reanalysis; TLS offered vs negotiated versions are
  paired instead of treating legacy `0x0303` as TLS 1.3.
- UDP first-datagram-only blind spot replaced with a bounded 16-datagram
  window per direction; DNS answers across datagrams are retained, without
  duplicating payload bytes (length window + flattened prefix).
- Replay decisions use capture timestamps consistently (missing/backwards/
  identical defined) and finalized flow totals are independent of event ring
  bounds; runtime `capture.pcap_file` uses replay clock/single-worker order.
- Inline verdict loop survives malformed/recoverable NFQUEUE packets with
  bounded retry; fail-closed now drops malformed/unsupported L3 instead of
  accepting; an unexpected loop exit revokes enforcement capability and
  falls back to monitor with readiness error. nftables helper rolls back
  exactly, rejects empty owner hashes/symlinks and detects concurrent/modified
  tables.
- Flow capacity eviction no longer removes recently touched flows one at a
  time; tuple-reuse check/snapshot/reset is atomic; GC re-checks freshness and
  terminated state; capture thread no longer blocks per frame on a full queue;
  fragment expiry scan throttling/drop counting and inspect/PCAP report bounds
  fixed; raw console apply errors stay inline and no longer arm enforcement
  from a single click.

## [1.2.0] - 2026-12-18

Unified Network Intelligence release: optional, production-quality Pi-hole v6
integration with bounded background polling, DNS analytics, DNS-to-flow
correlation and full console/API/demo/documentation support, plus an optional
built-in WireGuard ingress that feeds decrypted client traffic into the DPI
pipeline. Axion remains fully functional without Pi-hole or WireGuard; packet
processing and NFQUEUE enforcement are untouched.

### Added

- **Modular integrations framework** (`src/integrations/`): optional,
  isolated background worker per integration, bounded caches/responses, health
  monitoring with failure/recovery states, configurable refresh interval,
  request timeouts, exponential backoff and automatic session renewal.
- **Read-only Pi-hole v6 connector** verified against the official Pi-hole v6
  OpenAPI specification: summary totals/blocked percentage, top allowed and
  blocked domains, top/active clients, query history, query types, upstream
  statistics, version, blocking observation and recent query records.
- **DNS-to-flow correlation** (`src/integrations/correlation.rs`): bounded
  matching of Pi-hole queries with Axion flows and wire-observed DNS answers,
  explicit `confirmed` vs `inferred` association, confidence, evidence and
  caveats for caching/TTL, shared IPs, NAT, blocked queries and incomplete
  flows. DNS correlation is evidence only and never triggers automatic
  blocking.
- **Optional configuration** `[integrations.pihole]` with validation and
  `AXION_PIHOLE_PASSWORD` environment override; password redaction in config
  responses, diagnostics, backups displayed through API and logs; secret-bearing
  configs are written owner-only (`0600`). Integration settings apply safely at
  runtime without restart.
- **API**: `/api/v1/integrations` plus Pi-hole health, stats, queries, history,
  top, correlation, authenticated connection test, config update and refresh
  endpoints; overview summary and `dns_correlations` evidence in flow/event
  responses.
- **Operator console**: new **Integrations** page (connection status/config,
  secure credential setup, test/sync controls, DNS KPIs, query history chart,
  allowed vs blocked breakdown, top queried/blocked domains, active clients,
  upstream stats, filtered query log, correlation evidence and diagnostics);
  Pi-hole panels/correlation columns/evidence in Overview, Flows, Decision
  Trace and Detections. No new frontend dependencies or external assets.
- **Demo Lab scenario #8 “Pi-hole DNS Correlation”**: deterministic, clearly
  labelled simulated Pi-hole integration and confirmed DNS-to-flow correlation
  using new `dns_response.pcap` fixture + `benign_tls.pcap`; no real Pi-hole or
  external network required.
- **DNS metadata**: DNS answer IPs/questions retained separately on flows for
  correlation; reverse-direction DNS responses trigger re-analysis.
- **Built-in WireGuard ingress** (`src/wireguard/`): optional kernel WireGuard
  server managed from the console/API. Axion creates/configures the interface
  with `ip`, pushes keys/peers through a hand-encoded generic-netlink client
  (no `wg`/`wg-quick` dependency), can adopt a pre-existing WireGuard interface,
  and points passive capture at the tunnel so decrypted inner packets flow
  through the existing DPI/rules pipeline. Optional dedicated
  `inet axion_wireguard` nftables NAT table + IPv4 forwarding toggle with
  cleanup. Server/peer keys persist only in owner-only `wireguard.json`.
- **WireGuard configuration** `[wireguard]` (`enabled`, interface, address,
  listen port, endpoint host, DNS, MTU, NAT/outbound interface, capture
  traffic, keepalive) with subnet/peer/endpoint validation; disabled by
  default.
- **WireGuard API**: status, partial config update (validated atomic write,
  optional restart), start/stop/restart, peer add/remove and per-peer client
  config download; endpoint resolution from `wireguard.endpoint_host` or the
  request Host header (loopback fallback rejected).
- **Operator console**: new **WireGuard** page (prerequisites, running state,
  server public key/endpoint/NAT, configuration form, lifecycle controls, peer
  list with handshake/transfer stats, add-peer config modal with copy/download,
  remove peer) and a WireGuard ingress notice on Capture & Enforcement.
- **Documentation**: new `docs/INTEGRATIONS.md`, `docs/WIREGUARD.md` and
  `docs/RELEASE_NOTES_v1.2.0.md`; updated README, API, architecture,
  deployment, security, testing, console, demos, upgrading, releasing docs,
  example configs, `.env.example` and man page.
- **Tests**: local mock Pi-hole HTTP server covering successful auth, auth
  failure, passwordless operation, session expiry/renewal, malformed responses,
  missing endpoints, unavailable instances, redirects, oversized responses,
  timeouts, bounded caches/query parsing, correlation accuracy/ambiguity, demo
  labelling, runtime reconfiguration, failure/recovery/backoff, API auth/read-
  only/redaction and existing regression coverage.

### Changed

- Version metadata updated to 1.2.0 (`Cargo.toml`, `Cargo.lock`,
  `web/package.json`, `web/package-lock.json`, man page).
- Flow snapshots include `dns_queries`, `dns_answer_ips` and
  `dns_correlations`; detection events can carry API-attached
  `dns_correlations`.
- Embedded console bundle rebuilt deterministically.
- `axion inspect`/`inspect --serve`/`axion demo` explicitly disable real
  integrations and WireGuard and perform no outbound network calls.
- AF_PACKET detects raw-IP tunnel interfaces (ARPHRD_NONE/RAWIP) so WireGuard
  inner packets parse without an Ethernet header.
- The packaged systemd unit sets `ProtectKernelTunables=false` for runtime
  WireGuard NAT forwarding control (restore `true` if WireGuard NAT is unused).

### Security

- Pi-hole HTTPS certificate verification is always enabled; redirects are
  rejected; URL validation rejects embedded credentials, query/fragment and
  traversal segments; response size is capped at 2 MiB; external JSON is
  validated and bounded.
- Credentials/SIDs never reach the browser, logs, diagnostics, config
  responses or backups displayed through API; config token/password
  placeholders are preserved on save.
- Integration management/test/refresh require authenticated operator access;
  tokenless read-only and demo-only guards preserved.
- Read-only Pi-hole access only; Axion never modifies Pi-hole blocklists, DNS
  configuration or firewall rules and never automatically blocks from DNS
  correlation.
- Demo simulated data is always labelled `simulated: true`,
  `source: "demo_simulated"` and `DEMO DATA`.
- WireGuard private keys never enter the TOML config or status/peer/
  diagnostics/log responses; `wireguard.json` is written atomically with mode
  `0600`, and client `.conf` downloads require authenticated management access
  (`no-store`). Endpoint Host-header fallback rejects loopback/unspecified
  hosts; interface names and peer/subnet values are validated; a pre-existing
  non-WireGuard interface is never reconfigured.
- WireGuard NAT is limited to Axion's own `inet axion_wireguard` table, and
  IPv4 forwarding is restored only if Axion changed it.

## [1.1.0] - 2026-12-18

Maintenance and toolchain release refreshing the Rust, console and CI
dependency stack while keeping the 1.0 configuration, CLI and `/api/v1`
runtime behaviour unchanged.

### Changed

- **Rust dependencies refreshed** (`Cargo.toml` / `Cargo.lock`): `aes` 0.9,
  `aes-gcm` 0.11, `hkdf`/`hmac` 0.13, `sha2` 0.11, `md-5` 0.11,
  `parking_lot` 0.13, `libloading` 0.9, `toml` 1.2, `toml_edit` 0.25,
  `criterion` 0.8 and patch/minor updates for the remaining crates.
- **Console build toolchain refreshed**: Vite 8, Vitest 5,
  `@sveltejs/vite-plugin-svelte` 7 and TypeScript 7 with the Svelte content
  mapper; rebuilt the committed `src/api/web/` bundle with deterministic
  hashed assets.
- **Minimum build toolchain**: Rust 1.95+ (from 1.85+, required by
  `parking_lot` 0.13 and updated RustCrypto crates) and Node.js 22.12+ for
  console development/CI (required by Vite 8/Vitest 5).
- CI action pins updated (`upload-artifact` 7.0.2, `download-artifact` 8.0.2,
  `Swatinem/rust-cache` refreshed) and the console check job explicitly uses
  Node.js 22.
- Documentation/version references, CLI man page and release checklist now
  target 1.1.0.

### Fixed

- Adapted QUIC Initial header protection and AES-GCM nonce handling to
  `aes`/`aes-gcm` 0.11, HMAC key initialization to `hmac` 0.13, libpcap
  library loading to `libloading` 0.9, and benchmarks to `criterion` 0.8
  (`std::hint::black_box`).

## [1.0.0] - 2026-12-18

First production release of the Axion 1.0 operator console and control plane.

### Added

- **Svelte 5 operator console** (`web/` → `src/api/web/`, embedded with
  `rust-embed`, self-hosted fonts, dark/light tokens, accessible SVG charts,
  command palette, responsive layout):
  - Overview with live rates, active flows, decisions, enforcement status,
    protocol distribution, top destinations, recent detections and flows.
  - Flows search/filter/detail with Decision Trace, evidence, metadata,
    enforcement provenance and explicit "what this does not prove" notes.
  - Detections triage with facets, detail drawer, CSV/JSONL export.
  - Policy Studio: draft editing, lint, simulation against retained flows /
    embedded fixtures / PCAP jobs, diff, atomic apply with backups.
  - Capture & Enforcement: preflight doctor checks, interfaces, capture
    controls, NFQUEUE state, enforcement ladder and emergency disarm.
  - PCAP Lab: bounded uploads/samples, isolated monitor-only replay, job
    lifecycle.
  - Alerts: inbox, acknowledge, matching rules, cooldowns, opt-in signed
    webhooks and delivery log.
  - System: raw TOML editor with validation/redaction/versioning, log ring,
    audit trail, config backups and redacted diagnostics bundle.
  - Demo Lab and Reference pages.
- **Runtime control plane** (`src/runtime.rs`): capture/NFQUEUE supervisors,
  atomic validated config apply with backups/restore, optimistic concurrency,
  restart-required reporting, audit trail, structured log ring, alert manager,
  PCAP job manager, interfaces/doctor diagnostics and SSE status stream.
- **Single-operator auth**: token → HttpOnly SameSite=Strict session cookie +
  per-session CSRF token, host/origin checks, `api.allowed_hosts`,
  `api.cookie_secure`, rate-limited login, constant-time token comparison,
  read-only mode when no token is configured, default-deny demo-only mutations.
- **Versioned `/api/v1/*` API**: overview, SSE stream, flows/events queries +
  detail + exports, config/rules/policy CRUD, lint/simulation/catalog/samples,
  PCAP Lab, alerts, system logs/audit/diagnostics, capture/enforcement
  controls, impact preview. Legacy `/api/*` endpoints remain.
- **`axion inspect --pcap FILE --serve`**: loopback-only read-only console
  workbench for zero-privilege analysis of a capture.
- **`axion doctor [--json]`**: environment/capability/interface/queue preflight.
- Example config fields `api.allowed_hosts`, `api.cookie_secure`,
  `capture.pcap_file`; sample systemd unit state directory support.
- Documentation: rewritten README, new console/API/development/releasing/
  upgrading/contributing/changelog docs, updated architecture/deployment/
  security/testing/rules/demos references and console screenshots.
- CI: frontend typecheck, unit tests and bundle reproducibility check; new
  privileged enforcement test paths; release workflow verification.

### Changed

- `config/axion.example.toml` documents management-token/read-only behavior,
  allowed hosts, secure cookies and pcap replay.
- Console typography/formatting: byte counters under 1 KiB render cleanly
  without decimals.
- Legacy static dashboard assets (`dashboard.html/js/css`) replaced by the
  built Svelte bundle in `src/api/web/`.

### Fixed

- **NFQUEUE netlink ABI constants**: payload attribute is `NFQA_PAYLOAD = 10`
  and timestamp is `NFQA_TIMESTAMP = 4` (the old values collided with
  `NFQA_HWADDR`/`NFQA_MARK`, breaking inline packet parsing). Added a constant
  regression test and privileged allow/drop coverage.
- NFQUEUE malformed/unparseable packets with a recoverable ID now receive a
  verdict immediately instead of waiting for kernel timeout; failed verdict
  batches retry with bounded backoff.
- Policy hot reload keeps config, thresholds, allow/block lists and bypass sets
  in one atomic snapshot; existing flows re-evaluate on policy generation change.
- Demo-only routing is default-deny for all non-demo mutations.
- Policy forms and summaries round floating-point thresholds consistently;
  rule table layout readability; Demo Lab hidden when no demo manager exists.

### Security

- All management mutations require auth when a token is configured and are
  rejected read-only otherwise. Config/diagnostics redact tokens and webhook
  secrets; no secret is stored in browser storage.
- State files and backups are owner-only, config writes reject symlinks and use
  atomic rename; backup restore validates before applying.
- CSP without inline scripts, `X-Frame-Options: DENY`, `nosniff`,
  `no-referrer`, restrictive Permissions-Policy, no CORS, body/session/job/alert
  bounds throughout.

## [0.1.0] - 2026-11-09

Initial pre-release: packet parsing, flows/TCP reassembly, DPI/protocol parsers,
detection scoring, rules, AF_PACKET/libpcap capture, NFQUEUE enforcement, API,
legacy dashboard, offline inspect, Live Demo fixtures and CI/release workflows.

[2.4.3]: https://github.com/braydos-h/Axion/releases/tag/v2.4.3
[2.4.0]: https://github.com/braydos-h/Axion/releases/tag/v2.4.0
[2.3.0]: https://github.com/braydos-h/Axion/releases/tag/v2.3.0
[2.1.0]: https://github.com/braydos-h/Axion/releases/tag/v2.1.0
[2.0.0]: https://github.com/braydos-h/Axion/releases/tag/v2.0.0
[1.2.0]: https://github.com/braydos-h/Axion/releases/tag/v1.2.0
[1.1.0]: https://github.com/braydos-h/Axion/releases/tag/v1.1.0
[1.0.0]: https://github.com/braydos-h/Axion/releases/tag/v1.0.0
[0.1.0]: https://github.com/braydos-h/Axion/releases/tag/v0.1.0
