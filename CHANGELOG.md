# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-28

**Prepared, not published.** The source tree, installer defaults, docs and
prepared release artifacts are version 2.0.0, but no v2.0.0 tag, push or GitHub
release has been created. The latest published release remains v1.0.0. See
[docs/RELEASE_NOTES_v2.0.0.md](docs/RELEASE_NOTES_v2.0.0.md).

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
- **Lifecycle safety**: install lock, private temp storage, exact ownership/
  modes, atomic replacement, known-good snapshots under
  `/var/lib/axion/install-backups`, staged validation, post-restart health/
  readiness checks, automatic rollback on failure/interruption, `--rollback`,
  `--repair`, `--update`, `--status`, `--diagnostics`, `--uninstall` (keeps
  config/state unless `--purge --yes` with a root-only backup first).
- **Release signing workflow**: `scripts/release-manifest.sh` create/sign/
  verify/keygen, `packaging/release-key.pub`, signed multi-architecture
  manifest and `SHA256SUMS` covering archives and `install.sh`;
  `scripts/test-installer.sh` tests standalone/offline staging, signature/digest
  rejection, repeat installs, backups, rollback and uninstall.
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
- **Bounded incremental classification**:
  - Reanalysis on any new meaningful byte for incomplete/short flows up to a
    bounded prefix (including final one-byte terminators and short second
    flights), preserving per-flow CPU/memory budgets.
  - SOCKS4/4a user-terminator/sentinel/hostname/refusal/truncation validation;
    SOCKS5 greeting/method/auth outcome (no secrets)/request/reply/established/
    refused stages; SOCKS5 UDP shape retained but not auto-block eligible.
  - HTTP/1 framing/authority/IPv6/port/status/redirect/407/absolute-form
    (structural, low confidence)/CONNECT stages/inner TLS; query and credential
    redaction.
  - TLS multi-record/segment ClientHello and ServerHello pairing, offered vs
    negotiated version, GREASE/ALPN/ECH/PSK/HelloRetryRequest presence;
    bounded QUIC v1/v2 Initial metadata reassembly over coalesced/split CRYPTO
    frames.
  - Bounded 16-datagram UDP window per direction; multi-datagram DNS.
  - Structural recognizers for WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and
    ESP with explicit limitations; none auto-block.
  - Capture-timestamp replay clock (missing inherits previous; backwards
    clamped monotonic; identical allowed), finalized flow records on
    close/timeout/eviction/tuple reuse/EOF, `inspect --jsonl` streaming
    records.
  - AF_PACKET `recvmmsg` with `MSG_WAITFORONE` for real-time batching.
  - New telemetry counters: `parser_truncations`, `reassembly_truncations`,
    `flow_expirations`, `ambiguities`, `budget_exhaustions`,
    `finalized_flows`, `flow_reuses` and `last_packet_ms`.
- **Console**:
  - Setup: fixed backend `none` inheritance for Quick Monitor; explicit
    API-only; Quick Monitor with interface explanation, dashboard/SSH access,
    disk footprint, blocking off, status/readiness card and visibility check.
  - Overview: visibility check and warnings, configured/effective/restart-
    pending mode, dropped/truncated pressure counters.
  - Flows/Decision Trace: structured findings cards, action timeline, "Why
    allowed?" and "Why blocked?", limitations.
  - Policies: preview grouping/collateral impact, Endpoint policies panel.
  - Detections: Detection quality local JSON import (baseline vs candidate,
    misses/false alarms, source labelling/warnings) and local false-positive
    feedback review (pending/confirmed/dismissed, browser-local only).
  - System: small-VPS profile (memory/flow/reassembly utilization, degraded
    visibility/saturation warnings) alongside config/logs/audit/backups and
    redacted diagnostics.
  - Browser-first setup wizard preserved (with `general.setup_wizard`,
    `GET /api/v1/setup`, loopback-only `POST /api/v1/setup/apply`); backend-
    none wizard bug fixed.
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
  DEPLOYMENT/TESTING/CONSOLE/SECURITY/UPGRADING docs, example configs, man page
  and public site content/tests for 2.0.0 and honest unpublished status.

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
  matching and endpoint policies; `packaging/axion.service` updated for
  capability/enforcement safety.
- `docs/RELEASING.md` and `docs/UPGRADING.md` document one-file verification,
  offline candidate installs, migration/backup/diff/rollback and lifecycle.
- Public site generated docs/release metadata refreshed for source 2.0.0;
  release snapshot remains honestly v1.0.0 (latest published) with a prepared
  v2.0.0 one-file installer/offline candidate callout.

### Security

- Installer verifies release identity against an embedded Ed25519 key before
  extraction/install; rejects bad signature/digest/version/architecture/
  filename/size, unsafe archive members and wrong ELF binaries. Quick Monitor
  token is stored in owner/group-restricted config (`0640`) plus a root-only
  `0600` copy and is never printed or placed in URLs/logs/args. Setup responses
  never include the management token, Pi-hole password or WireGuard private
  keys. Tokenless setup mutation remains loopback-only and expires once setup is
  complete.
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

- Setup wizard no longer inherits `backend = "none"` into a monitor config.
- Automatic blocking cannot borrow another finding's confidence, aggregate
  weak evidence into a block, or fire at threshold `0` with no eligible
  evidence.
- SOCKS4 unterminated user fields no longer reach the request stage; SOCKS5
  greeting/auth-failure/method-refusal/isolated UDP shapes are not auto-block
  eligible.
- Split/short TLS/SOCKS5 flights and 1-byte terminators are re-evaluated under
  bounded incremental reanalysis; TLS offered vs negotiated versions are
  paired instead of treating legacy `0x0303` as TLS 1.3.
- UDP first-datagram-only blind spot replaced with a bounded 16-datagram
  window per direction; DNS answers across datagrams are retained.
- Replay decisions use capture timestamps consistently (missing/backwards/
  identical defined) and finalized flow totals are independent of event ring
  bounds.
- Inline verdict loop survives malformed/recoverable NFQUEUE packets with
  bounded retry; nftables helper rolls back exactly and detects concurrent/
  modified tables.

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

[2.0.0]: https://github.com/braydos-h/Axion/releases/tag/v2.0.0
[1.2.0]: https://github.com/braydos-h/Axion/releases/tag/v1.2.0
[1.1.0]: https://github.com/braydos-h/Axion/releases/tag/v1.1.0
[1.0.0]: https://github.com/braydos-h/Axion/releases/tag/v1.0.0
[0.1.0]: https://github.com/braydos-h/Axion/releases/tag/v0.1.0
