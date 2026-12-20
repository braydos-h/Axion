# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Browser-first installation**: `install.sh` now installs a minimal
  `config/axion.bootstrap.toml` on a fresh deployment, starts the service, and
  hands off to a full-screen first-boot setup wizard in the console.
- **Setup wizard** (`src/api/setup.rs`, `web/src/routes/Setup.svelte`):
  capture interface/backend/promiscuous selection, monitor vs inline mode with
  dry-run, generated or custom management token, console bind, optional
  WireGuard ingress (endpoint/NAT) and Pi-hole integration. It writes validated
  TOML atomically, starts the selected data path and clears
  `general.setup_wizard`.
- `general.setup_wizard` configuration flag (default `false`) and
  `config/axion.bootstrap.toml`.
- `GET /api/v1/setup` and `POST /api/v1/setup/apply` endpoints.

### Changed

- The `api.token` is held in shared API state so the token configured by the
  setup wizard takes effect immediately; bind changes still require a restart.
- `packaging/axion.service` includes `ReadWritePaths=/etc/axion` by default so
  the wizard and console can save configuration. Remove it for read-only
  deployments.
- `install.sh` makes `/etc/axion` group-writable for the service user when
  browser setup is enabled and prints a clearer setup summary.

### Security

- The tokenless setup mutation is restricted to loopback peers, only while
  setup is required, and still passes Host/Origin validation. Setup responses
  never include the management token, Pi-hole password or WireGuard private
  keys.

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

[1.2.0]: https://github.com/braydos-h/Axion/releases/tag/v1.2.0
[1.1.0]: https://github.com/braydos-h/Axion/releases/tag/v1.1.0
[1.0.0]: https://github.com/braydos-h/Axion/releases/tag/v1.0.0
[0.1.0]: https://github.com/braydos-h/Axion/releases/tag/v0.1.0
