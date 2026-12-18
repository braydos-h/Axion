# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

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

[1.1.0]: https://github.com/braydos-h/Axion/releases/tag/v1.1.0
[1.0.0]: https://github.com/braydos-h/Axion/releases/tag/v1.0.0
[0.1.0]: https://github.com/braydos-h/Axion/releases/tag/v0.1.0
