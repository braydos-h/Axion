# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## [2.5.2] - 2026-12-31

### Added

- The standalone installer can optionally expose the authenticated loopback
  console through OpenTunnel HTTPS on a systemd host.
- Installer preflight, capture and console options, and clearer install and
  service status output.

### Changed

- Updated project and deployment documentation to describe the passive,
  detection-only engine, supported operator workflows and release assets.

## [2.5.1] - 2026-12-31

### Added

- Detection coverage for 20 popular application protocols: FTP, SMTP, IMAP,
  POP3, NTP, DHCP, TFTP, SNMP, SMB, RDP, VNC, Telnet, SIP, RTSP, MQTT, Redis,
  Memcached, MySQL, PostgreSQL and STUN.
- Quick install section restored near the top of the README.

### Changed

- Simplified the operator console and removed unused management features.

## [2.5.0] - detection-only trim

### Added

- **Built-in monitor labelling**: when `detection.enabled = true`, the
  strongest `proxy`, `proxy_transport` or `obfuscation` finding at or above
  `general.monitor_confidence` (default 0.50) is labelled `monitor` by
  `builtin:monitor-suspicion` with reason code `builtin_monitor`.
- **Explicit default allow**: unmatched flows resolve to `allow` with reason
  "no rule matched; default allow applies" and reason code `default_allow`.
- **Label-only policy model**: rule actions are `allow`, `log` and `monitor`.
  `auto_action_eligible` remains finding metadata for complete deterministic
  direct-proxy findings and never causes automatic action.
- **Policy/API contract cleanup**: policy and rules endpoints accept optional
  `monitor_confidence` and `detection_enabled`; catalog actions are only
  `allow`, `log`, `monitor`; readiness states are `error`, `api_only`,
  `stopped`, `waiting_for_traffic`, `degraded` and `monitoring`;
  `/api/status` and `/api/v1/overview` report detection-only status.
- **Simplified installer**: local binary/archive/Cargo-build installs only,
  Quick Monitor workflow, `/etc/axion/axion.toml` and root-only
  `/etc/axion/axion.token`, systemd unit with only `CAP_NET_RAW`, installer
  snapshots under `/var/lib/axion-install-backups/`, and `--status`,
  `--repair`, `--uninstall [--purge]`.
- Visibility and Packet Explorer remain as local/bounded transparency views over
  retained flows, catalog and offline PCAP reports.

### Changed

- Capture is passive and detection-only end to end; no rule or finding alters
  traffic.
- Configuration schema reduced to `[general]`, `[capture]`, `[api]`,
  `[telemetry]`, `[detection]`, `[policy]` and `[[rules]]`; removed keys and
  sections are rejected.
- CLI reduced to `start`, `status`, `rules list|reload|validate`,
  `inspect --pcap ...`, `config example|check`, `doctor` and `readiness`.
- Console reduced to Overview, Flows, Detections, Visibility, Policies
  (label-only TOML editor), Capture (monitor-only), PCAP Lab and System.
- README and documentation rewritten for the detection-only scope; obsolete
  feature/release/planning docs and demo screenshot removed.
- Scripts reduced to fixture generation, smoke test, installer test and the
  offline differential helper; CI simplified to detection-only checks and
  passive capture tests.

### Removed

- Traffic enforcement and blocking: NFQUEUE, firewall configuration/module,
  enforce mode, dry-run/inline mode, drop/reject actions, endpoint policies,
  policy blocklists, auto-block rule and nftables helper/CAP_NET_ADMIN.
- WireGuard ingress (module/API/UI/config/tests/docs); WireGuard protocol
  recognition remains part of passive detection metadata.
- Pi-hole v6 integration, DNS correlation, alerts/webhooks and Traffic History
  (SQLite).
- Demo system (`axion demo`, fixtures/API/Demo Lab page), in-console
  Updates/updater helper/signed update workflow, release signing/manifest
  scripts and release key, public site and developer lab directories.
- `axion-install.sh` bundling, `--opentunnel`, `--update`, `--rollback` and
  release-archive download paths; removed API routes for demo, mode/dry-run,
  enforcement, integrations, WireGuard, history, alerts, updates and endpoint
  policies; removed config env vars and `.env.example` entries.
- `examples/inline_bench.rs`, inline benchmark harness/script and related
  documentation; Criterion packet/reassembly benchmarks remain.
- Detection Accuracy console page: removed its Svelte route, navigation and
  command-palette entry, frontend-only report importer/aggregator utilities and
  their tests, and outdated screenshots. Offline accuracy evaluation
  methodology, detection-quality tests, benchmarks and research records remain.
- Browser-based first-boot setup wizard: removed the `Setup.svelte` console
  route and wizard helpers/tests, `/api/v1/setup` and `/api/v1/setup/apply`,
  the `general.setup_wizard` config option and `setup_pending` readiness state,
  `config/axion.bootstrap.toml`, and the installer's `api-only`/`bootstrap`
  profiles. Quick Monitor remains the default workflow. Existing TOML configs
  containing `setup_wizard` must delete that line (and configure capture/token
  if it was a bootstrap config); see `docs/RULES.md` and `docs/DEPLOYMENT.md`.
- Policy simulation: removed the simulation console UI and
  `/api/v1/rules/simulate` endpoint along with dedicated simulation helpers and
  tests; rule evaluation, validation, hot reload and Decision Trace remain.
- Visual rule builder: replaced `RuleEditor.svelte` and draft/lint rule CRUD UI
  with a straightforward validated TOML editor on Policies; removed the
  visual-builder utilities, `/api/v1/rules` CRUD, `/api/v1/rules/lint` and
  `/api/v1/policy` routes. Automatic pre-apply backups and failed-write
  recovery remain internal.
- Configuration backups UI: removed the System Backups tab, manual restore
  controls, `/api/v1/config/backups` and restore endpoints while preserving
  automatic backups internally.
- Command palette: removed `CommandPalette.svelte`, keyboard shortcuts, state,
  styles and unused helpers; standard sidebar navigation and accessibility
  remain.
- Console Reference page: removed `Reference.svelte`, its route, navigation
  entry and shortcut; protocol metadata remains in `/api/v1/catalog` and
  operational reference content moved to `docs/DETECTION.md` and
  `docs/RULES.md`.

## Historical summary

- **2.4.3** - console/detection transparency research iterations and the start
  of the v2.5 work; later superseded by this detection-only trim.
- **2.4.0** - additional telemetry and packaging work; later trimmed in 2.5.0.
- **2.3.0** - protocol-neutral opaque-stream analysis, proxy coverage matrix
  and structured finding/trace improvements.
- **2.1.0** - TLS JA3S/JA4 and QUIC JA4, offline differential testing, console
  layout controls and parser fuzzing.
- **2.0.0** - embedded Svelte console, Quick Monitor installer flow, Decision
  Trace and first-boot setup.
- **1.2.0** - initial Rust DPI engine, flow tracking, parsers and console
  foundations.

Older detailed entries were removed with the features they documented; see git
history for the pre-trim project.
