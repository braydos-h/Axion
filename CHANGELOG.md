# Changelog

All notable changes to Axion are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/). This tree is the detection-only
2.5.0 trim; `Cargo.toml` and the console still carry version 2.4.3 and the
installer reports 2.5.0. No published release is claimed.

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
  (label-only), Capture (monitor-only), PCAP Lab, Reference and System.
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
