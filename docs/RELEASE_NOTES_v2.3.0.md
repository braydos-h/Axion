# Axion v2.3.0 - Encrypted Proxy Coverage, Scoped Endpoint Policies and In-Console Updates

## Highlights

- **WebUI update checker and signed updater**: the new **Updates** console page
  checks GitHub Releases (manually, or opt-in periodic checks with
  `[updates] auto_check = true`, off by default), shows release notes and
  eligibility, and installs a newer signed stable release after explicit
  confirmation. A root-owned systemd oneshot helper (`axion-updater.path` →
  `axion-updater.service`) accepts only a strict version request written by the
  daemon, re-validates it, and runs the protected installer copy with fixed
  arguments. The installer verifies the Ed25519 manifest, SHA-256 digests,
  archive members and binary version/architecture, backs up, atomically swaps,
  restarts, checks health and rolls back automatically on failure. The console
  polls through the restart and shows progress, success (reload console) or
  rollback. Enforcement deployments require an extra confirmation acknowledging
  the brief interruption and mode restoration; configuration and state are
  preserved. Manual non-systemd installs show the equivalent
  `install.sh --update --version X.Y.Z` command. API: `GET /api/v1/updates`,
  `POST /api/v1/updates/check`, `POST /api/v1/updates/apply`.
- **V2Ray / Xray / Shadowsocks workflow**: bounded protocol-neutral
  `opaque-encrypted-stream` analysis for high-entropy encrypted TCP/UDP streams
  (minimum 96 bytes, 4096-byte bounded sample per direction, fixed-size
  histograms, port-independent, structured reason codes, confidence bounded to
  0.12–0.22, never auto-action eligible). Applied to TCP reassembled prefixes
  and UDP datagram prefixes, with explicit abstention outcomes for insufficient
  data and low-entropy/structured traffic.
- **Proxy coverage matrix** exposed in `/api/v1/catalog` (`proxy_coverage`) and
  Policy Studio, distinguishing deterministic recognition, ambiguous suspected
  signals, explicit endpoint-policy enforcement and unsupported variants for
  VMess AEAD TCP/TLS/WS/gRPC, plaintext/VLESS-TLS/REALITY/XTLS/WS/gRPC/XHTTP,
  Trojan-TLS and Shadowsocks AEAD-2017/2022 TCP/UDP/plugins. Encrypted proxy
  payloads are not deterministically identifiable, and no
  `shadowsocks-suspected` finding is emitted.
- **Endpoint policy transport scope and operations**: optional
  `transports = ["tcp"]`, `["udp"]` (or both) on `[[endpoint_policies]]`,
  backwards compatible with existing configs (empty/omitted = any transport),
  validated for IPv4/IPv6 CIDRs/ports and enforced through the real NFQUEUE
  path. Per-policy `hits`, `matched_flows`, `blocked_flows` (actual enforced
  drops) and `would_block_flows` (monitor/dry-run) counters, update auditing,
  candidate `endpoint_policies` preview through `/api/v1/rules/simulate`,
  Policy Studio presets for V2Ray/Xray and Shadowsocks, TCP/UDP selection,
  coverage/detection/enforcement status display, confidence/evidence display
  in simulation, local false-positive feedback hooks, and endpoint audit
  history/rollback.
- **Expanded two-VPS real-traffic lab**: sequential real Xray VMess TCP/TLS/
  WS/gRPC, VLESS WS/gRPC/XHTTP, Shadowsocks AEAD-2017 (AES-128-GCM,
  AES-256-GCM, ChaCha20-IETF-Poly1305), AEAD-2022, WS/TLS wrappers and TCP/UDP
  relays; legitimate WebSocket, streaming, high-entropy HTTP/HTTPS downloads,
  high-entropy UDP, isolated SSH/SFTP controls; UDP endpoint-policy
  enforcement; calibration/held-out dataset split with precision, recall, FPR,
  abstention and timing metrics. Final-build smoke and full runs recorded 0
  regressions on both hosts; sanitized reports are committed under
  `lab/reports/`.

## Upgrade and compatibility notes

- Existing configs and rules remain valid. `vmess-suspected` is no longer
  emitted; rules/configurations selecting it are canonicalized to
  `opaque-encrypted-stream` (also listed under `legacy_aliases` in
  `GET /api/v1/catalog`). Update labels to `opaque-encrypted-stream` when
  convenient. Because confidence is now lower/bounded and port-independent,
  rules with a higher `min_confidence` threshold (for example `0.5`) will no
  longer match and should be reviewed.
- Verified known V2Ray/Xray/Shadowsocks endpoints should be enrolled as
  `[[endpoint_policies]]` (or via Policies → presets/enroll/preview) with
  optional TCP/UDP scope, expiry, provenance and rollback. Endpoint policies
  earn no protocol-detection credit and remain subject to global allowlist and
  ALLOW rule precedence (`allow_overrides = true`).
- `POST /api/v1/rules/simulate` accepts optional candidate `endpoint_policies`
  for previewing enrollments without writing. Policy Studio and
  `/api/v1/catalog` expose the coverage matrix, per-policy counters and explicit
  detected/suspected/enrolled/dry-run distinctions.
- Update checks are the only new outbound path: manual checks contact the fixed
  GitHub Releases API once; periodic checks require `[updates] auto_check = true`
  and are disabled in `axion demo` and `axion inspect --serve`. Applying an
  update is always an explicit confirmed action and requires signed release
  manifest assets. See [UPGRADING.md](UPGRADING.md) for the updater threat model,
  systemd helper paths, rollback and troubleshooting.

## Install and verify

The v2.3.0 release publishes `install.sh`, both Linux archives
(`axion-v2.3.0-linux-x86_64.tar.gz`, `axion-v2.3.0-linux-aarch64.tar.gz`) and
`SHA256SUMS`. The repository signing secret is not configured for this release,
so `manifest.json`/`manifest.json.sig` are not attached; `install.sh` remote and
archive verification requires those signed assets. Until signing is configured,
download the archive matching your architecture, verify it against `SHA256SUMS`,
extract it and install the verified local binary offline:

```bash
VERSION=2.3.0
ARCH=x86_64   # or aarch64

curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/axion-v${VERSION}-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "axion-v${VERSION}-linux-${ARCH}.tar.gz"
sudo ./install.sh --offline --binary ./axion
```

`SHA256SUMS` covers both archives and `install.sh` and provides
integrity/transport checking only; it is not an independent release identity.
The archive contains the binary, installer, example configs, docs, scripts and
packaging assets. Quick Monitor runs on `http://127.0.0.1:8787/` (or the next
free loopback port shown by the installer) with blocking off, a generated token
stored only in `/etc/axion/axion.toml` (`0640 root:axion`) and
`/etc/axion/axion.token` (`0600 root:root`), and no nftables/NFQUEUE rules or OS
packages installed. From a workstation, forward the console over SSH:
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>`.

When signed release assets are available, the one-file installer path is:

```bash
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.3.0/install.sh
sudo bash ./install.sh
```

The installer verifies the Ed25519 `manifest.json` against its embedded release
key (also in `packaging/release-key.pub`), plus version, architecture, filename,
size, SHA-256, safe archive members and ELF metadata before extraction. It
rejects missing/bad signatures, wrong version/architecture/filename, bad
digests and unsafe archive members before any system change. The bootstrap
`install.sh` digest is published in co-hosted `SHA256SUMS` and is not covered
by the archive manifest; fetch it over a trusted channel or verify its digest
independently.

## Configuration and API additions

Optional update settings (defaults shown; disabled by default):

```toml
[updates]
auto_check = false          # opt in to periodic checks
check_interval_hours = 24   # 1..720
```

New endpoints:

- `GET /api/v1/updates` — current version/commit/target, update-check state
  and cached result, updater helper availability/operation state and eligible
  release details.
- `POST /api/v1/updates/check` — performs one bounded release check against the
  fixed GitHub Releases API and caches the result.
- `POST /api/v1/updates/apply` — requests installation of the previously
  checked, strictly newer, signed stable release after explicit operator
  confirmation; restricted to helper-managed systemd installs.

New/changed configuration and payload fields:

- `[[endpoint_policies]]` accepts optional `transports = ["tcp"]` /
  `["udp"]` (empty/omitted = any). Per-policy counters `hits`,
  `matched_flows`, `blocked_flows` and `would_block_flows` are exposed by
  `GET /api/v1/endpoint-policies` and flow/event/audit records.
- `GET /api/v1/catalog` adds `proxy_coverage` and `legacy_aliases`
  (`vmess-suspected` → `opaque-encrypted-stream`).
- `POST /api/v1/rules/simulate` accepts optional `endpoint_policies` candidates
  and reports confidence/evidence and collateral impact without mutating state.

## Real-traffic lab evidence

The expanded isolated two-VPS lab is developer-only and never installed by
`install.sh`. Sanitized reports are committed in `lab/reports/`; measured
numbers are controlled lab results, not Internet-wide accuracy claims:

- `lab/reports/20261229T105010Z-d37ce7` — expanded smoke, 66 cases/host, 0
  regressions, TP=16 FP=0 TN=47 FN=0 per host; all new proxy variants,
  transport wrappers, benign controls, endpoint-policy TCP/UDP and NFQUEUE
  checks passed; cleanup verified.
- `lab/reports/20261229T105436Z-1ebde4` — full extension, 406 cases/host
  (20 sessions per P0 family and 200 benign controls per host), 0 regressions;
  TP=96 FP=0 TN=307 FN=0 per host, FPR 0, abstention 4.7%; calibration (203
  cases) and held-out (203 cases) reported separately with no training.
- `lab/reports/20261229T110858Z-5e958f` — final-build smoke on binary sha256
  `347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583`, 66
  cases/host, 0 regressions. Direct opaque streams produced only weak
  `opaque-encrypted-stream` findings (never `vmess-suspected`/
  `shadowsocks-suspected` and never auto-blocked); TLS/WS/gRPC wrappers reported
  only outer transport metadata or honest abstention.

See [docs/TESTING.md](TESTING.md), [lab/coverage.md](../lab/coverage.md) and
[lab/scenarios.json](../lab/scenarios.json) for scenario coverage, blocked/
unsupported families and measurement methodology.

## Verification scope and honest gaps

Local and CI checks cover Rust formatting/Clippy/unit/integration tests, the
labelled synthetic fixture suite (including opaque TCP/UDP controls and
segmented plaintext VLESS reassembly), deterministic replay, web console
typecheck/tests/bundle reproducibility, embedded console checks, release build
and smoke test, installer standalone/offline/signing/rejection/rollback tests,
shellcheck over `install.sh` and `scripts/*.sh`, embedded-console browser E2E,
privileged AF_PACKET/NFQUEUE tests, and public-site guide/release/link checks.
The two-VPS lab provides controlled evidence only:

- Encrypted V2Ray/Xray/Shadowsocks payloads cannot be inspected without keys;
  the protocol-neutral opaque-stream finding is a weak signal with bounded
  confidence and is never auto-blocked. VMess-over-TLS/WS/gRPC and
  Shadowsocks-over-TLS/WS are reported only as outer transport/TLS metadata.
- `shadowsocks-suspected` does not exist; known proxy endpoints require explicit
  endpoint policies with their documented collateral and transport scope.
- Browser Chrome/Firefox sessions remain unavailable on the minimal VPS hosts
  and cross-host private peer-link testing remains blocked; both are recorded in
  the lab summaries.
- The v2.3.0 release omits signed `manifest.json`/`manifest.json.sig` because
  the repository `AXION_RELEASE_SIGNING_KEY` secret is not configured; configure
  it with the key matching `packaging/release-key.pub` to enable signed
  manifests and the in-console installer path in future releases.
