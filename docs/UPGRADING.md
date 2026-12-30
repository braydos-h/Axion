# Upgrading

## Migrating V2Ray/Xray/Shadowsocks detection and endpoint policies

- Existing configs and rules remain valid. `[[endpoint_policies]]` gains an
  optional `transports = ["tcp"]` / `["udp"]` field; omitting it means any
  transport, matching previous behavior. IPv4 and IPv6 CIDRs continue to work.
- `vmess-suspected` is no longer emitted. Existing rules selecting
  `protocols = ["vmess-suspected"]` are canonicalized to the new
  protocol-neutral `opaque-encrypted-stream` finding (also listed under
  `legacy_aliases` in `GET /api/v1/catalog`), so they keep operating without
  attributing high-entropy traffic to VMess. Update rule labels to
  `opaque-encrypted-stream` when convenient. Confidence is lower/bounded
  (0.12–0.22), port-independent and never auto-blocks; rules with a higher
  `min_confidence` threshold (for example 0.5) will no longer match and should
  be reviewed. No `shadowsocks-suspected` finding exists.
- Verified known V2Ray/Xray/Shadowsocks endpoints should be enrolled as
  `[[endpoint_policies]]` (or via Policies → presets/enroll/preview), with
  TCP/UDP scope, expiry, provenance and rollback. Endpoint policies earn no
  protocol-detection credit and remain subject to global allowlist and ALLOW
  rule precedence (`allow_overrides = true`).
- `POST /api/v1/rules/simulate` accepts optional candidate `endpoint_policies`
  for previewing enrollments without writing. Policy Studio and `/api/v1/catalog`
  expose the proxy coverage matrix (`proxy_coverage`), per-policy counters
  (`hits`, `matched_flows`, `blocked_flows`, `would_block_flows`) and explicit
  detected/suspected/enrolled/dry-run distinctions.

## WebUI updates

Axion 2.3 adds a WebUI update checker and updater (Operate → Updates). It is
built around the existing signed-release installer so there is one verified
upgrade path for the CLI and the console.

### Checking for updates

```toml
[updates]
auto_check = false          # default: no periodic outbound calls
check_interval_hours = 24   # 1..720
```

- **Check for updates** works with management unlocked and makes one bounded
  request to the fixed GitHub Releases API. It sends no identifiers beyond the
  HTTP client's normal connection metadata and `Axion/<version>` as User-Agent.
- Set `auto_check = true` to opt into periodic checks. The last successful check
  is cached in the Axion state directory (`update-check.json`) so the console
  can show it after a restart. Checks never install anything.
- Only newer stable `vX.Y.Z` releases are eligible. The release must publish the
  target archive, `manifest.json`, `manifest.json.sig` and `SHA256SUMS`. If the
  release lacks signed assets, the UI marks it manual-only and shows why.
- Automatic checking is disabled in `axion demo` and `axion inspect --serve`.

### Installing from the console (systemd installs)

`install.sh` installs:

- `/usr/local/lib/axion/install.sh` — a root-owned protected copy of the
  installer (on upgrades, the verified installer from the new release archive).
- `axion-updater.path` — watches
  `/var/lib/axion-updater/requests/request.json` and starts the oneshot helper.
- `axion-updater.service` — runs
  `axion updater-helper --request-dir ... --state-dir ... --installer ...` as
  root with a scrubbed environment and fixed arguments.

`/var/lib/axion-updater/requests` is `root:axion` mode `0730`: the Axion
service user can create a request file but cannot list or modify state.
`/var/lib/axion-updater/state` is `root:axion` mode `0750`; only root writes
`state.json` and `helper.json`, and the daemon can only read them.

When an operator confirms **Install and restart**, Axion:

1. checks that the request is for the installable newer release from the last
   check result, that the helper marker exists and that no operation is active;
2. atomically writes a small `request.json` containing only `schema`,
   `operation_id`, strict stable `version` and `created_ms`.

The helper then independently:

1. reads the request without following symlinks (4 KiB cap, strict JSON schema,
   10-minute expiry), removes it and takes an exclusive lock;
2. checks that the target `X.Y.Z` is strictly newer than the running helper
   binary, and that the protected installer copy is a root-owned regular file
   not writable by group/others;
3. writes `state.json` and runs the protected installer with
   `--update --yes --no-build --version X.Y.Z`, a minimal `PATH`, no shell
   interpolation and no user-controlled URLs/paths/arguments.

The installer performs the same checks as any CLI upgrade: Ed25519 manifest
signature over the embedded release key, SHA-256 archive/checksum checks, safe
archive extraction, ELF architecture, binary `--version`, config validation
with the candidate, staging in root-owned parent directories, a known-good
backup snapshot (now including the updater installer copy, units and marker),
atomic replacement, daemon reload, restart and health/readiness verification.
On failure or interruption it restores the previous binary, config, units
(including the updater units), man page and install state and restarts the
service. The helper reports the sanitized outcome and the console records it.

The service restart briefly interrupts capture and enforcement. If
`general.mode = "enforce"` is configured, the confirmation dialog requires an
extra acknowledgment; the restart restores the configured mode just like a
manual upgrade. Keep the normal emergency disarm path available during
maintenance.

After a successful update the console shows **Reload console**. Reloading makes
the browser use the new embedded frontend; the API and runtime already run the
new version. The installer also preserves `/etc/axion/axion.toml`, the token
copy and runtime state.

### Manual and non-systemd installs

- If the updater helper is not installed (manual binary, `--no-systemd` or a
  host without systemd), the Updates page still checks releases but disables
  **Install** and shows:
  ```bash
  sudo bash ./install.sh --update --version X.Y.Z
  ```
- Run `sudo bash ./install.sh --repair` to install or restore the helper units
  and protected installer copy on a systemd host.
- `--no-enable` still starts `axion-updater.path` for the current boot, but does
  not enable it at boot; enable it with
  `sudo systemctl enable --now axion-updater.path`.
- `--uninstall` stops/disables `axion-updater.path`, removes the updater units,
  protected installer copy and `/var/lib/axion-updater`; `--purge` includes the
  updater state in its backup/purge list. `--status` and `--diagnostics` report
  updater support files.
- Manual rollback remains `sudo bash ./install.sh --rollback` (restores the
  latest known-good snapshot, including updater support files, and restarts the
  path unit when present).
- Updating from the WebUI requires `curl`, `tar`, `sha256sum`, `openssl`,
  `install`, `awk`, `sed` and `mktemp` on the host, as with the CLI installer.

### Threat model and troubleshooting

- The management token/session is the operator credential: anyone who can
  authenticate to the management API can request a signed newer release and a
  restart. Keep the API loopback-only/SSH-forwarded as documented.
- The daemon cannot substitute a binary, URL, path or command. A compromised
  `axion` account can at most queue a signed newer release (or a stale/duplicate
  request that is rejected) and cause a restart. Root-owned helper files and the
  release signature remain the update authority.
- The helper is root because the installer replaces root-owned files and
  restarts systemd units; its systemd unit enables `NoNewPrivileges`,
  `ProtectHome`, `PrivateTmp`, `ProtectKernelTunables` and
  `ProtectKernelModules`, with a 1200-second timeout. The installer child needs
  normal root filesystem access to install files.
- If the console shows "The updater helper has not picked up this request yet",
  check `systemctl status axion-updater.path` and
  `journalctl -u axion-updater -n 100 --no-pager`. Queued requests expire after
  10 minutes.
- If an update fails, the page reports whether the previous installation was
  restored. `journalctl -u axion-updater` has the installer output;
  `sudo bash ./install.sh --status` shows the current installation state.
- Update checks contact `api.github.com`; releases/downloads contact
  `github.com` and its asset hosts (for example `objects.githubusercontent.com`).

## Upgrading to Axion 2.4

Axion 2.4 keeps existing configurations, CLI/API clients and Quick Monitor
behavior compatible while adding opt-in managed gateway zones/firewall/NAT,
SQLite traffic history, passive device inventory and multi-queue NFQUEUE.
All new features default off; `firewall.queue_count` defaults to `1`, and
`firewall.parser_fail_open` inherits `firewall.fail_open` when unset.

```bash
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.4.0/install.sh
sudo bash ./install.sh
```

The default `axion.service` remains passive with `CAP_NET_RAW` only. To use
the managed gateway, install the optional `packaging/axion-gateway-helper.service`
unit and configure `[gateway]`, `[history]` and/or `[devices]` as documented in
`docs/GATEWAY.md`, `docs/HISTORY.md` and `docs/DEVICES.md`. v2.4.0 releases
publish signed `manifest.json`/`manifest.json.sig` assets and both Linux
archives; verify them with `packaging/release-key.pub` before installing. See
`docs/RELEASING.md` for the signed-release workflow.

## Upgrading to Axion 2.3

Axion 2.3 keeps the one-file `install.sh` user-facing installer introduced in
2.0 and adds the in-console updater, protocol-neutral encrypted proxy analysis
and transport-scoped endpoint policies. Download one file and run it; no Git
clone, Rust toolchain, Node.js, TOML editing or interface name is required.

```bash
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.3.0/install.sh
sudo bash ./install.sh
```

> **Unsigned release note.** The repository `AXION_RELEASE_SIGNING_KEY` secret
> is not configured at the time of v2.3.0, so the v2.3.0 release publishes
> `install.sh`, both archives and `SHA256SUMS` without
> `manifest.json`/`manifest.json.sig`. `install.sh` remote and archive
> verification requires the signed manifest assets and will refuse until
> signing is configured. For unsigned installation, download the archive,
> verify it against `SHA256SUMS`, extract it, then run
> `sudo ./install.sh --offline --binary ./axion` (or build from source).

Before running the downloaded script, verify it against the release
`SHA256SUMS` (`sha256sum --check --ignore-missing SHA256SUMS`, where
`SHA256SUMS` covers `install.sh` and both archives). A checksum on the same
host checks integrity/transport; the archive manifest signature establishes
release identity for archives. The bootstrap `install.sh` digest is published in
that same co-hosted `SHA256SUMS` and is **not** signed by the manifest, so
fetch the bootstrap over a trusted channel (or independently verify its digest)
before running it:

```bash
openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
```

The installer verifies the signed Ed25519 `manifest.json` against its embedded
public key (or `--release-key FILE`), plus version, architecture, filename,
size and SHA-256 against the downloaded archive **before** extracting, then
validates safe archive members and the ELF binary. A bad signature, digest,
version, architecture or filename fails non-zero before any system change.
A checksum alone is never treated as sufficient for release archives.

### Offline candidate / archive commands

```bash
# Exact offline command for testing a local candidate binary:
sudo bash ./install.sh --offline --binary ./axion

# Offline release archive with signed manifest (release key or test key):
sudo bash ./install.sh --offline \
  --archive ./axion-v2.3.0-linux-x86_64.tar.gz \
  --manifest ./manifest.json --release-key ./release-key.pub
```

`--offline` never uses the network. For `--binary`, release manifest signature
verification does not apply to an explicit local binary, but ELF/architecture,
`--version`, and SHA-256 are still verified and the hash is logged. Local and
offline installs can be staged unprivileged with `--destdir DIR` (no user
creation, systemctl or runtime checks).

### First run: Quick Monitor (browser setup still available)

Fresh installs default to **Quick Monitor**: the installer preflights OS, arch,
glibc, RAM/disk, init system, dependencies, interface candidates (default
route, up non-loopback, multiple routes/VLANs/bridges/tunnels) and API port
conflicts; shows the selected interface/reason, dashboard URL/access, footprint
and that blocking is off; asks one confirmation (or none with `--yes`/non-TTY);
then installs and starts a real passive monitor configuration:

- `general.mode = "monitor"`, `dry_run = false`, `setup_wizard = false`
- `capture.backend = "auto"`, selected `capture.interface`, `promiscuous =
  true`, `include_outgoing = true`
- `api.enabled = true`, `bind = "127.0.0.1:8787"` (never public; if 8787 is
  busy on a fresh host the next free loopback port is chosen and shown)
- a fresh 256-bit management token written only to `/etc/axion/axion.toml`
  (0640 root:axion) and a root-only operator copy `/etc/axion/axion.token`
  (0600). The token is never printed, logged, placed in URLs or passed on
  command lines. Read it with `sudo cat /etc/axion/axion.token`.

For SSH sessions the installer prints the exact tunnel command, e.g.
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <hostname>`, plus an alternate local
port (18787) when local 8787 is busy. Remote access stays loopback-only.

The browser setup wizard remains available: pass `--profile api-only` (alias
`--profile bootstrap`) to install the bootstrap config (`setup_wizard = true`,
`capture.backend = "none"`) or choose Advanced interactively. Generated Quick
Monitor configs always use `backend = "auto"`; an intentional `backend =
"none"` from an existing config is never silently replaced.

After start the installer runs a controlled visibility probe via
`POST /api/v1/readiness/test` (with the token), queries `GET /api/v1/readiness`
and prints an honest status card: version, configured vs effective mode,
restart-pending, interface, backend, readiness state (setup pending, waiting
for traffic, monitoring, inline dry run, enforcing, api-only, degraded, error),
last packet, observed scope, console URL and next action. Traffic absence is
shown as "waiting for traffic" rather than a fake pass.

### Systemd unit, capabilities and enforcement safety

The packaged unit now starts Axion with:

```ini
ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start
```

There is no `--mode monitor` override, so the configured `general.mode` is
honored on restart. The installer generates the installed unit from the final
config with a marker comment: passive monitor units grant only
`AmbientCapabilities=CAP_NET_RAW`/`CapabilityBoundingSet=CAP_NET_RAW` (plus
`ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`,
`NoNewPrivileges=true`, `ProtectKernelTunables=true` for non-WireGuard
deployments, `StateDirectory=axion`, `ReadWritePaths=/etc/axion`).
`CAP_NET_ADMIN` and `ProtectKernelTunables=false` are added only when the
configuration has `mode = "enforce"` or `[wireguard] enabled = true`. Custom
`--prefix` rewrites `ExecStart` accordingly. The installer never installs
nftables/NFQUEUE rules and never enables packages/firewall changes.

If an existing config has `mode = "enforce"`, the installer preserves it,
warns, and does **not** start or restart the service unless you pass `--start`
or `--yes` (or confirm the explicit `[y/N]` prompt). Legacy enforce configs are
never armed by surprise.

### Reliable lifecycle: lock, backups, upgrade checks, rollback

- An install lock (`flock` on `/run/lock/axion-install.lock`; refuses a
  predictable `/tmp` fallback, non-writable `/run/lock` and symlinked locks)
  prevents concurrent installers; temp storage is private (`umask 077`,
  `mktemp -d`, trap cleanup); root-owned files are staged in root-owned parent
  filesystems, never in service-writable directories; files are installed
  atomically via temp file + rename with exact ownership/modes (binary always
  `0755 root:root`; setuid/setgid/sticky and group/world write bits are never
  inherited, config 0640 root:axion, token 0600
  root:root, unit/man 0644, `/etc/axion` 0770 root:axion for setup/console
  edits, state `/var/lib/axion` 0700 axion:axion).
- Before swapping, the current binary, config, token copy, unit, man page,
  install state and version are backed up to
  `/var/lib/axion-install-backups/<timestamp>/` (root-only `0700 root:root`,
  verified non-symlink/root-owned/not group- or world-writable, outside the
  service-writable state directory). Healthy snapshots are marked `KNOWN_GOOD`
  and referenced by `latest-known-good`. Snapshot directories are validated and
  symlink entries refused; staged backup/rollback refuses a symlinked backup
  root. Earlier candidate builds wrote snapshots inside the service-writable
  state directory; the installer no longer uses that location, so review/remove
  any old snapshots there manually if upgrading from one of those builds.
- Upgrades stage and validate the candidate binary (`--version`, ELF/arch,
  config check with the candidate, generated unit check with
  `systemd-analyze verify` when available) before swapping. After restart the
  installer verifies service active, config valid, service-user
  readability/permissions (service user can read config, execute binary and
  write state), `/api/health`, `POST /api/v1/readiness/test`,
  `GET /api/v1/readiness`, version match and `restart_pending=false`. On
  failure or interruption (trap on INT/TERM/HUP/EXIT) it restores
  binary/unit/config/man/state from the pre-swap snapshot and restarts the
  previous service (fresh failures remove the partial new files, newly created
  config/state directories and newly added user/group).
- `--rollback` restores the latest known-good snapshot and restarts the
  service; on a staged `--destdir` root it restores files without systemd.
- Uninstall (`--uninstall`) stops/disables the service and removes binary, man
  page and unit. Without `--purge` it keeps config, token copy, runtime state
  (`/var/lib/axion`) and installer snapshots. `--uninstall --purge` also
  removes config, runtime state (`/var/lib/axion`), installer snapshots
  (`/var/lib/axion-install-backups`) and the `axion` user/group; it requires
  interactive `purge` confirmation or `--yes` (noninteractive purge without
  `--yes` is refused) and first writes a root-only `0600` backup archive
  `/root/axion-purge-backup-<timestamp>.tar.gz` containing them; if that
  archive cannot be created, purge aborts/fails rather than deleting without a
  backup.

### Migration, backup, diff and rollback

Existing configs are kept unchanged in content. The installer may normalize
`/etc/axion/axion.toml` ownership/mode to `root:axion 0640` (and `/etc/axion`
to `0770 root:axion` when browser setup is active) so the service can read it;
if the config contains `api.token`, a root-only `/etc/axion/axion.token` copy
is synchronized without printing the token. Existing state
(`/var/lib/axion`) and WireGuard data are reused.

```bash
# Show status card, configured/effective/restart-pending mode, backups:
sudo bash ./install.sh --status
# Redacted environment/installation diagnostics:
sudo bash ./install.sh --diagnostics
# Compare the backed-up config from the latest upgrade with the live config:
ls -1t /var/lib/axion-install-backups/
diff -u /var/lib/axion-install-backups/<timestamp>/axion.toml /etc/axion/axion.toml
# Restore the latest known-good snapshot and restart:
sudo bash ./install.sh --rollback
# Repair unit/permissions/token copy using existing config + binary:
sudo bash ./install.sh --repair
# Update/reinstall to the pinned release (preserves config/state):
sudo bash ./install.sh --update
```

Repeat interactive runs show status and offer update/reinstall, repair,
rollback, diagnostics, uninstall or cancel. With `--yes`, `--non-interactive`
or a non-TTY stdin there are no prompts: fresh installs pick Quick Monitor;
existing installs choose update/reinstall; partial installs (missing binary or
unit, failed service) choose repair.

### Installer flags

| Flag | Meaning |
|---|---|
| `--profile monitor\|api-only` | Quick Monitor generated config (default) or bootstrap browser setup (`api-only`; alias `bootstrap`) |
| `--interface IFACE` | Interface override for generated config |
| `--offline` | Never network; use `--binary`/`--archive`/sibling prebuilt artifact |
| `--binary FILE` | Explicit local binary; ELF/arch/`--version`/SHA-256 checked, hash logged |
| `--archive FILE`, `--manifest FILE`, `--release-key FILE` | Local signed archive verification with key override |
| `--version [VERSION]` | No arg: print installer info, no install. With arg: pin target release (default 2.4.0; `AXION_VERSION` env also works) |
| `--yes`, `--non-interactive`, `--dry-run` | Noninteractive consent (Quick Monitor defaults), no prompts, plan only |
| `--destdir DIR`, `--prefix DIR` | Unprivileged staging root and custom install prefix |
| `--config FILE`, `--force-config` | Supplied config; replace existing config (with backup) |
| `--build`, `--no-build` | Build from source with cargo vs prebuilt only |
| `--no-systemd`, `--no-enable`, `--start`, `--no-start` | Unit/service lifecycle policy |
| `--update`, `--repair`, `--rollback` | Update/reinstall, repair, restore known-good snapshot |
| `--status`, `--diagnostics` | Status card / redacted diagnostics |
| `--uninstall [--purge]` | Remove binary/unit/man; purge also config/state/installer snapshots/user with confirmation |
| `-h`, `--help` | Help |

### Compatibility notes

- Existing CLI flags (`start`, `status`, `rules`, `inspect`, `demo`, `config`,
  `doctor`) and configs parse unchanged; `axion readiness` and the
  `/api/v1/readiness` + `/api/v1/readiness/test` endpoints are new.
  `axion doctor` now exits non-zero on failed checks; `axion inspect --jsonl`
  streams finalized flow-instance records.
- **Token minimum:** configuration validation now rejects `api.token` values
  shorter than 12 characters (the setup wizard enforces the same minimum). If
  an existing config or `AXION_API_TOKEN` uses a short token, generate a long
  random token (for example `openssl rand -hex 32`), update the config/secret
  manager, and restart Axion before or during the upgrade. The browser session
  format is unchanged.
- **Management-port bypass direction:** `firewall.bypass_tcp_ports` and the
  nftables helper now exempt only the flow's server/destination management TCP
  port (plus `firewall.bypass_cidrs`); client-chosen source ports 22/8787 no
  longer bypass rules or NFQUEUE. Review custom rules that relied on a source
  port exemption.
- **Rule expiry:** rules support optional `expires_ms` (Unix ms); expired rules
  are skipped and Decision Trace records "rule expired". This is optional and
  backward compatible; it is suitable for time-limited ALLOW exceptions.
- **First-boot setup:** tokenless `POST /api/v1/setup/apply` now requires a
  direct loopback connection: loopback TCP peer, explicit loopback `Host`
  header, and no reverse-proxy forwarding headers. Operators using `--profile
  api-only` behind a local reverse proxy must complete setup directly on the
  host/SSH tunnel instead.
- Engine/console additions are backward compatible: findings gain structured
  fields (`protocol`, `family`, `category`, `observed_layer`, `direction`,
  `handshake_stage`, `evidence_strength`, per-finding `confidence`/`score`,
  `reason_codes`, `limitation`, `time_first_seen_ms`, `auto_action_eligible`,
  `evidence`); rule matching with `protocols`/`categories` is finding-scoped
  while rules without selectors keep legacy flow-level max-confidence
  semantics; new telemetry counters are additive (`finalized_dropped`,
  `events_dropped`, `fragment_drops`, `flow_reuses` alongside existing
  counters), and readiness/diagnostics add `host_memory` and advisory
  `small_vps_profile`. `[[endpoint_policies]]` and
  `/api/v1/endpoint-policies` are optional; endpoint policies never create
  protocol findings or earn protocol-detection credit.
- Existing configs with `capture.backend = "none"` remain API-only unless you
  change them; Quick Monitor only generates `backend = "auto"` for new configs.
  The setup wizard bug that inherited `backend = "none"` is fixed. Existing
  `setup_wizard = true` configs still use the browser wizard until applied.
- The installer regenerates `/etc/systemd/system/axion.service`; previous unit
  contents (including any manual edits) are saved in the backup snapshot.
  Prefer `systemctl edit axion` drop-ins for persistent local overrides. The
  generated unit omits any `--mode monitor` override so `general.mode` survives
  restart; if you manually configured a different `ExecStart`, review the unit
  diff in the backup before restarting.
- The bundled nftables helper changed defaults (all forwarded TCP/UDP by
  default, both directions, destination management bypasses, conflict checks,
  snapshots and optional timed arming). Its state root defaults to root-only
  `/var/lib/axion-nft` (`AXION_STATE_DIR` override must be root-owned 0700
  non-symlink; owner/snapshot/lock symlinks and ownership are validated, owner
  hash must be non-empty, and `--status` never prints the confirmation token).
  Before applying, run `--preview`, compare with your existing rules and keep a
  verified out-of-band rescue session; `--rollback` restores the exact prior
  snapshot.
- `--no-start` installs files without starting/restarting; the status card
  reports restart-pending/not-started honestly instead of claiming readiness.
- Systemd, service-user permission checks, live API readiness/traffic probes
  and auto-rollback require a real Linux host and are exercised on the VPS;
  `scripts/test-installer.sh` covers standalone/offline staging, signature/digest
  rejection, repeat runs, backups, rollback file restore and uninstall logic
  unprivileged (including Git Bash staging on Windows).

## Upgrading to Axion 1.2

Axion 1.2 adds an optional, read-only Pi-hole v6 integration, DNS-to-flow
correlation, new `/api/v1/integrations/*` endpoints, a new Integrations console
page and Demo Lab scenario #8. It also adds an optional built-in WireGuard
ingress with `/api/v1/wireguard/*` endpoints and a WireGuard console page, so
client VPN traffic can be decrypted and inspected by the DPI pipeline. There
are no breaking changes: existing configs, CLI flags, legacy `/api/*` and
`/api/v1/*` routes, packet processing, policy evaluation and NFQUEUE
enforcement are unchanged.

### Compatibility and defaults

- Existing `axion.toml` files parse unchanged. The new `[integrations.pihole]`
  and `[wireguard]` sections are optional; both default to disabled
  (`enabled = false`).
- If you do not configure Pi-hole or WireGuard, Axion makes no new outbound or
  listening connections and behaves as in 1.1. `axion inspect`, `inspect
  --serve` and `axion demo` force real integrations and WireGuard disabled.
- Config/diagnostics redaction now covers both `api.token` and
  `integrations.pihole.password`. WireGuard private keys never enter the TOML
  config; they live in an owner-only state file (`wireguard.json`). Config
  files containing secrets are written mode `0600`.
- The embedded console bundle is rebuilt; `src/api/web/` changes are expected
  as part of the release. Version metadata is 1.2.0.
- The packaged systemd unit now sets `ProtectKernelTunables=false` so WireGuard
  NAT can toggle IPv4 forwarding at runtime. If you never use WireGuard NAT,
  you can restore `true` in a drop-in and set `net.ipv4.ip_forward=1`
  persistently instead.
- Existing state directories are reused; `wireguard.json` is created on first
  WireGuard use with mode `0600`.
- Fresh installs now receive a minimal bootstrap configuration and the service
  is started so first-boot setup can be completed at
  `http://127.0.0.1:8787/`. Existing configurations are kept unchanged. The
  packaged unit now includes `ReadWritePaths=/etc/axion` and `/etc/axion` may be
  group-writable so the service user can save setup/policy edits; remove the
  line (and keep the directory root-owned `0750`) for read-only deployments.

### Optional setup

1. Replace the binary/archive with `v1.2.0` and verify
   `axion --version` reports `axion 1.2.0`.
2. Run `axion --config /etc/axion/axion.toml config check` and `axion doctor`.
   On a fresh install, open the console and complete the first-boot wizard
   instead of editing TOML by hand.
3. If desired, configure `[integrations.pihole]` and preferably supply
   `AXION_PIHOLE_PASSWORD` via systemd `Environment=`/`EnvironmentFile=`
   (application password recommended with 2FA). See
   [INTEGRATIONS.md](INTEGRATIONS.md).
4. If desired, configure `[wireguard]`: install the kernel `wireguard` module
   and `ip` (and `nft` for NAT), keep `CAP_NET_ADMIN`/`CAP_NET_RAW`, set
   `endpoint_host` to the address clients dial, then use the WireGuard console
   page to start the tunnel and generate client configs. See
   [WIREGUARD.md](WIREGUARD.md). Back up `wireguard.json` securely if you need
   to retain issued client configs.
5. Restart the service, open Integrations in the console (requires
   `api.token` for mutations) and use Test connection / Sync now, or query
   `GET /api/v1/integrations/pihole/health`. Use Control → WireGuard for tunnel
   status and peer management.
6. No capability changes are required for integrations. WireGuard needs
   `CAP_NET_ADMIN` (plus `CAP_NET_RAW` for tunnel capture), already granted by
   the packaged unit. If host egress is filtered, permit the service user to
   reach the Pi-hole API port.

## Upgrading to Axion 1.1

Axion 1.1 is a maintenance release: configuration files, CLI flags, API
schemas and runtime behaviour are unchanged, so no migration is required.

### Build requirements

- Building from source now requires **Rust 1.95+** (previously 1.85+), due to
  the refreshed dependency set (`parking_lot` 0.13, RustCrypto 0.11-era crates).
- Console development and CI require **Node.js 22.12+** (Vite 8 and Vitest 5).

### Compatibility

- Existing `axion.toml` files and `config/*.example.toml` profiles parse and
  validate unchanged.
- Existing `/api/*` and `/api/v1/*` consumers continue to work unchanged.
- Published binaries still carry the same packaging layout, state directory
  behaviour and systemd unit.

### Recommended upgrade steps

1. Replace the binary/archive with the `v1.1.0` release and verify
   `axion --version` reports `axion 1.1.0`.
2. Run `axion doctor --json` and `axion --config /etc/axion/axion.toml config check`.
3. Restart the service (`systemctl restart axion`) and confirm `axion status`.

## Upgrading to Axion 1.0

Axion 1.0 replaces the original two-tab telemetry dashboard with the embedded
Svelte operator console and adds a runtime control plane. Existing CLI configs
remain compatible: new configuration fields have defaults and the legacy
`/api/*` endpoints remain available.

### Behaviour changes to review

1. **The console is read-only without `api.token`.**
   Previously the dashboard had a small token field but no full management
   plane. In 1.0, mutations (mode/dry-run, rule/config apply, capture/queue
   controls, alerts) require a configured management token and either a bearer
   header or a browser login session. If your deployment intentionally has no
   token, the console displays a persistent read-only banner and GET/query
   endpoints continue to work.

   To enable management:

   ```toml
   [api]
   token = "use-a-long-random-token"
   ```

   or set `AXION_API_TOKEN`. Scripts can send `X-Axion-Token: <token>` or
   `Authorization: Bearer <token>`; the browser exchanges the token for an
   `HttpOnly; SameSite=Strict` cookie and CSRF token (nothing is stored in
   localStorage/sessionStorage).

2. **New `[api]` fields** (optional, defaults shown):

   ```toml
   allowed_hosts = []      # extra Host values allowed for cookie sessions
   cookie_secure = false   # set true behind TLS so the cookie gets Secure
   ```

3. **Host header validation on all API routes.** Every `/api/*` data/control
   request (including GET) now validates `Host` against loopback names, the
   bind IP, literal IP hosts for wildcard binds, and `api.allowed_hosts`.
   Reverse-proxy deployments using a hostname must add it to `api.allowed_hosts`
   or receive `403 bad_host`; scripted bearer clients using an IP/hostname Host
   likewise need an allowed Host.

4. **New `[capture]` optional field:** `pcap_file = "/path/file.pcap"` makes
   `axion start` replay a capture (monitor-only) instead of live capture.
   `axion inspect --pcap FILE` is unchanged, and `inspect --pcap FILE --serve`
   is new.

5. **Persistent state directory:** backups, audit log, alert inbox and PCAP
   temp jobs live under `$AXION_STATE_DIR` (default `$XDG_STATE_HOME/axion`,
   `~/.local/state/axion` or `/var/lib/axion`). The sample systemd unit now sets
   `StateDirectory=axion` and `Environment=AXION_STATE_DIR=/var/lib/axion`. If
   you use console/API config editing, make `/etc/axion` writable by the service
   user (the unit documents the `ReadWritePaths=/etc/axion` line).

6. **NFQUEUE inline decoding fix:** the netlink client now reads the kernel UAPI
   attribute IDs (`NFQA_PAYLOAD = 10`, `NFQA_TIMESTAMP = 4`). Deployments that
   previously enabled enforcement should re-test queue rules and verdicts on a
   staging path before production; per-packet `ACCEPT`/`DROP` behavior is now
   exercised by the privileged CI enforcement test.

7. **API additions:** a versioned `/api/v1/*` control plane (config, rules,
   simulation, PCAP Lab, alerts, system/diagnostics, capture/enforcement
   controls, SSE stream, exports) sits alongside legacy `/api/status`,
   `/api/flows`, `/api/events`, `/api/rules`, `/api/mode`, `/api/dry-run`,
   `/api/rules/reload` and `/api/demo/*`. `POST /api/rules/reload` still
   re-reads the config file; console edits write the config file atomically
   with backups and optimistic concurrency.

8. **Demo-only guard widened:** in `axion demo`, every non-`GET/HEAD` route
   outside `/api/demo/*` is rejected (`403 demo_read_only`), including the new
   v1 control plane. The demo console only exposes Demo Lab and Reference.

9. **Frontend assets:** `dashboard.html`, `dashboard.js` and `dashboard.css`
   were removed. The committed `src/api/web/` Svelte build is embedded in the
   binary. If you served or scripted against the old static asset paths, use
   `/` and the hashed `./assets/*` files instead.

10. **Logging/audit:** structured logs are also kept in a bounded in-process
   ring for the console. Management mutations are recorded in `audit.jsonl`
   when a state directory is available.

### Compatibility

- Existing TOML configs parse unchanged unless they relied on unknown keys
  (unknown keys were already rejected).
- CLI commands `start`, `status`, `rules`, `inspect`, `demo`, `config` keep
  their flags; `axion doctor` is new.
- Legacy API consumers that use bearer tokens continue to work. Consumers that
  relied on unauthenticated mutations must configure `api.token` or use the
  read-only endpoints.
- No data migration is required beyond optional state directory creation.

### Recommended upgrade steps

1. Back up `/etc/axion/axion.toml`.
2. Validate the config: `axion --config /etc/axion/axion.toml config check`.
3. Ensure `api.token` is set if you want console management (long random value;
   for non-loopback binds it is required unless `allow_insecure_remote`).
4. Run `axion --config /etc/axion/axion.toml doctor` on the host.
5. Restart the service (`systemctl restart axion`) and verify
   `axion status`, the console login/read-only banner, and `systemctl status`.
6. If inline enforcement is used, re-verify nftables queue rules and perform a
   staged allow/drop check before relying on it in production.

## Upgrading to the gateway/history/devices additions

All new features default off and existing TOML/API/CLI/Quick Monitor behavior
is preserved; no mandatory migration is required. `firewall.queue_count`
defaults to `1` and `firewall.parser_fail_open` unset inherits `firewall.fail_open`
(preserving previous malformed-packet behavior). To adopt opt-in features:
add `[gateway]`/`[history]`/`[devices]` sections (see
`config/axion.example.toml`), provision `packaging/axion-gateway-helper.service`
and the `axion` group, then use Gateway Preview -> Apply -> Confirm with an
out-of-band rescue path. History is disabled until enabled; device edits mount
in `devices.json`; no existing state files are rewritten. If using the new
mandatory signed release workflow, provisioning `AXION_RELEASE_SIGNING_KEY`
(matching both trust anchors) is a maintainer step before the next tag; see
[RELEASING.md](RELEASING.md).
