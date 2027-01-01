# Deployment and operations

Axion is a passive, detection-only DPI sensor. It observes copies of packets
on the selected interface/host and evaluates label-only rules. It never blocks,
drops or alters traffic and never installs firewall rules.

## Permissions

| Feature | Requirement |
|---|---|
| `inspect --pcap`, `inspect --serve` | none (loopback console/API only) |
| `status`, `rules list`, `readiness` (client) | network access to the API; token if configured |
| AF_PACKET passive capture | root or `CAP_NET_RAW` |
| libpcap passive capture | root or `CAP_NET_RAW` + `libpcap.so` |
| Installer / service setup | root for system install; loopback console access; writable `/etc/axion` when console editing is used |
| Readiness visibility probe | same capture privileges as the active path; no extra capability |
| Console config/policy editing | `api.token` set + config file/directory writable by the service |

The system service runs as the dedicated `axion` user with `CAP_NET_RAW`
for passive capture.

Capability example (prefer systemd `AmbientCapabilities` over file
capabilities where possible):

```bash
sudo setcap cap_net_raw+eip /usr/local/bin/axion
getcap /usr/local/bin/axion
```

## Kernel and package prerequisites

- Linux with `AF_PACKET` (built into supported kernels). `inspect`/`inspect
  --serve` work on other platforms supported by the crate, but CI and live
  capture target Linux (Ubuntu 24.04).
- Optional libpcap runtime (`libpcap0.8`/equivalent) if using
  `capture.backend = "libpcap"`. Axion loads it dynamically; no build headers
  are needed.
- A C linker/toolchain and Rust 1.95+ only to build Axion.
- Bash, curl/OpenSSL only for installation; no OS packages are installed by
  `install.sh`.

## Passive monitoring

The normal setup is the installer's **Quick Monitor**: it selects a usable
interface (default-route interface or first non-loopback interface), writes a
passive config (`capture.backend = "auto"`, `interface`, `promiscuous = true`,
`include_outgoing = true`, `api.bind = "127.0.0.1:8787"`, generated token),
starts the service and prints status. The console binds to loopback.

```bash
sudo axion --config /etc/axion/axion.toml start
# or override for a one-off run:
sudo axion --config /etc/axion/axion.toml start --interface eth0
```

AF_PACKET sees frames on the interface, including outgoing frames by default.
Loopback (`lo`) shows a synthetic Ethernet header. Passive capture **never**
modifies or drops packets; rules only label (`allow`/`log`/`monitor`). Use
`include_outgoing = false` to skip locally originated frames if the kernel
supports `PACKET_IGNORE_OUTGOING`; Axion logs a warning if unavailable.

Check observation honestly with the console visibility check or:

```bash
sudo axion --config /etc/axion/axion.toml readiness
# Feed the root-only token to curl via stdin config so it is not in argv.
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
# POST /api/v1/readiness/test runs a bounded harmless UDP visibility probe.
```

Readiness states are `error`, `api_only`, `stopped`, `waiting_for_traffic`,
`degraded` and `monitoring`. `waiting_for_traffic` is not
ready; a remote VPS only observes traffic traversing its captured interface,
and a non-forwarding host does not see traffic between other hosts. A healthy
`/api/health` alone is not readiness. Setting `capture.pcap_file` makes `axion
start` replay a file instead of opening live capture: runtime replay enables the
capture-timestamp replay clock and a single-worker ordered pipeline, and
stopping capture resets the replay clock. It remains label-only.

## CLI reference

```bash
axion start [--interface IFACE] [--no-api] [--state-dir DIR]
axion status [--json]                          # query a running instance
axion rules list [--json]                      # compiled rules and live hits
axion rules reload                             # hot reload policy from disk
axion rules validate                           # compile config/rules without a daemon
axion inspect --pcap FILE [--json|--jsonl|--packet-jsonl]
axion inspect --pcap FILE --serve [--bind ADDR] # loopback read-only workbench
axion config example                           # print the annotated sample config
axion config check                             # validate config and rules
axion doctor [--json]                          # environment/deployment preflight
axion readiness [--json] [--allow-waiting]     # strict readiness; non-zero when not ready
```

Global options are `--config FILE` and `--verbose` (`-v` repeat for
debug/trace). When `--config` is omitted, Axion checks `$AXION_CONFIG`, then
`./axion.toml`, then `/etc/axion/axion.toml`. The `status`, `readiness`,
`rules list` and `rules reload` commands accept `--api ADDR` and `--token TOKEN`.

### Offline inspection

`axion inspect --pcap FILE` replays the capture through an isolated, label-only
engine and prints a summary by default. `--json` prints the full report (flows,
finalized flow records, events, metrics and bounded packet timeline); `--jsonl`
streams finalized flow-instance records; `--packet-jsonl` streams decoded
per-frame header metadata in capture order; `--limit N` bounds retained
flow/event output (max 100,000) while `finalized_total`/`finalized_dropped`
report complete totals. `--serve` replays the capture then serves the embedded
console read-only on loopback (`--bind` must be loopback).

## Install

`install.sh` is a standalone passive detection-only installer. It accepts a
local binary (`--binary FILE`), a local `.tar.gz` archive (`--archive FILE`), or
builds from the checkout with `cargo build --release --locked` when neither is
given and `--offline` is omitted. Download the Axion assets separately using
the [published release instructions](../README.md#quick-install).

```bash
# Source checkout
cargo build --release --locked
sudo ./install.sh --binary target/release/axion --interface eth0 --yes

# Local archive/binary, no network
sudo ./install.sh --offline --archive ./axion-v2.5.2-linux-x86_64.tar.gz --interface eth0 --yes
sudo ./install.sh --offline --binary ./axion --interface eth0 --yes
```

The options below apply to the [v2.5.2 release installer](https://github.com/braydos-h/Axion/releases/tag/v2.5.2).
Run `bash install.sh --help` to see the options for your copy.

```text
--binary FILE        Install this prebuilt axion binary.
--archive FILE       Install axion from a local .tar.gz release archive.
--interface IFACE    Capture interface (default: auto-detect default route).
--port PORT          Loopback console/API port (default: 8787).
--log-level LEVEL    trace | debug | info | warn | error (default: info).
--no-promiscuous     Do not enable promiscuous capture mode.
--no-outgoing        Do not capture outgoing packets.
--config FILE        Configuration path (default: /etc/axion/axion.toml).
--prefix DIR         Install prefix (default: /usr/local).
--destdir DIR        Stage files under DIR instead of the live root.
--force-config       Replace an existing configuration (a backup is kept).
--offline            Use local Axion and OpenTunnel binaries or archives.
--opentunnel         Expose the loopback console through an OpenTunnel HTTPS
                     route (https://github.com/anomalyco/opentunnel).
--opentunnel-name NAME
                     Lowercase DNS label, or @ for the bare hostname.
                     Omit for a random label. Requires --opentunnel.
--opentunnel-version VERSION
                     Pin the OpenTunnel CLI release (default: latest).
--opentunnel-bin FILE
                     Use a local OpenTunnel CLI binary instead of downloading.
--no-systemd         Do not install or manage a systemd unit.
--no-enable          Do not enable the systemd service.
--no-start           Do not start the service.
--yes, --non-interactive
                     Accept defaults without prompting.
--dry-run            Print the plan without changing files.
--quiet              Reduce installer decoration and progress output.
--no-color           Disable ANSI colors (also honors NO_COLOR).
--check              Run a read-only preflight environment check.
--status             Show installation, service and OpenTunnel status.
--repair             Repair ownership, permissions, token copy and units.
--uninstall          Remove binary, unit and man page; keep config/state.
--purge              With --uninstall, also remove config/state/user after a
                     root-only backup under /root.
--version            Print installer version.
-h, --help           Show this help.
```

### Quick Monitor

The installer has a single workflow, **Quick Monitor**: it writes
`/etc/axion/axion.toml` (`0640 root:axion`) with `capture.backend = "auto"`,
the selected interface, loopback API, and a generated token. The same token is
written to root-only `/etc/axion/axion.token` (`0600 root:root`). There is no
browser-based setup profile.

Existing configurations are kept unless `--force-config` is passed. Before
replacing files, installer snapshots are written to
`/var/lib/axion-install-backups/<timestamp>/` (root-only), containing previous
binary/config/unit/man when present. The installer installs
`/usr/local/bin/axion`, `/etc/systemd/system/axion.service`,
`/usr/local/share/man/man1/axion.1` and the `axion` user/group when systemd is
available. It prints the loopback console URL, SSH forward command (remote
hosts) and how to read the root-only token; it never prints the token itself.

### Lifecycle

```bash
sudo ./install.sh --status          # binary/config/token/profile/unit/service state and backups
sudo ./install.sh --repair          # restore ownership, permissions, token copy and unit
sudo ./install.sh --uninstall       # remove binary/unit/man; keep config, state and backups
sudo ./install.sh --uninstall --purge --yes  # backup config/state under /root, then remove them + user
```

`--uninstall --purge` first creates a root-only `0600` archive
`/root/axion-purge-backup-<timestamp>.tar.gz` containing `/etc/axion`,
`/var/lib/axion` and `/var/lib/axion-opentunnel` when present; it refuses to
purge if the backup cannot be created, then removes config/state/user/group.
`--uninstall` without `--purge` keeps configuration, state and installer
snapshots.

### Optional OpenTunnel remote console

Pass `--opentunnel` with the v2.5.2 installer to expose the authenticated
loopback console through an [OpenTunnel](https://github.com/anomalyco/opentunnel)
HTTPS route:

```bash
sudo bash install.sh --archive ./axion-v2.5.2-linux-x86_64.tar.gz --opentunnel --yes
# Add --opentunnel-name api for a readable label. The default is a random label.
```

The installer verifies the downloaded OpenTunnel CLI against the project's
published `SHA256SUMS`, installs it under `/usr/local/lib/axion/opentunnel`,
runs it as the unprivileged `axion` user under `axion-opentunnel.service`, adds
the assigned `*.opentunnel.xyz` hostname to `api.allowed_hosts`, sets
`api.cookie_secure = true`, validates the config, restarts Axion if running,
and prints the HTTPS URL. The management token is still required; keep both the URL and
token private. Route names are the only secret in an OpenTunnel URL, so prefer
the default random name unless a readable one is required. Use
`--opentunnel-bin FILE` to supply a local CLI. The installer reuses a previously
installed CLI when no local file is supplied. `--opentunnel-version` selects
the version when a download is needed. Provisioning and serving the
route still require network access to OpenTunnel even when `--offline` is
used to supply the local binaries. This option requires a live systemd host
and a config with `api.token`. Use it on the target host with systemd enabled.
The OpenTunnel tunnel identity lives in `/var/lib/axion-opentunnel`; normal
uninstall removes the service and binary but keeps that identity, while
`--purge` removes it after the backup.

## Run as a service

The packaged unit is in [packaging/axion.service](../packaging/axion.service)
and is regenerated by the installer. It runs as the dedicated `axion` user,
with `ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start`,
grants only `CAP_NET_RAW`, and includes:

```systemd
User=axion
Group=axion
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
StateDirectory=axion
StateDirectoryMode=0700
Environment=AXION_STATE_DIR=/var/lib/axion
ReadWritePaths=/etc/axion
```

`ReadWritePaths=/etc/axion` lets the service write atomic config updates for
console edits. Remove that line (and keep `/etc/axion` root-owned `0750`) for
read-only deployments where configuration is managed externally; console saves
then fail. Prefer `systemctl edit axion` drop-ins over editing the generated
unit.

A manual equivalent (if not using `install.sh`):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin axion
sudo install -d -m 0770 -o root -g axion /etc/axion
sudo install -m 0755 target/release/axion /usr/local/bin/axion
sudo install -m 0640 -o root -g axion config/axion.example.toml /etc/axion/axion.toml
# Edit /etc/axion/axion.toml: set [capture] interface and [api] token, then:
sudo axion --config /etc/axion/axion.toml config check
sudo install -m 0644 packaging/axion.service /etc/systemd/system/axion.service
sudo install -m 0644 packaging/axion.1 /usr/local/share/man/man1/axion.1
sudo systemctl daemon-reload
sudo systemctl enable --now axion
# Open http://127.0.0.1:8787/ and sign in with the configured token
```

Manual installs do not install an operator token copy; create
`/etc/axion/axion.token` yourself if you want the same Quick Monitor operator
workflow.

## State, backups and diagnostics

- **Service state directory:** `$AXION_STATE_DIR`, otherwise
  `$XDG_STATE_HOME/axion`, `~/.local/state/axion` or `/var/lib/axion` (`0700`).
  Stores `audit.jsonl`, `backups/` (previous config files) and temporary PCAP
  uploads/jobs. If unavailable the runtime degrades to memory-only/temp storage
  and reports it.
- **Installer snapshots:** root-only `/var/lib/axion-install-backups/<timestamp>/`
  with previous binary/config/unit/man; kept for operator reference/comparison.
- **Diagnostics:** `axion doctor --json`, the System page,
  `GET /api/v1/system/diagnostics` and installer `--status` produce status and
  redacted snapshots. Secret fields (`api.token`) are removed, but event
  metadata (addresses, SNI/DNS) can still be sensitive; treat diagnostics and
  exports accordingly.
- **Automatic pre-apply backups may contain secrets** (`api.token`); they are
  owner-only files in the state directory written internally before config
  changes. Protect the state directory accordingly.

## Dashboard and API

Default: `http://127.0.0.1:8787/` bound to loopback. Quick Monitor stores its
generated token in `/etc/axion/axion.toml` (`0640 root:axion`) and a root-only
`/etc/axion/axion.token` (`0600 root:root`); read it with
`sudo cat /etc/axion/axion.token`. For remote access, prefer an SSH tunnel (the
installer/readiness card prints `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787
<host>`) or an authenticated reverse proxy. If binding non-loopback, set a long
random token:

```toml
[api]
bind = "0.0.0.0:8787"
token = "use-a-secret-manager"
allowed_hosts = ["axion.example.com"]   # reverse-proxy Host header(s)
cookie_secure = true                    # when served over HTTPS
```

or `AXION_API_TOKEN`. Configuration validation rejects tokens shorter than 12
characters and rejects a non-loopback bind without a token unless
`allow_insecure_remote = true` is explicitly set. `/api/v1/session` validates
`Host` like every other API route (`/api/health` is the only public route
exempt).

### Quick Monitor

`install.sh` uses the **Quick Monitor** workflow: a complete passive config
with `capture.backend = "auto"`, selected interface, generated management token
stored in `/etc/axion/axion.toml` (`0640 root:axion`) and `/etc/axion/axion.token`
(`0600 root:root`) and loopback API `127.0.0.1:8787`. It
prints the exact SSH forwarding command for remote hosts and a status card. Read
the token with `sudo cat /etc/axion/axion.token`; do not paste it into URLs or
logs. For secure remote access without SSH tunneling, opt in to
`--opentunnel` (see above).

#### Migrating deprecated `setup_wizard` configurations

Existing configurations that contain `setup_wizard` under `[general]`
fail validation because unknown keys are rejected. Remove that line and run `sudo axion --config /etc/axion/axion.toml
config check`. If the old value was `true`, the file was a minimal bootstrap
config: also set `[capture] backend` and `interface`, and `[api] token`, or
reinstall from the verified release archive with `--force-config` to write a complete Quick Monitor
config (the previous file is backed up first). See
[CONSOLE.md](CONSOLE.md#upgrading-from-browser-based-setup).

For remote access, tunnel the console port with the printed command, for example
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 host` (use a different local port such
as `18787` if 8787 is busy). Once a token is configured, normal authentication
applies.

### Read-only vs unlocked console

Without `api.token`, the console and API allow reads, config validation and the
visibility probe. Configuration and capture changes return `403 read_only`.
Set `api.token` (or `AXION_API_TOKEN`) and restart Axion
to enable rule/config edits and capture controls. The browser exchanges the
token for an `HttpOnly; SameSite=Strict` session cookie plus a per-session CSRF
token; the token is never stored in browser storage. Scripts can use
`X-Axion-Token` or `Authorization: Bearer`. Changing `api.token` in the
configuration editor requires a restart before the new value is accepted.

Every data/control API route validates its `Host` header against loopback names,
the bind IP, literal IPs for wildcard binds, and `api.allowed_hosts`. Behind a
reverse proxy, set `allowed_hosts` to the proxy hostname or requests will
receive `403 bad_host`. Unsafe cookie requests also require matching Origin and
the CSRF header; login is rate limited. Static console assets are public by
design because navigation cannot set a bearer header; they contain no live data.

### Configuration editing from the console

The Settings → Configuration editor and Policies TOML editor write the
configured TOML file atomically after validation and compilation, keeping an
owner-only automatic backup in the state directory. **Apply configuration**
opens a confirmation modal listing changed sections and warnings; apply failures
are shown inline and invalid configs leave the active policy untouched.
API/token changes apply after a restart; policy/rules/thresholds/detection
toggles apply live. `SIGHUP` and `POST /api/rules/reload` reload from disk
through the same validation path. Automatic backups may contain secrets; protect
the state directory accordingly. The audit trail (`audit.jsonl`) rotates at
startup and in-process when the active file exceeds 10 MiB.

## Capacity planning

- Set `general.max_flows` to roughly peak concurrent connections plus headroom;
  when the table reaches capacity, eviction runs under an eviction lock and
  batches removals down to a 90% low watermark, never removing a flow touched
  since the scan. Finalized records retain a bounded deque (65,536) plus
  monotonic total/dropped counters. The backend derives an advisory small-VPS
  profile from `/proc/meminfo` available memory and exposes it in
  `/api/v1/readiness` and diagnostics: recommended vs configured `max_flows`,
  `max_reassembly_bytes` (64 KiB recommendation), `queue_capacity`,
  `event_capacity` and `history_seconds` (rate history), assuming a 16 KiB
  estimated flow working set and a worst-case reassembly bound of
  `max_flows x max_reassembly_bytes x 2`. It reserves at least half of available
  memory for the OS/other services and warns when configured worst-case
  reassembly exceeds available memory. The profile is **advisory** and never
  written to config automatically; the System page shows recommended vs
  configured and host memory.
- `max_reassembly_bytes` is per TCP direction per flow. Classification analyzes
  at most 64 KiB per direction (`MAX_INSPECT_BYTES`) with bounded reanalysis
  runs. Pending out-of-order TCP segments are capped at 64 entries per direction
  as well as bytes; overflow clears pending data and marks the stream truncated.
  UDP retains a bounded 16-datagram length window and bounded flattened prefix
  per direction without duplicating every datagram's bytes.
- Capture `queue_capacity` x snaplen bounds in-flight capture memory. The
  capture thread uses non-blocking `try_send` per frame: a full queue drops and
  counts immediately instead of stalling capture, and shutdown is fast. Kernel
  capture drops sampled about once per second (`AF_PACKET PACKET_STATISTICS`
  or libpcap `pcap_stats`) are folded into `capture_drops` alongside queue-full
  drops.
- Passive capture uses multiple workers with AF_PACKET `recvmmsg` batching.
  Running with `capture.pcap_file` enables the capture-timestamp replay clock
  and a single ordered worker; stopping capture resets the replay clock.
- Event history is bounded by `event_capacity`; rate history by
  `history_seconds`. Fragment expiry scans are throttled to `timeout / 4` and
  dropped fragments are counted in `fragment_drops`; evicted flow records are
  counted in `finalized_dropped`/`events_dropped` alongside their retained
  totals. Watch `parser_truncations`, `reassembly_truncations`,
  `budget_exhaustions`, `flow_expirations`, `fragment_drops`, `ambiguities` and
  drop counters as visibility-pressure signals; readiness marks degraded
  visibility when capture drops are raised.

## Verification and troubleshooting

```bash
axion status
curl -s http://127.0.0.1:8787/api/health
sudo axion --config /etc/axion/axion.toml readiness
# Feed the root-only token to curl via stdin config so it is not in argv.
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
sudo bash ./install.sh --status
axion doctor
journalctl -u axion -f
```

| Symptom | Checks |
|---|---|
| Readiness `waiting_for_traffic` | Capture is running but nothing reached the engine; run the visibility check, ensure traffic traverses the selected interface/host, check CAP_NET_RAW and interface selection. Do not treat `/api/health` as ready. |
| Readiness `degraded` / high truncation counters | Raise `queue_capacity`, `max_reassembly_bytes`, `flow_idle_timeout_seconds`/memory budget, reduce load or narrow scope; inspect the small-VPS profile in System (recommended vs configured from host memory, advisory only). |
| Readiness `error` | Capture reported a last error; inspect `journalctl -u axion`, capabilities, interface and config (`axion doctor`). |
| API validation rejects `api.token` | Token is shorter than 12 characters (or empty/control/too long); generate a long random value and restart Axion. |
| Console unreachable remotely | Stay loopback-only; use printed `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>` (change local port if busy). Do not bind publicly to fix connectivity. |
| Config response shows `restart_required` | API bind/token/capture/limits changed; restart service to apply (`systemctl restart axion`), or check details in status/config response. |
| `AF_PACKET socket failed` | root/`CAP_NET_RAW`; interface name. Use `axion doctor` and check the unit's `AmbientCapabilities`. |
| `libpcap.so not found` | Install runtime package or use `backend = "af_packet"` / `auto`. |
| Console read-only banner / API 403 `read_only` | Configure `api.token` (or use Quick Monitor token) and restart; token changes require restart. |
| Console 401 | Session expired or token mismatch; sign in again. |
| API 403 `bad_host` | Add the reverse-proxy hostname to `api.allowed_hosts`; use loopback or bind IP directly otherwise. |
| Config editor says read-only | Config file/dir not writable by the service user (see `ReadWritePaths` in the unit); fix permissions or edit on host. |
| Rules/config reload 400/422 | `axion rules validate`; prior policy stays active; check JSON schema/paths/CIDRs in validation issues. |
| High capture_drops | Raise `queue_capacity` or reduce packet rate/workers; `capture_drops` includes immediate full-queue drops and kernel-reported AF_PACKET/libpcap drops sampled ~1s. |
| PCAP upload rejected at >64 MiB | Capture exceeds the 64 MiB upload limit; use `axion inspect --pcap` offline. |
| Installer refuses / config kept | Existing config is preserved unless `--force-config`; snapshots are under `/var/lib/axion-install-backups/`. Use `--status`/`--repair`. |
| Lost token copy | `--repair` restores `/etc/axion/axion.token` from the token in `/etc/axion/axion.toml` when present. |

## Smoke test without privileges

```bash
bash scripts/smoke-test.sh target/release/axion
```

This runs offline pcap analysis, starts an API-only instance (`capture.backend =
"none"`), verifies the embedded console/API, runs CLI status/rules, checks a
SOCKS5 detection fixture, verifies the status is detection-only with no
enforcement fields and shuts down cleanly.
