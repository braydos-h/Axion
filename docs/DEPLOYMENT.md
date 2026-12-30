# Deployment and operations

## Permissions

| Feature | Requirement |
|---|---|
| `inspect --pcap`, `inspect --serve`, `demo` | none (loopback console/API only) |
| `status`, `rules list`, `readiness` (client) | network access to the API; token if configured |
| AF_PACKET passive capture | root or `CAP_NET_RAW` |
| libpcap passive capture | root or `CAP_NET_RAW` + `libpcap.so` |
| NFQUEUE inline enforcement | root or `CAP_NET_ADMIN` |
| Installing nftables rules | root or `CAP_NET_ADMIN` in the network namespace |
| WireGuard ingress | root or `CAP_NET_ADMIN` (+ `CAP_NET_RAW` to capture tunnel traffic); `ip`; `nft` when NAT is enabled; writable state directory |
| Quick Monitor installer / first-boot setup | root for system install; loopback console access; writable `/etc/axion` when browser setup/console editing is used |
| Readiness visibility probe | same capture privileges as the active path; no extra capability |
| Console config/policy editing | `api.token` set + config file/directory writable by service |
| Optional Pi-hole integration | outbound TCP to configured Pi-hole API port; no extra capability |
| WebUI update checks | opt-in/manual outbound HTTPS to `api.github.com`; no extra capability |
| WebUI update install (systemd) | root-owned on-demand helper (`axion-updater.path`/`.service`) plus protected installer copy; requests only a newer signed release version |
| Release signing (maintainers) | Ed25519 private key outside the repository; `openssl` |

The installed unit grants only `CAP_NET_RAW` for passive monitor and adds
`CAP_NET_ADMIN` only when the finalized configuration has `mode = "enforce"` or
`[wireguard] enabled = true`. `install.sh` never installs nftables/NFQUEUE
rules or OS packages.

Capability example:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip /usr/local/bin/axion
getcap /usr/local/bin/axion
```

`CAP_NET_ADMIN` is powerful. Prefer a dedicated user and systemd
`AmbientCapabilities` over file capabilities where possible. The sample unit is
in `packaging/axion.service`.

## Kernel and package prerequisites

- Linux with `AF_PACKET`, `NETLINK_NETFILTER`, `NETFILTER_XT_TARGET_NFQUEUE` or
  nftables `queue`.
- nftables (`nft`) for inline deployments.
- For WireGuard ingress: the kernel `wireguard` module (or built-in), `ip`
  from iproute2, `CAP_NET_ADMIN` (plus `CAP_NET_RAW` for tunnel capture) and a
  writable state directory; `nft` when NAT is enabled. See
  [WIREGUARD.md](WIREGUARD.md).
- Optional libpcap runtime (`libpcap0.8` on Debian/Ubuntu) if using
  `capture.backend = "libpcap"`. Axion loads it dynamically; no build headers are
  needed.
- A C linker/toolchain only to build Axion.

Check queue support:

```bash
lsmod | grep nfnetlink_queue || sudo modprobe nfnetlink_queue
cat /proc/net/netfilter/nfnetlink_queue
nft --version
```

Check WireGuard support:

```bash
lsmod | grep wireguard || sudo modprobe wireguard
ip link add axion-wg-test type wireguard && ip link del axion-wg-test
axion doctor
```

## Passive monitoring

The normal setup is the one-file installer's **Quick Monitor**: it selects a
usable interface, writes a passive monitor config (`mode = "monitor"`,
`dry_run = false`, `capture.backend = "auto"`, generated token in
`/etc/axion/axion.toml` `0640 root:axion` and `/etc/axion/axion.token` `0600
root:root`), starts the service and runs a bounded readiness check. Blocking is
off, and the console is loopback-only. For a manual start using the configured
mode/interface:

```bash
sudo axion --config /etc/axion/axion.toml start
# or override for a one-off run:
sudo axion --config /etc/axion/axion.toml start --interface eth0 --mode monitor
```

AF_PACKET sees frames on the interface, including outgoing frames by default.
Loopback shows a synthetic Ethernet header. Passive capture **never** modifies or
drops packets, even if rules return DROP; status/console show the would-be
action and `blocked=false`. Use `include_outgoing = false` to skip locally
originated frames if the kernel supports `PACKET_IGNORE_OUTGOING`; Axion logs a
warning if the option is unavailable. The installed unit honors
`general.mode` on restart (it does not force `--mode monitor`).

Check observation honestly with the console visibility check or:

```bash
sudo axion --config /etc/axion/axion.toml readiness
# Feed the root-only token to curl via stdin config so it is not in argv.
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
# POST /api/v1/readiness/test runs a bounded harmless UDP visibility probe.
```

`waiting_for_traffic` is not ready; a remote VPS only observes traffic that
traverses its captured interface, and a non-forwarding host does not see
traffic between other hosts. Setting `capture.pcap_file` makes `axion start`
replay a file instead of opening live capture: runtime replay enables the
capture-timestamp replay clock and a single-worker ordered pipeline, and
stopping capture resets the replay clock. It remains monitor-only.

## Inline enforcement with nftables

NFQUEUE rules decide which traffic enters Axion. `scripts/install-nfqueue.sh`
is an Axion-owned nftables helper: it only manages a named table in the
`axion*` namespace (default `inet axion_dpi`), previews and validates atomic
changes, snapshots the previous table, refuses to overwrite an unrelated or
externally modified table, protects management ports/loopback and rolls back
exactly. Preview first:

```bash
sudo ./scripts/install-nfqueue.sh --preview
# Legacy positional form also works and applies immediately:
# sudo ./scripts/install-nfqueue.sh fail-open 0
```

Apply fail-open with explicit options (or `--mode fail-closed`):

```bash
sudo ./scripts/install-nfqueue.sh --apply --mode fail-open --queue 0
# Optional: queue only selected ports/interfaces, or all hooks (forward+input+output):
sudo ./scripts/install-nfqueue.sh --apply --ports 80,443,8080,8443 --interfaces eth0,eth1
sudo ./scripts/install-nfqueue.sh --apply --hook all --management-ports 22,8787
```

By default the generated forward chain queues **both directions** of forwarded
TCP/UDP (`meta l4proto { tcp, udp } counter queue num <N> bypass`) rather than
only a few destination ports. It accepts `iifname/oifname "lo"` and **only
destination management ports** (default TCP 22 and 8787) before the queue; a
client-chosen source port 22/8787 is deliberately not exempt. The generated
chain has this shape:

```nft
table inet axion_dpi {
  chain forward {
    type filter hook forward priority filter; policy accept;

    iifname "lo" accept comment "axion: loopback bypass"
    oifname "lo" accept comment "axion: loopback bypass"
    tcp dport { 22 , 8787 } accept comment "axion: management bypass"

    meta l4proto { tcp, udp } counter queue num 0 bypass comment "axion: dpi queue"
  }
}
```

The engine's `firewall.bypass_tcp_ports` matches this direction-aware model:
only the flow's server/destination management TCP port plus `bypass_cidrs` is
exempt (including replies on that established flow); a remote client cannot
bypass rules or NFQUEUE by choosing source port 22 or 8787.

Use `--hook all` only when you deliberately need host-local input/output traffic
inspected; the helper still bypasses loopback and destination management ports.
Override `AXION_NFQUEUE_PORTS`, `AXION_NFQUEUE_INTERFACES`,
`AXION_MANAGEMENT_PORTS` or `AXION_STATE_DIR` if needed. The helper's default
state root is `/var/lib/axion-nft` (not the service-writable state directory);
overrides must be root-owned, non-symlink, mode `0700`/not group- or
world-writable. State/owner/snapshot/lock symlinks and ownership are checked,
an empty recorded owner hash is rejected, and `--status` never prints the
confirmation token. For nonstandard SSH ports, include them in
`--management-ports` in both the helper and `firewall.bypass_tcp_ports`.

### Timed arming, confirmation and rollback

For a safer transition on remote hosts, arm with a deadline:

```bash
sudo ./scripts/install-nfqueue.sh --apply --mode fail-open --queue 0 \
  --arm-timeout 120
# Output shows a one-time confirmation token; verify management access still
# works from a second session, then cancel the automatic rollback:
sudo ./scripts/install-nfqueue.sh --confirm <token>
# Status/preview show owner record, table, kernel queue and recent snapshots:
sudo ./scripts/install-nfqueue.sh --status
# Explicit exact rollback to the latest or a named snapshot:
sudo ./scripts/install-nfqueue.sh --rollback
sudo ./scripts/install-nfqueue.sh --rollback /var/lib/axion-nft/nft/axion_dpi.snapshots/<file>.nft
# Remove the Axion-owned table (snapshot retained):
sudo ./scripts/install-nfqueue.sh --remove
```

`--arm-timeout` starts a detached watchdog independent of the SSH session that
restores the exact prior table (or removes the table if none existed) if the
token is not confirmed before the deadline. The confirmation token is shown
when arming and is never printed by `--status`. Snapshots and the owner record
live under `/var/lib/axion-nft/nft/` (`0700` root:root, with the same
non-symlink/ownership checks); the latest 20 snapshots are retained. A
non-empty recorded table hash is required and the conflict check compares
structural table hashes (ignoring live counters) so an operator-modified table
or an invalid owner record is never silently replaced.

Then start Axion with `mode = "enforce"` or the console's enforced dry-run/
enforce ladder:

```bash
sudo axion --config /etc/axion/axion.toml start --mode enforce
# or, to start in monitor while keeping runtime switching available:
sudo axion --config /etc/axion/axion.toml start --inline --mode monitor

# A dry-run inline example with an explicit decoded-proxy rule:
sudo axion --config config/axion.inline.example.toml start
```

`--mode enforce` implies inline NFQUEUE; the `--interface` argument is ignored
because queue rules define the traffic path. For emergency rescue use the
console's **Emergency disarm** (or `POST /api/v1/enforcement/disarm`) to switch
to monitor + dry-run, and/or `install-nfqueue.sh --remove/--rollback` from an
out-of-band management path.

### Forward vs local traffic

The default helper hooks **forward**, appropriate for a router/bridge. To inspect
traffic originated by or destined to the host, use `--hook all` (input/output
hooks). Be extremely careful:

- Queueing the management SSH/API flow prevents you from fixing a bad policy.
- Always bypass your management ports and loopback in nftables instead of relying
  only on Axion's `firewall.bypass_*`; a queued packet still waits for userspace.
- Use timed arming/confirmation with a separate verified rescue session and test
  in a lab or with a serial/out-of-band console.

### Fail-open vs fail-closed

There are two independent mechanisms:

1. **nftables `bypass` flag**: if no userspace listener is attached, the kernel
   accepts the packet. This is what protects the host when Axion is stopped.
2. **`firewall.fail_open`**: sets `NFQA_CFG_F_FAIL_OPEN`; when the queue is full,
   the kernel accepts instead of dropping. Separately, if Axion's parser cannot
   parse an L3 payload (malformed or unsupported), `fail_open = false`
   (fail-closed) now **drops** that payload and records an enforcement error;
   `fail_open = true` accepts it.

Axion fails startup if it cannot bind its queue; it will not silently run while
claiming enforcement. If boot ordering can race, load the nftables rule with
`bypass` first, then start Axion; remove `bypass` only after confirming the
listener is healthy. For fail-closed, remove `bypass` and set
`firewall.fail_open = false` (and make `--mode fail-closed` explicit in the
helper), then ensure restart supervision and boot ordering.

Runtime NFQUEUE receive/send errors are logged and counted
(`metrics.enforcement_errors`). If the verdict loop exits unexpectedly (closed
socket/permission loss), Axion revokes `can_enforce`, falls back to monitor
mode, and readiness reports `error` with "NFQUEUE verdict loop stopped
unexpectedly" so status/console no longer claim enforcement is active; systemd
restart policy and kernel/nftables fail flags govern the traffic outcome.
Monitor `/api/v1/overview` (or legacy `/api/status`), `enforcement_errors`,
readiness state and the service state; `axion doctor`, readiness checks and
the console's Capture & Enforcement screen surface the same checks. The
installer/readiness checks warn when management bypass ports do not include SSH
or the API port. Management-port exemptions are destination/server-port only as
described above.

### Fragmentation and first-packet behaviour

NFQUEUE verdicts are per packet. Axion reassembles IP fragments internally for
classification, but the individual fragments have already received verdicts;
earlier fragments may be accepted before a later fragment completes the picture.
Likewise, a TCP flow can have its SYN/first payload accepted before the client
hello reveals a blockable SNI. Subsequent packets in a blocked flow are dropped.
For strict fragment policy, ensure defragmentation happens before the queue hook
(conntrack/nftables defrag) and/or add a dedicated fragment policy. Readiness
and Decision Trace include this limitation; report "would drop", "drop verdict
issued" and "transfer prevented" separately when validating.

### REJECT

NFQUEUE provides ACCEPT and DROP. Axion maps `reject` to DROP
(`firewall.reject_emulation = "drop"`). If you need TCP RST or ICMP unreachable,
add a higher-priority nftables reject rule for the target traffic.

## WireGuard ingress

Optional. Axion can terminate WireGuard clients itself and feed the decrypted
inner packets into the same DPI pipeline. Full details, validation rules and
troubleshooting are in [WIREGUARD.md](WIREGUARD.md); the short version:

```toml
[wireguard]
enabled = true
address = "10.66.0.1/24"
listen_port = 51820
endpoint_host = "vpn.example.com"   # public address clients dial; set for remote clients
nat = true
```

```bash
sudo modprobe wireguard
axion doctor                      # kernel WireGuard, ip, nft, capabilities, state dir
sudo axion --config /etc/axion/axion.toml start --interface eth0 --mode monitor
# Open the console (api.token required to manage) → Control → WireGuard →
# Start, Add peer, copy/download the client .conf
```

With `capture_traffic = true` (default), passive capture follows the WireGuard
interface while the tunnel is running, so decrypted client traffic is inspected
by the normal flow/DPI/rules/console path. With `nat = true`, Axion creates the
`inet axion_wireguard` nftables table (forward + masquerade) for the tunnel
subnet and toggles `net.ipv4.ip_forward`, restoring it on stop. It does not
touch other tables.

Keys: server and peer private keys are stored only in
`$AXION_STATE_DIR/wireguard.json` (mode `0600`, atomic write). Back that file up
securely if you want to retain client configs across reinstalls; deleting it
invalidates every issued client config. The API/status/diagnostics never return
private keys, and the per-peer config download requires authenticated
management access.

The installed unit sets `ProtectKernelTunables=false` when
`[wireguard] enabled = true` because the NAT forwarding toggle needs it. If you
do not use WireGuard NAT, you can set it back to `true` in a drop-in and
configure `net.ipv4.ip_forward=1` persistently yourself. The generated unit
adds `CAP_NET_ADMIN` for WireGuard configurations (plus `CAP_NET_RAW` for
passive capture) and systemd creates the state directory.

`axion inspect`, `inspect --serve` and `axion demo` force WireGuard disabled.

## Run as a service

The user-facing path is the standalone one-file installer (see
[RELEASING.md](RELEASING.md) and [UPGRADING.md](UPGRADING.md)):

```bash
sudo bash ./install.sh                 # Quick Monitor on fresh hosts (resolves v2.4.0)
sudo bash ./install.sh --offline --binary ./axion   # local candidate before release
sudo bash ./install.sh --profile api-only           # browser-setup bootstrap path
```

It installs the `axion` system user/group, binary (`/usr/local/bin/axion`),
config, systemd unit, man page and state directory, with an install lock
(`/run/lock/axion-install.lock`; refuses a predictable `/tmp` fallback, symlink
locks and non-writable `/run/lock`), private temporary storage, exact
ownership/modes and atomic replacement. Root-owned files are staged in
root-owned parent filesystems rather than inside service-writable directories;
the installed binary is always `0755 root:root` (setuid/setgid/sticky and
group/world write bits are never inherited). Existing configs are kept
unchanged unless `--force-config` is passed; legacy `mode = "enforce"` configs
are not started/restarted without explicit `--start`/`--yes`/confirmation.
Known-good snapshots are written to the root-only, non-symlink
`/var/lib/axion-install-backups/` (`0700 root:root`, validated not
group/world-writable) outside the service-writable state directory; snapshot
directories are validated and symlinked entries are refused. The `KNOWN_GOOD`
marker and `latest-known-good` pointer support `--rollback`, and failed health
checks or interrupted upgrades restore the previous binary/config/unit and
restart the previous service (fresh-install failure cleanup removes newly
created config/state dirs and user/group). Staged backup/rollback also refuses
a symlinked backup root. `install.sh --status`, `--diagnostics`, `--update`,
`--repair` and `--uninstall [--purge]` are available on repeat runs; purge
first writes a root-only `0600` archive of config, state and installer
snapshots under `/root/` and refuses to proceed if that archive cannot be
created, then removes those paths plus user/group.

The installed unit is generated from the final config. Its `ExecStart` is:

```ini
ExecStart=/usr/local/bin/axion --config /etc/axion/axion.toml start
```

There is **no** `--mode monitor` override, so `general.mode` is honored on
restart. Passive monitor units grant only
`AmbientCapabilities=CAP_NET_RAW`/`CapabilityBoundingSet=CAP_NET_RAW`.
Configurations with `mode = "enforce"` or `[wireguard] enabled = true` get
`CAP_NET_ADMIN` added; WireGuard configurations also get
`ProtectKernelTunables=false` for runtime NAT forwarding control.
The base unit keeps `NoNewPrivileges=true`, `ProtectSystem=strict`,
`ProtectHome=true`, `PrivateTmp=true`, `StateDirectory=axion` (mode `0700`) and
`AXION_STATE_DIR=/var/lib/axion`.

Systemd installs also receive `axion-updater.path` and `axion-updater.service`.
The path unit watches `/var/lib/axion-updater/requests/request.json` and starts
the root oneshot helper only when the console queues an update. The helper
runs the protected installer copy with fixed arguments; the proven signed
manifest, backup, health check and rollback path is unchanged. Request and
state directories have separate ownership (`root:axion 0730` for requests,
`root:axion 0750` for state) so the service user can queue only a version string.
Non-systemd manual installs do not install the helper; the console still checks
releases but directs the operator to run `install.sh --update --version X.Y.Z`.
For egress-filtered hosts, allow HTTPS to `api.github.com` for checks and to
`github.com` plus its release asset hosts for downloads. See
[UPGRADING.md](UPGRADING.md#webui-updates) and
[SECURITY.md](SECURITY.md#webui-update-path-privilege-boundary).

The base unit includes:

```systemd
ReadWritePaths=/etc/axion
```

so the service user can create its atomic temporary file for console/config
edits and browser setup. Remove that line (and keep `/etc/axion` root-owned
`0750`) for read-only deployments where configuration is managed elsewhere; the
browser setup wizard can then read but not save. Prefer `systemctl edit axion`
drop-ins over editing the generated unit. `axion inspect`, `inspect --serve` and
`axion demo` force WireGuard disabled.

A manual equivalent (if you are not using `install.sh`) is:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin axion
sudo install -d -m 0770 -o root -g axion /etc/axion
sudo install -m 0755 target/release/axion /usr/local/bin/axion
sudo install -m 0640 -o root -g axion config/axion.bootstrap.toml /etc/axion/axion.toml
sudo install -m 0644 packaging/axion.service /etc/systemd/system/axion.service
sudo install -m 0644 packaging/axion.1 /usr/local/share/man/man1/axion.1
sudo systemctl daemon-reload
sudo systemctl enable --now axion
# Open http://127.0.0.1:8787/ and finish browser setup (bootstrap config)
```

## Optional Pi-hole integration

Pi-hole is optional and disabled by default. Axion operates normally without
it. To enable read-only DNS visibility, configure `[integrations.pihole]` (see
[INTEGRATIONS.md](INTEGRATIONS.md)) and preferably provide the application
password through the environment:

```ini
# systemd override or EnvironmentFile with mode 0600
[Service]
Environment=AXION_PIHOLE_PASSWORD=your-application-password
```

```toml
[integrations.pihole]
enabled = true
url = "https://pihole.example.local"
poll_interval_seconds = 10
request_timeout_seconds = 5
max_cached_queries = 10000
```

Use HTTPS (certificate verification is always on) or a loopback/tailnet path;
plain HTTP exposes the credential on the wire. The sample systemd unit's
`RestrictAddressFamilies=AF_INET AF_INET6 ...` already permits outbound HTTPS;
if a host firewall blocks egress, allow the Axion service user to reach the
Pi-hole API port. The Pi-hole integration never modifies host firewall rules
or Pi-hole configuration/blocklists (WireGuard NAT is separate and manages only
its own table). Verify with `axion config check`, the console's
Integrations page (Test connection / Sync now, requires `api.token`) or
`GET /api/v1/integrations/pihole/health`. Integration failures are visible as
degraded/error health and never interrupt capture or enforcement. Demo mode
uses clearly labelled simulated data and performs no external calls.

## Dashboard and API

Default: `http://127.0.0.1:8787/` bound to loopback. Quick Monitor stores its
generated token in `/etc/axion/axion.toml` (`0640 root:axion`) and a root-only
`/etc/axion/axion.token` (`0600 root:root`); read it with
`sudo cat /etc/axion/axion.token`. For remote access, prefer an SSH tunnel (the
installer/readiness card prints `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>`)
or authenticated reverse proxy. If binding non-loopback, set a long random
token:

```toml
[api]
bind = "0.0.0.0:8787"
token = "use-a-secret-manager"
allowed_hosts = ["axion.example.com"]   # reverse-proxy Host header(s)
cookie_secure = true                    # when served over HTTPS
```

or `AXION_API_TOKEN`. Configuration validation rejects tokens shorter than 12
characters and rejects a non-loopback bind without a token unless
`allow_insecure_remote = true` is explicitly set. `/api/v1/session` also
validates `Host` like every other API route (`/api/health` is the only public
route exempt).

### First-boot setup and Quick Monitor

Fresh `install.sh` runs default to **Quick Monitor**: a complete passive
monitor config with `capture.backend = "auto"`, selected interface, generated
management token stored in `/etc/axion/axion.toml` (`0640 root:axion`) and a
root-only `/etc/axion/axion.token` (`0600 root:root`), loopback API
`127.0.0.1:8787` (or next free loopback port), `setup_wizard = false` and
blocking disabled. It prints the exact SSH forwarding command for remote hosts
and an honest status/readiness card. Read the token with
`sudo cat /etc/axion/axion.token`; do not paste it into URLs or logs.

The browser setup wizard remains available with `--profile api-only` (alias
`bootstrap`): `config/axion.bootstrap.toml` starts API-only with
`general.setup_wizard = true` and `capture.backend = "none"`. Open
`http://127.0.0.1:8787/` and the console shows the guided wizard; it configures
capture interface/backend, Quick Monitor or Advanced settings, management
token, optional WireGuard and Pi-hole, then writes `/etc/axion/axion.toml` and
starts the data path. The earlier setup bug that inherited `backend = "none"`
into Quick Monitor is fixed: a generated monitor config always uses
`backend = "auto"` and an intentional existing `backend = "none"` is preserved,
not silently replaced. The setup mutation is accepted without a token only from
a direct loopback connection while setup is required: loopback TCP peer,
explicit loopback `Host` (`localhost`, `127.0.0.0/8` or `::1`), and no
reverse-proxy forwarding headers (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`,
etc.). A local reverse proxy with an external Host or forwarding headers is
rejected. If starting the selected data path fails, the previous configuration
is restored before the error is returned. See
[CONSOLE.md](CONSOLE.md#first-boot-setup) and [API.md](API.md#first-boot-setup).

For remote access, tunnel the console port with the printed command, for example
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 host` (use a different local port such
as `18787` if 8787 is busy). Once a token is configured, normal authentication
applies. The unit must allow writing `/etc/axion` (`ReadWritePaths=`) for the
wizard/console to save configuration.

### Read-only vs unlocked console

Without `api.token` the console/API are **read-only**: GET endpoints, policy
lint/simulation and config validation work, while every mutation is rejected
with `403 read_only` (except the loopback first-boot setup above). Set
`api.token` (or `AXION_API_TOKEN`) and restart Axion
to enable mode/capture controls, rule/config edits, alerts and acknowledgements.
The browser exchanges the token for an `HttpOnly; SameSite=Strict` session
cookie plus a per-session CSRF token; the token is never stored in browser
storage. Scripts can use `X-Axion-Token` or `Authorization: Bearer`. Changing
`api.token` in the configuration editor requires a restart before the new value
is accepted; the first-boot wizard installs its token immediately.

Every data/control API route validates its `Host` header against loopback
names, the bind IP, literal IPs for wildcard binds, and `api.allowed_hosts`.
Behind a reverse proxy, set `allowed_hosts` to the proxy hostname or requests
will receive `403 bad_host`. Unsafe cookie requests also require matching
Origin and the CSRF header; login is rate limited. Static console assets are
public by design because navigation cannot set a bearer header; they contain no
live data.

### Configuration editing from the console

The System → Configuration editor and Policies → Apply draft write the
configured TOML file atomically after validation and compilation, keeping an
owner-only backup in the state directory. Raw TOML **Apply configuration** now
opens a confirmation modal listing changed sections and security/data-path
warnings; drafts that set `mode = "enforce"` with `dry_run = false` show a
danger warning and require the dedicated **Confirm and arm enforcement** button,
which directs operators to **Capture & Enforcement** for impact preview, timed
rollback and emergency disarm. Apply failures are shown inline in the modal.
API/token changes apply after a restart; policy/rules/thresholds apply live.
`SIGHUP` and `POST /api/rules/reload` reload from disk through the same
validation path. Backups may contain secrets; protect the state directory
accordingly. The audit trail (`audit.jsonl`) rotates at startup and in-process
when the active file exceeds 10 MiB.

### Public demo hosting

Do not publish the normal `axion start` management API. For a showcase, run
`axion demo --bind 127.0.0.1:8787` behind a TLS reverse proxy. Demo-only mode has
no capture or enforcement and rejects production mutation routes, but visitor
access should still be rate-limited at the proxy. See
[DEMOS.md](DEMOS.md#public-hosting) for architecture, safety and a Caddy/nginx
example. No hosted demo URL is maintained by this repository.

## Capacity planning

- Set `general.max_flows` to roughly your peak concurrent connections plus
  headroom; when the table reaches capacity, eviction runs under an eviction
  lock and batches removals down to a 90% low watermark, never removing a flow
  touched since the scan. Finalized records retain a bounded deque (65,536)
  plus monotonic total/dropped counters. A measured TLS-heavy replay used
  roughly 6.0 KiB peak RSS per live flow in this build (process baseline
  included); plan capacity from your own flow mix. The backend derives a
  small-VPS profile from `/proc/meminfo` available memory and exposes it in
  `/api/v1/readiness` and diagnostics: recommended vs configured `max_flows`,
  `max_reassembly_bytes` (64 KiB = `MAX_INSPECT_BYTES`), `queue_capacity`,
  `event_capacity` and `history_seconds`, assuming a 16 KiB estimated flow
  working set and a worst-case reassembly bound of
  `max_flows × max_reassembly_bytes × 2`. It reserves at least half of
  available memory for the OS/other services and warns when configured
  worst-case reassembly exceeds available memory. The profile is **advisory**
  and never written to config automatically; the console System page shows
  recommended vs configured and host available/total memory.
- `max_reassembly_bytes` is per TCP direction per flow. Classification analyzes
  at most 64 KiB per direction (`MAX_INSPECT_BYTES`) with bounded reanalysis
  runs. 256 KiB is generous for full reassembly prefixes; lower it on
  memory-constrained routers (64 KiB is the profile recommendation). Pending
  out-of-order TCP segments are capped at 64 entries per direction as well as
  bytes; overflow clears pending data and marks the stream truncated. UDP
  retains a bounded 16-datagram length window and bounded flattened prefix per
  direction without duplicating every datagram's bytes.
- Capture `queue_capacity` x snaplen bounds in-flight capture memory. The
  capture thread uses non-blocking `try_send` per frame: a full queue drops and
  counts immediately instead of stalling capture, and shutdown is fast. Kernel
  capture drops sampled about once per second (`AF_PACKET PACKET_STATISTICS`
  or libpcap `pcap_stats`) are folded into `capture_drops` alongside queue-full
  drops.
- `firewall.queue_max_len` bounds kernel queue memory.
- One NFQUEUE verdict loop processes packets serially; size queues for bursts and
  monitor `enforcement_errors`. Passive mode uses multiple workers with AF_PACKET
  `recvmmsg` batching. Running with `capture.pcap_file` enables the
  capture-timestamp replay clock and a single ordered worker; stopping capture
  resets the replay clock.
- Event history is bounded by `event_capacity`; rate history by
  `history_seconds`. Fragment expiry scans are throttled to `timeout / 4` and
  dropped fragments are counted in `fragment_drops`; evicted flow records are
  counted in `finalized_dropped`/`events_dropped` alongside their retained
  totals. Watch `parser_truncations`, `reassembly_truncations`,
  `budget_exhaustions`, `flow_expirations`, `fragment_drops`, `ambiguities` and
  drop counters as visibility-pressure signals; readiness marks degraded
  visibility when loss counters are raised.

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
sudo ./scripts/install-nfqueue.sh --status
nft list table inet axion_dpi
cat /proc/net/netfilter/nfnetlink_queue
journalctl -u axion -f
```

| Symptom | Checks |
|---|---|
| Readiness `waiting_for_traffic` | Capture is running but nothing reached the engine; run the visibility check, ensure traffic traverses the selected interface/host, check CAP_NET_RAW and interface selection. Do not treat `/api/health` as ready. |
| Readiness `degraded` / high truncation counters | Raise `queue_capacity`, `max_reassembly_bytes`, `flow_idle_timeout_seconds`/memory budget, reduce load or narrow scope; inspect small-VPS profile in System (recommended vs configured from host memory, advisory only). |
| Readiness `error` / "NFQUEUE verdict loop stopped unexpectedly" | The verdict loop exited; enforcement capability was revoked and mode fell back to monitor. Inspect `journalctl -u axion`, kernel/queue permissions and `enforcement_errors`, then restart/re-arm after fixing. The kernel/nftables fail mode governs traffic meanwhile. |
| API validation rejects `api.token` | Token is shorter than 12 characters (or empty/control/long); generate a long random value and restart Axion. |
| Raw config apply did not arm enforcement by one click | System → Configuration shows a confirmation modal; `mode = "enforce"` with `dry_run = false` requires **Confirm and arm enforcement** and points to Capture & Enforcement for preview/timed rollback/disarm. |
| Console unreachable remotely | Stay loopback-only; use printed `ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>` (change local port if busy). Do not bind publicly to fix connectivity. |
| Setup config shows mode mismatch / `restart_pending` | Configured mode/dry-run differs from effective; restart service to apply (`systemctl restart axion`), or check restart-pending reasons in status/readiness. |
| Upgrade failed / rolled back | Check `/var/lib/axion-install-backups/` and `install.sh --status`; restore explicitly with `sudo bash ./install.sh --rollback`. |
| `AF_PACKET socket failed` | root/`CAP_NET_RAW`; interface name |
| `bind netlink socket failed` | root/`CAP_NET_ADMIN` |
| Traffic hangs after starting | queue rule without `bypass`, Axion not running/crashed; use `install-nfqueue.sh --rollback` or timed arming from a rescue session |
| No inline drops | nft rule/chain/hook missing; `status`/readiness mode/enforcement; queue number match; dry-run enabled; inspect Decision Trace would-block vs real outcome |
| `install-nfqueue.sh` refuses apply | Existing `inet axion_dpi` is not recorded Axion-owned or its structural hash changed; inspect `--status`/`nft list table`, reconcile manually or choose another `--table` |
| `libpcap.so not found` | install runtime package or use `af_packet` |
| Console read-only banner / API 403 `read_only` | configure `api.token` (or use Quick Monitor token) and restart; token changes require restart |
| Console 401 | session expired or token mismatch; sign in again |
| API 403 `bad_host` | add the reverse-proxy hostname to `api.allowed_hosts` |
| Config editor says read-only | config file/dir not writable by service user (see `ReadWritePaths`) |
| Rules/endpoint policy reload 400/422 | `axion rules validate`; prior policy stays active; check JSON schema/path id and CIDRs |
| High capture_drops | raise queue_capacity or reduce packet rate/workers; `capture_drops` includes immediate full-queue drops and kernel-reported AF_PACKET/libpcap drops sampled ~1s |
| PCAP upload rejected at 65 MiB | capture exceeds the 64 MiB upload limit; use `axion inspect` |
| Pi-hole integration error/degraded | Check `GET /api/v1/integrations/pihole/health` `last_error`; validate URL/HTTPS certificate, password/application password (`AXION_PIHOLE_PASSWORD` overrides file), Pi-hole v6 reachability and rate limits. Stale snapshots are retained while backing off; recovery is automatic. See [INTEGRATIONS.md](INTEGRATIONS.md#troubleshooting). |
| WireGuard unavailable / permission error | `sudo modprobe wireguard`; `axion doctor`; grant `CAP_NET_ADMIN` (+ `CAP_NET_RAW` for capture); check `ip`/`nft` on PATH and a writable state directory. See [WIREGUARD.md](WIREGUARD.md#troubleshooting). |
| WireGuard clients connect but no flows appear | `capture_traffic = true`, passive capture running on the tunnel interface, `CAP_NET_RAW`; inline enforcement skips the capture switch. |
| WireGuard NAT clients have no Internet | Check `wireguard.nat_interface`, host forward policy, `net.ipv4.ip_forward`, `nft list table inet axion_wireguard`, client DNS. |

## Smoke test without privileges

```bash
bash scripts/smoke-test.sh target/release/axion
```

This runs offline pcap analysis, starts an API-only instance (`capture.backend =
"none"`), verifies the embedded console/API, runs CLI status/rules, checks a
SOCKS5 detection fixture, and shuts down cleanly.

## Managed gateway helper

The default `axion.service` remains passive with only `CAP_NET_RAW`. The opt-in
gateway requires the separate narrow-scope root helper:

```bash
sudo install -m 0644 packaging/axion-gateway-helper.service \
  /etc/systemd/system/axion-gateway-helper.service
sudo systemctl daemon-reload
sudo systemctl enable --now axion-gateway-helper.service
```

The helper listens on `/run/axion-gateway/control.sock` (`root:axion`, `0660`)
and stores root-only state (`0700`) in `/var/lib/axion-gateway`. It accepts only
typed validated operations (no shell/raw rules/root paths). `KillMode=process`
keeps the detached rollback watchdog alive if the helper service stops while a
transaction is pending. Forwarding sysctl management is opt-in
(`gateway.manage_forwarding = true` with `forward_ipv4/forward_ipv6`); prefer
operator-provisioned forwarding and note that toggling Linux IPv4 `ip_forward`
resets other IPv4 sysctls. Emergency recovery without API/daemon:
`sudo axion gateway-helper --emergency-recover`; restore latest confirmed:
`sudo axion gateway-helper --restore-last-good`; inspect:
`sudo axion gateway-helper --status`. Install `[history]` SQLite path stays
inside the service state directory; `devices.json` and retention override are
owner-only. See [GATEWAY.md](GATEWAY.md), [HISTORY.md](HISTORY.md),
[DEVICES.md](DEVICES.md).
