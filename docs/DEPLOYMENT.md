# Deployment and operations

## Permissions

| Feature | Requirement |
|---|---|
| `inspect --pcap`, `inspect --serve`, `demo` | none (loopback console/API only) |
| `status`, `rules list` (client) | network access to the API; token if configured |
| AF_PACKET passive capture | root or `CAP_NET_RAW` |
| libpcap passive capture | root or `CAP_NET_RAW` + `libpcap.so` |
| NFQUEUE inline enforcement | root or `CAP_NET_ADMIN` |
| Installing nftables rules | root or `CAP_NET_ADMIN` in the network namespace |
| WireGuard ingress | root or `CAP_NET_ADMIN` (+ `CAP_NET_RAW` to capture tunnel traffic); `ip`; `nft` when NAT is enabled; writable state directory |
| First-boot setup wizard | loopback access to the console; writable config directory (the packaged unit grants `ReadWritePaths=/etc/axion`) |
| Console config/policy editing | `api.token` set + config file/directory writable by service |
| Optional Pi-hole integration | outbound TCP to configured Pi-hole API port; no extra capability |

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

```bash
sudo axion --config /etc/axion/axion.toml start --interface eth0 --mode monitor
```

AF_PACKET sees frames on the interface, including outgoing frames by default.
Loopback shows a synthetic Ethernet header. Passive capture **never** modifies or
drops packets, even if rules return DROP; status/console show the would-be
action and `blocked=false`.

Use `include_outgoing = false` to skip locally originated frames if the kernel
supports `PACKET_IGNORE_OUTGOING`; Axion logs a warning if the option is
unavailable.

## Inline enforcement with nftables

NFQUEUE rules decide which traffic enters Axion. The bundled helper installs a
forward-hook policy for common proxy/server ports:

```bash
sudo scripts/install-nfqueue.sh fail-open 0
# or
sudo scripts/install-nfqueue.sh fail-closed 0
```

Equivalent nftables rule:

```nft
table inet axion_dpi {
  chain forward {
    type filter hook forward priority filter; policy accept;

    tcp dport 22 accept
    tcp dport 8787 accept
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept

    tcp dport { 80, 443, 8080, 8443 } queue num 0 bypass
    udp dport { 80, 443, 8080, 8443 } queue num 0 bypass
  }
}
```

Then:

```bash
sudo axion --config /etc/axion/axion.toml start --mode enforce
# or, to start in monitor while keeping runtime switching available:
sudo axion --config /etc/axion/axion.toml start --inline --mode monitor

# A dry-run inline example with an explicit decoded-proxy rule:
sudo axion --config config/axion.inline.example.toml start
```

`--mode enforce` implies inline NFQUEUE; the `--interface` argument is ignored
because queue rules define the traffic path.

### Forward vs local traffic

The sample hooks **forward**, appropriate for a router/bridge. To inspect traffic
originated by or destined to the host, add `output` and/or `input` hooks. Be
extremely careful:

- Queueing the management SSH/API flow prevents you from fixing a bad policy.
- Always bypass your management ports and loopback in nftables instead of relying
  only on Axion's `firewall.bypass_*`; a queued packet still waits for userspace.
- Test in a lab or with a serial/out-of-band console.

### Fail-open vs fail-closed

There are two independent mechanisms:

1. **nftables `bypass` flag**: if no userspace listener is attached, the kernel
   accepts the packet. This is what protects the host when Axion is stopped.
2. **`firewall.fail_open`**: sets `NFQA_CFG_F_FAIL_OPEN`; when the queue is full,
   the kernel accepts instead of dropping.

Axion fails startup if it cannot bind its queue; it will not silently run while
claiming enforcement. If boot ordering can race, load the nftables rule with
`bypass` first, then start Axion; remove `bypass` only after confirming the
listener is healthy. For fail-closed, remove `bypass` and set
`firewall.fail_open = false`, then ensure restart supervision and boot ordering.

Runtime NFQUEUE receive/send errors are logged and counted
(`metrics.enforcement_errors`). The one ordered verdict loop is intentionally
simple; if it exits unexpectedly (closed socket/permission loss), Axion shuts
down so systemd restart policy and kernel/nftables fail flags govern the
outcome. Monitor `/api/v1/overview` (or legacy `/api/status`),
`enforcement_errors` and the service state; `axion doctor` and the console's
Capture & Enforcement screen surface the same checks.

### Fragmentation and first-packet behaviour

NFQUEUE verdicts are per packet. Axion reassembles IP fragments internally for
classification, but the individual fragments have already received verdicts;
earlier fragments may be accepted before a later fragment completes the picture.
Likewise, a TCP flow can have its SYN/first payload accepted before the client
hello reveals a blockable SNI. Subsequent packets in a blocked flow are dropped.
For strict fragment policy, ensure defragmentation happens before the queue hook
(conntrack/nftables defrag) and/or add a dedicated fragment policy.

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

In the packaged unit, `ProtectKernelTunables=false` is required for the NAT
forwarding toggle. If you do not use WireGuard NAT, you can set it back to
`true` and configure `net.ipv4.ip_forward=1` persistently yourself. The unit
already grants `CAP_NET_RAW CAP_NET_ADMIN` and creates the state directory.

`axion inspect`, `inspect --serve` and `axion demo` force WireGuard disabled.

## Run as a service

From a source checkout or an extracted release archive, `sudo ./install.sh`
performs the steps below (build, `axion` system user/group, binary, bootstrap
config, systemd unit and man page; existing config is kept unless
`--force-config`). On a fresh install it starts the service so the first-boot
setup wizard is available in the browser. Run `./install.sh --help` for options.
To install manually:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin axion
sudo install -d -m 0770 -o root -g axion /etc/axion
sudo install -m 0755 target/release/axion /usr/local/bin/axion
sudo install -m 0640 -o root -g axion config/axion.bootstrap.toml /etc/axion/axion.toml
sudo install -m 0644 packaging/axion.service /etc/systemd/system/axion.service
sudo install -m 0644 packaging/axion.1 /usr/local/share/man/man1/axion.1
sudo systemctl daemon-reload
sudo systemctl enable --now axion
# Open http://127.0.0.1:8787/ and finish setup in the browser
```

The bootstrap config runs the console/API without capture; the wizard then
configures the interface, management token, mode, WireGuard and Pi-hole. The
unit starts in monitor mode. For inline, install queue rules first, then choose
inline enforcement in the wizard (or edit `ExecStart` to add `--mode enforce`).
Use systemd overrides (`systemctl edit axion`) rather than editing packaged files.

The sample unit runs with `ProtectSystem=strict` and `ProtectHome=true`. It
creates `/var/lib/axion` via `StateDirectory=axion` and sets
`AXION_STATE_DIR=/var/lib/axion` so audit logs, backups, alert state, PCAP job
temp files and WireGuard keys persist. Console setup/config edits write
`/etc/axion/axion.toml`; the packaged unit includes

```systemd
ReadWritePaths=/etc/axion
```

so the service user can create its atomic temporary file beside the config.
Remove that line (and keep `/etc/axion` root-owned `0750`) for read-only
deployments where configuration is managed by your config-management tooling;
the browser setup wizard can then read but not save.

The packaged unit sets `ProtectKernelTunables=false` so WireGuard NAT can toggle
`net.ipv4.ip_forward` at runtime; tighten it back to `true` if you never use
WireGuard NAT. WireGuard also needs the kernel `wireguard` module and
`CAP_NET_ADMIN`, both already covered by the unit's ambient capabilities.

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

Default: `http://127.0.0.1:8787/` bound to loopback. For remote access, prefer an
SSH tunnel or authenticated reverse proxy. If binding non-loopback, set a long
random token:

```toml
[api]
bind = "0.0.0.0:8787"
token = "use-a-secret-manager"
allowed_hosts = ["axion.example.com"]   # reverse-proxy Host header(s)
cookie_secure = true                    # when served over HTTPS
```

or `AXION_API_TOKEN`. Configuration validation rejects a non-loopback bind
without a token unless `allow_insecure_remote = true` is explicitly set.

### First-boot setup

A fresh installation uses `config/axion.bootstrap.toml`: API only, no capture,
and `general.setup_wizard = true`. Open `http://127.0.0.1:8787/` and the console
shows a guided wizard instead of the normal dashboard. It configures the
capture interface/backend, monitor vs inline mode, management token, optional
WireGuard and Pi-hole, then writes `/etc/axion/axion.toml` and starts the data
path. The setup mutation is accepted without a token only from loopback while
setup is required; see [CONSOLE.md](CONSOLE.md#first-boot-setup) and
[API.md](API.md#first-boot-setup).

For remote setup, tunnel the console port (`ssh -L 8787:127.0.0.1:8787 host`)
or open it on the machine itself. Once a token is configured, normal
authentication applies. The systemd unit must allow writing `/etc/axion`
(`ReadWritePaths=`) for the wizard to save the configuration.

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
owner-only backup in the state directory. API/token changes apply after a
restart; policy/rules/thresholds apply live. `SIGHUP` and
`POST /api/rules/reload` reload from disk through the same validation path.
Backups may contain secrets; protect the state directory accordingly.

### Public demo hosting

Do not publish the normal `axion start` management API. For a showcase, run
`axion demo --bind 127.0.0.1:8787` behind a TLS reverse proxy. Demo-only mode has
no capture or enforcement and rejects production mutation routes, but visitor
access should still be rate-limited at the proxy. See
[DEMOS.md](DEMOS.md#public-hosting) for architecture, safety and a Caddy/nginx
example. No hosted demo URL is maintained by this repository.

## Capacity planning

- Set `general.max_flows` to roughly your peak concurrent connections plus
  headroom; the table evicts oldest-idle entries. A measured TLS-heavy replay
  used roughly 6.0 KiB peak RSS per live flow in this build (process baseline
  included); plan capacity from your own flow mix.
- `max_reassembly_bytes` is per TCP direction per flow. 256 KiB is generous for
  handshake/metadata; lower it on memory-constrained routers.
- Capture `queue_capacity` × snaplen bounds in-flight capture memory.
- `firewall.queue_max_len` bounds kernel queue memory.
- One NFQUEUE verdict loop processes packets serially; size queues for bursts and
  monitor `enforcement_errors`. Passive mode uses multiple workers.
- Event history is bounded by `event_capacity`; rate history by
  `history_seconds`.

## Verification and troubleshooting

```bash
axion status
curl -s http://127.0.0.1:8787/api/health
axion doctor
nft list table inet axion_dpi
cat /proc/net/netfilter/nfnetlink_queue
journalctl -u axion -f
```

| Symptom | Checks |
|---|---|
| `AF_PACKET socket failed` | root/`CAP_NET_RAW`; interface name |
| `bind netlink socket failed` | root/`CAP_NET_ADMIN` |
| Traffic hangs after starting | queue rule without `bypass`, Axion not running/crashed |
| No inline drops | nft rule port/chain missing; `status` mode/enforcement; queue number match |
| `libpcap.so not found` | install runtime package or use `af_packet` |
| Console read-only banner / API 403 `read_only` | configure `api.token` and restart |
| Console 401 | session expired or token mismatch; sign in again |
| API 403 `bad_host` | add the reverse-proxy hostname to `api.allowed_hosts` |
| Config editor says read-only | config file/dir not writable by service user (see `ReadWritePaths`) |
| Rules reload 400 | `axion rules validate`; prior rules stay active |
| High capture_drops | raise queue_capacity or reduce packet rate/workers |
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
