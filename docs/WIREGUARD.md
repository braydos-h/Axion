# WireGuard ingress

Axion can run an optional WireGuard server so client traffic is decrypted by
Axion and inspected by the same flow tracker, DPI classifier, rule engine and
console used for passive capture. It is disabled by default.

The implementation drives the **Linux kernel WireGuard** device directly over
generic netlink (no `wg`, `wg-quick` or WireGuard userspace dependency). The
interface is created/configured with `ip`, and optional NAT uses Axion's own
nftables table. Server and peer private keys are persisted only in the
owner-only state file `$AXION_STATE_DIR/wireguard.json` — never in
`axion.toml`.

## Prerequisites

| Requirement | Why |
|---|---|
| Linux kernel with the `wireguard` module (or built-in) | Kernel WireGuard generic-netlink family must be available |
| `CAP_NET_ADMIN` (root or systemd `AmbientCapabilities`/`setcap`) | Create/delete/configure the WireGuard interface, manage the NAT table, toggle IPv4 forwarding |
| `ip` from iproute2 | Interface, address and MTU setup |
| `CAP_NET_RAW` | Passive capture of decrypted packets on the WireGuard interface (`capture_traffic = true`) |
| `nft` (nftables) | Required only when `wireguard.nat = true` (the default) |
| Writable state directory | Persist server/peer keys and peer records (`wireguard.json`) |

Run `axion doctor` (or open Capture & Enforcement / WireGuard in the console) to
check kernel WireGuard availability, `ip`, `nft`, `CAP_NET_ADMIN` and the state
directory; `CAP_NET_RAW` for tunnel capture is reported by the capture check.
The packaged systemd unit grants `CAP_NET_RAW` for passive monitor and adds
`CAP_NET_ADMIN` when `mode = "enforce"` or `[wireguard] enabled = true`
(install.sh regenerates it from the final config), and creates
`/var/lib/axion`.

The unit sets `ProtectKernelTunables=false` so Axion can toggle
`/proc/sys/net/ipv4/ip_forward` when WireGuard NAT is started/stopped. If you do
not use WireGuard NAT, `ProtectKernelTunables=true` is safe (and you can set
`net.ipv4.ip_forward=1` persistently instead).

## Configuration

Example (defaults shown; see `config/axion.example.toml`):

```toml
[wireguard]
enabled = false              # auto-start on `axion start` when true
interface = "axion-wg"       # kernel interface name, max 15 characters
address = "10.66.0.1/24"     # server tunnel address; peers are allocated from this subnet
listen_port = 51820
endpoint_host = ""           # public hostname/IP clients dial; empty uses the request Host header
dns = "1.1.1.1"              # written to client configs; empty omits DNS
mtu = 1420
nat = true                   # manage inet axion_wireguard forwarding + masquerade
nat_interface = ""           # empty = IPv4 default-route interface
capture_traffic = true       # point passive capture at the tunnel interface while running
persistent_keepalive_seconds = 25  # 0 omits PersistentKeepalive from client configs
```

Validation rules:

- `address` must be a usable non-loopback IPv4 host inside an IPv4 CIDR with
  prefix length `/8`–`/30`. Peers are allocated the lowest free host address
  (starting at `.2` when the server is `.1`); a requested peer address may
  include an optional `/32`.
- `interface` and `nat_interface` are 1–15 ASCII letters/digits/`.`/`_`/`-`;
  `nat_interface` must differ from `interface`.
- `listen_port` is 1–65535; `mtu` is 576–65535.
- `endpoint_host` is a hostname or IPv4/IPv6 literal (optional brackets for
  IPv6, no scheme or port). When empty, the host from the request `Host` header
  that generates the client config is used; loopback/unspecified Host fallbacks
  are rejected, so set `endpoint_host` explicitly for remote or reverse-proxied
  clients.
- `dns` is up to 256 characters with no control characters.
- A candidate configuration is rejected if it would orphan existing peers (for
  example narrowing the subnet so a stored peer address falls outside it, using
  the server address, network/broadcast address, or duplicating a peer address).

`wireguard` is not hot-startable through ordinary policy apply alone: setting
`enabled = true` starts the tunnel on the next `axion start`; while Axion is
running use the WireGuard page/API **Start**, or the config endpoint with
`restart: true` (the default) when changing runtime fields. `SIGHUP`/reload
validates the WireGuard section but never starts or stops the tunnel.

`axion inspect`, `inspect --serve` and `axion demo` force WireGuard disabled.

## Console workflow

Open **Control → WireGuard** (requires `api.token` for mutations):

1. Fill in the configuration and **Save** (validated atomic TOML write with
   backup). While WireGuard is running, changes to interface/address/port/MTU/
   NAT/capture traffic restart it (unless `restart: false` in the API); DNS,
   keepalive and endpoint edits affect newly generated client configs.
2. **Start** the ingress, or **Stop**/**Restart** it. The page shows running
   state, prerequisites, server public key, client endpoint, NAT interface and
   peer handshake/transfer stats.
3. **Add peer** with a name and optional IPv4 address. Axion generates the peer
   key pair and returns a ready-to-use client config; the keys are persisted in
   `wireguard.json`.
4. Copy or download the `.conf` from the modal or peer list. Downloading a
   client config later requires an authenticated management session (a client
   config contains the client's private key). Remove peers from the peer list.

The Capture & Enforcement page shows a notice when passive capture is following
the WireGuard interface.

## API

See [API.md](API.md#wireguard) for request/response details. Summary:

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/wireguard` | Status, config, capture info, endpoint resolution, peers/stats. Never returns private keys. |
| `PUT` | `/api/v1/wireguard/config` | Partial validated config update; optional `restart` (default `true`). |
| `POST` | `/api/v1/wireguard/start` / `stop` / `restart` | Lifecycle control. |
| `POST` | `/api/v1/wireguard/peers` | `{name, address?}` — creates peer and returns client config once. |
| `DELETE` | `/api/v1/wireguard/peers/{id}` | Remove peer. |
| `GET` | `/api/v1/wireguard/peers/{id}/config` | Download client config (authenticated management required; `text/plain`, `no-store`). |

All mutations require authenticated management access: tokenless servers
reject them with `403 read_only`, and demo-only mode denies them. WireGuard
mutations and client-config downloads are audited without private key
material. A client config request without authentication returns
`403 forbidden`.

## Keys and persisted state

`$AXION_STATE_DIR/wireguard.json` (mode `0600`, written atomically) stores the
server private key, each peer's name/address/id/public key and the peer's client
private key. Treat it as a secret. It is not included in config responses,
diagnostics, logs, audit summaries or peer/status APIs. Status only exposes the
server **public** key and each peer's **public** key.

- The first start or peer operation generates the server key pair using
  `/dev/urandom`.
- Deleting `wireguard.json` resets the server identity and all peers; existing
  client configs stop working.
- A corrupt or unreadable state file is reported as `state_error`; Axion refuses
  to start WireGuard or modify peers rather than silently generating a new
  server key. Restore the file or remove it deliberately.
- If the state directory is missing or not writable, start/peer mutations fail
  with `400`/unavailable and the status reports the error.
- At most 128 peers are allowed.

## Traffic path, capture and DPI

When WireGuard is running and `capture_traffic = true`, Axion switches the
passive capture pipeline to the WireGuard interface (overriding
`capture.interface` and any `pcap_file`; `capture.backend = "none"` is promoted
to `auto` for the tunnel). Decrypted inner IPv4/IPv6 packets are therefore read
by AF_PACKET (raw-IP link type) or libpcap and processed by the same DPI/rules
pipeline; flows show the clients' tunnel addresses as sources.

- Starting WireGuard stops any existing passive capture, starts capture on the
  tunnel and restores the previous capture if that fails (WireGuard is rolled
  back too).
- Stopping WireGuard stops tunnel capture and restores capture on the configured
  interface when a capture backend/pcap replay is configured.
- If inline NFQUEUE enforcement is attached, passive capture is left alone and
  not switched to the tunnel. The built-in NAT table forwards and masquerades
  tunnel traffic but does not queue it into NFQUEUE.
- With `capture_traffic = false`, traffic is still decrypted/forwarded (when
  `nat = true`) but Axion does not inspect it.
- Only WireGuard sessions terminated by Axion's own server are decrypted.
  WireGuard traffic merely observed on a physical interface remains opaque,
  just like TLS.

## NAT, forwarding and interface ownership

With `nat = true`, Axion creates a dedicated nftables table `inet axion_wireguard`
containing forward rules for the tunnel/outbound pair and a postrouting
masquerade rule for the tunnel subnet, and enables IPv4 forwarding if
`/proc/sys/net/ipv4/ip_forward` is currently `0`. `nat_interface = ""` selects
the interface of the IPv4 default route; an explicit outbound interface must
exist and differ from the WireGuard interface.

Axion deletes its NAT table on stop/failed start and, if it changed IPv4
forwarding from `0` to `1`, sets it back to `0`. It does not edit any other
nftables table. Do not reuse the table name `inet axion_wireguard`.

Interface behavior:

- If `wireguard.interface` does not exist, Axion creates it and deletes it on
  stop.
- An existing WireGuard interface is adopted and reconfigured for the run.
  It is **left in place** on stop, but Axion does not restore its previous
  private key, addresses, MTU or peers — use a dedicated interface name. This
  allows recovering a leftover `axion-wg` from a crashed run, but pointing
  `wireguard.interface` at another VPN's interface will overwrite its settings.
- An existing non-WireGuard interface (for example `eth0` from a bad config) is
  rejected with `409 conflict` before any configuration is applied.
- Start failure rolls back the interface (if created), NAT table and IPv4
  forwarding change.
- An abrupt crash may leave the interface/NAT table behind; a later start adopts
  an existing WireGuard interface and replaces its NAT table. Clean up manually
  with `ip link del <iface>` and `nft delete table inet axion_wireguard` if
  needed.

Graceful shutdown (SIGTERM) stops capture and WireGuard and removes an
Axion-created interface and the NAT table; it does not restore capture because
the process is exiting. A crash or SIGKILL may leave them behind until the next
start or manual cleanup.

## Troubleshooting

| Symptom | Checks |
|---|---|
| `Linux kernel WireGuard is unavailable` | Load the module (`sudo modprobe wireguard`); check kernel config and container host permissions |
| `CAP_NET_ADMIN/root may be required` or permission errors | Grant `CAP_NET_ADMIN` (and `CAP_NET_RAW` for capture) to the service binary/user |
| `state directory unavailable or not writable` | Check `AXION_STATE_DIR`/`--state-dir`, directory ownership/mode and systemd `StateDirectory`/`ReadWritePaths` |
| `did not resolve or endpoint_host is not configured` / loopback error | Set `wireguard.endpoint_host` to the public hostname/IP clients dial |
| Peer config uses wrong address/port | Set `endpoint_host` (and `listen_port`); regenerate/download the peer config after changing endpoint/port/DNS/keepalive |
| `no IPv4 default route found` | Set `wireguard.nat_interface` explicitly or disable NAT |
| NAT works but no Internet access | Check outbound interface, host firewall forward policy, `net.ipv4.ip_forward`, DNS in client config, and `nft list table inet axion_wireguard` |
| Peers connect but console shows no tunnel flows | Ensure `capture_traffic = true`, `CAP_NET_RAW`, passive capture running on the WireGuard interface, or inline enforcement not blocking the capture switch |
| Client config download `403` | Configure `api.token` and sign in; private-key configs are not served in tokenless read-only mode |
| Peer add conflict after editing subnet | Restore a subnet containing existing peers or remove affected peers first; config validation rejects orphaning peers |
