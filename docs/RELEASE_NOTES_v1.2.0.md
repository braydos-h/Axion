# Axion v1.2.0 — Unified Network Intelligence

**Release status:** prepared, not published. No tag, push or GitHub release was
created.

## Highlights

- **Optional Pi-hole v6 integration** through a modular integrations framework
  (strictly read-only; Axion works normally without it).
- **DNS-to-flow correlation** with explicit `confirmed` vs `inferred`
  associations, confidence, evidence, and caveats for caching/TTL, shared IPs,
  NAT, blocked queries and incomplete observations. Correlation never triggers
  automatic blocking.
- **Operator console**: new Integrations page (connection health/config,
  secure credential setup, DNS analytics, query history chart, allowed vs
  blocked breakdown, top domains, active clients, query log, correlation
  evidence, diagnostics, failure/recovery states), plus Pi-hole information in
  Overview, Flows, Detection Trace/Decision Trace and Detections.
- **Demo Lab scenario #8 “Pi-hole DNS Correlation”**: deterministic, clearly
  labelled simulated Pi-hole data correlated against replayed DNS-answer and
  TLS fixtures; no Pi-hole installation or external network required.
- **Built-in WireGuard ingress**: optional kernel WireGuard server managed from
  the WireGuard console page/API. Generate client configs in the UI, start/stop
  the tunnel, add/remove peers, and let decrypted client traffic flow into the
  existing DPI/rules pipeline. Includes optional nftables NAT and IPv4
  forwarding with cleanup. See [WIREGUARD.md](WIREGUARD.md).
- **Security**: TLS verification always on, no redirects, validated URLs,
  bounded responses/caches/concurrency, automatic session renewal,
  credential/SID redaction, secret-bearing configs written `0600`, read-only
  and authenticated management guards, no frontend credential exposure.

## Configuration

New optional section (defaults shown; disabled by default):

```toml
[integrations.pihole]
enabled = false
url = "https://pihole.example.local"
poll_interval_seconds = 10
request_timeout_seconds = 5
max_cached_queries = 10000
# password = "..."   # prefer AXION_PIHOLE_PASSWORD
```

See [INTEGRATIONS.md](INTEGRATIONS.md) for installation, API details,
correlation model, security guidance and troubleshooting.

New optional WireGuard section (defaults shown; disabled by default):

```toml
[wireguard]
enabled = false
interface = "axion-wg"
address = "10.66.0.1/24"
listen_port = 51820
endpoint_host = ""          # public hostname/IP clients dial
dns = "1.1.1.1"
mtu = 1420
nat = true
nat_interface = ""          # empty = default-route interface
capture_traffic = true
persistent_keepalive_seconds = 25
```

WireGuard requires the kernel `wireguard` module, `ip`, `CAP_NET_ADMIN` (plus
`CAP_NET_RAW` for tunnel capture), `nft` when NAT is enabled and a writable
state directory. Server/peer private keys are stored only in
`$AXION_STATE_DIR/wireguard.json` (`0600`); back it up if you need to keep
issued client configs. See [WIREGUARD.md](WIREGUARD.md) for setup, console
workflow, NAT and troubleshooting.

## API additions

- `GET /api/v1/integrations`
- `GET /api/v1/integrations/pihole/health`
- `GET /api/v1/integrations/pihole/stats`
- `GET /api/v1/integrations/pihole/queries`
- `GET /api/v1/integrations/pihole/history`
- `GET /api/v1/integrations/pihole/top`
- `GET /api/v1/integrations/pihole/correlations`
- `POST /api/v1/integrations/pihole/test`
- `PUT /api/v1/integrations/pihole/config`
- `POST /api/v1/integrations/pihole/refresh`
- `GET /api/v1/wireguard`
- `PUT /api/v1/wireguard/config`
- `POST /api/v1/wireguard/start` / `stop` / `restart`
- `POST /api/v1/wireguard/peers`
- `DELETE /api/v1/wireguard/peers/{id}`
- `GET /api/v1/wireguard/peers/{id}/config`

Existing API endpoints and config files remain backwards compatible; missing
integration and WireGuard sections default to disabled.

## Compatibility

- No breaking changes to CLI flags, config fields, `/api/v1` or legacy
  `/api/*` routes, packet processing, policy evaluation or NFQUEUE enforcement.
- Linux x86_64/aarch64 release packaging and GPL-3.0-only license preserved.
- Requires Rust 1.95+ to build and Node.js 22.12+ for console development/CI.
- WireGuard is off by default and needs the kernel `wireguard` module plus
  `CAP_NET_ADMIN` when enabled; `axion inspect`/`demo` force it disabled. The
  packaged unit now sets `ProtectKernelTunables=false` for runtime NAT
  forwarding control.

## Verification

The release checks cover formatting, Clippy, Rust unit/integration tests with a
local mock Pi-hole server, frontend typecheck/unit tests/bundle
reproducibility, embedded console checks, release build and smoke test.
Privileged AF_PACKET/NFQUEUE tests remain gated behind the `privileged` job.
