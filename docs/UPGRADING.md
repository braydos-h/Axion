# Upgrading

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
