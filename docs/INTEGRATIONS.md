# Integrations

Axion 2.0 carries forward the optional, modular integrations framework
introduced in v1.2. External
integrations add visibility without becoming part of the packet-processing or
enforcement path. The first integration is a strictly read-only Pi-hole v6
connector with DNS-to-flow correlation.

Pi-hole is **completely optional**. Axion starts and operates normally with the
integration disabled, unreachable, misconfigured or failing. Integration
polling runs on its own bounded background worker and never holds flow locks,
blocks packet processing or interrupts NFQUEUE verdicts.

## Supported Pi-hole API

The connector targets the stable Pi-hole v6 REST API as documented by the
official OpenAPI specification shipped with Pi-hole at `/api/docs` and
published at `https://ftl.pi-hole.net/master/docs/`. It uses:

| Purpose | Method and path |
|---|---|
| Login/session | `POST /api/auth` (only when a password/application password is configured) |
| Summary metrics | `GET /api/stats/summary` |
| Top domains allowed/blocked | `GET /api/stats/top_domains?blocked=false|true&count=20` |
| Top clients | `GET /api/stats/top_clients?blocked=false&count=20` |
| Query types | `GET /api/stats/query_types` |
| Upstream statistics | `GET /api/stats/upstreams` |
| Query history chart | `GET /api/history` |
| Recent query records | `GET /api/queries?length=N` |
| Version | `GET /api/info/version` |
| Blocking state | `GET /api/dns/blocking` |

All data retrieval requests are read-only `GET` requests. Axion never calls
Pi-hole mutation endpoints (`PUT`/`PATCH`/`DELETE` on domains, lists, config,
actions, DNS blocking, etc.) and never modifies blocklists, DNS configuration
or host firewall rules for the integration.

Pi-hole reports `session.sid`, `session.validity` and accepts the session in
`X-FTL-SID`. The connector uses the header form (not the cookie form, so no
CSRF token is needed), renews the session before expiry and retries once after
a `401` response by logging in again. Sessions are not reused after a
credential/URL change. Passwords and SIDs are never logged, returned by the
API or serialized into diagnostics.

## Configuration

Add the optional section to `/etc/axion/axion.toml` (all fields have defaults):

```toml
[integrations.pihole]
enabled = false
url = "https://pihole.example.local"
poll_interval_seconds = 10
request_timeout_seconds = 5
max_cached_queries = 10000
# Prefer AXION_PIHOLE_PASSWORD over storing the secret here.
# password = "application-password"
```

Validation rules:

- `url` must be `http://` or `https://`, up to 2048 characters, with a valid
  host/optional port and optional reverse-proxy path prefix. Embedded
  userinfo (`user:pass@host`), query strings, fragments and `..` path segments
  are rejected.
- `poll_interval_seconds` is in `[2, 3600]`.
- `request_timeout_seconds` is in `[1, 60]`.
- `max_cached_queries` is in `[100, 100000]`; the cache is a bounded in-memory
  ring of recent query records.
- `password` is optional (a passwordless Pi-hole works without a session).
  Use a Pi-hole **application password** when 2FA is enabled. `AXION_PIHOLE_PASSWORD`
  overrides the config-file value for the running process.

HTTPS is strongly recommended and certificate verification is always enabled
(rustls + webpki roots). There is no "skip certificate verification" option.
Plain `http://` is accepted for local/trusted networks but sends credentials
unencrypted; the Integrations page and health API report `transport_secure`.

### Secret handling

- `AXION_PIHOLE_PASSWORD` is the preferred secret source (systemd
  `EnvironmentFile=` or a credentials manager).
- If `password` is stored in the config file, Axion writes configs containing
  secrets with owner-only mode `0600`.
- Config responses, backups shown through the API, diagnostics bundles, logs
  and error messages redact/replace the password and never include session
  IDs. The browser only receives `has_password: true/false`, never the value.
- Config edits through the console use the `__AXION_REDACTED__` placeholder and
  preserve the existing file password when the field is left unchanged.

### Runtime updates

`PUT /api/v1/integrations/pihole/config` (or editing the config through
System) validates and applies the integration configuration at runtime:
- enabling starts the background poll immediately;
- changing URL/credentials/session settings clears stale snapshots and cached
  queries;
- changing intervals/timeouts/cache size updates the worker without restart;
- disabling stops polling, clears live snapshots/queries and returns the
  integration to `disabled`;
- no integration field requires an Axion process restart.

Changes to `api.token` still require a restart, as before.

## Behaviour and health states

Health states exposed by `/api/v1/integrations/pihole/health` and the console:

| State | Meaning |
|---|---|
| `disabled` | Integration disabled (default). Normal Axion operation. |
| `connecting` | Enabled, waiting for the first successful poll. |
| `connected` | Last poll succeeded. |
| `degraded` | Poll failed after a previous success; last good snapshot is retained and marked `stale: true`. |
| `error` | Poll failed with no successful snapshot yet. |
| `simulated` | Isolated Demo Lab simulated dataset (`source: "demo_simulated"`). Never real telemetry. |

Polling is sequential on one worker thread with bounded connect/read/write
timeouts, a 2 MiB response cap, `redirects(0)`, and exponential backoff on
failure: `interval × 2^(failures-1)` capped at 300 s (or the configured
interval if larger). On recovery the failure counter resets and
`last_recovery_ms`/`recovery_count` are updated. The API exposes poll counters,
last success/failure/recovery timestamps, last error, cached query count,
session login count, latency, version, blocking observation and transport
security.

Only metrics actually present in the API response are exposed. A missing or
malformed required field marks the poll failed instead of fabricating zeros.
History is bounded to 1440 points, top lists to 50 normalized entries,
upstreams to 64 and query types to 64.

## DNS-to-flow correlation

Pi-hole v6 query records contain time, query type, domain, status, client IP/name,
reply type/time and upstream. They do **not** contain resolved IP addresses.
Axion therefore combines Pi-hole queries with its own DNS parsing:

- Axion observes DNS answers (A/AAAA) on captured flows and maps
  domain → resolved IP(s) → client → timestamp.
- A correlation is **confirmed** only when:
  - Axion observed a DNS answer resolving the queried domain to the flow's
    destination IP,
  - the observed DNS client matches the flow client, and
  - the Pi-hole query client matches the flow client.
- Everything else is **inferred** from SNI/HTTP host match, client IP, timing
  and/or shared destination IP matching. Each inferred association has a lower
  confidence and explicit caveats.

The correlator accounts for:

- **DNS caching/TTL**: query-to-flow gaps up to 15 minutes are considered with
  decaying confidence; Pi-hole does not expose TTL, and gaps >60 s add a
  caching caveat.
- **Shared IPs/CDNs**: more than one observed domain resolving to the flow's
  destination IP adds a shared-IP caveat and lowers confidence; without an
  SNI/host match the association is downgraded to inferred.
- **NAT/shared clients**: a Pi-hole client IP mismatch adds a NAT/proxy caveat
  and lowers confidence; mismatched wire observation client is handled
  similarly.
- **Incomplete flows**: an incomplete classification adds a caveat and lowers
  confidence.
- **Blocked queries**: Pi-hole blocked status is reported as an observation
  and caveat; a flow observation does not prove blocking succeeded or failed.
- **Bounded work**: at most 2,000 recent flows and 2,000 queries are evaluated,
  at most 500 associations are returned, and all lists/strings are clamped.

Correlation results carry `association` (`confirmed`/`inferred`), `confidence`,
`domain`, `client_ip`, `resolved_ips`, DNS/flow timestamps, `flow_id`,
protocols, SNI, flow confidence/action/matched rule, Pi-hole status and arrays
of `evidence` and `caveats`.

**DNS correlation never triggers automatic traffic blocking.** It is not part
of `RuleContext`, the rule engine, auto-block scoring or NFQUEUE verdicts.
Flow Decision Trace and detection drawers display it as supporting evidence
with that caveat.

## API

All endpoints sit under the existing authentication middleware. Configured
tokens are required for every `/api/*` request; without `api.token` GET
endpoints are available read-only while configuration/test/refresh mutations
return `403 read_only`. Demo-only mode rejects production management routes.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/integrations` | Available integrations and redacted health summary. |
| `GET` | `/api/v1/integrations/pihole/health` | Connection health, failure/recovery diagnostics and redacted config state. |
| `GET` | `/api/v1/integrations/pihole/stats` | Summary metrics, allowed/blocked breakdown, query types, top domains, active/top clients, upstream stats, version and history. |
| `GET` | `/api/v1/integrations/pihole/queries` | Paginated cached query records (`q`, `domain`, `client`, `type`, `status`, `blocked`, `since_ms`, `until_ms`, `limit` 1–500, `offset`) with facets. |
| `GET` | `/api/v1/integrations/pihole/history?limit=N` | Query history chart time series (≤1440 points). |
| `GET` | `/api/v1/integrations/pihole/top?limit=N` | Top queried domains, top blocked domains and top clients (≤50 each). |
| `GET` | `/api/v1/integrations/pihole/correlations` | Flow correlation results (`flow_id`, `domain`, `classification`, `client_ip`, `min_confidence`, `limit` 1–500, `offset`). |
| `POST` | `/api/v1/integrations/pihole/test` | Authenticated connection test with a fresh bounded session; returns `{ok, latency_ms, authenticated, version, blocking_enabled, message}`. |
| `PUT` | `/api/v1/integrations/pihole/config` | Validated config update `{enabled?, url?, poll_interval_seconds?, request_timeout_seconds?, max_cached_queries?, password?, clear_password?}`. Audited. |
| `POST` | `/api/v1/integrations/pihole/refresh` | Wake the worker for an immediate poll (409 if disabled). Audited. |

`/api/v1/overview` includes a compact `integrations.pihole` summary;
`/api/v1/flows`, `/api/v1/flows/{id}`, `/api/v1/events` and
`/api/v1/events/{id}` attach `dns_correlations` evidence (empty when
unavailable/disabled). Demo data sets `simulated: true` and
`source: "demo_simulated"`.

## Console

The **Integrations** page shows connection status, configuration, secure
credential setup, connection test/sync controls, DNS KPIs, query history
chart, allowed vs blocked breakdown, top queried/blocked domains, active
clients, upstream stats, bounded query history with filters, DNS-to-flow
correlation evidence and diagnostics (last sync/failure/recovery, poll
counters, session renewals, cache usage). Unsaved form edits disable **Test
connection** and mark any previous test result stale ("settings changed since
the last test"); saving clears the result. Overview shows a compact Pi-hole
panel and failure/recovery notices. Flows and Detections display correlation
columns and detailed evidence/caveats in their drawers; Flow Decision Trace
includes a dedicated DNS correlation section. Demo Lab scenario #8 shows a
clearly labelled simulated dataset and correlation. No Pi-hole credential is
ever sent to the browser; no new frontend dependencies or external assets
were added.

## Demo mode

`axion demo` never makes outbound network calls and forces real integrations
disabled. The **Pi-hole DNS Correlation** scenario (scenario #8) replays
`dns_response.pcap` (a real DNS answer `www.example.com → 198.51.100.20` from
`192.0.2.10`) and `benign_tls.pcap` (TLS ClientHello with SNI
`www.example.com` to `198.51.100.20:443`) through the real Axion engine. A
deterministic in-memory simulated Pi-hole v6-format dataset supplies analytics
and query records. Every simulated response carries `simulated: true`,
`source: "demo_simulated"`, `DEMO DATA` badges and explicit caveats; it is
never presented as real telemetry. The correlation is confirmed because the
replayed DNS answer, client and destination flow match.

## Deployment

1. Create a Pi-hole application password (recommended, especially with 2FA).
2. Prefer an environment variable in the systemd unit or an
   `EnvironmentFile` (mode `0600`):

   ```ini
   [Service]
   Environment=AXION_PIHOLE_PASSWORD=your-application-password
   ```

3. Enable the integration in `/etc/axion/axion.toml`:

   ```toml
   [integrations.pihole]
   enabled = true
   url = "https://pihole.example.local"
   poll_interval_seconds = 10
   request_timeout_seconds = 5
   max_cached_queries = 10000
   ```

4. Validate and restart/start Axion:

   ```bash
   axion --config /etc/axion/axion.toml config check
   sudo systemctl restart axion
   ```

5. Open **Integrations** in the console (requires `api.token` for mutations)
   and press **Test connection** or **Sync now**. Or check:

   ```bash
   # Pass the token through a curl stdin config, not command-line argv.
   printf 'header = "X-Axion-Token: %s"\n' "$TOKEN" \
     | curl -sS -K - http://127.0.0.1:8787/api/v1/integrations/pihole/health | jq
   ```

6. On the console host, ensure outbound access to the Pi-hole API port is
   permitted. The integration does not modify host firewall rules. Use HTTPS or
   a loopback/tailnet path because plain HTTP exposes credentials on the wire.

No capability changes are needed for integrations (the systemd unit's
existing `RestrictAddressFamilies=AF_INET AF_INET6 ...` already permits
outbound HTTPS). If you run a host firewall blocking egress, allow TCP 443
(or your configured port) from the Axion service user to the Pi-hole host.

## Troubleshooting

| Symptom | Checks and fixes |
|---|---|
| State stays `error`, error `Pi-hole rejected the configured password` | Wrong password/application password, 2FA requires an application password, or `AXION_PIHOLE_PASSWORD` overrides the file unexpectedly. |
| Error mentions TLS/certificate/network | Certificate must be valid for the configured hostname; Axion always verifies certificates. Check DNS/hostname/cert SANs or use an internal CA trusted by the host. Redirects are rejected by design. |
| `... was not found (requires Pi-hole v6 API)` | Endpoint missing/unsupported; verify Pi-hole v6 and the base URL/path prefix. Pi-hole v5 (`/admin/api.php`) is not supported. |
| `Pi-hole API authentication is required` | Pi-hole has a password configured but Axion has no/empty password (check env and `has_password` in health). |
| `rate limit reached` / login denied | Pi-hole limits login attempts and concurrent sessions. Backoff handles retries; reduce other API clients or session count. |
| State `degraded` with stale data | Last good snapshot is retained while the worker backs off. Check Pi-hole health/network; recovery is automatic and recorded. |
| Empty correlations despite DNS data | Axion must observe matching flows and/or DNS answers on the monitored interface, and Pi-hole queries must include client IP (privacy level may redact). Pi-hole API has no resolved IP; inferred matches require SNI/host/client/time alignment. |
| Correlations inferred instead of confirmed | Confirm the client/destination match; confirmed requires an Axion-observed DNS A/AAAA answer matching the flow destination and client (Pi-hole v6 query records lack answer IPs). |
| Queries list empty | Raise `max_cached_queries`/wait for a poll; privacy level 3 in Pi-hole may return no queries. |
| `403 read_only` from console | Configure `api.token`, sign in, and ensure the config file is writable for updates. |
| Config password not saved permanently | If `AXION_PIHOLE_PASSWORD` is set, it overrides the file; unset it or keep managing the secret via environment. |

## Security summary

- Optional/off by default; no packet-path dependency; failure isolation.
- TLS certificate verification always on; redirects disabled; URL validation
  rejects embedded credentials/query/fragment/path traversal.
- Read-only API calls only; no Pi-hole mutations.
- Credentials and SIDs redacted from config, API, logs, diagnostics and backup
  responses displayed through the API; browser never receives the secret.
- Response size, cache size, history, top lists, query page size, correlation
  scans/results and worker concurrency are bounded.
- External JSON is validated and normalized; unknown fields are ignored for
  forward compatibility, malformed required fields fail the poll.
- Integration management/test/config/refresh require authenticated operator
  access (`api.token`); read-only and demo-only guards apply.
- DNS correlation is evidence only and never triggers traffic blocking.
- Demo mode uses clearly labelled deterministic simulated data and performs no
  external calls.
