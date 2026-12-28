# Management API reference

Axion exposes a small HTTP management API and serves the embedded operator
console from the same listener (default `127.0.0.1:8787`). There are no CORS
headers and no external frontend assets. Normally Axion makes no outbound
network calls; enabling the optional Pi-hole integration adds bounded
read-only polling of the operator-configured Pi-hole v6 endpoint (and opt-in
alert webhooks remain separately configured).

- [Authentication and safety model](#authentication-and-safety-model)
- [Conventions](#conventions)
- [First-boot setup](#first-boot-setup)
- [Session endpoints](#session-endpoints)
- [Readiness and visibility](#readiness-and-visibility)
- [Status and query endpoints](#status-and-query-endpoints)
- [Streaming and export](#streaming-and-export)
- [Policy, rules and configuration](#policy-rules-and-configuration)
- [Capture and enforcement](#capture-and-enforcement)
- [PCAP Lab](#pcap-lab)
- [Alerts](#alerts)
- [Integrations](#integrations)
- [WireGuard](#wireguard)
- [System and diagnostics](#system-and-diagnostics)
- [Legacy endpoints](#legacy-endpoints)
- [Demo endpoints](#demo-endpoints)
- [CLI client examples](#cli-client-examples)

## Authentication and safety model

Axion is a **single-operator** console. There are no user accounts or roles.

| Configuration | Behaviour |
|---|---|
| `api.token` unset | Console and read-only API are available: GET/HEAD plus side-effect-free config validation, rule lint and policy simulation POSTs. Every other state-changing non-demo request returns `403 read_only`, except the first-boot `POST /api/v1/setup/apply` from loopback while `general.setup_wizard` is true. WireGuard client-config downloads (they contain private keys) also return `403 forbidden` until a token is configured. |
| `api.token` set | API requests need a bearer token or a login session. The browser exchanges the token for an `HttpOnly; SameSite=Strict` session cookie. |
| `axion demo` | Demo-only runtime: only `/api/demo/*` mutations are allowed; everything else returns `403 demo_read_only`. |
| `axion inspect --serve` | Always loopback, monitor-only, token cleared, read-only mutations rejected. |

### Bearer authentication (scripts and CLI)

Send either header:

```http
X-Axion-Token: <api.token>
Authorization: Bearer <api.token>
```

`axion status`, `axion rules list` and `axion rules reload` read `api.token` from
the same config file (or `AXION_API_TOKEN`), or accept `--token`.

### Browser session authentication (console)

1. `POST /api/v1/session` with `{"token":"<api.token>"}`.
2. The response sets the `axion_session` cookie (`HttpOnly`,
   `SameSite=Strict`, `Path=/`, 8-hour lifetime, `Secure` when
   `api.cookie_secure = true`) and returns a per-session CSRF token.
3. Send the cookie on subsequent requests and add
   `X-Axion-CSRF: <csrf_token>` to every unsafe method (`POST`, `PUT`, `PATCH`,
   `DELETE`).
4. `DELETE /api/v1/session` clears the session and cookie.

The browser never stores the management token in local or session storage.
Login is rate limited (10 failed attempts per minute per peer). Session IDs
are random 256-bit values; CSRF tokens are random 128-bit values. Every `/api/*` data/control request validates its `Host` header against
loopback names, the bind IP, literal IP hosts when bound to a wildcard address,
and any `api.allowed_hosts` entries. Foreign hosts are rejected with `403
bad_host` (DNS-rebinding protection). Unsafe requests with an `Origin` header
must match `Host`.

The CLI/bearer path still works concurrently with browser sessions. Changing
`api.token` via config requires a process restart before the new token is
accepted.

### Read-only, demo-only and exposure guards

- Static console assets and `/api/health` are public; they contain no live data.
- `api.token`, `integrations.pihole.password`, webhook secrets and WireGuard
  private keys are never returned by an endpoint; config responses redact
  token/password with `__AXION_REDACTED__`.
- Classification findings and exports never persist proxy authentication
  values, SOCKS user IDs, VLESS identifiers, Trojan secrets, cookies,
  authorization headers, full URLs with queries or raw payload bytes. HTTP
  absolute-form targets are stored without query/auth material.
- Installer-managed Quick Monitor deployments store the generated token only
  in `/etc/axion/axion.toml` (`0640 root:axion`) and a root-only operator copy
  `/etc/axion/axion.token` (`0600 root:root`). It is never printed, logged or
  placed in URLs.
- If `api.bind` is not loopback, configuration validation requires a token
  unless `api.allow_insecure_remote = true` is set explicitly.
- Security headers on every response: CSP (`default-src 'self'`, no inline
  scripts), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, and
  `Cache-Control: no-store` for `/api/*`.
- Request bodies are capped by `api.request_body_limit` (default 64 KiB).
  PCAP uploads use a dedicated 64 MiB streamed limit.
- Webhooks are opt-in and only triggered by operator configuration. Alert
  secrets are never returned; only whether one is configured and the host.
- WireGuard private keys are never returned by status/peer/diagnostics
  endpoints; only server/peer **public** keys appear. Client configs (which
  contain the peer's private key) are returned once at peer creation and from
  the dedicated per-peer config endpoint, which requires authenticated
  management access (`403 forbidden` otherwise). Audit records for WireGuard
  mutations never log key material.

## Conventions

- Base URL: `http://127.0.0.1:8787` unless configured otherwise.
- JSON request bodies require `Content-Type: application/json`.
- Errors use a consistent shape:

```json
{
  "error": "configuration is invalid",
  "code": "validation_failed",
  "details": { "issues": [{ "field": "rules[0].match.src_cidrs", "message": "invalid CIDR" }] }
}
```

Typical status codes: `400 bad_request`, `401 unauthorized`, `403 forbidden`
(`read_only`, `bad_csrf`, `bad_host`, `bad_origin`, `demo_read_only`), `404
not_found`, `409 conflict` (stale config version or invalid state), `413
payload_too_large`, `422 validation_failed`, `429 rate_limited`, `500
internal_error`.

## First-boot setup

Fresh `install.sh` runs default to **Quick Monitor**, which writes a complete
passive monitor configuration (`capture.backend = "auto"`,
`general.setup_wizard = false`) and a generated token into
`/etc/axion/axion.toml` (`0640`) plus `/etc/axion/axion.token` (`0600`). The
browser setup path is used with `install.sh --profile api-only` (alias
`bootstrap`), which installs a minimal bootstrap config with
`general.setup_wizard = true` and `capture.backend = "none"`. The console gates
the normal UI on these endpoints until setup is applied. See
[CONSOLE.md](CONSOLE.md#first-boot-setup).

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/setup` | Setup state: `required`, `allowed`, config path/writability, interfaces, capabilities, current capture/API/WireGuard/Pi-hole settings, capture/enforcement/WireGuard state. No tokens, passwords or private keys. |
| `POST` | `/api/v1/setup/apply` | Complete setup. Body: `{interface, backend?, promiscuous?, mode?, dry_run?, api_bind?, api_token?, wireguard?: {enabled, endpoint_host?, nat?}, pihole?: {enabled, url?, password?}}`. Writes validated TOML, starts capture/enforcement/WireGuard, clears `setup_wizard`, and returns `{message, restart_required, token_applied, capture, enforcement, wireguard, initial_restart_required}`. |

`apply` is the only mutation accepted without a token in read-only mode, and
only from a loopback peer while setup is still required. Once `setup_wizard`
is false it returns `409`. A non-empty `api_token` is installed immediately in
the running server (the browser then logs in with `POST /api/v1/session`);
`api_bind` changes still need a process restart. Invalid interface, bind,
subnet, WireGuard or Pi-hole settings are rejected before startup, and a data
path that fails to start leaves the wizard open for correction.

## Session endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | Public liveness: `{status, service, version}`. |
| `GET` | `/api/v1/session` | Public. Returns `authenticated`, `auth_required`, `read_only`, `actor`, `csrf_token` (when cookie-authenticated), `auth_method`, `demo_only`, `demo_enabled`, `setup_required`, `version`. |
| `POST` | `/api/v1/session` | `{"token":"..."}` — creates a browser session cookie and returns CSRF token. Login failures are rate limited. |
| `DELETE` | `/api/v1/session` | Removes the current session and expires the cookie. |

## Readiness and visibility

Readiness is authenticated like other `/api/*` routes when a token is configured
(and read-only GET works without a token for loopback inspection). A healthy
`/api/health` response only proves the HTTP listener is up; it is not readiness.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/readiness` | Full readiness snapshot. |
| `POST` | `/api/v1/readiness/test` | Run the bounded harmless visibility probe. Mutating endpoint (requires management auth when a token is configured). |

`GET /api/v1/readiness` returns:

- `version`, `ready`, `state`, `next_action`
- `configured_mode`, `effective_mode`, `mode_configured`, `mode_effective`,
  `dry_run_configured`, `dry_run_effective`, `restart_pending`
- `backend` (effective capture backend), `configured_backend`, `interface`,
  `capture_source`, `capture`, `enforcement`
- `console_url`, `ssh_forward_command` (when bound to loopback),
  `traffic_check_available`
- `last_packet_ms`, `last_packet_age_ms`, `packets_total`, `bytes_total`
- `capture_drops`, `queue_drops`, `enforcement_errors`, `parser_truncations`,
  `reassembly_truncations`, `budget_exhaustions`, `flow_expirations`,
  `ambiguities`, `finalized_flows`
- `observed_scope`: `interface`, `backend`, `capture_source`, `gateway`
  (`net.ipv4.ip_forward`), `include_outgoing`, `promiscuous`, `directions`,
  `wireguard_tunnel`
- `warnings` (non-gateway host, non-loopback interface scope, WireGuard capture
  mismatch, per-packet inline caveat)
- `checks`: `[{id, status: "pass"|"warn"|"fail"|"info", detail}]` for `setup`,
  `config`, `observation_path`, `privileges`, `traffic_observed`,
  `visibility_budget`, `management_rescue` and `service_context`
- `limitations` (encrypted payloads stay opaque; readiness verifies this host's
  observation path only)

`state` is one of:

| State | Meaning |
|---|---|
| `setup_pending` | `general.setup_wizard` is still true. |
| `waiting_for_traffic` | Observation path active but no packets have reached the engine yet. |
| `monitoring` | Passive capture active, traffic observed, no loss/error counters raised; `ready: true`. |
| `inline_dry_run` | NFQUEUE attached in enforce-mode dry-run; packets are evaluated and accepted. |
| `enforcing` | Enforcement is armed and active; drop/reject verdicts are applied. |
| `api_only` | No capture backend/enforcement/WireGuard path configured; explicitly unready. |
| `degraded` | Traffic observed but capture/queue drops or enforcement errors raised; not `ready`. |
| `stopped` | No observation path active and not configured API-only. |
| `error` | Capture reported a last error. |

`ready` is true only when setup is complete, an observation path is active,
traffic has been observed, there is no capture error or loss/degradation and the
state is not `waiting_for_traffic`, `api_only`, `stopped` or `error`.

`POST /api/v1/readiness/test` returns:

```json
{
  "traversed": true,
  "packets_delta": 2,
  "bytes_delta": 190,
  "datagrams_sent": 3,
  "interface": "eth0",
  "destination": "192.0.2.1:53",
  "loopback_capture": false,
  "socket_bound_to_interface": true,
  "method": "harmless UDP probe to a documentation/RFC5737 or loopback discard port",
  "guided_check": "Generate ordinary traffic on the selected path ...",
  "note": "Packets reached the engine. This confirms the capture path, not that every path through this host is visible."
}
```

When no observation path is active it returns `{traversed: false, error, hint}`
without sending packets. On socket failure it returns `traversed: false`,
`error`, and the observed deltas. The probe sends at most three small UDP
datagrams to the RFC 5737 documentation address `192.0.2.1:53` (or
`127.0.0.1:9` when capturing `lo`), waits briefly, and compares engine counters;
it is not a general connectivity or path-visibility guarantee.

## Status and query endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/overview` | Dashboard payload: status (including configured/effective mode and restart-pending), metrics, rate history, top destinations, flow action counts, recent flows and recent events. |
| `GET` | `/api/v1/stream` | Server-Sent Events (`event: status`, JSON payload every second) with polling fallback in the console. |
| `GET` | `/api/v1/flows` | Filterable, sortable, paginated flow list with facets. |
| `GET` | `/api/v1/flows/{id}` | Flow detail plus re-evaluated Decision Trace, provenance, thresholds and explicit limits. |
| `GET` | `/api/v1/events` | Filterable, paginated detection events with facets. |
| `GET` | `/api/v1/events/{id}` | Event detail with provenance and limits. |
| `GET` | `/api/v1/export/flows` | Download `jsonl` (default) or `csv` using the same filters; `format=csv`. |
| `GET` | `/api/v1/export/events` | Download `jsonl` or `csv`; `format=csv`. |

### Flow query parameters

`q` (free-text over endpoints, SNI/host, DNS, protocols, rules, evidence),
`protocol`, `category`, `action`, `blocked=true|false`, `ip`, `port`,
`min_confidence`, `max_confidence`, `since_ms`, `until_ms`, `sort`
(`last_seen`, `bytes`, `confidence`, `packets`, `duration`), `order=asc|desc`,
`limit` (1–1000, default 100) and `offset`.

### Event query parameters

`q`, `action`, `blocked=true|false`, `protocol`, `category`, `rule`,
`min_confidence`, `max_confidence`, `since_ms`, `until_ms`, `limit` (1–1000,
default 200), `offset`.

### Flow detail example

```bash
curl -s http://127.0.0.1:8787/api/v1/flows/1 | jq '{flow: .flow.client, trace: .trace.decision}'
```

The trace shows every evaluated step in precedence order (global allowlist,
global blocklist, ALLOW rules when allow-overrides is on, enabled endpoint
policies in config order, remaining rules, built-in auto policy, default
action) with the matched decision and reason. Endpoint-policy steps use rule
`endpoint:<id>` and `source: "endpoint_policy"`; matched decisions include
reason code `no_protocol_detection_credit`. The response includes structured
findings and action transitions and explicitly states what this evidence does
not prove.

### Structured findings

Flow snapshots, flow detail, events, Decision Trace, simulation results,
exports and alert/webhook payloads carry findings from the shared protocol
registry with these fields:

```json
{
  "protocol": "socks5",
  "family": "socks",
  "category": "proxy",
  "observed_layer": "proxy",
  "direction": "client_to_server",
  "handshake_stage": "request",
  "evidence_strength": "deterministic_parser",
  "confidence": 0.97,
  "score": 0.97,
  "reason_codes": ["complete_socks5_request"],
  "limitation": "A greeting or isolated failure is weaker; complete request stage is required for auto action.",
  "time_first_seen_ms": 1798416000000,
  "auto_action_eligible": true,
  "evidence": ["SOCKS5 request ..."]
}
```

`confidence` and `score` belong to that finding only; they are never borrowed
from another finding on the flow. `GET /api/v1/catalog` exposes
`protocol_registry`, `finding_fields` and `match_semantics` (finding-scoped
matching plus legacy flow-level semantics for rules without protocol/category
selectors).

`GET /api/status` (and `/api/v1/overview`) includes `mode_configured`,
`mode_effective`, `dry_run_configured`, `dry_run_effective`, `restart_pending`,
`restart_pending_reasons`, `enforcement_active`, `can_enforce`,
`capture_source`, `capture_workers`, `metrics.last_packet_ms`,
`metrics.parser_truncations`, `metrics.reassembly_truncations`,
`metrics.flow_expirations`, `metrics.ambiguities`,
`metrics.budget_exhaustions`, `metrics.finalized_flows`,
`metrics.flow_reuses`, `metrics.fragment_drops`, `metrics.parse_errors` and
`capture`/`enforcement` states.

## Streaming and export

`/api/v1/stream` emits:

```text
event: status
data: {"version":"2.0.0","mode":"monitor", ... }
```

`curl -N http://127.0.0.1:8787/api/v1/stream` is useful for debugging. The
console automatically falls back to polling `/api/v1/overview` if SSE
disconnects.

```bash
curl -s -o flows.jsonl 'http://127.0.0.1:8787/api/v1/export/flows'
curl -s -o events.csv 'http://127.0.0.1:8787/api/v1/export/events?format=csv'
```

Exports ignore list pagination and return all matching retained rows up to a
10,000-row cap. Responses include `X-Axion-Exported`, `X-Axion-Total` and
`X-Axion-Truncated: true|false` (plus `X-Axion-Export-Limit` when truncated) so
callers can detect partial exports. CSV string fields are quoted and
formula-injection neutralised.

## Policy, rules and configuration

All policy and configuration mutations write the configured TOML file and
apply atomically. A backup of the previous file is saved in the state
directory (when available) before a successful write. Invalid candidates are
rejected with `422` and the previous policy stays active. Optimistic
concurrency uses the policy version (`expected_version`); stale writes return
`409` with `details.current_version`.

| Method | Path | Body / notes |
|---|---|---|
| `GET` | `/api/v1/config` | Raw TOML (token and Pi-hole password redacted), effective config (secrets omitted), version, path, writability, state dir and environment override names. |
| `PUT` | `/api/v1/config` | `{"raw":"<TOML>","expected_version":N}` — validate, compile, back up and apply. Returns `{version, restart_required, backup}`. `__AXION_REDACTED__` token/password placeholders are replaced with the config-file values (not environment overrides). |
| `POST` | `/api/v1/config/validate` | `{"raw":"<TOML>"}` — returns `{valid, issues}` without writing. Allowed in read-only mode. |
| `GET` | `/api/v1/config/backups` | List owner-only backups in the state directory. |
| `POST` | `/api/v1/config/backups/{name}/restore` | Validate and apply a previous backup. |
| `GET` | `/api/v1/rules` | Compiled rules with live hit counts, policy settings and thresholds. Requires the full runtime. |
| `POST` | `/api/v1/rules` | Create one `RuleConfig`; name conflicts return `409`. |
| `PUT` | `/api/v1/rules` | Bulk replace `{rules, policy?, auto_block_confidence?, monitor_confidence?, detection_enabled?, expected_version?}` — the Policy Studio Apply action. |
| `PUT` / `DELETE` | `/api/v1/rules/{name}` | Update or delete one rule by name. |
| `POST` | `/api/v1/rules/{name}/toggle` | `{"enabled": true}` or `{"enabled": false}`. |
| `POST` | `/api/v1/rules/lint` | `{rules, allow_overrides?}` — returns duplicate/unguarded/disabled warnings without writing. Allowed in read-only mode. |
| `POST` | `/api/v1/rules/simulate` | `{rules?, policy?, auto_block_confidence?, monitor_confidence?, detection_enabled?, source: "recent_flows", "fixture" or "pcap_job", sample_id?, job_id?, limit?}` — evaluates a draft in isolation and returns per-flow current vs candidate decisions, traces, lint and explicit limits. Allowed in read-only mode; unknown sources return 400. |
| `PUT` | `/api/v1/policy` | Update policy settings and thresholds without replacing rules. |
| `GET` | `/api/v1/catalog` | Allowed actions, transports, directions, protocol registry entries, categories, finding fields, match fields and match semantics. |
| `GET` | `/api/v1/samples` | Embedded sample capture list for simulation and PCAP Lab. |
| `GET` | `/api/v1/endpoint-policies` | List enrolled endpoint policies with computed `state` (`active`/`expired`/`disabled`), `now_ms` and semantics note. |
| `POST` | `/api/v1/endpoint-policies` | Create/enroll one `EndpointPolicyConfig`. Body fields: `id` (required, 1-64 `[A-Za-z0-9._-]`, unique), `description`, `enabled`, `action` (`drop` or `reject`), `dst_cidrs` (at least one valid CIDR), `dst_ports` (empty = all, ports 1-65535), `src_cidrs` (empty = any client), `source`, `owner`, `scope` (each 1-128 non-empty chars), `created_ms` (0 = now), `expires_ms` (optional absolute Unix ms), `reason`. Writes validated TOML atomically with backup and audit `endpoint_policy.enroll`; duplicate id returns 409. |
| `PUT` | `/api/v1/endpoint-policies/{id}` | Replace an existing policy; body `id` must match path. Preserves `created_ms` when 0; audited through config apply. Returns `{message, outcome, policies}`. |
| `DELETE` | `/api/v1/endpoint-policies/{id}` | Remove/roll back a policy; audited as `endpoint_policy.rollback`. Returns `{message, outcome, policies}`. |

Endpoint policies never create protocol findings and earn no protocol-detection
credit. In evaluation they run after global allow/block lists and ALLOW rules
(when `allow_overrides = true`) and before the remaining rules; disabled or
expired entries appear in Decision Trace but do not match. All mutations
require management auth (or return `403 read_only`/`demo_read_only`) and use
the same atomic config write/backup mechanism.

Config changes that only affect policy, rules, thresholds, endpoint policies,
allow/block lists and detection toggles hot-apply immediately. Capture,
firewall/queue, API, WireGuard runtime settings, telemetry sampling and engine
limit changes are reported in `restart_required` rather than silently
half-applied. `SIGHUP` still reloads policy/rules/endpoint policies from disk.

## Capture and enforcement

These endpoints require the full runtime and a writable/authenticated session
for mutations. Axion never installs or edits the NFQUEUE rules; preflight shows
what is missing or misconfigured. (The optional WireGuard NAT manages only its
own dedicated `inet axion_wireguard` table.)

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/capture` | Capture state, config, backend and discovered interfaces. |
| `POST` | `/api/v1/capture/start` | Start passive capture using current config. |
| `POST` | `/api/v1/capture/stop` | Stop passive capture. |
| `POST` | `/api/v1/capture/restart` | Restart passive capture. |
| `POST` | `/api/v1/capture/configure` | `{interface?, backend?, promiscuous?, restart?}` — validate, write config, optionally restart. |
| `GET` | `/api/v1/enforcement` | Enforcement state, bound queue detection, firewall settings, capture state. |
| `POST` | `/api/v1/enforcement/start` | Bind NFQUEUE and start the verdict loop (requires `CAP_NET_ADMIN`). |
| `POST` | `/api/v1/enforcement/stop` | Detach NFQUEUE and stop the verdict loop. |
| `POST` | `/api/v1/enforcement/restart` | Restart the NFQUEUE verdict loop. |
| `POST` | `/api/v1/enforcement/mode` | `{"mode":"monitor"}` or `{"mode":"enforce"}` — runtime mode switch. |
| `POST` | `/api/v1/enforcement/dry-run` | `{"enabled":true}` or `{"enabled":false}` — evaluate policy but accept packets. |
| `POST` | `/api/v1/enforcement/disarm` | One-click safety: monitor mode + dry-run enabled. |
| `GET` | `/api/v1/enforcement/impact` | Windowed estimate over retained flows (`sampled_flows`, `would_drop`, `by_rule`, caveat). |
| `GET` | `/api/v1/system/doctor` | Preflight checks, interfaces, capabilities, capture/enforcement state. |

`enforcement/mode` returns `409` if enforcement cannot be activated (for example
passive capture without an NFQUEUE backend).

## PCAP Lab

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/pcap/jobs` | List bounded in-memory jobs (max 20 retained, max 2 running). |
| `POST` | `/api/v1/pcap/jobs` | `multipart/form-data` with one `file` field (pcap/pcapng, ≤64 MiB, streamed to an owner-only temp file). Returns a job. |
| `POST` | `/api/v1/pcap/samples/{id}` | Queue an embedded sample by ID (see `/api/v1/samples`). |
| `GET` | `/api/v1/pcap/jobs/{id}` | Job summary and full inspection report when complete. |
| `POST` | `/api/v1/pcap/jobs/{id}/cancel` | Request cancellation. |
| `DELETE` | `/api/v1/pcap/jobs/{id}` | Delete job and its temporary upload. |

Jobs replay through an isolated, monitor-only engine with the current policy
and never touch live capture or enforcement. Completed jobs expire after one
hour and temporary files are removed on startup.

## Alerts

Alert settings and the inbox are persisted in the state directory
(`alerts-state.json`). Matching runs on a bounded background worker; packet
processing never waits on disk or the network. Webhooks are strictly opt-in.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/alerts` | Public config (webhook secret redacted), alerts, delivery log and stats. |
| `PUT` | `/api/v1/alerts/config` | `{enabled?, default_cooldown_seconds?, rules?, webhook_url?, webhook_secret?, clear_webhook?, clear_secret?}`. Cooldowns ≤86400 s; at most 100 rules. |
| `POST` | `/api/v1/alerts/test` | Create a synthetic test alert; queues a webhook if one is configured. |
| `POST` | `/api/v1/alerts/{id}/ack` | Acknowledge one alert. |
| `POST` | `/api/v1/alerts/ack-all` | Acknowledge all retained alerts. |

Alert rule matching fields: `actions`, `categories`, `protocols`, `rule_names`,
`min_confidence`, and optional per-rule `cooldown_seconds`. Webhook deliveries
use `Content-Type: application/json`, no redirects, 5-second timeout, up to 3
attempts, and optional `X-Axion-Signature: sha256=<hex>` HMAC-SHA256 over the
exact JSON body. The alert inbox retains at most 500 alerts and 200 delivery
records.

## Integrations

Optional read-only external integrations (currently Pi-hole v6). See
[INTEGRATIONS.md](INTEGRATIONS.md) for connector/API verification, correlation
model, security, configuration and troubleshooting. Integration management
requires an authenticated operator (`api.token`); without a token GET endpoints
are read-only and test/config/refresh mutations return `403 read_only`.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/integrations` | Available integrations, enabled/configured/state/connected/simulated flags and redacted health. |
| `GET` | `/api/v1/integrations/pihole/health` | Connection health, last success/failure/recovery, consecutive failures, backoff next poll, counters, redacted config state and failure isolation. |
| `GET` | `/api/v1/integrations/pihole/stats` | Total/blocked/allowed/percent, unique domains, cached/forwarded, frequency, active/total clients, gravity, query/status/reply type maps, top domains/blocked domains/clients, upstream stats, version, blocking observation, history and source/simulated/stale metadata. Returns `available: false` when disabled/unavailable rather than fabricating values. |
| `GET` | `/api/v1/integrations/pihole/queries` | Cached query history pages with `q`, `domain`, `client`, `type`, `status`, `blocked`, `since_ms`, `until_ms`, `limit` (1–500, default 100), `offset`; returns `{items,total,limit,offset,facets,source,simulated,stale,available,synced_ms}`. |
| `GET` | `/api/v1/integrations/pihole/history?limit=N` | Query history chart time series (≤1440 points). |
| `GET` | `/api/v1/integrations/pihole/top?limit=N` | Top queried domains, top blocked domains and top clients (≤50 each). |
| `GET` | `/api/v1/integrations/pihole/correlations` | Bounded DNS-to-flow correlations. Filters: `flow_id`, `domain`, `classification=confirmed|inferred`, `client_ip`, `min_confidence`, `limit` (1–500, default 100), `offset`. Each item carries evidence/caveats and association type; response includes caveats that correlation never triggers blocking. |
| `POST` | `/api/v1/integrations/pihole/test` | Authenticated connection test with a fresh bounded session. Returns `{ok, latency_ms, authenticated, version, blocking_enabled, message}`; never returns credentials/SIDs. Audited. |
| `PUT` | `/api/v1/integrations/pihole/config` | `{enabled?, url?, poll_interval_seconds?, request_timeout_seconds?, max_cached_queries?, password?, clear_password?}` — validated, backed up, written atomically and applied at runtime (no restart required for integration fields). Password value is never returned. Audited. |
| `POST` | `/api/v1/integrations/pihole/refresh` | Wake the background worker for an immediate read-only poll; returns `{queued, health}` or `409` when disabled. Audited. |

Integration responses include `source` (`live`, `demo_simulated` or `none`) and
`simulated: true` for Demo Lab data. `GET /api/v1/overview` includes a compact
`integrations.pihole` summary; flow list/detail and event list/detail responses
attach `dns_correlations` evidence (empty when unavailable). Demo mode exposes
simulated data with explicit `DEMO DATA` labelling.

## WireGuard

Optional built-in WireGuard ingress; see [WIREGUARD.md](WIREGUARD.md) for
prerequisites, configuration, keys, capture behaviour and troubleshooting. All
mutations require authenticated management access (tokenless servers reject
with `403 read_only`; demo-only with `403 demo_read_only`). WireGuard state and
peer listings never include private keys; only server/peer **public** keys are
returned.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/wireguard` | Status: enabled/running/availability flags, config, server public key, interface, subnet, NAT, capture info, client endpoint resolution (`client_endpoint`, `client_endpoint_source`, `client_endpoint_error`), peers with handshake/transfer stats. |
| `PUT` | `/api/v1/wireguard/config` | Partial `[wireguard]` update `{enabled?, interface?, address?, listen_port?, endpoint_host?, dns?, mtu?, nat?, nat_interface?, capture_traffic?, persistent_keepalive_seconds?, restart?}` — validated atomic TOML write with backup; returns `{outcome, restart_applied, restart_pending, status}`. Runtime changes restart WireGuard unless `restart: false` (then `restart_pending: true`). Restart failures return `400 configuration saved, but WireGuard restart failed: ...`. Audited. |
| `POST` | `/api/v1/wireguard/start` | Start the tunnel (requires kernel WireGuard, capabilities, writable state dir). Returns status. Audited. |
| `POST` | `/api/v1/wireguard/stop` | Stop; returns `{stopped, ...status}`. Audited. |
| `POST` | `/api/v1/wireguard/restart` | Stop then start. Audited. |
| `POST` | `/api/v1/wireguard/peers` | `{name, address?}` — generates key pair, allocates the lowest free host address in the subnet (or the requested IPv4, optional `/32`), persists in `wireguard.json` and returns `{peer, client_config, filename, endpoint, endpoint_source, status}`. The client config (private key included) is returned **once** here. Audited. |
| `DELETE` | `/api/v1/wireguard/peers/{id}` | Remove peer from kernel (when running) and persisted state. Audited. |
| `GET` | `/api/v1/wireguard/peers/{id}/config` | Download the client config (`text/plain`, `attachment`, `no-store`). **Requires authenticated management access** — a client config contains the peer's private key, so tokenless servers return `403 forbidden` with guidance to configure `api.token`. Audited. |

Endpoint resolution: `wireguard.endpoint_host` wins; otherwise the request `Host`
header is used only when it is a valid non-loopback hostname/IP (loopback or
unspecified fallbacks are rejected with a message asking to set
`endpoint_host`). Peers are capped at 128; peer names 1–64 printable characters.

## System and diagnostics

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/system/about` | Build/version/commit/target/license metadata; no update check is performed. |
| `GET` | `/api/v1/system/doctor` | Capability, interface, capture, enforcement and config preflight checks. |
| `GET` | `/api/v1/system/interfaces` | Enumerated network interfaces. |
| `GET` | `/api/v1/system/logs?limit=N&level=warn` | Bounded in-process log ring (secrets redacted). |
| `GET` | `/api/v1/system/audit?limit=N&action=...` | Bounded in-memory + append-only audit trail of management mutations. |
| `GET` | `/api/v1/system/diagnostics` | Single support bundle: redacted config, rules, metrics, capabilities, interfaces, doctor checks, logs and audit. Token/secrets omitted, but event metadata may contain addresses/SNI/DNS — treat as sensitive. |

## Legacy endpoints

The original endpoints remain for scripts and smoke tests, authenticated the
same way (bearer token or console session):

```text
GET  /api/status          mode, backend, metrics, counters, rate history
GET  /api/flows?limit=N   recent flow snapshots
GET  /api/events?limit=N  detection events
GET  /api/rules           compiled configuration view
POST /api/rules/reload    re-read config from disk, validate and swap
POST /api/mode            {"mode":"monitor"|"enforce"}
POST /api/dry-run         {"enabled":true|false}
```

`POST /api/rules/reload` routes through the runtime (when available), validates
and atomically swaps policy/rules/thresholds plus mode/dry-run, and writes an
audit record; invalid files leave the previous policy in place. `/api/mode` and
`/api/dry-run` are audited when a runtime is present.

## Demo endpoints

Demo endpoints are safe against embedded fixtures only — no paths and no
uploads. A configured token (if any) still applies, except `/api/health`.

```text
GET    /api/demo/scenarios
GET    /api/demo/status
GET    /api/demo/sessions
POST   /api/demo/sessions                       {"scenario_id":"...","speed":1.0}
GET    /api/demo/sessions/{id}
GET    /api/demo/sessions/{id}/status
GET    /api/demo/sessions/{id}/flows?limit=N
GET    /api/demo/sessions/{id}/events?limit=N
POST   /api/demo/sessions/{id}/pause
POST   /api/demo/sessions/{id}/resume
POST   /api/demo/sessions/{id}/reset
POST   /api/demo/sessions/{id}/speed            {"speed":0.25..8.0}
DELETE /api/demo/sessions/{id}
POST   /api/demo/sessions/{id}/stop
DELETE /api/demo/sessions/{id}/stop
```

See [DEMOS.md](DEMOS.md) for the scenario list, isolation guarantees and public
hosting guidance.

## CLI client examples

With a token configured:

```bash
export AXION_API_TOKEN='long-random-token'

# Liveness and session state
curl -s http://127.0.0.1:8787/api/health
curl -s -H "X-Axion-Token: $AXION_API_TOKEN" http://127.0.0.1:8787/api/v1/session

# Browser-style login + CSRF for a scripted mutation
COOKIE_JAR=$(mktemp)
CSRF=$(curl -s -c "$COOKIE_JAR" -H 'content-type: application/json' \
  -d "{\"token\":\"$AXION_API_TOKEN\"}" \
  http://127.0.0.1:8787/api/v1/session | jq -r .csrf_token)
curl -s -b "$COOKIE_JAR" -H "X-Axion-CSRF: $CSRF" -H 'content-type: application/json' \
  -d '{"mode":"monitor"}' http://127.0.0.1:8787/api/v1/enforcement/mode

# Bearer-style mutation (no CSRF needed)
curl -s -H "X-Axion-Token: $AXION_API_TOKEN" -H 'content-type: application/json' \
  -d '{"raw":"..."}' http://127.0.0.1:8787/api/v1/config

# CLI helpers
axion status --json
axion readiness --json
axion rules list
axion rules reload
axion doctor --json           # exits non-zero when any check fails
```

Readiness requires the token only when configured; on the host the installer's
root-only copy can be supplied via `--token` or `AXION_API_TOKEN`:

```bash
sudo axion --config /etc/axion/axion.toml readiness
curl -s http://127.0.0.1:8787/api/v1/readiness \
  -H "X-Axion-Token: $(sudo cat /etc/axion/axion.token)"
```
