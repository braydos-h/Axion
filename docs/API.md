# Management API reference

Axion exposes a small HTTP management API and serves the embedded operator
console from the same listener (default `127.0.0.1:8787`). There are no
outbound calls, no CORS headers and no external frontend assets.

- [Authentication and safety model](#authentication-and-safety-model)
- [Conventions](#conventions)
- [Session endpoints](#session-endpoints)
- [Status and query endpoints](#status-and-query-endpoints)
- [Streaming and export](#streaming-and-export)
- [Policy, rules and configuration](#policy-rules-and-configuration)
- [Capture and enforcement](#capture-and-enforcement)
- [PCAP Lab](#pcap-lab)
- [Alerts](#alerts)
- [System and diagnostics](#system-and-diagnostics)
- [Legacy endpoints](#legacy-endpoints)
- [Demo endpoints](#demo-endpoints)
- [CLI client examples](#cli-client-examples)

## Authentication and safety model

Axion is a **single-operator** console. There are no user accounts or roles.

| Configuration | Behaviour |
|---|---|
| `api.token` unset | Console and read-only API are available: GET/HEAD plus side-effect-free config validation, rule lint and policy simulation POSTs. Every state-changing non-demo request returns `403 read_only`. |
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
- `api.token` is never returned by an endpoint; config responses redact it
  with `__AXION_REDACTED__`.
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

## Session endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | Public liveness: `{status, service, version}`. |
| `GET` | `/api/v1/session` | Public. Returns `authenticated`, `auth_required`, `read_only`, `actor`, `csrf_token` (when cookie-authenticated), `auth_method`, `demo_only`, `demo_enabled`, `version`. |
| `POST` | `/api/v1/session` | `{"token":"..."}` — creates a browser session cookie and returns CSRF token. Login failures are rate limited. |
| `DELETE` | `/api/v1/session` | Removes the current session and expires the cookie. |

## Status and query endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/overview` | Dashboard payload: status, metrics, rate history, top destinations, flow action counts, recent flows and recent events. |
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
global blocklist, rules, built-in auto policy, default action) with the
matched decision and reason. The response explicitly states what this evidence
does not prove.

## Streaming and export

`/api/v1/stream` emits:

```text
event: status
data: {"version":"1.0.0","mode":"monitor", ... }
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
| `GET` | `/api/v1/config` | Raw TOML (token redacted), effective config, version, path, writability, state dir and environment override names. |
| `PUT` | `/api/v1/config` | `{"raw":"<TOML>","expected_version":N}` — validate, compile, back up and apply. Returns `{version, restart_required, backup}`. `__AXION_REDACTED__` token placeholder is replaced with the config-file token (not an environment override). |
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
| `GET` | `/api/v1/catalog` | Allowed actions, transports, directions, protocol labels, categories and match field metadata. |
| `GET` | `/api/v1/samples` | Embedded sample capture list for simulation and PCAP Lab. |

Config changes that only affect policy, rules, thresholds, allow/block lists and
detection toggles hot-apply immediately. Capture, firewall/queue, API, telemetry
sampling and engine limit changes are reported in `restart_required` rather than
silently half-applied. `SIGHUP` still reloads policy/rules from disk.

## Capture and enforcement

These endpoints require the full runtime and a writable/authenticated session
for mutations. Firewall rules are never modified by Axion; preflight shows what
is missing or misconfigured.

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
axion rules list
axion rules reload
axion doctor --json
```
