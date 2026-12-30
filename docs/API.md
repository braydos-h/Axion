# Management API reference

Axion exposes a small HTTP management API and serves the embedded operator
console from the same listener (default `127.0.0.1:8787`). There are no CORS
headers and no external frontend assets. Normally Axion makes no outbound
network calls; a manual update check from the console contacts the fixed GitHub
Releases API once, opt-in periodic checks require `[updates] auto_check = true`,
and enabling the optional Pi-hole integration adds bounded read-only polling of
the operator-configured Pi-hole v6 endpoint (and opt-in alert webhooks remain
separately configured).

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
- [Gateway](#gateway)
- [Traffic history](#traffic-history)
- [Devices](#devices)
- [Updates](#updates)
- [System and diagnostics](#system-and-diagnostics)
- [Legacy endpoints](#legacy-endpoints)
- [Demo endpoints](#demo-endpoints)
- [CLI client examples](#cli-client-examples)

## Authentication and safety model

Axion is a **single-operator** console. There are no user accounts or roles.

| Configuration | Behaviour |
|---|---|
| `api.token` unset | Console and read-only API are available: GET/HEAD plus side-effect-free config validation, rule lint and policy simulation POSTs. Every other state-changing non-demo request returns `403 read_only`, except the direct-loopback first-boot `POST /api/v1/setup/apply` while `general.setup_wizard` is true (see [First-boot setup](#first-boot-setup)). WireGuard client-config downloads (they contain private keys) also return `403 forbidden` until a token is configured. |
| `api.token` set | API requests need a bearer token or a login session. The browser exchanges the token for an `HttpOnly; SameSite=Strict` session cookie. Configuration validation requires a token of at least 12 characters (the setup wizard enforces the same minimum). |
| `axion demo` | Demo-only runtime: only `/api/demo/*` mutations are allowed; everything else returns `403 demo_read_only`. |
| `axion inspect --serve` | Always loopback, monitor-only, token cleared, read-only mutations rejected. |

### Bearer authentication (scripts and CLI)

Send either header:

```http
X-Axion-Token: <api.token>
Authorization: Bearer <api.token>
```

`axion status`, `axion rules list` and `axion rules reload` read `api.token` from
the same config file (or `AXION_API_TOKEN`), or accept `--token` (prefer the
config file/env so the value is not exposed in local process arguments).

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
are random 256-bit values; CSRF tokens are random 128-bit values generated
from the OS CSPRNG (`getrandom` on Linux), and random ID generation fails
closed rather than falling back to time/PID values. Config validation rejects a
configured `api.token` shorter than 12 characters.

Every `/api/*` data/control request, including `/api/v1/session` (login and
session status), validates its `Host` header against loopback names, the bind
IP, literal IP hosts when bound to a wildcard address, and any
`api.allowed_hosts` entries. Foreign hosts are rejected with `403 bad_host`
(DNS-rebinding protection). Only `/api/health` (liveness) and static console
assets are exempt. Unsafe requests with an `Origin` header must match `Host`.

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
  Webhook URLs reject embedded userinfo (`user:pass@`) and fragments, and use
  `webhook_secret` for HMAC-SHA256 signing instead of URL credentials. Stored
  webhook host display is host[:port] only (no userinfo, path, query or
  fragment), and transport error text is sanitized so webhook URLs and query
  tokens are not persisted or returned through the API.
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
only from a direct loopback connection while setup is still required: the TCP
peer must be loopback, the request must carry an explicit loopback `Host`
header (`localhost`, `127.0.0.0/8` or `::1`), and it must not contain
reverse-proxy forwarding headers (`Forwarded`, `X-Forwarded-For`,
`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`, `X-Client-IP`,
`CF-Connecting-IP`, `True-Client-IP`). A local reverse proxy that preserves an
allowed external `Host` or adds forwarding headers is rejected. Once
`setup_wizard` is false it returns `409`. A non-empty `api_token` (minimum 12
characters, also enforced by config validation) is installed immediately in
the running server (the browser then logs in with `POST /api/v1/session`);
`api_bind` changes still need a process restart. Invalid interface, bind,
subnet, WireGuard or Pi-hole settings are rejected before startup, and if the
selected data path fails to start the previous configuration is restored and
the wizard stays open for correction.

## Session endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | Public liveness: `{status, service, version}`. |
| `GET` | `/api/v1/session` | Public liveness of session state; **Host-header validated** like other API routes. Returns `authenticated`, `auth_required`, `read_only`, `actor`, `csrf_token` (when cookie-authenticated), `auth_method`, `demo_only`, `demo_enabled`, `setup_required`, `version`. |
| `POST` | `/api/v1/session` | `{"token":"..."}` - creates a browser session cookie and returns CSRF token. Host-header validated (foreign Host returns `403 bad_host` even before token check); login failures are rate limited. |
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
  `ambiguities`, `finalized_flows`, `finalized_dropped`, `events_dropped`,
  `fragment_drops`, `flow_reuses`
- `host_memory`: `{total_bytes, available_bytes, source}` read from
  `/proc/meminfo` (or zeros/`source: "unavailable"` when unreadable)
- `small_vps_profile` (advisory only; never written to config):
  `memory_total_bytes`, `memory_available_bytes`, `memory_source`,
  `configured_*` and `recommended_*` for `max_flows`,
  `max_reassembly_bytes` (recommended 64 KiB = `MAX_INSPECT_BYTES`),
  `queue_capacity`, `event_capacity`, `history_seconds`,
  `estimated_flow_working_set_bytes` (16 KiB),
  `configured_worst_case_reassembly_bytes`
  (`max_flows × max_reassembly_bytes × 2`), `memory_budget_exceeded` and
  `notes`. Recommendations reserve at least half of available memory.
- `observed_scope`: `interface`, `backend`, `capture_source`, `gateway`
  (`net.ipv4.ip_forward`), `include_outgoing`, `promiscuous`, `directions`,
  `wireguard_tunnel`
- `warnings` (non-gateway host, non-loopback interface scope, WireGuard capture
  mismatch, per-packet inline caveat, configured worst-case reassembly budget
  above available host memory)
- `checks`: `[{id, status: "pass"|"warn"|"fail"|"info", detail}]` for `setup`,
  `config`, `observation_path`, `privileges`, `traffic_observed`,
  `visibility_budget`, `management_rescue`, `memory_budget` and
  `service_context`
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
| `error` | Capture reported a last error, or an attached NFQUEUE verdict loop stopped unexpectedly (`observation_path` check detail reports the error; enforcement capability is revoked and mode falls back to monitor). |

`ready` is true only when setup is complete, an observation path is active,
traffic has been observed, there is no capture error or loss/degradation and the
state is not `waiting_for_traffic`, `api_only`, `stopped` or `error`. When
configured worst-case reassembly (`max_flows × max_reassembly_bytes × 2`)
exceeds available host memory, the `memory_budget` check warns and a warning
notes the small-VPS profile; the profile is advisory and never auto-applied.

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

### TLS and QUIC fingerprints

Flow snapshots in overview, flow detail, flow JSONL exports, policy
simulation input and PCAP Lab reports include observed handshake fingerprints.
Each fingerprint is a nullable string.

| Flow field | Value |
|---|---|
| `tls_ja3` | MD5 of the canonical TLS ClientHello string. The existing key is preserved. |
| `tls_ja3_string` | Decimal JA3 version, ciphers, extensions, groups and EC point formats. |
| `tls_ja3s` | MD5 of the canonical TLS ServerHello string. |
| `tls_ja3s_string` | Decimal JA3S legacy version, selected cipher and extensions. |
| `tls_ja4` | JA4 of a TCP TLS ClientHello. |
| `quic_ja4` | JA4 of a ClientHello recovered from a supported QUIC Initial. |

Missing, disabled, truncated or structurally malformed hellos have null
fingerprints. JA3 values generated by earlier Axion releases change for
ClientHellos where cipher suites, extensions or supported groups contained
GREASE. The parser retains observed GREASE values and reports the count in
`tls_grease_count`. When present, `tls_grease` contains the distinct raw
values in first-observed order for cipher suites, extensions and supported
groups. Existing flow CSV columns are stable. Use JSONL for
fingerprints. Fingerprint rule selectors use the four value fields and
are available in rule evaluation, simulation and Decision Trace.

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
`protocol_registry`, `legacy_aliases`, `proxy_coverage`, `endpoint_policy_fields`,
`finding_fields` and `match_semantics` (finding-scoped
matching plus legacy flow-level semantics for rules without protocol/category
selectors).

`GET /api/status` (and `/api/v1/overview`) includes `mode_configured`,
`mode_effective`, `dry_run_configured`, `dry_run_effective`, `restart_pending`,
`restart_pending_reasons`, `enforcement_active`, `can_enforce`,
`capture_source`, `capture_workers`, `metrics.last_packet_ms`,
`metrics.parser_truncations`, `metrics.reassembly_truncations`,
`metrics.flow_expirations`, `metrics.ambiguities`,
`metrics.budget_exhaustions`, `metrics.finalized_flows`,
`metrics.finalized_dropped`, `metrics.events_dropped`,
`metrics.fragment_drops`, `metrics.flow_reuses`, `metrics.parse_errors` and
`capture`/`enforcement` states. `finalized_dropped` counts finalized flow
records dropped by the bounded retained deque; `events_dropped` counts events
evicted from the bounded event ring; `fragment_drops` counts dropped fragment
cache entries/payloads; `flow_reuses` counts atomic tuple-reuse resets.

## Streaming and export

`/api/v1/stream` emits:

```text
event: status
data: {"version":"2.4.0","mode":"monitor", ... }
```

`curl -N http://127.0.0.1:8787/api/v1/stream` is useful for debugging. At most
32 concurrent live SSE streams are served per process; further connections get
`503` with `{error, code: "stream_limit"}`. The console automatically falls back
to polling `/api/v1/overview` if SSE is unavailable or disconnected.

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
| `GET` | `/api/v1/rules` | Compiled rules with live hit counts, policy settings and thresholds. Requires the full runtime. Each rule may include optional `expires_ms` (Unix ms). |
| `POST` | `/api/v1/rules` | Create one `RuleConfig` (including optional `expires_ms`); name conflicts return `409`. |
| `PUT` | `/api/v1/rules` | Bulk replace `{rules, policy?, auto_block_confidence?, monitor_confidence?, detection_enabled?, expected_version?}` - the Policy Studio Apply action. |
| `PUT` / `DELETE` | `/api/v1/rules/{name}` | Update or delete one rule by name. |
| `POST` | `/api/v1/rules/{name}/toggle` | `{"enabled": true}` or `{"enabled": false}`. |
| `POST` | `/api/v1/rules/lint` | `{rules, allow_overrides?}` - returns duplicate/unguarded/disabled warnings without writing. Allowed in read-only mode. |
| `POST` | `/api/v1/rules/simulate` | `{rules?, policy?, endpoint_policies?, auto_block_confidence?, monitor_confidence?, detection_enabled?, source: "recent_flows", "fixture" or "pcap_job", sample_id?, job_id?, limit?}` - evaluates a draft in isolation and returns per-flow current vs candidate decisions (including structured `findings` with confidence/evidence and `transport`), traces, lint and explicit limits. Candidate `endpoint_policies` preview a planned enrollment without writing; all candidate inputs compile with the same validation as live config. Allowed in read-only mode; unknown sources return 400. A `pcap_job` source truncates the stored report flows to `limit` rather than returning more than requested. |
| `PUT` | `/api/v1/policy` | Update policy settings and thresholds without replacing rules. |
| `GET` | `/api/v1/catalog` | Allowed actions, transports, directions, protocol registry entries, `legacy_aliases` (`vmess-suspected` → `opaque-encrypted-stream`), `proxy_coverage` V2Ray/Xray/Shadowsocks matrix, categories, finding fields, endpoint-policy fields, match fields and match semantics. `opaque-encrypted-stream` is weak/ambiguous and `vmess-suspected` is retained only as a deprecated alias; no `shadowsocks-suspected` ID exists. |
| `GET` | `/api/v1/samples` | Embedded sample capture list for simulation and PCAP Lab. |
| `POST` | `/api/v1/endpoint-policies` | Create/enroll one `EndpointPolicyConfig`. Body fields: `id` (required, 1-64 `[A-Za-z0-9._-]`, unique), `description`, `enabled`, `action` (`drop` or `reject`), `dst_cidrs` (at least one valid IPv4/IPv6 address or CIDR; bare addresses are treated as /32 or /128), `dst_ports` (empty = all, ports 1-65535), `transports` (optional list, `tcp` and/or `udp`; empty/omitted = any transport, backwards compatible), `src_cidrs` (empty = any client), `source`, `owner`, `scope` (each 1-128 non-empty chars), `created_ms` (0 = now), `expires_ms` (optional absolute Unix ms), `reason`. Writes validated TOML atomically with backup and audit `endpoint_policy.enroll`; duplicate id returns 409. |
| `PUT` | `/api/v1/endpoint-policies/{id}` | Replace an existing policy; body `id` must match path, including `transports`. Preserves `created_ms` when 0; audited as `endpoint_policy.update` (and config apply audit). Returns `{message, outcome, policies}`. |
| `DELETE` | `/api/v1/endpoint-policies/{id}` | Remove/roll back a policy immediately; audited as `endpoint_policy.rollback`. Returns `{message, outcome, policies}`. |
| `GET` | `/api/v1/endpoint-policies` | Returns `{policies, now_ms, mode, dry_run, enforcement_active, semantics}`. Each policy includes computed `state` (`active`/`expired`/`disabled`), `transports`, and counters: `hits` (matched packets), `matched_flows`, `blocked_flows` (actual enforced drops), `would_block_flows` (monitor/dry-run simulated drops), `last_hit_ms`. Endpoint policies earn no protocol-detection credit; global allowlist and ALLOW rules (`allow_overrides = true`) take precedence. |

Rule `expires_ms` is an optional absolute Unix-millisecond timestamp evaluated on
the engine clock (capture timestamps during replay). Once `now_ms > expires_ms`
the rule is skipped and Decision Trace records a `rule expired` step; use it
for time-limited exceptions such as a temporary ALLOW rule. Expiry does not
remove the rule from the config file; delete it or restore a config backup for
rollback.

Endpoint policies never create protocol findings and earn no protocol-detection
credit. In evaluation they run after global allow/block lists and ALLOW rules
(when `allow_overrides = true`) and before the remaining rules; disabled or
expired entries appear in Decision Trace but do not match. All mutations
require management auth (or return `403 read_only`/`demo_read_only`) and use
the same atomic config write/backup mechanism. Deleting an endpoint policy is
the one-click rollback path (`endpoint_policy.rollback`).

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
| `GET` | `/api/v1/enforcement/impact` | Windowed estimate over currently retained flows (`window_ms` 300000, `sampled_flows`, `would_drop`, `by_rule`, `heuristic_generation`, `mode`, `dry_run`, `enforcement_active`, caveat). Heuristic-only flows count separately and never auto-block without an explicit rule. |
| `GET` | `/api/v1/system/doctor` | Preflight checks, interfaces, capabilities, capture/enforcement state. |

`enforcement/mode` returns `409` if enforcement cannot be activated (for example
passive capture without an NFQUEUE backend). Engine management-port bypass is
flow-direction aware: only the flow's server/destination TCP port in
`firewall.bypass_tcp_ports` plus `firewall.bypass_cidrs` is exempt (replies on
an exempt established flow are exempt too); a client-chosen source port 22/8787
does not bypass rules or NFQUEUE. With `firewall.fail_open = false`,
parser-malformed/unsupported L3 payloads are dropped and counted as enforcement
errors instead of accepted; fail-open accepts them. If the NFQUEUE verdict loop
exits unexpectedly, capability is revoked, mode falls back to monitor and
readiness reports `error` with "NFQUEUE verdict loop stopped unexpectedly".

## PCAP Lab

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/pcap/jobs` | List bounded in-memory jobs (max 20 retained, max 2 running). |
| `POST` | `/api/v1/pcap/jobs` | `multipart/form-data` with one `file` field (pcap/pcapng, ≤64 MiB, streamed to an owner-only temp file). Returns a job. |
| `POST` | `/api/v1/pcap/samples/{id}` | Queue an embedded sample by ID (see `/api/v1/samples`). |
| `GET` | `/api/v1/pcap/jobs/{id}` | Job summary and full inspection report when complete. The stored report is shared (`Arc`) and not deep-cloned per GET. |
| `POST` | `/api/v1/pcap/jobs/{id}/cancel` | Request cancellation. |
| `DELETE` | `/api/v1/pcap/jobs/{id}` | Delete job and its temporary upload. |

Jobs replay through an isolated, monitor-only engine with the current policy
and never touch live capture or enforcement. Completed jobs expire after one
hour and temporary files are removed on startup. PCAP jobs cap reports at 2,000
flows; both `flows` and `flow_records` are bounded by the requested limit while
`finalized_total`/`finalized_dropped` report complete streaming totals. pcapng
inputs with more than 64 interface blocks are rejected as malformed.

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
`min_confidence`, and optional per-rule `cooldown_seconds`. Webhook URLs must
be `http://` or `https://`, at most 2048 characters, with a host and without
embedded userinfo (`user:pass@`) or fragments; use `webhook_secret` for
HMAC-SHA256 signing. The API exposes only `webhook_host` (host[:port] with
userinfo/path/query/fragment stripped) and `webhook_secret_configured`, never
the URL query/path token or secret. Webhook deliveries use
`Content-Type: application/json`, no redirects, 5-second timeout, up to 3
attempts, and optional `X-Axion-Signature: sha256=<hex>` HMAC-SHA256 over the
exact JSON body. Transport errors persisted in the delivery log are sanitized
to `[webhook-url]` so URL/query tokens are not retained or returned. The alert
inbox retains at most 500 alerts and 200 delivery records.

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

## Updates

The console **Updates** page and these endpoints never replace binaries from
the web process. `POST /api/v1/updates/apply` only queues a narrow version
request for the root-owned `axion-updater.path` / `axion-updater.service`
helper installed by `install.sh`; the helper re-validates the request and runs
the signed-release installer. See [UPGRADING.md](UPGRADING.md#webui-updates).

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/updates` | Update-check cache, current build, eligible release, updater-helper availability and active/last operation. Supported in tokenless read-only mode for status display. In demo/inspect runtimes returns `supported: false` and performs no outbound calls. |
| `POST` | `/api/v1/updates/check` | Management authentication required. Runs one bounded request to the fixed GitHub Releases API, caches the last successful result and returns the updated status document. `429` when rate limited, `409` when a check is already running, `502` for other upstream failures. Audited as `updates.check`. |
| `POST` | `/api/v1/updates/apply` | Management authentication + CSRF + matching Host/Origin. Body `{"version":"X.Y.Z","confirm_restart":true}`. Accepts only the newer, installable release from the current check result, verifies the updater helper has no pending/active operation, atomically writes `request.json` to the root-watched request directory and returns `202` with the queued operation. Rejects missing confirmation (`400`), tokenless mode (`403 read_only`), demo mode (`403 demo_read_only`), unavailable helper (`403`), ineligible/duplicate version or in-flight update (`409`). Audited as `updates.apply`; terminal helper outcomes are recorded once after the restart. |

The apply request contains only `schema`, a 16-hex `operation_id`, a strict
stable `version` and `created_ms`. The helper rejects symlinks, oversized or
expired requests, unknown fields, downgrades and any installer copy that is not
root-owned and non-writable by group/others. It never accepts URLs, paths or
arbitrary commands from the daemon. Helper state is reported from root-owned
`state.json` in `/var/lib/axion-updater/state`; the daemon can only read it.

## System and diagnostics

### Operational metrics

`GET /api/v1/system/operations?history=60` returns aggregate telemetry from the
runtime. It follows the configured token or read-only policy and requires a
runtime instance. A demo-only request without a runtime receives HTTP 403.
The response includes `schema_version`, a process `boot_id`, scope, effective
mode, capture health, counters, queue use, flow table occupancy and recent
samples. Use `history=0` for counters alone. The default is the latest sample.
At most 1,440 samples are retained, further bounded by the telemetry settings.

CPU samples express process CPU time divided by elapsed time, with 100%
representing one fully utilized core. The first interval and unavailable
Linux process metrics return null. Resident memory is in bytes. Throughput
counts frames and captured bytes delivered to the analyzer. Kernel losses
and user-space capture queue-full drops are separate counters and are both
included in legacy `capture_drops`. The capture queue high-water mark uses
observed batch depths and reaches capacity when the producer encounters a
full queue. Inline queue counters have their own semantics.

The primary protocol distribution counts finalized flow instances, with a
separate unclassified count. It is cumulative for the process and independent
of the retained flow export ring. Parser truncations count incomplete
application analyses, packet truncations count parsed packet views marked
short, fragment drops include expired sets, and TCP reassembly truncations
count transitions into a truncated stream. The response carries no endpoints,
payloads, event evidence or console feedback notes.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/system/about` | Build/version/commit/target/license metadata; no network request is performed. `outbound_update_check` reflects the `[updates] auto_check` setting and `manual_update_check` is always true. |
| `GET` | `/api/v1/system/doctor` | Capability, interface, capture, enforcement and config preflight checks. |
| `GET` | `/api/v1/system/interfaces` | Enumerated network interfaces. |
| `GET` | `/api/v1/system/logs?limit=N&level=warn` | Bounded in-process log ring (secrets redacted). |
| `GET` | `/api/v1/system/audit?limit=N&action=...` | Bounded in-memory + append-only audit trail of management mutations. `audit.jsonl` rotates at 10 MiB at startup and in-process when the active file exceeds the limit. |
| `GET` | `/api/v1/system/diagnostics` | Single support bundle: redacted config, rules, metrics, capabilities, interfaces, `host_memory`, `small_vps_profile`, doctor checks, logs and audit. Token/secrets omitted, but event metadata may contain addresses/SNI/DNS - treat as sensitive. |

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

# Feed the token to curl through a stdin config so it is not in argv.
curl_config() { printf 'header = "X-Axion-Token: %s"\n' "$AXION_API_TOKEN"; }

# Liveness and session state
curl -s http://127.0.0.1:8787/api/health
curl_config | curl -sS -K - http://127.0.0.1:8787/api/v1/session

# Browser-style login + CSRF for a scripted mutation. Build the JSON body from
# the environment rather than putting the token in a process argument.
COOKIE_JAR=$(mktemp)
LOGIN_BODY=$(mktemp)
chmod 600 "$COOKIE_JAR" "$LOGIN_BODY"
trap 'rm -f "$COOKIE_JAR" "$LOGIN_BODY"' EXIT
jq -n '{token: env.AXION_API_TOKEN}' > "$LOGIN_BODY"
CSRF=$(curl -s -c "$COOKIE_JAR" -H 'content-type: application/json' \
  --data-binary "@$LOGIN_BODY" \
  http://127.0.0.1:8787/api/v1/session | jq -r .csrf_token)
curl -s -b "$COOKIE_JAR" -H "X-Axion-CSRF: $CSRF" -H 'content-type: application/json' \
  -d '{"mode":"monitor"}' http://127.0.0.1:8787/api/v1/enforcement/mode

# Bearer-style mutation (no CSRF needed)
curl_config | curl -sS -K - -H 'content-type: application/json' \
  -d '{"raw":"..."}' http://127.0.0.1:8787/api/v1/config

# CLI helpers
axion status --json
axion readiness --json
axion rules list
axion rules reload
axion doctor --json           # exits non-zero when any check fails
```

Readiness requires the token only when configured; on the host run the root
CLI (it reads the root-only config/copy) or export `AXION_API_TOKEN`. Avoid
passing `--token` on the command line because argv is visible to local
processes:

```bash
sudo axion --config /etc/axion/axion.toml readiness
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
```

## Gateway

Opt-in `[gateway]` management. The API process itself has no nftables privilege;
all mutations go through the narrow root-owned `axion gateway-helper` Unix
socket. Preview is a read-only POST (allowed without a token like other
validation/simulation endpoints); all other mutations require authentication and
are audited (confirmation tokens are never included in audit logs).

| Endpoint | Body / query | Result |
|---|---|---|
| `GET /api/v1/gateway` (`/status`) | - | configured spec/preview, helper status, configured-vs-effective, pending, zones, management preview, queue plan, warnings/blockers, enforcement state |
| `POST /api/v1/gateway/preview` | optional `{spec}` or `{config_toml}` (default current config) | preview/diff, blockers, warnings, management effect, compiled script, `nft -c` validation (if helper present; read-only fallback otherwise) |
| `POST /api/v1/gateway/apply` | `{base_revision, timeout_seconds?}` | validates/previews, binds required NFQUEUE workers, applies revision, returns `revision`, `expires_at_ms`, one-time `confirmation_token`, preview/diff |
| `POST /api/v1/gateway/confirm` | `{revision, token}` | verifies a fresh TCP management connection to `/api/health` then helper confirms token hash/deadline/drift; token is single-use |
| `POST /api/v1/gateway/rollback` | `{}` | restores pending snapshot or previous confirmed last-known-good |
| `POST /api/v1/gateway/restore-last-good` | `{}` | repairs drift / restores latest confirmed last-known-good |
| `GET /api/v1/gateway/counters` | - | per-rule `packets`/`bytes` aggregated from nftables comments plus configured rule metadata (available flag/error) |
| `GET /api/v1/gateway/connections` | `src,dst,port,protocol,state,limit` | bounded read-only conntrack view (never flushes shared conntrack state; procfs or bounded ctnetlink dump fallback when `CONFIG_NF_CONNTRACK_PROCFS` is disabled) |

Typical conflict/error helper codes are surfaced in `details.helper_code`:
`stale_revision`, `pending_exists`, `busy`, `stale_confirmation`,
`invalid_token`, `expired`, `no_pending`, `drift_detected`, `foreign_table`
(HTTP 409), `validation_failed`/`nft_validation_failed` (422), and unavailable
helper/queue bind/management reachability (503).

## Traffic history

Opt-in `[history]` SQLite persistence. GET endpoints are read-only; purge and
retention require authentication/CSRF and are audited.

| Endpoint | Body / query | Result |
|---|---|---|
| `GET /api/v1/history` | `from_ms`, `to_ms`, `device`, `address`, `src`, `dst`, `port`, `protocol`, `rule`, `verdict`, `blocked`, `traffic_source`, `zone`, `interface`, `limit` (1-1000), `cursor` | finalized allowlisted records ordered `ended_ms DESC, run_id, flow_instance_id`, aggregate totals for the filter, deterministic `next_cursor`/`has_more`, definitions and stats |
| `GET /api/v1/history/stats` | - | enabled/available/writer alive, SQLite version/mode/schema, backlog/capacity, dropped queue-full/db-unavailable/disk-limit, write failures, pruned/purged counts, last flush/checkpoint, disk/db/WAL bytes, record range, durability/daily-total definitions |
| `GET /api/v1/history/daily` | `from_ms,to_ms` | daily finalized flow/upload/download totals (bucketed by `ended_ms` UTC day, never double-counted with active snapshots) |
| `POST /api/v1/history/purge` | `{all?: bool, before_ms?: u64}` (one required) | deleted rows, remaining rows, scope and updated stats |
| `POST /api/v1/history/retention` | `{max_age_days, max_bytes_mb}` | validated persisted override and updated stats |

## Devices

Opt-in `[devices]` passive inventory. GET endpoints work read-only; PUT/POST
mutations require authentication and are audited.

| Endpoint | Body / query | Result |
|---|---|---|
| `GET /api/v1/devices` | `zone, group, status, q` | `devices` list with stable ID, name/group, zone/interfaces, MACs/IPs, evidence/confidence, first/last seen, status (`online|stale|unknown|suspended`), suspension reason, active vs finalized traffic totals, blocked events, hostnames, policy and preview, edit/undo flags |
| `GET /api/v1/devices/{id}` | - | device detail, observations with evidence/confidence/suspension, edit history depth/current edit, policy preview |
| `PUT /api/v1/devices/{id}` | `{name?, group?, policy?: {action, armed?}, clear_policy?}` | persists edit with undo history; returns device + scoped-rule preview; arming true requires active confirmed gateway |
| `POST /api/v1/devices/{id}/undo` | `{}` | restores previous persisted edit |
| `POST /api/v1/devices/{id}/policy/arm` | `{armed: bool}` | explicitly arms/disarms scoped policy (rejected with `gateway_not_active` unless gateway active); armed rules merge into next gateway preview/apply+confirm |
