# Management API reference

Axion exposes a small HTTP management API and serves the embedded operator
console from the same listener (default `127.0.0.1:8787`). There are no CORS
headers and no external frontend assets. Axion makes no outbound network calls:
there are no update checks, alert webhooks or integrations.

This is a **detection-only** API. `/api/status` and `/api/v1/overview` report
`mode: "detect"`; there are no dry-run, enforcement, mode-switching,
auto-block, demo, history, alert, update, integration or endpoint-policy
fields/routes. Removed routes return `404` with `{error, code: "not_found"}`.

- [Authentication and safety model](#authentication-and-safety-model)
- [Conventions](#conventions)
- [First-boot setup](#first-boot-setup)
- [Session endpoints](#session-endpoints)
- [Readiness and visibility](#readiness-and-visibility)
- [Status and query endpoints](#status-and-query-endpoints)
- [Streaming and export](#streaming-and-export)
- [Policy, rules and configuration](#policy-rules-and-configuration)
- [Capture (monitor-only)](#capture-monitor-only)
- [PCAP Lab](#pcap-lab)
- [System and diagnostics](#system-and-diagnostics)
- [Legacy endpoints](#legacy-endpoints)
- [CLI client examples](#cli-client-examples)

## Authentication and safety model

Axion is a **single-operator** console. There are no user accounts or roles.

| Configuration | Behaviour |
|---|---|
| `api.token` unset | Console and API are read-only: GET/HEAD plus side-effect-free POSTs (`/api/v1/config/validate`, `/api/v1/rules/lint`, `/api/v1/rules/simulate`, `/api/v1/readiness/test`). Every other mutation returns `403 read_only`, except the direct-loopback first-boot `POST /api/v1/setup/apply` while `general.setup_wizard` is true. |
| `api.token` set | API requests need a bearer token or a login session. The browser exchanges the token for an `HttpOnly; SameSite=Strict` session cookie. Tokens must be at least 12 characters (12–1024 printable characters). |
| `axion inspect --serve` | Always loopback, label-only, token cleared, mutations rejected. |

### Bearer authentication

Send either header:

```http
X-Axion-Token: <api.token>
Authorization: Bearer <api.token>
```

`axion status`, `axion rules list` and `axion rules reload` read `api.token`
from the config file (`AXION_API_TOKEN` overrides it) or accept `--token` (prefer
the config/env so the value is not exposed in process arguments).

### Browser session authentication

1. `POST /api/v1/session` with `{"token":"<api.token>"}`.
2. The response sets the `axion_session` cookie (`HttpOnly`, `SameSite=Strict`,
   `Path=/`, 8-hour idle lifetime, `Secure` when `api.cookie_secure = true`) and
   returns a per-session CSRF token.
3. Send the cookie on subsequent requests and add
   `X-Axion-CSRF: <csrf_token>` to every unsafe method (`POST`, `PUT`, `PATCH`,
   `DELETE`).
4. `DELETE /api/v1/session` clears the session and cookie.

The browser never stores the management token in local or session storage.
Login is rate limited (10 failed attempts per minute per peer; at most 4,096
tracked peers). Session IDs and CSRF tokens come from the OS CSPRNG and random
generation fails closed.

### Host, origin and read-only guards

- Every `/api/*` route, including `/api/v1/session`, validates `Host` against
  loopback names, the bind IP, literal IP hosts for wildcard binds, and
  `api.allowed_hosts`. Foreign hosts return `403 bad_host`. Only `/api/health`
  and static assets are exempt.
- Unsafe requests with an `Origin` header must match `Host` (`403 bad_origin`).
- Cookie-authenticated unsafe requests require a matching `X-Axion-CSRF`
  (`403 bad_csrf`).
- Without a token, mutations return `403 read_only` except the read-only POSTs
  above and the first-boot setup apply exception.
- `api.token` is never returned by an endpoint; config responses redact it as
  `__AXION_REDACTED__`. Findings, events and exports never contain proxy
  authentication values, SOCKS user IDs, VLESS identifiers, Trojan secrets,
  cookies, authorization headers, full URL queries or raw payload bytes.
- If `api.bind` is not loopback, start validation requires a token unless
  `api.allow_insecure_remote = true` is set explicitly.
- Response headers: CSP (`default-src 'self'`, no inline scripts),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, and
  `Cache-Control: no-store` on `/api/*`.
- Request bodies are capped by `api.request_body_limit` (default 64 KiB).
  PCAP uploads use a dedicated 64 MiB streamed limit.
- There is no demo runtime, update checker, integration, traffic history,
  alert webhook or enforcement API. `axion inspect --serve` loads no token and
  has no capture socket.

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
(`read_only`, `bad_csrf`, `bad_host`, `bad_origin`), `404 not_found`, `409
conflict` (stale config version or invalid state), `413 payload_too_large`,
`422 validation_failed`, `429 rate_limited`, `500 internal_error`, `503
stream_limit`. List endpoints return `{items, total, limit, offset, facets}`.

## First-boot setup

`install.sh` defaults to Quick Monitor, which writes a complete passive config
(`capture.backend = "auto"`, interface, loopback API, generated token,
`general.setup_wizard = false`) and `/etc/axion/axion.token`. The browser setup
path is installed with `install.sh --profile api-only` (alias `bootstrap`),
which writes `general.setup_wizard = true`, `capture.backend = "none"` and no
token. The console gates the normal UI on these endpoints until setup is
applied. See [CONSOLE.md](CONSOLE.md#first-boot-setup).

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/setup` | `{required, allowed, config_path, config_writable, state_dir_available, version, interfaces, capabilities, current, capture}`. `capabilities` has `uid, euid, is_root, cap_net_raw, libpcap_present`. `current` has `interface, backend, promiscuous, api_bind, token_configured`. No tokens are returned. |
| `POST` | `/api/v1/setup/apply` | Body (unknown fields rejected): `{interface, backend?, promiscuous?, api_bind?, api_token?}`. `api_token` omitted/`null` keeps the current token, `""` clears it, any other value (minimum 12 chars) installs it. Returns `{message, restart_required, token_applied, capture, initial_restart_required}`. |

`apply` is the only mutation accepted without a token in read-only mode, and
only from a direct loopback connection while setup is still required: the TCP
peer must be loopback, the request must carry an explicit loopback `Host`
header (`localhost`, `127.0.0.0/8` or `::1`), and it must not contain
reverse-proxy forwarding headers (`Forwarded`, `X-Forwarded-For`,
`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`, `X-Client-IP`,
`CF-Connecting-IP`, `True-Client-IP`). Once `setup_wizard` is false it returns
`409`. `backend` defaults to `auto` unless an explicit non-bootstrap value
exists. A non-loopback `api_bind` requires a token unless
`allow_insecure_remote` is set. `api_bind` changes require a restart; a token
chosen in setup takes effect immediately. If starting the selected capture path
fails, the previous configuration is restored and the wizard stays available.

## Session endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | Public liveness: `{status: "ok", service: "axion", version}`. Exempt from `Host` checks. |
| `GET` | `/api/v1/session` | Host-validated. Returns `authenticated`, `auth_required`, `read_only`, `actor`, `csrf_token` (when cookie-authenticated), `auth_method`, `setup_required`, `version`. |
| `POST` | `/api/v1/session` | `{"token":"..."}` - creates a browser session cookie and returns `{authenticated: true, csrf_token, expires_in_seconds, version}`. `401 unauthorized` on wrong token, `429 rate_limited`, `409 read_only` when no token is configured. |
| `DELETE` | `/api/v1/session` | Removes the current session, expires the cookie, returns `{authenticated: false}`. |

## Readiness and visibility

A healthy `/api/health` response only proves the HTTP listener is up; it is not
readiness.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/readiness` | Full readiness snapshot (requires full runtime). |
| `POST` | `/api/v1/readiness/test` | Bounded harmless UDP visibility probe. Side-effect-free POST allowed in read-only mode. |

`GET /api/v1/readiness` returns:

- `version`, `ready`, `state`, `next_action`, `mode: "detect"`
- `backend` (effective capture backend), `configured_backend`, `interface`,
  `capture_source`, `capture` (`{running, source, workers, drops, finished,
  last_error}`)
- `console_url`, `ssh_forward_command` (when bound to loopback),
  `traffic_check_available`
- `last_packet_ms`, `last_packet_age_ms`, `packets_total`, `bytes_total`
- `capture_drops`, `parser_truncations`, `reassembly_truncations`,
  `budget_exhaustions`, `flow_expirations`, `ambiguities`, `finalized_flows`,
  `finalized_dropped`, `events_dropped`, `fragment_drops`, `flow_reuses`
- `host_memory`: `{total_bytes, available_bytes, source}` read from
  `/proc/meminfo` (zeros/`unavailable` when unreadable)
- `small_vps_profile` (advisory only; never written to config):
  `memory_total_bytes`, `memory_available_bytes`, `memory_source`,
  `configured_*` and `recommended_*` for `max_flows`, `max_reassembly_bytes`
  (recommended 64 KiB = `MAX_INSPECT_BYTES`), `queue_capacity`,
  `event_capacity`, `history_seconds`, `estimated_flow_working_set_bytes`
  (16 KiB), `configured_worst_case_reassembly_bytes`
  (`max_flows x max_reassembly_bytes x 2`), `memory_budget_exceeded`, `notes`
- `observed_scope`: `interface`, `backend`, `capture_source`,
  `include_outgoing`, `promiscuous`, `directions`
- `warnings` (non-loopback interface scope; configured worst-case reassembly
  budget above available host memory)
- `checks`: `[{id, status: "pass"|"warn"|"fail"|"info", detail}]` for `setup`,
  `config`, `observation_path`, `privileges`, `traffic_observed`,
  `visibility_budget`, `memory_budget`, `service_context`
- `limitations` (encrypted payloads stay opaque; passive capture never blocks;
  readiness verifies this host's observation path only; a healthy API/doctor
  does not mean packets reach the engine)

`state` is one of:

| State | Meaning |
|---|---|
| `setup_pending` | `general.setup_wizard` is still true. |
| `error` | Capture reported a last error. |
| `api_only` | No capture path active and configured `capture.backend = "none"` with no `pcap_file`. |
| `stopped` | No passive capture path active and not configured API-only. |
| `waiting_for_traffic` | Capture active but no packets have reached the engine yet. |
| `degraded` | Traffic observed but capture drops were recorded; not `ready`. |
| `monitoring` | Passive capture active, traffic observed, no capture error/drops; `ready: true`. |

There are no `inline_dry_run`, `enforcing`, configured/effective mode or
dry-run fields and no enforcement/queue counters.

`POST /api/v1/readiness/test` sends at most three small UDP datagrams to the RFC
5737 documentation address `192.0.2.1:53` (or `127.0.0.1:9` when capturing
`lo`), waits briefly and compares engine counters. It returns:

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

When no capture path is active it returns `{traversed: false, error, hint}`
without sending packets. On socket failure it returns `traversed: false`,
`error`, and observed deltas. It is not a general connectivity guarantee.

## Status and query endpoints

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/overview` | Dashboard payload: detection-only status (`mode: "detect"`), metrics, rate `history`, top destinations, flow action counts, recent flows/events, runtime summary and limitations. |
| `GET` | `/api/v1/stream` | Server-Sent Events (`event: status`, JSON payload every second) with console polling fallback. |
| `GET` | `/api/v1/flows` | Filterable, sortable, paginated flow list with facets. |
| `GET` | `/api/v1/flows/{id}` | Flow detail plus re-evaluated Decision Trace, provenance, thresholds and explicit limits. |
| `GET` | `/api/v1/events` | Filterable, paginated detection events with facets. |
| `GET` | `/api/v1/events/{id}` | Event detail with provenance and limits. |
| `GET` | `/api/v1/export/flows` | Download `jsonl` (default) or `csv` using the same filters; `format=csv`. |
| `GET` | `/api/v1/export/events` | Download `jsonl` or `csv`; `format=csv`. |

The overview/status payload includes `version`, `mode: "detect"`, `backend`,
`capture_source`, `capture_workers`, `active_flows`, `event_buffer`,
`uptime_seconds`, `policy_version`, `monitor_confidence`, `detection_enabled`,
`rules` (`compiled`, `total`, `allowlist`), `metrics` (`uptime_seconds`,
`packets_total`, `bytes_total`, `last_packet_ms`, `parse_errors`,
`fragment_drops`, `capture_drops`, `detections_total`, `active_flows`,
`parser_truncations`, `reassembly_truncations`, `flow_expirations`,
`ambiguities`, `budget_exhaustions`, `finalized_flows`, `flow_reuses`, `pps`,
`bps`, `cpu_percent`, `memory_bytes`, `protocols`), `history` (rate points),
`runtime` (`available`, `config_path`, `config_writable`, `state_dir`,
`boot_id`, `logs`), `capture`, and `limitations`. There are no
`allowed_packets`, `dropped_packets`, `queue_drops`, `enforcement_errors`,
`blocked_flows`, `dry_run`, `enforcement`, `can_enforce`, `mode_configured`,
`mode_effective`, `demo` or `restart_pending` fields. The legacy `/api/status`
returns the same detection-only status summary (`version`, `mode: "detect"`,
backend/capture fields, active flows/event buffer, uptime, threshold/detection
settings, rule summary and `metrics`).

### Flow query parameters

`q` (free text over endpoints, SNI/host, DNS, protocols, rules, evidence),
`protocol`, `category`, `action`, `ip` (address, CIDR or substring), `port`,
`min_confidence`, `max_confidence`, `since_ms`, `until_ms`, `sort`
(`last_seen` default, `bytes`, `packets`, `confidence`, `proxy`, `duration`,
`started`, `sni`), `order=asc|desc`, `limit` (1–1000, default 100) and
`offset`. There is no `blocked` filter.

### Event query parameters

`q`, `action`, `protocol`, `category`, `rule`, `min_confidence`,
`max_confidence`, `since_ms`, `until_ms`, `limit` (1–1000, default 200),
`offset`. There is no `blocked` filter.

### Flow detail

`GET /api/v1/flows/{id}` returns:

```json
{
  "flow": { "...FlowSnapshot..." },
  "trace": { "decision": { "...Decision..." }, "steps": [ "...RuleTraceStep..." ] },
  "provenance": { "source": "live", "capture": "passive" },
  "thresholds": { "monitor_confidence": 0.5, "detection_enabled": true, "policy_version": 3 },
  "what_this_does_not_prove": ["..."],
  "rule_context_error": null
}
```

`Decision` fields: `action` (`allow`/`log`/`monitor`), `matched_rule`
(`null`, `global:allowlist`, `builtin:monitor-suspicion` or a rule name),
`reason`, `log`, `matched_protocol`, `matched_confidence`, `reason_codes`.
Reason codes include `global_allowlist`, `rule_match`, `finding_scoped_match`,
`legacy_flow_level_match`, `builtin_monitor` and `default_allow`.
`RuleTraceStep` includes `rule`, `priority`, `action`, `matched`, `reason`,
`source` (`global`, `rule`, `builtin`, `default`), matched finding metadata
(`finding_protocol`, `finding_confidence`, `finding_stage`, `finding_direction`,
`evidence`, `limitation`). Steps follow precedence: global allowlist -> ALLOW
rules (when `allow_overrides`) -> remaining rules by priority -> built-in
monitor -> default allow. Expired rules appear skipped with reason
`rule expired (expires_ms passed)`.

Flow snapshots include endpoint/port/transport, byte/packet counters, packet
size histogram, `findings`, `detected_protocols`, `primary_protocol`,
`confidence`, `proxy_score`, `categories`, `sni`, `alpn`, `dns_names`,
`dns_queries`, `dns_answer_ips`, TLS/QUIC fingerprints, HTTP metadata, `action`,
`matched_rule`, `matched_protocol`, `matched_confidence`, `reason_codes`,
`closed`, `first_finding_ms`, `first_decision_ms`, and `action_transitions`
(`ts_ms`, `action`, `matched_rule`, `reason`, `matched_protocol`,
`matched_confidence`). `traffic_source` is `live`/`replay`/`synthetic`.

### TLS and QUIC fingerprints

| Flow field | Value |
|---|---|
| `tls_ja3` | MD5 of the canonical TLS ClientHello string |
| `tls_ja3_string` | Decimal JA3 version, ciphers, extensions, groups and EC point formats |
| `tls_ja3s` | MD5 of the canonical TLS ServerHello string |
| `tls_ja3s_string` | Decimal JA3S legacy version, selected cipher and extensions |
| `tls_ja4` | JA4 of a TCP TLS ClientHello |
| `quic_ja4` | JA4 of a ClientHello recovered from a supported QUIC Initial |

Missing, disabled, truncated or malformed hellos have null fingerprints. JA3
values change for ClientHellos where cipher suites, extensions or supported
groups contained GREASE; the parser retains raw GREASE metadata in
`tls_grease_count` and `tls_grease`. Fingerprint rule selectors use the four
value fields and are available in rule evaluation, simulation and Decision
Trace.

### Structured findings

Flow snapshots, flow detail, events, Decision Trace, simulation results,
exports and PCAP reports carry findings from the shared protocol registry:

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
from another finding on the flow. `auto_action_eligible` is metadata for
complete deterministic direct-proxy findings; this detection-only build never
acts on it automatically. `GET /api/v1/catalog` exposes `actions`
(`["allow","log","monitor"]`), `transports`, `directions`, `protocols`,
`protocol_registry`, `legacy_aliases` (`vmess-suspected` ->
`opaque-encrypted-stream`), `proxy_coverage`, `categories`, `finding_fields`,
`match_semantics` (finding-scoped matching plus legacy flow-level semantics)
and `match_fields`. There are no endpoint-policy fields.

## Streaming and export

`/api/v1/stream` emits:

```text
event: status
data: {"version":"2.4.3","mode":"detect", ... }
```

At most 32 concurrent live SSE streams are served per process; further
connections get `503` with `{error, code: "stream_limit"}`. The console falls
back to polling `/api/v1/overview` if SSE is unavailable or disconnected.

```bash
curl -s -o flows.jsonl 'http://127.0.0.1:8787/api/v1/export/flows'
curl -s -o events.csv 'http://127.0.0.1:8787/api/v1/export/events?format=csv'
```

Exports use the list filters, ignore list pagination and return all matching
retained rows up to a 10,000-row cap. Responses include `X-Axion-Exported`,
`X-Axion-Total`, `X-Axion-Truncated: true|false` (plus `X-Axion-Export-Limit`
when truncated). CSV string fields are quoted and formula-injection
neutralized. Events have one row per DetectionEvent; flows have one row per
retained flow snapshot.

## Policy, rules and configuration

All policy/configuration mutations write the configured TOML file and apply
atomically. A backup of the previous file is saved in the state directory (when
available) before a successful write. Invalid candidates return `422` with
`details.issues` and keep the previous policy active. Optimistic concurrency
uses the policy version (`expected_version`); stale writes return `409` with
`details.current_version`.

| Method | Path | Body / notes |
|---|---|---|
| `GET` | `/api/v1/config` | `{version, path, writable, state_dir, raw, config, token_configured, environment_overrides}`. Raw TOML and effective config omit/redact `api.token`; `environment_overrides` lists active env var names. |
| `PUT` | `/api/v1/config` | `{"raw":"<TOML>","expected_version":N}` - validate, compile, back up and apply. Returns `{version, restart_required, backup}`. `__AXION_REDACTED__` token placeholder is replaced with the config-file token (not an environment override). |
| `POST` | `/api/v1/config/validate` | `{"raw":"<TOML>"}` - returns `{valid, issues}` without writing. Allowed in read-only mode. |
| `GET` | `/api/v1/config/backups` | `{backups: [{name, size, modified_ms}]}` in the state directory. |
| `POST` | `/api/v1/config/backups/{name}/restore` | Validate and apply a previous backup; returns the apply outcome. Names are validated (safe characters, <=128, no `..`). |
| `GET` | `/api/v1/rules` | Requires full runtime. Returns `{version, rules, policy, thresholds: {monitor_confidence, detection_enabled}, allow_overrides, compiled_count}`. Each rule includes `compiled`, `hits`, `last_hit_ms` and optional `expires_ms`. |
| `POST` | `/api/v1/rules` | Create one `RuleConfig` (name conflicts return `409`); returns rules payload plus `outcome`. |
| `PUT` | `/api/v1/rules` | Bulk replace `{rules, policy?, monitor_confidence?, detection_enabled?, expected_version?}` - the Policy Studio apply action. Returns rules payload plus `outcome`. There is no `auto_block_confidence` or endpoint-policy field. |
| `PUT` / `DELETE` | `/api/v1/rules/{name}` | Update or delete one rule by name. |
| `POST` | `/api/v1/rules/{name}/toggle` | `{"enabled": true}` or `{"enabled": false}`. |
| `POST` | `/api/v1/rules/lint` | `{rules, allow_overrides?}` - returns `{warnings:[{rule, severity, message}]}` without writing. Allowed in read-only mode. |
| `POST` | `/api/v1/rules/simulate` | `{rules?, policy?, monitor_confidence?, detection_enabled?, source: "recent_flows"\|"fixture"\|"pcap_job", sample_id?, job_id?, limit?}` - evaluates a draft in isolation and returns `{source, evaluated, changed, rule_changed, truncated, items, lint, candidate, what_this_does_not_prove}`. Each item has `flow`, `current`, `candidate`, `changed`, `rule_changed`, `candidate_trace`, `current_trace`. Allowed in read-only mode; unknown sources return 400. `pcap_job` uses the completed report's flows truncated to `limit`; `fixture` defaults to sample `benign-tls`. Items are capped at 200 with `truncated: true`. |
| `PUT` | `/api/v1/policy` | `{policy: {allow_overrides, allowlist_cidrs}, monitor_confidence?, detection_enabled?, expected_version?}` - update policy/thresholds without replacing rules. Returns rules payload plus `outcome`. |
| `GET` | `/api/v1/catalog` | Actions (`allow`, `log`, `monitor`), transports, directions, protocol registry, legacy aliases, `proxy_coverage` V2Ray/Xray/Shadowsocks matrix, categories, finding fields, match fields and semantics. |
| `GET` | `/api/v1/samples` | `{samples: [{id, name, description, bytes}]}` embedded sample captures for simulation and PCAP Lab. |

Rule `expires_ms` is an optional absolute Unix-millisecond timestamp evaluated
on the engine clock (capture timestamps during replay). Once `now_ms >
expires_ms` the rule is skipped; Decision Trace records a `rule expired` step.
Expiry does not rewrite the config file; delete the rule or restore a backup for
rollback.

Config changes that affect policy, rules, thresholds, allowlist and detection
toggles hot-apply immediately. Capture, API, telemetry sampling/rate-history
and engine limit changes are reported in `restart_required`
(`capture`, `api`, `telemetry`, `engine limits`, `logging`). `SIGHUP` and
`POST /api/rules/reload` reload policy/rules/thresholds from disk.

## Capture (monitor-only)

These endpoints require the full runtime. Mutations are label/config changes
only; there is no capture queue attachment, blocking or verdict control.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/capture` | `{state, config, backend, interfaces}`. `state` = `{running, source, workers, drops, finished, last_error}`. |
| `POST` | `/api/v1/capture/start` | Start passive capture using current config. Returns `{state, message}` or `400` on failure. |
| `POST` | `/api/v1/capture/stop` | Stop passive capture. Returns `{state, stopped}`. |
| `POST` | `/api/v1/capture/restart` | Restart passive capture. Returns `{state}` or `400`. |
| `POST` | `/api/v1/capture/configure` | `{interface?, backend?, promiscuous?, restart?}` (restart defaults true). Interface must be non-empty, <=64 chars, no whitespace; backend `auto`/`af_packet`/`libpcap`/`none`. Validates, writes config atomically, optionally restarts running capture. Returns `{outcome, state}`; if restart fails after saving, returns `400` with the error. |

## PCAP Lab

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/pcap/jobs` | `{jobs: [PcapJobSummary]}` (max 20 retained, max 2 running/uploading). |
| `POST` | `/api/v1/pcap/jobs` | `multipart/form-data` with one `file` field (pcap/pcapng, <=64 MiB, streamed to an owner-only temp file, 5 minute upload timeout). Returns a `PcapJobSummary`. |
| `POST` | `/api/v1/pcap/samples/{id}` | Queue an embedded sample by ID (see `/api/v1/samples`). |
| `GET` | `/api/v1/pcap/jobs/{id}` | `PcapJobDetail`: summary fields plus `report: InspectReport \| null`. |
| `POST` | `/api/v1/pcap/jobs/{id}/cancel` | Request cancellation; returns `{cancelled: true, id}`. |
| `DELETE` | `/api/v1/pcap/jobs/{id}` | Delete job and its temporary upload; returns `{deleted: true, id}`. |

`PcapJobSummary` fields: `id, name, status` (`queued`/`running`/`completed`/
`failed`/`cancelled`), `progress_records, created_ms, started_ms, finished_ms,
error, records, flows, detections`. Jobs replay through an isolated label-only
engine with the current policy and never touch live capture. Completed jobs
expire after one hour and temporary files are removed on startup or delete.
Reports cap at 2,000 flows; both `flows` and `flow_records` are bounded while
`finalized_total`/`finalized_dropped` report complete streaming totals. pcapng
inputs with more than 64 interface blocks are rejected. `InspectReport` includes
`pcap, records, link_types, metrics, flows, flow_records, finalized_total,
finalized_dropped, finalized_classification, processing_ms, events,
packet_timeline` (first at most 1,000 capture-order metadata observations) and
`packet_timeline_omitted`. Note: the job manager uses a fixed 2,000-flow report
cap; `POST /api/v1/rules/simulate` with `source: "pcap_job"` can further limit
to its `limit`. Timeline records contain decoded header fields/offsets,
direction, reassembly counters and conservative sequence observations — never
raw payload bytes.

## System and diagnostics

### Operational metrics

`GET /api/v1/system/operations?history=60` returns aggregate telemetry from the
runtime. It follows token/read-only policy and requires a runtime. The response
includes `schema_version`, `boot_id`, `generated_ms`, `measurement_scope`
(`offline_replay`, `passive_live` or `no_capture`), `mode: "detect"`,
`capture_running`, `capture_failed`, `counters` (MetricsSnapshot), `capture_queue`
(`capacity, observed_high_water, full_drops`), `flow_table` (`active, capacity,
occupancy, capacity_evictions, finalized_classification`), `samples` and
`feedback_source: "console_local_review"`. Use `history=0` for counters alone;
the default is the latest sample. At most 1,440 samples are retained, further
bounded by telemetry settings.

CPU samples express process CPU time divided by elapsed time (100% = one fully
utilized core); the first interval and unavailable Linux process metrics return
null. Resident memory is bytes. Throughput counts frames/captured bytes
delivered to the analyzer. `capture_drops` includes kernel losses and userspace
queue-full drops; `capture_queue.full_drops` counts the latter. There are no
`queue_drops`, `enforcement_errors`, `allowed_packets`, `dropped_packets` or
`blocked_flows` counters. The response carries no endpoints, payloads, event
evidence or feedback notes.

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/v1/system/about` | `{name, version, commit, target, license, repository, releases, debug, mode: "detect"}`; no network request. |
| `GET` | `/api/v1/system/doctor` | `{checks, interfaces, capabilities, capture}` preflight checks (platform, CAP_NET_RAW, interfaces, configured capture interface, capture runtime, libpcap, config writability, auth, state directory). |
| `GET` | `/api/v1/system/interfaces` | `{interfaces: [...]}` enumerated interfaces. |
| `GET` | `/api/v1/system/logs?limit=N&level=warn` | `{entries, buffer_capacity_used}` from the bounded in-process log ring (secrets redacted). |
| `GET` | `/api/v1/system/audit?limit=N&action=...` | `{entries, dropped_writes}` from the in-memory ring + append-only audit trail. `audit.jsonl` rotates at 10 MiB at startup and in-process. |
| `GET` | `/api/v1/system/diagnostics` | Single redacted support bundle: `generated_ms`, `about`, `boot_id`, redacted `config`, `token_configured`, `config_path`, `config_writable`, `state_dir`, `policy_version`, `rules`, `metrics`, `operations`, `capture`, `capabilities`, `interfaces`, `host_memory`, `small_vps_profile`, `doctor`, recent logs/audit, `redacted: true`. Secrets omitted, but addresses/SNI/DNS/evidence may still be sensitive. |

`GET /api/v1/system/about` no longer includes update configuration fields.

## Legacy endpoints

The original endpoints remain for scripts and smoke tests, authenticated the
same way (bearer token or console session):

```text
GET  /api/status          detection-only status summary (mode: "detect", metrics, counters)
GET  /api/flows?limit=N   recent flow snapshots (default 100, clamp 1..1000)
GET  /api/events?limit=N  backend detection events (default 200, clamp 1..1000)
GET  /api/rules           compiled configuration view (rules, allow_overrides, allowlist_cidrs, monitor_confidence, compiled_count)
POST /api/rules/reload    re-read config from disk, validate and swap
```

Removed legacy routes `/api/mode`, `/api/dry-run` and `/api/demo/*` return
`404`.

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
  -d '{"raw":"...","expected_version":1}' http://127.0.0.1:8787/api/v1/config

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

Readiness requires the token only when configured; on the host run the CLI as
root (it reads the root-only config/token copy) or export `AXION_API_TOKEN`.
Avoid passing `--token` on the command line because argv is visible to local
processes:

```bash
sudo axion --config /etc/axion/axion.toml readiness
printf 'header = "X-Axion-Token: %s"\n' "$(sudo cat /etc/axion/axion.token)" \
  | curl -sS -K - http://127.0.0.1:8787/api/v1/readiness
```

## Offline PCAP packet timeline

Existing PCAP job detail responses include `report.packet_timeline` and
`report.packet_timeline_omitted` when a report is available. The timeline is the
first at most 1,000 capture-order records, and `packet_timeline_omitted` is the
count beyond that prefix. Each record contains ordinal, relative milliseconds
(nullable), captured and original byte counts, link type, parse status,
truncation, endpoint/transport metadata, optional TCP flags and flow ID, current
protocol and finding metadata, and the label-only policy disposition. Optional
`matched_protocol`, `matched_confidence` and bounded
`decision_reason_codes` are the decision state observed at that packet, not
final-flow information. A `fields` array supplies decoded header field name,
value, layer, byte offset and length, parser status, interpretation and evidence
source when supported; offsets are relative to the captured record and
unavailable fields are omitted. `direction` and `tcp_reassembly`, when
available, expose post-packet per-direction contiguous and pending byte counts,
truncation, sequence bases and conservative sequence-range observations. They
are offline capture-time observations, not proof of retransmission. No raw bytes
or application payload are returned. Existing job retention, upload limits,
access control and error behavior apply. There is no packet pagination endpoint;
the live Visibility view computes its snapshot in the browser from existing
`/api/v1/flows` and `/api/v1/catalog` responses. See
[PACKET-EXPLORER.md](PACKET-EXPLORER.md).
