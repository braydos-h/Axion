# Rule and configuration reference

Axion configuration is TOML. Unknown keys are rejected. `axion config example`
prints the full sample; `axion config check` and `axion rules validate` validate
without starting capture.

## Top-level

```toml
[general]
mode = "monitor"              # monitor | enforce
dry_run = false
worker_threads = 0            # 0 = CPUs clamped to 8
max_flows = 100000
flow_idle_timeout_seconds = 120
fragment_timeout_seconds = 30
max_fragment_sets = 4096
max_fragment_bytes = 16777216
max_reassembly_bytes = 262144
event_capacity = 4096
auto_block_confidence = 0.92
monitor_confidence = 0.50
log_level = "info"
# Browser setup gate. Only --profile api-only/bootstrap config sets true; the
# console wizard writes the real settings and clears it. Quick Monitor writes
# a complete monitor config with setup_wizard = false.
setup_wizard = false

[capture]
backend = "auto"              # auto | af_packet | libpcap | none
interface = "eth0"
# pcap_file = "sample.pcap"   # replay in monitor mode; enables replay clock + single ordered worker
snaplen = 2048
buffer_bytes = 8388608
batch_size = 64
queue_capacity = 2048
promiscuous = true
include_outgoing = true

[api]
enabled = true
bind = "127.0.0.1:8787"
# token = "replace-with-a-long-random-token"  # min 12 chars; AXION_API_TOKEN overrides; unset = read-only console
allow_insecure_remote = false
request_body_limit = 65536
allowed_hosts = []            # extra Host values for cookie sessions/proxies
cookie_secure = false         # Secure cookie when serving through TLS

[telemetry]
sample_interval_ms = 1000
history_seconds = 120
log_detections = true

[firewall]
queue_num = 0
queue_max_len = 1024
batch_size = 64
# true = fail-open; false = fail-closed (parser-malformed/unsupported L3 is dropped + counted as enforcement error)
fail_open = true
# Server/destination-port-only exemption (flow-direction aware); replies on an
# exempt established flow are exempt, client source ports never bypass.
bypass_tcp_ports = [22, 8787]
bypass_cidrs = ["127.0.0.0/8", "::1/128"]
reject_emulation = "drop"

# Optional external integrations (disabled by default; Axion works without them)
[integrations.pihole]
enabled = false
url = "https://pihole.example.local"
poll_interval_seconds = 10
request_timeout_seconds = 5
max_cached_queries = 10000
# password = "..."            # prefer AXION_PIHOLE_PASSWORD; redacted in API/logs

# Optional WireGuard ingress (disabled by default; feeds decrypted client
# traffic into the DPI pipeline). Private keys live in the state directory.
[wireguard]
enabled = false
interface = "axion-wg"
address = "10.66.0.1/24"
listen_port = 51820
endpoint_host = ""            # public hostname/IP clients dial
dns = "1.1.1.1"
mtu = 1420
nat = true
nat_interface = ""            # empty = default-route interface
capture_traffic = true
persistent_keepalive_seconds = 25

[detection]
enabled = true
enable_quic_initial = true
enable_tls_fingerprint = true
enable_heuristics = true

[policy]
default_action = "allow"
allow_overrides = true
allowlist_cidrs = ["10.0.0.0/8"]
blocklist_cidrs = []
```

Optional endpoint policies (operator-supplied explicit denies, separate from
protocol detection):

```toml
[[endpoint_policies]]
id = "lab-dedicated-endpoint"   # required, unique, 1-64 [A-Za-z0-9._-]
description = "Reviewed dedicated endpoint"
enabled = true
action = "drop"                 # drop | reject (reject maps to DROP in NFQUEUE)
dst_cidrs = ["198.51.100.40/32"] # at least one destination CIDR (IPv4/IPv6)
dst_ports = [443]               # empty = all destination ports
transports = ["tcp", "udp"]     # optional: tcp | udp; empty/omitted = any transport
src_cidrs = ["192.0.2.0/24"]    # empty = any client
source = "operator"             # provenance (non-empty, <=128 chars)
owner = "network-team"          # provenance (non-empty, <=128 chars)
scope = "lab-only"              # scope (non-empty, <=128 chars)
created_ms = 1798416000000      # Unix ms; 0 becomes now via API
expires_ms = 1798502400000      # optional absolute Unix ms; expired = inert
reason = "Enrolled dedicated endpoint, reviewed by operator"
```

Notes:

- `general.auto_block_confidence` controls the built-in proxy block. It only
  matches findings with `auto_action_eligible = true` (positive, deterministic
  decoded direct proxy evidence) and `confidence > 0`. Weak heuristics,
  correlated/aggregated scores and other categories can never trigger it. A
  threshold of `0` with no eligible positive finding does not block. Set the
  threshold to `1.0` to disable automatic blocking (a score of exactly 1.0
  remains possible, so explicit rules are the safer way to opt into blocking).
- `general.setup_wizard` defaults to `false`. Fresh `install.sh` installs use
  **Quick Monitor**, which writes a complete passive monitor config
  (`capture.backend = "auto"`, selected interface, generated token,
  `setup_wizard = false`). Passing `--profile api-only` (alias `bootstrap`)
  installs `config/axion.bootstrap.toml` with `setup_wizard = true` and
  `capture.backend = "none"` for the browser wizard. While true,
  `POST /api/v1/setup/apply` is accepted without a token only from a direct
  loopback connection: loopback TCP peer, explicit loopback `Host` header
  (`localhost`, `127.0.0.0/8`, `::1`), and no reverse-proxy forwarding headers
  (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, and similar). A local reverse
  proxy with an external Host or forwarding headers is rejected. If starting
  the selected data path fails, the previous configuration is restored. The
  earlier wizard bug that inherited `backend = "none"` into Quick Monitor is
  fixed. See [CONSOLE.md](CONSOLE.md#first-boot-setup).
- `detection.enabled = false` disables automatic monitoring events and the
  built-in proxy auto-block. Explicit rules still run and can log/block.
- `firewall.fail_open` is mirrored to `NFQA_CFG_F_FAIL_OPEN`. With
  `fail_open = false`, parser-malformed or unsupported L3 payloads are dropped
  (and counted as enforcement errors) instead of accepted; fail-open still
  accepts them. nftables `bypass` is separate; see
  [DEPLOYMENT.md](DEPLOYMENT.md).
- `firewall.bypass_tcp_ports` is flow-direction aware: only the flow's
  server/destination TCP management port (for example 22 or 8787) is exempt,
  along with `bypass_cidrs`, including replies on that established flow. A
  client that chooses source port 22 or 8787 does not bypass rules or NFQUEUE.
- Classification analyzes at most 64 KiB (`MAX_INSPECT_BYTES`) per direction,
  with bounded reanalysis runs for incomplete/short handshakes. TCP pending
  out-of-order segments are capped at 64 per direction as well as by bytes.
  `general.max_flows` and `general.max_reassembly_bytes` are advisory-checked
  against host memory via readiness/diagnostics (small-VPS profile); a
  conservative starting point for small hosts is available there but is never
  written to config automatically.
- Optional `expires_ms` on a rule is an absolute Unix-millisecond expiry. It
  is evaluated on the engine clock (capture timestamps during replay): once
  `now_ms > expires_ms` the rule is skipped and Decision Trace records
  "rule expired". Expiry is passive bookkeeping in the config file; for
  one-click rollback use config backup restore or delete an endpoint policy.
- `[integrations.pihole]` is optional and defaults to `enabled = false`. It is
  strictly read-only and uses bounded background polling; see
  [INTEGRATIONS.md](INTEGRATIONS.md) for validation rules, credentials and
  DNS-to-flow correlation details. Integration changes apply at runtime without
  restart.
- `[wireguard]` is optional and defaults to `enabled = false`. When enabled it
  requires the kernel `wireguard` module, `ip`, `CAP_NET_ADMIN` (+
  `CAP_NET_RAW` for capture), `nft` for NAT and a writable state directory.
  Interface, address, listen port, MTU, NAT and capture-traffic changes require
  a WireGuard restart; see [WIREGUARD.md](WIREGUARD.md).
- `capture.backend = "none"` is useful for API-only smoke tests. It cannot
  enforce unless started with `--inline` (NFQUEUE does not use the capture
  backend).
- `mode = "enforce"` with `pcap_file` is rejected; offline analysis is always
  monitor-only.
- `api.token` is optional; when set it must be at least 12 characters (use a
  long random value). Without it the console/API are read-only (GET plus
  validation/lint/simulation POSTs only). Non-loopback binds require a token
  unless `allow_insecure_remote = true`.
- `api.allowed_hosts` accepts additional `Host` header values (reverse-proxy
  domains) for API/cookie requests; loopback and the bind IP are always allowed.
- Alert rules, webhooks and the inbox live in the runtime state directory
  (`alerts-state.json`), not in the TOML config.

## Actions

| Action | Meaning |
|---|---|
| `allow` | Accept and stop evaluating. Under `allow_overrides`, allow rules run first. |
| `monitor` | Record/emit a detection event, accept the packet. |
| `log` | Record/emit an event, accept; useful for audit rules. |
| `drop` | Drop the packet in enforce mode; record in monitor/dry-run. |
| `reject` | Same as drop for the NFQUEUE backend; use nftables reject if needed. |

None of these block in passive monitor mode. `dry_run` forces accept while
preserving would-be decisions and events.

## Rule schema

```toml
[[rules]]
name = "block-plaintext-proxies"     # required, unique
description = "optional text"
enabled = true
priority = 500                       # higher runs first
action = "drop"
log = true                           # emit a rule event
# expires_ms = 1798502400000         # optional Unix ms; skipped after expiry (trace: "rule expired")

[rules.match]
src_cidrs = ["192.0.2.0/24"]
dst_cidrs = ["198.51.100.0/24", "2001:db8::/32"]
ports = [443, 8443]                  # matches either source or destination port
src_ports = [50000]
transports = ["tcp"]                 # tcp | udp | icmp | icmpv6
protocols = ["socks5", "http-connect", "xray-vless", "trojan-plaintext"]
categories = ["proxy"]
sni = ["*.blocked.example", "exact.example"]
dns = ["*.tracker.example"]
direction = "either"                 # either | client_to_server | server_to_client
min_confidence = 0.9
# max_confidence = 1.0
# min_bytes = 1024
# min_duration_ms = 5000
```

All match clauses are ANDed. Within a list, values are ORed. Empty/omitted
clauses match anything. `ports` checks both endpoints; combine `direction` and
`src_ports` for finer control.

### Time-limited rules and temporary allow exceptions

Every rule accepts optional `expires_ms` (absolute Unix milliseconds). When the
engine clock is past the expiry (`now_ms > expires_ms`), the rule is skipped:
it cannot match or block, and Decision Trace records the skipped step with
reason "rule expired (expires_ms passed)". During offline replay the capture
timestamp clock is used. Omitting `expires_ms` means no expiry.

This is designed for temporary exceptions, for example allowing a partner SNI
until a deadline without leaving a permanent ALLOW rule in precedence order:

```toml
[[rules]]
name = "temporary-allow-partner"
priority = 1
action = "allow"
expires_ms = 1798502400000       # Unix ms; skipped after this instant
log = true

[rules.match]
sni = ["*.partner.example"]
```

The console Rule editor exposes an optional local "Expires at" datetime field
(converted to Unix ms) and the Policies list badges rules as time-limited or
expired. Expiry does not rewrite the config file; remove the rule or restore a
previous config backup for rollback. Endpoint policies have their own expiry
and a one-click delete (`endpoint_policy.rollback`) instead.

### Finding-scoped matching vs legacy flow-level rules

When `protocols` and/or `categories` are set, exactly the same finding must
satisfy all protocol selectors, all category selectors and the min/max
confidence range. Confidence is never borrowed from an unrelated finding:
for example, a flow with a TLS finding at 0.99 plus a REALITY hypothesis at
0.20 cannot satisfy `protocols = ["reality-suspected"]` and `min_confidence =
0.90`; the REALITY finding's 0.20 fails in live evaluation, replay, simulation
and every API path.

Rules **without** `protocols` or `categories` retain legacy flow-level
semantics: `min_confidence`/`max_confidence` compare against the flow-level
maximum confidence. The decision reason codes record `finding_scoped_match`
when a finding was matched and `legacy_flow_level_match` otherwise. `direction`
applies to observed flow direction; `min_bytes`/`min_duration_ms` apply to the
whole flow.

The shared protocol registry (`/api/v1/catalog`) exposes stable IDs, families,
observed layers, evidence strength, limitations and default auto-action
eligibility. Protocol IDs currently include:

```text
tls, tls-in-connect, http1, http-connect, http-forward, http2, websocket,
websocket-transport, grpc, grpc-transport, dns, quic, socks4, socks5,
socks5-udp, xray-vless, trojan-plaintext, opaque-encrypted-stream,
vmess-suspected (deprecated legacy alias), reality-suspected,
xtls-suspected, wireguard, openvpn, ikev2, ssh, dtls, esp
```

`opaque-encrypted-stream` is the protocol-neutral weak observation for
high-entropy encrypted TCP/UDP streams (VMess, Shadowsocks AEAD/2022,
encrypted VLESS/Trojan or benign encrypted data). It is capped at confidence
0.22, is never auto-action eligible and uses no port score. Rules that still
reference `vmess-suspected` are compiled as `opaque-encrypted-stream`
selectors for backwards compatibility; new deployments should use
`opaque-encrypted-stream`. No `shadowsocks-suspected` finding is emitted
because real-traffic evaluation showed no reliable differentiation from other
encrypted traffic.

Categories: `proxy`, `proxy_transport`, `obfuscation`, `encrypted`, `http`,
`dns`. Only complete, deterministic direct-proxy findings in `proxy` with
`auto_action_eligible = true` can trigger the built-in auto-block. Incomplete
or truncated HTTP CONNECT header blocks are never auto-action eligible; only a
complete, valid CONNECT request is. Other categories/weak heuristics require
an explicit rule and operator threshold.
Category matching requires the same finding to carry that category; use
`min_confidence`/`max_confidence` and/or explicit protocol/category selectors
for precision.

SNI patterns are matched against the TLS/QUIC ClientHello SNI. DNS patterns are
matched against DNS question/answer names. A missing SNI/DNS name fails the
respective clause. Globs support `*` and `?`, case-insensitive.

Fingerprint selectors `tls_ja3`, `tls_ja3s`, `tls_ja4` and `quic_ja4`
accept lists of exact values shown in flow detail or offline inspection.
Values within a selector are alternatives. Different selectors must all match.
A missing fingerprint fails its selector. A rule may combine a fingerprint
with flow direction, endpoints or finding selectors. Set an explicit
`monitor` action to record matching traffic for review. A fingerprint is
shared by potentially unrelated clients or servers and cannot establish
malicious activity.

```toml
[[rules]]
name = "observe-tls-fingerprint"
action = "monitor"

[rules.match]
tls_ja3 = ["d7720554cd77bf9e8de39b62315becf7"]
```

`detection.enable_tls_fingerprint` controls all four selectors. Review
JA3 rules created with older Axion versions and regenerate any hashes from
GREASE-bearing ClientHellos before applying the rules.

## Endpoint policy semantics

`[[endpoint_policies]]` is an explicit, time-bound operator deny for enrolled
destinations and is deliberately separate from protocol observation:

- At least one `dst_cidrs` entry is required (IPv4/IPv6 address or CIDR;
  bare addresses are treated as `/32`/`/128`);
  `src_cidrs`/`dst_ports`/`transports` empty means any source/port/transport.
  `src_cidrs` must match the flow's source client. `transports` accepts `tcp`
  and/or `udp` (case-insensitive); this field is optional and backwards
  compatible with older configs.
- Only `drop` and `reject` are allowed (`reject` is enforced as DROP by
  NFQUEUE). `enabled = false` or `now_ms > expires_ms` makes the policy inert;
  Decision Trace still records the skipped step.
- Per-policy counters are exposed by `GET /api/v1/endpoint-policies`:
  `hits` (matched packets), `matched_flows` (flow instances whose decision
  transitioned to the policy), `blocked_flows` (actual enforced drops in
  enforce mode) and `would_block_flows` (monitor/dry-run simulated drops).
  Endpoint policy enforcement is never counted as DPI protocol detection.
- Provenance (`source`, `owner`, `scope`, `description`, `reason`,
  `created_ms`, `expires_ms`) is stored with the config and mirrored in
  Decision Trace and the audit trail (`endpoint_policy.enroll`,
  `endpoint_policy.update`, `endpoint_policy.rollback`). CRUD applies
  immediately with validated atomic config replacement, backups and rollback.
- Endpoint policies create **no** protocol findings and earn no
  protocol-detection credit. They appear in Decision Trace as `endpoint:<id>`
  with source `endpoint_policy`, the policy's scope/owner/source/reason and the
  limitation that it denies an enrolled address rather than detecting a
  protocol. API/audit records include reason code `no_protocol_detection_credit`.
- Explicit allow precedence is preserved: global allowlist CIDRs and ALLOW
  rules (when `allow_overrides = true`) are evaluated before endpoint policies,
  so an allowed client/destination is not denied by an endpoint policy. With
  `allow_overrides = false`, endpoint policies run before non-allowlist rules.
- CRUD via console or `/api/v1/endpoint-policies` validates, compiles, backs up
  the previous config, writes atomically and audits enrollment/update/removal.
  Expiry is evaluated using the engine clock, so offline replay uses capture
  timestamps. Policy Studio can preview an enrollment through
  `POST /api/v1/rules/simulate` with candidate `endpoint_policies` before any
  write; rollback removes the policy immediately or restores a config backup.

## Precedence

1. Global `policy.allowlist_cidrs` (if either endpoint matches) → ALLOW.
2. Global `policy.blocklist_cidrs` → DROP.
3. If `allow_overrides = true`: ALLOW rules by descending priority → ALLOW.
4. Enabled, non-expired `[[endpoint_policies]]` in config order → DROP/REJECT
   (`endpoint:<id>`, source `endpoint_policy`).
5. Remaining rules (or all rules when `allow_overrides = false`) by descending
   priority. First match wins.
6. Built-in automatic policy (if `detection.enabled`):
   - strongest finding with `auto_action_eligible = true` and confidence
     `> 0` meeting `confidence >= general.auto_block_confidence` → DROP
     (`builtin:auto-block-proxy`), reporting the matched protocol and
     per-finding confidence,
   - otherwise strongest security-relevant finding
     `>= general.monitor_confidence` → MONITOR (`builtin:monitor-suspicion`).
   - A threshold of `0` with no eligible evidence never blocks.
7. `policy.default_action`.

Equal priorities preserve file order. A failed reload leaves prior config loaded.
In enforce mode a blocked flow stays blocked for reverse-direction packets even
if the matching rule is direction-scoped; an explicit ALLOW rule/global
allowlist or a successful policy reload can clear it. Endpoint policy decisions
are ordinary policy decisions: they can be overridden by a higher-precedence
ALLOW and disappear after removal/expiry (audited).

## Examples

Block known V2Ray/Xray and Shadowsocks endpoints (verified enrollment; TCP/UDP
and IPv4/IPv6 supported; no protocol detection credit):

```toml
[[endpoint_policies]]
id = "verified-xray-edge"
description = "Reviewed V2Ray/Xray endpoint (not protocol detection)"
enabled = true
action = "drop"
dst_cidrs = ["203.0.113.10/32", "2001:db8:100::10/128"]
dst_ports = [443, 8443]
transports = ["tcp"]
src_cidrs = ["192.0.2.0/24"]      # optional client restriction
source = "operator"
owner = "network-team"
scope = "egress-blocklist"
expires_ms = 1798502400000        # optional absolute Unix ms; expired = inert
reason = "Verified dedicated proxy endpoint"

[[endpoint_policies]]
id = "verified-shadowsocks-edge"
description = "Reviewed Shadowsocks endpoint (TCP+UDP)"
enabled = true
action = "drop"
dst_cidrs = ["198.51.100.40/32"]
dst_ports = [8388, 443]
transports = ["tcp", "udp"]
reason = "Verified Shadowsocks endpoint"
```

Monitor suspected opaque encrypted streams before considering a scoped deny
rule (weak evidence; never auto-blocks; keep experimental selectors distinct
from deterministic protocol detection):

```toml
[[rules]]
name = "monitor-opaque-encrypted-streams"
priority = 20
action = "monitor"
log = true

[rules.match]
protocols = ["opaque-encrypted-stream"]
min_confidence = 0.15
min_bytes = 512
```

After reviewing simulation collateral and false-positive feedback, an operator
who accepts the risk may change the action to `drop` for scoped destinations,
ports, source CIDRs or a small threshold. Do not enable blanket blocking on
opaque-stream suspicion by default. Existing rules using `protocols =
["vmess-suspected"]` keep matching the same weak finding via the documented
legacy alias, but no longer attribute traffic to VMess.

Restricted outbound allowlist policy (denies unknown proxy endpoints too, at
the cost of denying unlisted destinations): set `policy.default_action =
"drop"` and add explicit ALLOW rules/CIDRs for approved destinations, or
combine `policy.allowlist_cidrs` with scoped endpoint policies. Global
allowlist CIDRs and ALLOW rules (when `allow_overrides = true`, the default)
take precedence over endpoint policies, so an allowed partner or management
destination is not denied by an endpoint policy. Preview and simulate first:
this mode can block legitimate unlisted traffic and is never enabled by
default.

```toml
[policy]
default_action = "drop"           # explicit operator choice; high collateral risk
allow_overrides = true
allowlist_cidrs = ["10.0.0.0/8", "192.0.2.0/24"]

[[rules]]
name = "allow-approved-upstreams"
priority = 500
action = "allow"

[rules.match]
dst_cidrs = ["198.51.100.20/32"]
ports = [443]
transports = ["tcp"]
```

Allow a partner before any block rule:

```toml
[[rules]]
name = "allow-partner"
priority = 1
action = "allow"

[rules.match]
sni = ["*.partner.example"]
```

Block plaintext VLESS/Trojan requests (deterministic complete headers only;
encrypted variants require verified endpoint policies):

```toml
[[rules]]
name = "block-vless-trojan"
priority = 200
action = "drop"
log = true

[rules.match]
protocols = ["xray-vless", "trojan-plaintext"]
transports = ["tcp"]
min_confidence = 0.9
```

Monitor login/QUIC metadata above 0.8 without blocking:

```toml
[[rules]]
name = "monitor-quic"
priority = 20
action = "monitor"

[rules.match]
protocols = ["quic"]
min_confidence = 0.8
```

Match a weak REALITY hypothesis only in a lab:

```toml
[[rules]]
name = "lab-reality-monitor"
priority = 10
action = "monitor"

[rules.match]
protocols = ["reality-suspected"]
min_confidence = 0.2
```

## Reload and console/API edits

- `SIGHUP` or `POST /api/rules/reload` re-reads the same config path through
  the runtime, validating and atomically swapping policy/rules/thresholds and
  mode/dry-run. Validation/compilation errors return HTTP 400 and leave the old
  policy untouched. Expired rules remain in the stored config but are skipped
  at evaluation time.
- Console/API edits (`PUT /api/v1/config`, `PUT /api/v1/rules`,
  `PUT /api/v1/policy`, individual rule CRUD, capture configure) validate and
  compile first, check the optimistic policy version, back up the previous file
  and write atomically. Invalid drafts keep the previous policy active; stale
  concurrent edits return HTTP 409.
- Raw TOML "Apply configuration" in System opens a confirmation modal listing
  changed sections and security/data-path warnings, plus an inline apply error
  if the mutation fails; arming `mode = "enforce"` with `dry_run = false`
  requires the dedicated "Confirm and arm enforcement" button and points to
  Capture & Enforcement for preview, timed rollback and disarm. Policies warns
  before Refresh discards a dirty draft, refreshes backups after every config
  mutation, marks stale simulations when source/sample/job changes, notes when
  only the first 60 simulation rows are shown and supports `reject` as a
  default action.
- Reload/apply covers `[[rules]]`, `[[endpoint_policies]]`, `[policy]`,
  `detection.enabled`, `general.auto_block_confidence`,
  `general.monitor_confidence`, `dry_run` and `mode` (when supported by the
  active backend). Capture, firewall/queue, API, WireGuard runtime settings,
  telemetry sampling and engine-limit changes report as `restart_required`;
  WireGuard is never started or stopped by a reload.
- Endpoint policies are additive to ordinary rules; protocol, category and
  confidence selectors are finding-scoped. Use the API catalog
  (`/api/v1/catalog`) and the Policies preview to check grouping/collateral
  before arming.
- Legacy `POST /api/rules/reload`, `/api/mode`, `/api/dry-run` remain for
  scripts and share the same auth/read-only rules.
- `axion rules validate` performs the same compile without a daemon.
