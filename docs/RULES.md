# Rule and configuration reference

Axion configuration is TOML with strict validation: unknown keys and removed
sections are rejected. `axion config example` prints the annotated sample;
`axion config check` and `axion rules validate` validate without starting
capture.

Axion is **detection-only**. Rules are **label-only**; they classify and emit
events and never alter, drop or reject traffic.

## Complete schema

Only these top-level sections exist: `[general]`, `[capture]`, `[api]`,
`[telemetry]`, `[detection]`, `[policy]` and `[[rules]]`.

```toml
[general]
worker_threads = 0              # 0 = CPUs clamped to 8
max_flows = 100000              # 16..10,000,000
flow_idle_timeout_seconds = 120 # 1..604800
fragment_timeout_seconds = 30   # 1..3600
max_fragment_sets = 4096        # 1..1,000,000
max_fragment_bytes = 16777216   # 65,535..1 GiB
max_reassembly_bytes = 262144   # 1024..16 MiB
event_capacity = 4096           # 16..1,000,000
monitor_confidence = 0.50       # [0, 1]; built-in monitor threshold
log_level = "info"

[capture]
backend = "auto"                # auto | af_packet | libpcap | none
interface = "eth0"
# pcap_file = "sample.pcap"     # replay a capture instead of live capture
snaplen = 2048                  # 64..65535
buffer_bytes = 8388608          # 65536..1 GiB
batch_size = 64                 # 1..1024
queue_capacity = 2048           # 64..1,000,000
promiscuous = true
include_outgoing = true

[api]
enabled = true
bind = "127.0.0.1:8787"
# token = "replace-with-a-long-random-token"  # min 12 chars; unset = read-only
allow_insecure_remote = false
request_body_limit = 65536      # 1024..16 MiB
allowed_hosts = []              # extra Host values for reverse proxies
cookie_secure = false           # Secure session cookie behind TLS

[telemetry]
sample_interval_ms = 1000       # 100..60000
history_seconds = 120           # 10..86400; in-memory rate-history window
log_detections = true

[detection]
enabled = true                  # built-in monitor labelling
enable_quic_initial = true
enable_tls_fingerprint = true   # TLS JA3/JA3S/JA4 + QUIC JA4
enable_heuristics = true        # opaque-stream, REALITY, XTLS heuristics

[policy]
allow_overrides = true          # evaluate allow rules before all others
allowlist_cidrs = []
```

Removed sections/keys are rejected: there is no `general.mode`, `dry_run`,
`general.setup_wizard`, `auto_block_confidence`, `policy.default_action`,
`blocklist_cidrs`, `[firewall]`, `[integrations.*]`, `[wireguard]`, `[updates]`,
`[history]` or `[[endpoint_policies]]`. In this build the only mode is
detection.

### Migrating from `general.setup_wizard`

The browser first-boot setup wizard has been removed. Existing TOML files that
still contain `setup_wizard = false` or `setup_wizard = true` under `[general]`
are rejected as unknown keys. Delete that line, then run `axion --config
/etc/axion/axion.toml config check`. If it was `true`, the old file was a
bootstrap-only configuration: also configure `[capture] backend` and `interface`
and an `[api] token`, or reinstall with `install.sh --force-config` to generate
a complete Quick Monitor configuration (the existing file is backed up first).

Notes:

- `general.monitor_confidence` defaults to `0.50` and gates both built-in
  monitor labelling and automatic detection-event emission for security-relevant
  findings (`proxy`, `proxy_transport`, `obfuscation`).
- `detection.enabled = false` disables the built-in monitor label and automatic
  detection-event emission. Explicit `log`/`monitor` rules still evaluate and
  emit when matched.
- `capture.backend = "none"` is an explicit API-only deployment. `capture.pcap_file`
  replays one capture with the capture-timestamp clock and one ordered worker;
  replay is label-only.
- `api.token` is optional; when set it must be 12–1024 printable characters.
  Without a token the console/API are read-only (GET plus validation, lint and
  simulation POSTs). A non-loopback bind requires a token unless
  `allow_insecure_remote = true` is set explicitly.
- `api.allowed_hosts` accepts extra `Host` header values (reverse-proxy domains)
  for API and cookie requests; loopback and the bind IP are always accepted.
- Classification analyzes at most 64 KiB (`MAX_INSPECT_BYTES`) per direction
  with bounded reanalysis runs. TCP pending out-of-order segments are capped at
  64 per direction in addition to the byte budget. The small-VPS profile in
  readiness/diagnostics is advisory and never written to config automatically.

Environment overrides: `AXION_CONFIG`, `AXION_API_TOKEN`, `AXION_API_BIND`,
`AXION_INTERFACE`, `AXION_STATE_DIR` and `RUST_LOG`.

## Actions

| Action | Meaning |
|---|---|
| `allow` | Label as allowed and stop evaluating. Under `allow_overrides`, allow rules run before all other rules. |
| `log` | Record/emit an event and keep the label-only decision; no packet effect. |
| `monitor` | Surface matching traffic for monitoring/triage and emit an event when the rule matches or `log = true`. |

There are no `drop`, `reject`, `block` or `enforce` actions, no blocking
mode, and no endpoint policies. No rule action can alter traffic.

`log = true` on any rule (including `allow`) requests an event when that rule
matches. `log` and `monitor` actions always request an event.

## Rule schema

```toml
[[rules]]
name = "log-plaintext-proxies"     # required, unique, <=128 chars
description = "optional text"
enabled = true
priority = 500                     # higher runs first; equal priorities keep file order
action = "log"                     # allow | log | monitor
log = true                         # emit an event when matched
# expires_ms = 1798502400000       # optional absolute Unix ms; skipped after expiry

[rules.match]
src_cidrs = ["192.0.2.0/24"]
dst_cidrs = ["198.51.100.0/24", "2001:db8::/32"]
ports = [443, 8443]                # matches either endpoint port
src_ports = [50000]                # source/client port only
transports = ["tcp"]               # tcp | udp | icmp | icmpv6
protocols = ["socks5", "http-connect", "xray-vless", "trojan-plaintext"]
categories = ["proxy"]             # proxy | proxy_transport | obfuscation | encrypted | http | dns | application
sni = ["*.partner.example", "exact.example"]
dns = ["*.tracker.example"]
tls_ja3 = ["d7720554cd77bf9e8de39b62315becf7"]
tls_ja3s = []
tls_ja4 = []
quic_ja4 = []
direction = "either"               # either | client_to_server | server_to_client
min_confidence = 0.9               # [0, 1]
# max_confidence = 1.0             # [min_confidence, 1]
# min_bytes = 1024
# min_duration_ms = 5000
```

All match clauses are ANDed. Within a list, values are ORed. Empty/omitted
clauses match anything. `ports` checks both endpoints; combine `direction` and
`src_ports` for finer control. `sni` and `dns` are case-insensitive globs
supporting `*` and `?`; a missing SNI/DNS name fails its clause. Fingerprint
selectors accept exact lowercase values emitted in flow reports; a missing
fingerprint fails its selector. `detection.enable_tls_fingerprint` controls all
four fingerprint selectors.

### Time-limited rules

Every rule accepts optional `expires_ms` (absolute Unix milliseconds). When the
engine clock is past the expiry (`now_ms > expires_ms`), the rule is skipped:
Decision Trace records "rule expired (expires_ms passed)". Offline replay uses
capture timestamps. Omitting `expires_ms` means no expiry. Expiry does not
rewrite the config file; delete the rule or restore a config backup to roll it
back.

```toml
[[rules]]
name = "temporary-allow-partner"
priority = 1
action = "allow"
expires_ms = 1798502400000
log = true

[rules.match]
sni = ["*.partner.example"]
```

### Finding-scoped matching vs legacy flow-level rules

When `protocols` and/or `categories` are set, exactly the same finding must
satisfy all protocol selectors, category selectors and the min/max confidence
range. Confidence is never borrowed from an unrelated finding: a flow with a
TLS finding at 0.99 plus a REALITY hypothesis at 0.20 cannot satisfy
`protocols = ["reality-suspected"]` and `min_confidence = 0.90`.

Rules **without** `protocols` or `categories` retain legacy flow-level
semantics: `min_confidence`/`max_confidence` compare against the flow-level
maximum confidence. Decision reason codes record `finding_scoped_match` when a
finding matched and `legacy_flow_level_match` otherwise. `direction` applies to
observed flow direction; `min_bytes`/`min_duration_ms` apply to the whole flow.

The shared protocol registry (`/api/v1/catalog`) exposes stable IDs, families,
observed layers, evidence strength, limitations and default `auto_action_eligible`
metadata. Protocol IDs:

```text
tls, tls-in-connect, http1, http-connect, http-forward, http2, websocket,
websocket-transport, grpc, grpc-transport, dns, quic, socks4, socks5,
socks5-udp, xray-vless, trojan-plaintext, opaque-encrypted-stream,
vmess-suspected (deprecated legacy alias), reality-suspected,
xtls-suspected, wireguard, openvpn, ikev2, ssh, dtls, esp
```

`opaque-encrypted-stream` is the protocol-neutral weak observation for
high-entropy encrypted TCP/UDP streams (VMess, Shadowsocks AEAD/2022, encrypted
VLESS/Trojan or benign encrypted data). Its confidence is capped at 0.22, is
never `auto_action_eligible`, and uses no port score. Rules referencing
`vmess-suspected` compile as `opaque-encrypted-stream` selectors
(`legacy_aliases` in the catalog); new deployments should use
`opaque-encrypted-stream`. No `shadowsocks-suspected` finding is emitted.

Categories: `proxy`, `proxy_transport`, `obfuscation`, `encrypted`, `http`,
`dns`, `application` (the `application` category holds metadata-only findings
for FTP, SMTP, IMAP, POP3, NTP, DHCP, TFTP, SNMP, SMB, RDP, VNC, Telnet, SIP,
RTSP, MQTT, Redis, Memcached, MySQL, PostgreSQL and STUN and is never
auto-monitored at default thresholds).
`dns`. Only complete, deterministic direct-proxy findings in `proxy` with
`auto_action_eligible = true` carry that metadata flag (for example complete
SOCKS4/5, HTTP CONNECT, plaintext VLESS/Trojan). In this detection-only build
the flag is informational and never triggers an automatic action; incomplete or
truncated CONNECT headers are never eligible. `auto_action_eligible` is retained
in findings, catalog and Decision Trace/provenance.

## Precedence

1. Global `policy.allowlist_cidrs` (if either endpoint matches) -> `allow`
   (`global_allowlist`).
2. If `allow_overrides = true` (default): enabled, non-expired `allow` rules by
   descending priority -> `allow` (`rule_match`).
3. Remaining enabled, non-expired rules (or all rules when
   `allow_overrides = false`) by descending priority. First match wins.
4. If `detection.enabled = true`: the strongest finding in `proxy`,
   `proxy_transport` or `obfuscation` with confidence `> 0` and
   `confidence >= general.monitor_confidence` -> `monitor` via
   `builtin:monitor-suspicion`, reason code `builtin_monitor`, reporting the
   matched protocol and per-finding confidence.
5. Otherwise default `allow`: matched rule `null`, reason
   "no rule matched; default allow applies", reason code `default_allow`.

Equal priorities preserve file order. A failed reload leaves the prior config
active. Built-in monitor never changes packet handling and never drops traffic.

## Examples

Allow a partner before any other rule (with `allow_overrides = true`):

```toml
[[rules]]
name = "allow-partner"
priority = 1
action = "allow"

[rules.match]
sni = ["*.partner.example"]
```

Surface decoded plaintext proxy handshakes for review:

```toml
[[rules]]
name = "log-plaintext-proxies"
priority = 500
action = "log"
log = true

[rules.match]
protocols = ["socks5", "socks4", "http-connect", "xray-vless", "trojan-plaintext"]
min_confidence = 0.9
```

Monitor QUIC metadata above 0.8:

```toml
[[rules]]
name = "monitor-quic"
priority = 20
action = "monitor"
log = true

[rules.match]
protocols = ["quic"]
min_confidence = 0.8
```

Monitor weak opaque encrypted streams explicitly (they stay below the default
0.50 built-in threshold and are never attributed to VMess or Shadowsocks):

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

Monitor a TLS fingerprint:

```toml
[[rules]]
name = "observe-tls-fingerprint"
action = "monitor"

[rules.match]
tls_ja3 = ["d7720554cd77bf9e8de39b62315becf7"]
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

Monitor WireGuard/SSH/VPN metadata without claiming inner payload visibility:

```toml
[[rules]]
name = "monitor-vpn-metadata"
priority = 30
action = "monitor"

[rules.match]
protocols = ["wireguard", "ssh"]
categories = ["encrypted"]
min_confidence = 0.7
```

## Reload and console/API edits

- `SIGHUP` or `POST /api/rules/reload` re-reads the same config path through the
  runtime, validating and atomically swapping policy/rules/thresholds.
  Validation or compilation errors return HTTP 400 and leave the old policy
  untouched. Expired rules remain in the stored config but are skipped at
  evaluation time.
- Console/API edits (`PUT /api/v1/config`, `PUT /api/v1/rules`,
  `PUT /api/v1/policy`, individual rule CRUD, capture configure) validate and
  compile first, check the optimistic policy version, back up the previous file
  and write atomically. Invalid drafts keep the previous policy active; stale
  concurrent edits return HTTP 409.
- `PUT /api/v1/policy` and `PUT /api/v1/rules` accept optional
  `monitor_confidence` and `detection_enabled`; there is no
  `auto_block_confidence` or endpoint-policy field. Candidate
  `detection_enabled` also keeps explicit rules evaluating but disables the
  built-in monitor label.
- Hot-applied: `[[rules]]`, `[policy]` (`allow_overrides`, `allowlist_cidrs`),
  `general.monitor_confidence`, `detection.enabled`. Restart-required (reported
  in `restart_required`): capture, API, telemetry sampling/rate-history and
  engine limits (`worker_threads`, `max_flows`, fragment/reassembly/event
  limits), and `general.log_level`.
- The catalog (`GET /api/v1/catalog`) exposes `actions` (`allow`, `log`,
  `monitor`), `transports`, `directions`, `protocols`, `protocol_registry`,
  `legacy_aliases`, `proxy_coverage`, `categories`, `finding_fields` and
  `match_fields`/`match_semantics`.
- `axion rules validate` performs the same compile without a daemon.
