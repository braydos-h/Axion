# Security model and hardening

## Threat model

Axion consumes hostile packet data and exposes an optional local management API
and operator console. It is passive and detection-only: it does not execute
captured payloads, resolve names, alter traffic, configure firewalls or make
outbound network calls. The main risks are parser memory safety/DoS,
unauthorized policy/config changes, credential disclosure through config/log/
diagnostic responses, installer asset tampering, and browser-based localhost
attacks (DNS rebinding/CSRF).

Passive capture sees traffic present on the configured interface, including
internet-origin traffic that reaches it. A loopback management bind only limits
API access. A sensor only observes traffic traversing the selected interface/
host; it cannot see traffic between other hosts unless this host forwards or
mirrors it.

## Installer and local artifacts

- `install.sh` is standalone with no embedded release archive, release key or
  network download path. It installs a local `--binary`, local `--archive`, or a
  binary built locally from source with Cargo. There is no signed-manifest
  publication workflow in this tree and no `--update`/`--rollback` command.
  Verify the provenance/integrity of any archive or binary you pass via your
  own trusted channel.
- Quick Monitor writes the generated management token only to
  `/etc/axion/axion.toml` (`0640 root:axion`) and a root-only operator copy
  `/etc/axion/axion.token` (`0600 root:root`). It never prints, logs, puts
  tokens in URLs/arguments/history/screenshots/diagnostics, or passes them on
  command lines. Configured/setup management tokens must be 12–1024 printable
  characters.
- The installed binary is `0755 root:root`; setuid/setgid/sticky and group/
  world write bits are not inherited. Reinstalls preserve existing config
  unless `--force-config` is passed. Previous binary/config/unit/man snapshots
  are written under root-only `/var/lib/axion-install-backups/<timestamp>/`
  (mode `0700 root:root` where supported), outside the service-writable state
  directory.
- `--uninstall --purge` removes config, runtime state and user/group only with
  explicit confirmation/`--yes`, and first writes a root-only `0600` backup
  archive under `/root/` containing `/etc/axion` and `/var/lib/axion`; purge
  refuses to proceed if that backup cannot be created. Uninstall without purge
  keeps config/state.
- The packaged unit runs `axion --config /etc/axion/axion.toml start` as the
  dedicated `axion` user and grants only `CAP_NET_RAW`. It never grants
  `CAP_NET_ADMIN` and never installs nftables/NFQUEUE rules or packages.

## Parser and memory safety

- Input sizes are bounded at every layer (packet, fragment cache, reassembly
  cap, parser caps, DNS/TLS/HTTP/QUIC frame counts). Classification analyzes
  at most `MAX_INSPECT_BYTES` (64 KiB) per direction with bounded reanalysis
  runs (256 for incomplete/short flows, then growth-gated); UDP retains a
  bounded length window plus flattened prefix per direction without duplicating
  every datagram's bytes.
- Parsers use slice indexing only after explicit length checks. IPv4 IHL/total
  length, IPv6 extension lengths, TCP data offset, UDP length, TLS handshake
  sizes, DNS pointers, HTTP header lengths and pcap record lengths are all
  validated. pcapng interface blocks are capped at 64.
- The packet, flow reassembly, protocol and DPI modules forbid unsafe Rust.
  Unsafe code is confined to OS FFI (AF_PACKET, libpcap dynamic loading,
  diagnostics interface/capability helpers, `/proc` clock ticks and Linux
  `getrandom`) with documented pointer/lifetime invariants.
- Truncated captures stay out of IP fragment reassembly. Conflicting IPv4
  overlaps, nonduplicate IPv6 overlaps and inconsistent final lengths discard
  the set. Fragment expiry scans are throttled to `timeout / 4` with incremental
  accounting, and dropped fragments are counted in `fragment_drops`. Contiguous
  and queued TCP data share one byte budget per direction, with at most 64
  queued segments. Overflow clears pending data and marks the stream truncated.
- Flow/event/rate/fragment/capture queues, auth sessions (64), live SSE status
  streams (32; excess returns `503 stream_limit`), log/audit rings, PCAP jobs
  and diagnostics are bounded and evict/drop with counters rather than growing
  without limit. Flow capacity eviction batches down to a 90% low watermark
  under an eviction lock and re-checks freshness so recently touched flows are
  not removed; tuple reuse check/reset is atomic; `finalized_dropped`,
  `events_dropped`, `fragment_drops` and `flow_reuses` are exposed. Capture uses
  non-blocking queue sends (full queue drops/counts immediately), and kernel
  AF_PACKET/libpcap drops are sampled into `capture_drops`. PCAP/inspect reports
  bound both `flows` and `flow_records` by the requested limit and expose
  `finalized_total`/`finalized_dropped`; Packet Explorer retains at most the
  first 1,000 metadata observations.
- The QUIC Initial decoder uses only public RFC 9001 keys and authenticated
  AES-GCM; authentication failure simply yields metadata-only classification.

## Privilege model

- Passive capture needs `CAP_NET_RAW` only (or root).
- The management API defaults to loopback and can require a management token;
  non-loopback without a token is rejected unless `api.allow_insecure_remote =
  true` is explicitly set.
- The console/static assets contain no secrets or live data. `/api/*` data and
  mutations are protected as described below.
- `axion inspect --pcap FILE --serve` is always loopback-only, label-only and
  read-only (loaded `api.token` is cleared, mutations rejected).
- Do not expose the API directly to the Internet; use SSH tunneling or an
  authenticated reverse proxy with TLS. Axion's own HTTP server is plaintext.
  When serving via a reverse-proxy hostname, list it in `api.allowed_hosts` and
  set `api.cookie_secure = true` behind TLS.

## Authentication and browser protections

- **Tokenless read-only mode:** without `api.token`, GET/HEAD endpoints and the
  side-effect-free POSTs (`/api/v1/config/validate`, `/api/v1/rules/lint`,
  `/api/v1/rules/simulate`, `/api/v1/readiness/test`) work; every state-changing
  request returns `403 read_only`, except direct-loopback first-boot setup
  below.
- **First-boot setup:** while `general.setup_wizard` is true (the explicit
  `--profile api-only`/bootstrap path), `POST /api/v1/setup/apply` is
  additionally accepted without a token, but only from a **direct loopback
  connection**: loopback TCP peer, explicit loopback `Host` header (`localhost`,
  `127.0.0.0/8`, `::1`), and no reverse-proxy forwarding headers (`Forwarded`,
  `X-Forwarded-*`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, etc.). A
  local reverse proxy with an allowed external Host or forwarding headers is
  rejected so it cannot complete setup on a remote client's behalf. The request
  accepts only `interface`, `backend`, `promiscuous`, `api_bind` and
  `api_token`; it validates the config, writes atomically, starts passive
  capture as selected and clears the flag. A capture start failure restores the
  previous configuration and keeps the wizard open. A management token chosen in
  the wizard must be at least 12 characters, is installed in the running server
  immediately, and is never returned by the API. Quick Monitor installs a
  complete passive config (`setup_wizard = false`) with its token in restricted
  files and never exposes tokenless setup mutation. See
  [CONSOLE.md](CONSOLE.md#first-boot-setup).
- **Readiness visibility probe:** `POST /api/v1/readiness/test` sends a bounded
  harmless UDP probe (<=3 small datagrams to the RFC 5737 documentation address
  or loopback discard port), only reports whether engine packet counters changed
  and never scans third-party hosts or proves paths outside the selected
  interface. It is a read-only POST allowed in tokenless read-only mode because
  it does not mutate configuration or capture state.
- **Token mode:** every other `/api/*` request needs `X-Axion-Token`,
  `Authorization: Bearer`, or a valid `axion_session` cookie. Token comparison is
  constant-time over SHA-256 digests. Configuration validation and setup require
  at least 12 characters for `api.token`.
- **Browser sessions:** `POST /api/v1/session` exchanges the token for a random
  256-bit `axion_session` cookie (`HttpOnly; SameSite=Strict; Path=/`, 8-hour
  idle TTL, `Secure` when `api.cookie_secure = true`) and a random CSRF token.
  The management token is never stored in browser storage. Unsafe cookie
  requests require a matching `X-Axion-CSRF` header. Sessions are capped at 64
  with LRU eviction. Login allows 10 failures per minute per peer and tracks at
  most 4,096 peers. Login bodies must arrive within 10 seconds.
- **Host/Origin checks:** all data/control routes reject foreign `Host` headers
  (loopback names, the bind IP, literal-IP hosts for wildcard binds and
  `api.allowed_hosts` are accepted), preventing DNS-rebinding reads even in
  read-only mode. This includes `/api/v1/session`; only `/api/health` and static
  assets are exempt. Cookie-authenticated unsafe requests and login require a
  matching Origin when present. Bearer-token scripts are not subject to CSRF but
  still need an allowed Host. Random session/CSRF/ID values come from the OS
  CSPRNG and random generation fails closed instead of using time/PID fallback.
- **Request limits/headers:** request body limit (`api.request_body_limit`),
  dedicated 64 MiB streamed PCAP upload limit (5-minute upload timeout), no CORS
  headers, CSP without inline scripts, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`,
  `Cache-Control: no-store` on `/api/*`.
- **Secrets:** `api.token` is redacted in config responses
  (`__AXION_REDACTED__`) and diagnostics bundles and omitted from log fields/
  messages. Secret-bearing config files are written owner-only (`0600`).
  Changing `api.token` through the console requires a process restart before the
  new token is accepted; the current token remains active until then. The setup
  wizard token takes effect immediately.

## Config/policy write safety

- Console/API mutations validate and compile the full config/rules before
  writing. Config writes are atomic (private temp file + rename), refuse
  symlinks, preserve file mode, and create an owner-only backup in the state
  directory. Optimistic concurrency (`expected_version`) rejects stale writes.
- Failed writes/compiles restore the previous file and keep the active policy.
  Rule CRUD captures the version before reading the candidate so concurrent
  edits produce a conflict instead of a lost update. Rule/config/backup actions
  are audited.
- `api.token` in the raw config editor is replaced by a placeholder and restored
  from the config-file token (not an environment override) on save. Backups can
  contain secrets and are created with owner-only permissions; treat the state
  directory accordingly.
- `SIGHUP`/`POST /api/rules/reload` validates and swaps policy/rules/thresholds
  through the runtime and audits the operation. Capture, API, telemetry and
  engine-limit changes report `restart_required` rather than half-applying.
- There are no endpoint policies, blocklists, custom default actions or
  traffic-blocking controls to manage.

## Management API hardening

- Single-operator model; no multi-user RBAC. Put remote access behind a TLS
  reverse proxy or SSH tunnel and list the proxy hostname in
  `api.allowed_hosts`.
- Consistent `{error, code, details}` errors; strict JSON content type on JSON
  mutations.
- Policy simulation, lint and config validation are side-effect-free and bounded
  (max 1,000 flows evaluated, 200 items returned, 64 MiB uploads).
- PCAP Lab streams uploads to owner-only files inside the state directory (or a
  private per-process temp directory). Uploads have five minutes to finish, and
  uploads and analysis workers share two active slots. The console retains at
  most 20 jobs for one hour. Temporary captures are removed after processing or
  when an upload is interrupted. Reports return metadata/decoded header fields
  and conservative sequence observations, never raw payload bytes.
- Audit trail is append-only JSONL (rotated at startup and in-process when the
  active file exceeds 10 MiB) plus an in-memory ring; log ring and diagnostics
  bundle redact credential-like values. Diagnostics omit tokens but still
  contain addresses, SNI/DNS names, host memory/small-VPS profile and evidence —
  treat them as sensitive operational data.
- No remote shell/code execution or arbitrary path reads. File access is limited
  to the configured config path, state directory backups (validated names), and
  uploaded PCAP temp files.

## Detection limits as security boundaries

Do not treat heuristic labels as cryptographic identification:

- VLESS/Trojan/VMess/Shadowsocks (AEAD-2017/2022) and REALITY/XTLS inside TLS
  or AEAD are opaque; encrypted proxy streams cannot be reliably attributed to a
  specific protocol without keys.
- `opaque-encrypted-stream` (high-entropy TCP/UDP, bounded and port-independent,
  confidence <=0.22), `reality-suspected` (0.15–0.28), `xtls-suspected` (0.15)
  and WebSocket/gRPC transport scores (0.30–0.32) can have false positives and
  stay below the default 0.50 monitor threshold. Legacy `vmess-suspected` rules
  migrate to `opaque-encrypted-stream`; no `shadowsocks-suspected` finding is
  fabricated.
- Complete deterministic direct-proxy findings carry `auto_action_eligible`
  metadata, but this detection-only build never acts on it automatically.
  Built-in labelling (`builtin:monitor-suspicion`) is monitor-only; explicit
  rules are also label-only (`allow`, `log`, `monitor`). No rule or finding
  blocks, drops or rejects traffic.
- ECH/DoH/DoT hide names; QUIC beyond Initial is encrypted. WireGuard protocol
  recognition sees only the outer handshake; there is no VPN ingress/decryption
  feature.

## Logging and privacy

- Detection events include endpoints, ports, SNI/DNS names, structured
  findings, evidence and rule decision. Event history is in memory unless
  exported through the API.
- Axion does not ship captured payloads to the API/console; flows store
  metadata, evidence and bounded handshake prefixes for classification, not a
  replayable packet store. Redaction happens at collection/serialization
  boundaries: proxy authentication values, SOCKS user IDs, VLESS identifiers,
  Trojan secrets, cookies, authorization headers, full URLs with queries and raw
  payloads are never persisted in ordinary logs, findings, events, exports,
  reports or diagnostics. HTTP absolute-form targets and SNI/DNS names remain
  sensitive metadata; treat diagnostics/exports accordingly.
- Confidence scores are ranking aids until calibrated, not proof of malicious
  intent. Structured finding limitations and "what this does not prove" notes
  are preserved in Decision Trace/API so heuristic findings cannot be
  misrepresented as decrypted payload.
- Backups and audit state persist in the owner-only state directory (`0700`).
  The sample systemd unit creates `/var/lib/axion` via `StateDirectory=axion`
  (mode 0700); installer snapshots are root-only under
  `/var/lib/axion-install-backups`. Detection-quality/accuracy imports and
  false-positive feedback stay in browser memory/local storage; they are never
  uploaded or used as ground truth.

## Reporting vulnerabilities

Use the repository's GitHub Security Advisory feature (see root
[SECURITY.md](../SECURITY.md)) rather than a public issue for memory-safety,
auth bypass or privilege-escalation reports. Include a reproducer pcap if
possible, the exact commit, configuration (redacted), kernel and privileges.

## Known hardening gaps

- No seccomp/landlock profile in the sample systemd unit; add one for your
  environment after validating needed syscalls (AF_PACKET/netlink).
- No TLS on the management API itself; terminate TLS in a local reverse proxy
  and set `api.cookie_secure = true` plus `api.allowed_hosts`.
- Parser test coverage includes bounded AddressSanitizer fuzz campaigns. The
  classification code remains outside the scope of formal verification. See
  [Parser fuzzing](TESTING.md#parser-fuzzing).
- Console config editing requires `/etc/axion` writable by the service user;
  the packaged unit includes `ReadWritePaths=/etc/axion` by default. Remove it
  (and keep `/etc/axion` root-owned `0750`) for read-only deployments where
  configuration is managed externally; browser setup/console saves then fail.
- Passive capture is only as complete as the selected interface/mirror and the
  bounded queues; capture drops and truncation counters are visible, and
  readiness reports degraded visibility.
- Installer builds/installs local artifacts only; there is no signed release
  manifest verification workflow in this detection-only tree. Verify local
  binaries/archives through your own trusted channel.
