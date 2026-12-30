# Security model and hardening

## Threat model

Axion consumes hostile packet data and exposes an optional local management API
and operator console, plus an optional WireGuard ingress that terminates remote
clients when explicitly enabled.
It does not execute captured payloads, resolve names, or
fetch external data unless an operator explicitly configures an alert webhook or
the optional Pi-hole integration.
The main risks are parser memory safety/DoS, accidental traffic black-holing,
unauthorized policy changes, credential disclosure through config/log
responses, installer supply-chain spoofing, and browser-based localhost attacks
(DNS rebinding/CSRF).

Passive capture sees traffic present on the configured interface, including
internet-origin traffic that reaches it. A loopback management bind only limits
API access. Inline inspection sees traffic selected by the host's NFQUEUE rules.
When WireGuard capture is enabled, Axion can inspect decrypted peer traffic on
the tunnel interface.

## Installer and release verification

- `install.sh` is a standalone release asset that embeds the release public key
  (matching `packaging/release-key.pub`) and resolves a pinned version. It
  verifies a signed Ed25519 manifest covering version, architecture, filename,
  size and SHA-256 before extracting, then validates safe archive members (no
  absolute paths, `..`, symlinks/hardlinks/devices) and ELF machine metadata.
  Bad signature/digest/version/architecture/filename/size fails non-zero before
  any system change. `SHA256SUMS` alone is integrity/transport only, not release
  identity; the bootstrap `install.sh` digest is published in the same
  co-hosted `SHA256SUMS` as the archives, so a bootstrap fetched beside a
  tampered archive/checksum file cannot authenticate itself. Fetch `install.sh`
  over a trusted channel (or independently verify its digest) and verify the
  signed manifest for the archive; `--release-key` overrides trust only when
  supplied explicitly by the operator. The private signing key is never
  committed or placed in the repository; test keys are generated outside the
  tree. In the release workflow the staged signing key is deleted immediately
  after signing (trap cleanup) and an `if: always()` step removes the staged
  signing directory.
- Quick Monitor writes the generated management token only to
  `/etc/axion/axion.toml` (`0640 root:axion`) and a root-only operator copy
  `/etc/axion/axion.token` (`0600 root:root`), uses a lock (`/run/lock`, no
  predictable `/tmp` fallback; symlink checks), private temporary storage,
  root-owned staging parents for root files, exact ownership/modes and atomic
  replacement, and never prints, logs, puts tokens in URLs/arguments/history/
  screenshots/diagnostics, or starts legacy enforce configs by surprise.
  Configured/setup management tokens must be at least 12 characters. The
  installed binary is always `0755 root:root`; setuid/setgid/sticky and
  group/world write bits are never inherited. Reinstall/update preserves
  existing config; known-good snapshots live under
  root-only `/var/lib/axion-install-backups` (`0700 root:root`, verified
  non-symlink/root-owned/not group- or world-writable, outside the
  service-writable state directory). Snapshot directories are validated and
  symlinked snapshot entries or a symlinked backup root are refused, including
  for staged backup/rollback. Snapshots support explicit rollback and automatic
  rollback on failed health checks.
- `--uninstall --purge` removes config, runtime state, installer snapshots
  (`/var/lib/axion-install-backups`) and user/group only with explicit
  confirmation/`--yes`, and first writes a root-only `0600` backup archive
  under `/root/` containing them; purge aborts/fails if that backup archive
  cannot be created. Uninstall without purge keeps config, state and installer
  snapshots.
- The packaged unit starts with `ExecStart=/usr/local/bin/axion --config
  /etc/axion/axion.toml start` (no forced `--mode`), grants only `CAP_NET_RAW`
  for passive monitor, and adds `CAP_NET_ADMIN` (+
  `ProtectKernelTunables=false` for WireGuard NAT) only for configurations that
  need them. The installer never installs nftables/NFQUEUE rules or packages.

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
- The packet, flow reassembly, protocol, and DPI modules forbid unsafe Rust.
  Unsafe code is confined to OS
  FFI (AF_PACKET, libpcap dynamic loading, NFQUEUE netlink, WireGuard generic
  netlink, diagnostics interface/capability helpers, `/proc` clock ticks, and
  Linux `getrandom`) with documented pointer/lifetime invariants.
- Truncated captures stay out of IP fragment reassembly. Conflicting IPv4
  overlaps, nonduplicate IPv6 overlaps, and inconsistent final lengths discard
  the set. Fragment expiry scans are throttled to `timeout / 4` with incremental
  accounting, and dropped fragments are counted in `fragment_drops`. Contiguous
  and queued TCP data share one byte budget per direction, with at most 64
  queued segments. Overflow clears pending data and marks the stream truncated.
- Flow/event/rate/fragment/capture queues, auth sessions (64), live SSE status
  streams (32; excess returns `503 stream_limit`), log/audit rings, alerts/
  deliveries, PCAP jobs and diagnostics are bounded and evict/drop with counters
  rather than growing without limit. Flow capacity eviction batches
  down to a 90% low watermark under an eviction lock and re-checks freshness so
  recently touched flows are not removed; tuple reuse check/reset is atomic;
  `finalized_dropped`, `events_dropped`, `fragment_drops` and `flow_reuses` are
  exposed. Capture uses non-blocking queue sends (full queue drops/counts
  immediately), and kernel AF_PACKET/libpcap drops are sampled into
  `capture_drops`. PCAP/inspect reports bound both `flows` and `flow_records` by
  the requested limit and expose `finalized_total`/`finalized_dropped`.
- The QUIC Initial decoder uses only public RFC 9001 keys and authenticated
  AES-GCM; authentication failure simply yields metadata-only classification.

## Privilege model

- Passive capture needs `CAP_NET_RAW` only.
- Inline NFQUEUE needs `CAP_NET_ADMIN` (or root). This is a high-impact
  capability; use a dedicated service user plus systemd ambient capabilities.
- WireGuard ingress needs `CAP_NET_ADMIN` (interface, keys, NAT, IPv4
  forwarding) plus `CAP_NET_RAW` when capturing decrypted traffic, `ip`, and
  `nft` for NAT. It is disabled by default; see
  [WireGuard ingress](#wireguard-ingress).
- The management API defaults to loopback and can require a management token;
  non-loopback without a token is rejected unless `api.allow_insecure_remote =
  true` is explicitly set.
- The console/static assets contain no secrets or live data. `/api/*` data and
  mutations are protected as described below.
- `axion inspect --pcap FILE --serve` is always loopback-only, monitor-only and
  read-only (loaded `api.token` is cleared, mutations rejected).
- Do not expose the API directly to the Internet; use SSH tunneling or an
  authenticated reverse proxy with TLS. Axion's own HTTP server is plaintext.
  When serving via a reverse-proxy hostname, list it in `api.allowed_hosts` and
  set `api.cookie_secure = true` behind TLS.

## Authentication and browser protections

- **Tokenless read-only mode:** without `api.token`, GET/HEAD endpoints and the
  pure validation/simulation POSTs (`/api/v1/config/validate`,
  `/api/v1/rules/lint`, `/api/v1/rules/simulate`) work; every state-changing
  request (except isolated `/api/demo/*` on demo-enabled servers) returns
  `403 read_only`.
- **First-boot setup:** while `general.setup_wizard` is true (the explicit
  `--profile api-only` bootstrap path), `POST /api/v1/setup/apply` is
  additionally accepted without a token, but only from a **direct loopback
  connection**: loopback TCP peer, explicit loopback `Host` header (`localhost`,
  `127.0.0.0/8`, `::1`), and no reverse-proxy forwarding headers
  (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `CF-Connecting-IP`,
  `True-Client-IP`, etc.). A local reverse proxy with an allowed external Host
  or forwarding headers is rejected so it cannot complete setup on a remote
  client's behalf. It validates all input (including capture
  backend/interface so Quick Monitor cannot inherit `backend = "none"`),
  writes the config atomically, starts the chosen data path and clears the
  flag; a data-path startup failure restores the previous configuration and
  keeps the wizard open. Afterwards the exception disappears. A management
  token chosen in the wizard must be at least 12 characters, is installed in
  the running server immediately, but is shown only in the wizard and never
  returned by the API. Setup responses exclude tokens, passwords and WireGuard
  private keys. Quick Monitor installs a complete monitor config
  (`setup_wizard = false`) with its token in restricted files and never
  exposes tokenless setup mutation. See
  [CONSOLE.md](CONSOLE.md#first-boot-setup).
- **Readiness visibility probe:** `POST /api/v1/readiness/test` sends a
  bounded harmless UDP probe (<=3 small datagrams to RFC 5737 documentation
  address or loopback discard port), requires management auth when a token is
  configured, and only reports whether engine packet counters changed; it never
  scans third-party hosts or proves paths outside the selected interface.
- **Token mode:** every other `/api/*` request needs `X-Axion-Token`,
  `Authorization: Bearer`, or a valid `axion_session` cookie. Token comparison
  is constant-time over SHA-256 digests. Configuration validation and setup
  require at least 12 characters for `api.token`.
- **Browser sessions:** `POST /api/v1/session` exchanges the token for a random
  256-bit `axion_session` cookie (`HttpOnly; SameSite=Strict; Path=/`, 8-hour
  idle TTL, `Secure` when `api.cookie_secure = true`) and a random CSRF token.
  The management token is never stored in browser storage. Unsafe cookie
  requests require a matching `X-Axion-CSRF` header. Sessions are capped at 64
  with LRU eviction. Login allows 10 failures per minute per peer and tracks
  at most 4,096 peers. Login bodies must arrive within 10 seconds.
- **Host/Origin checks:** all data/control routes reject foreign `Host` headers
  (loopback names, the bind IP, literal-IP hosts for wildcard binds, and
  `api.allowed_hosts` are accepted), preventing DNS-rebinding reads even in
  read-only mode. This now includes `/api/v1/session` (login/session status);
  only `/api/health` and static assets are exempt. Cookie-authenticated unsafe
  requests and login require a matching Origin when present. Bearer-token
  scripts are not subject to CSRF but still need an allowed Host. Random
  session/CSRF/ID values come from the OS CSPRNG (`getrandom` on Linux) and
  random generation fails closed instead of using a time/PID fallback.
- **Request limits/headers:** request body limit (`api.request_body_limit`),
  dedicated 64 MiB streamed PCAP upload limit, no CORS headers, CSP without
  inline scripts, `X-Frame-Options: DENY`, `nosniff`,
  `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`,
  `Cache-Control: no-store` on `/api/*`.
- **Demo-only mode (`axion demo`):** default-deny for every non-GET/HEAD route
  outside `/api/demo/*`, returning `403 demo_read_only`.
- Tokens/secrets (including `integrations.pihole.password`) are redacted in
  config responses (`__AXION_REDACTED__`), diagnostics bundles, alert config
  responses and log fields/messages. Secret-bearing config files are written
  owner-only (`0600`).
  Changing `api.token` through the console requires a process restart before
  the new token is accepted; the current token remains active until then.

## External integrations (Pi-hole)

The optional Pi-hole v6 integration is read-only and isolated from the packet
path:

- **Opt-in and optional:** disabled by default; Axion operates normally if it is
  disabled, unreachable or misconfigured. Polling runs on a dedicated bounded
  worker and never holds flow locks or blocks packet/NFQUEUE processing.
- **Outbound request safety:** only operator-configured `http`/`https` base URLs
  are accepted. Embedded userinfo (`user:pass@host`), query strings, fragments
  and `..` path traversal are rejected. TLS certificate verification is always
  enabled (rustls + webpki roots) with no insecure-certificate option; redirects
  are rejected (`redirects(0)`) so session credentials cannot be forwarded.
  HTTP is allowed for local deployments but flagged as unencrypted in health;
  use HTTPS or a trusted local path.
- **Credential/session handling:** prefer `AXION_PIHOLE_PASSWORD` or a protected
  config file; config files containing secrets are written owner-only (`0600`).
  Passwords/SIDs are never logged, serialized into health responses, returned by
  the browser or included in diagnostics/config responses/backups displayed
  through API. Config redaction covers both `api.token` and
  `integrations.pihole.password` via `__AXION_REDACTED__`. Sessions use the
  `X-FTL-SID` header (not cookies), renew before expiry and retry once on 401.
- **Bounded resources/input validation:** 2 MiB response cap, configurable
  request timeout (1–60 s), interval (2–3600 s), bounded query cache
  (`max_cached_queries`), history/top/upstream/query-type limits, bounded
  correlation scan/output limits, one worker thread (sequential requests).
  External JSON is validated and normalized; malformed required fields fail the
  poll rather than fabricating values; failures use exponential backoff capped
  at 300 s and retain stale snapshots with a `stale` flag.
- **Read-only guarantee:** Axion only performs `POST /api/auth` (session) and
  read-only `GET` requests. The integration never modifies Pi-hole blocklists,
  DNS settings or host firewall rules.
- **Management authorization:** all integration endpoints sit under the normal
  auth middleware. Configured `api.token` is required for every `/api/*`
  request; without a token GETs are read-only and test/config/refresh mutations
  return `403 read_only`; demo-only mode blocks production management routes.
  Config updates are validated/audited and applied safely at runtime.
- **DNS correlation:** results are supporting evidence only with explicit
  `confirmed`/`inferred` labels, evidence and caveats. Correlation is never
  part of rule evaluation, automatic blocking or NFQUEUE verdicts. Resolved IP
  evidence comes only from DNS answers observed by Axion, never fabricated from
  Pi-hole query records.
- **Demo mode:** `axion demo` makes no external calls and forces real
  integrations disabled. Simulated Pi-hole data is deterministic and labelled
  `simulated: true`, `source: "demo_simulated"` and `DEMO DATA`.

## WireGuard ingress

The optional WireGuard ingress is a network service and a privileged control
surface; treat it accordingly:

- **Opt-in, off by default.** `[wireguard] enabled = false`; `axion inspect`,
  `inspect --serve` and `axion demo` force it disabled. Enabling it requires
  `CAP_NET_ADMIN` (and `CAP_NET_RAW` for capture), so run it only on hosts where
  you intend to expose a VPN.
- **Key handling:** the server private key and each peer's client private key
  are generated from `/dev/urandom` and persisted only in
  `$AXION_STATE_DIR/wireguard.json`, written atomically with mode `0600`.
  Private keys never enter `axion.toml`, status/peer APIs, diagnostics, logs or
  audit summaries. `wireguard.json` is a secret: protect the state directory,
  and treat client `.conf` files as credentials.
- **Client config exposure:** generated client configs contain the peer private
  key. They are returned once at peer creation (an authenticated mutation when
  a token is configured) and from `GET /api/v1/wireguard/peers/{id}/config`,
  which explicitly rejects unauthenticated (`auth.via == "none"`) access with
  `403 forbidden`; responses are `Cache-Control: no-store` attachments. Do not
  paste configs into untrusted channels.
- **Input validation:** interface name (≤15 chars), endpoint host (hostname or
  IP literal, no scheme/port), subnet/prefix and peer IPv4 addresses are
  validated; peers must be inside the subnet, not the server/network/broadcast
  address, unique and capped at 128. Peer names are 1–64 printable characters.
  Endpoint Host-header fallback rejects loopback/unspecified addresses so a
  client config cannot silently target the console's own loopback.
- **Kernel interaction:** interface operations use fixed `ip` argument vectors
  (no shell) and netlink encodes bounded attributes; the interface name comes
  from validated config, never a request string. A pre-existing non-WireGuard
  interface is refused rather than reconfigured/destroyed.
- **NAT scope:** Axion manages only its own `inet axion_wireguard` table and
  restores `net.ipv4.ip_forward` to `0` only if it changed it from `0`. It never
  edits other nftables tables. Review your host forwarding policy; enabling NAT
  intentionally routes tunnel clients to the outside world.
- **Forwarding/inspection bypass:** WireGuard clients are a remote ingress path
  to your network. Firewall what the tunnel can reach, and remember that inline
  NFQUEUE rules on the physical interface do not automatically see
  WireGuard-inner traffic (Axion's passive pipeline inspects it when
  `capture_traffic = true`).

## Config/policy write safety

- Console/API mutations validate and compile the full config/rules before
  writing. Config writes are atomic (private temp file + rename), refuse
  symlinks, preserve file mode, and create an owner-only backup in the state
  directory. Optimistic concurrency (`expected_version`) rejects stale writes.
  Raw console applies show changed sections/security warnings and arm
  enforcement only through a dedicated confirmation; failed applies stay in the
  modal with the error.
- Failed writes/compiles restore the previous file and keep the active policy.
  If mode activation fails after a write, the previous file and snapshot are
  restored. Rule CRUD captures the version before reading the candidate so
  concurrent edits produce a conflict instead of a lost update.
- `api.token` in the raw config editor is replaced by a placeholder and
  restored from the config-file token (not an environment override) on save.
  Backups can contain secrets and are created with owner-only permissions;
  treat the state directory accordingly.
- `SIGHUP`/legacy reload validates and swaps policy/rules/thresholds/mode/dry-run
  through the runtime and audits the operation.

## Endpoint policies

`[[endpoint_policies]]`/`/api/v1/endpoint-policies` require authenticated
management access for mutations, validate ids/CIDRs/ports/actions/provenance/
expiry, write atomically with backup, and audit enrollment and rollback
(`endpoint_policy.enroll`, `endpoint_policy.rollback`). They explicitly deny
enrolled endpoints and are kept separate from protocol detection (reason code
`no_protocol_detection_credit`); they never infer or claim what protocol ran
inside an encrypted connection. Disabled/expired entries are inert. Explicit
ALLOW rules/global allowlist precedence is preserved when `allow_overrides` is
on.

## Enforcement safety

- Passive capture cannot enforce; status/console make this explicit. The
  installed unit does not force mode; configured vs effective vs restart-pending
  mode is visible in status/readiness/console.
- `mode = "enforce"` requires an NFQUEUE backend; Axion refuses to start if it
  cannot bind the queue.
- `scripts/install-nfqueue.sh` owns only a named `inet axion*` table, validates
  atomic nft changes, snapshots the prior table, refuses unrelated or externally
  modified tables (structural hash; a missing/empty owner hash is rejected),
  bypasses loopback and **destination** management ports only (no `tcp sport`
  exemption), and supports explicit rollback plus timed arming
  (`--arm-timeout` detached watchdog, `--confirm TOKEN`) so a bad SSH/queue
  transition self-restores. Its state defaults to root-only
  `/var/lib/axion-nft` (`AXION_STATE_DIR` override must be root-owned,
  non-symlink, mode `0700`/not group- or world-writable); state/owner/snapshot/
  lock symlinks and ownership are checked, snapshots are validated, and
  `--status` never prints the confirmation token. It never edits unrelated
  tables. `--hook all` is opt-in for host-local input/output traffic.
- Opening/binding NFQUEUE happens before stopping passive capture, so a missing
  `CAP_NET_ADMIN`/queue error does not leave a running service with no data
  path.
- `dry_run` and monitor mode always accept while recording would-be decisions.
  Turning dry-run off in enforce mode is confirmed in the console; raw TOML
  arming (`mode = "enforce"`, `dry_run = false`) opens a danger confirmation
  with a dedicated arm button and points to Capture & Enforcement.
- The kernel fail-open flag (`firewall.fail_open`) and nftables `bypass` are
  distinct; see [DEPLOYMENT.md](DEPLOYMENT.md). With `fail_open = false`,
  parser-malformed or unsupported L3 payloads are dropped and counted as
  enforcement errors instead of accepted; fail-open accepts them.
- Management/loopback bypasses exist in policy and example nftables rules, and
  the engine's management-port bypass is flow-direction aware: only the flow's
  server/destination TCP port (plus configured bypass CIDRs) is exempt,
  including replies on that established flow; a client-chosen source port
  22/8787 cannot bypass rules or NFQUEUE. Operators must still avoid queueing
  their own SSH/API path.
- `reject` maps to DROP for NFQUEUE; no forged RST packets are emitted by Axion.
- Every recoverable NFQUEUE packet ID receives a verdict; malformed packets are
  dropped in fail-closed mode (or accepted in fail-open mode) immediately, and
  failed verdict batches retry with bounded backoff.
- A broken verdict loop revokes `can_enforce`, falls back to monitor mode and
  is visible through `enforcement_errors`, `axion doctor`, readiness `error`
  ("NFQUEUE verdict loop stopped unexpectedly") and backend status; the
  kernel/nftables fail mode governs traffic.

## Management API hardening

- Single-operator model; no multi-user RBAC. Put remote access behind a TLS
  reverse proxy or SSH tunnel and list the proxy hostname in
  `api.allowed_hosts`.
- Consistent `{error, code, details}` errors; strict JSON content type on
  JSON mutations.
- Policy simulation, lint and config validation are side-effect-free and
  bounded (max 1,000 flows evaluated, 200 items returned, 64 MiB uploads).
- PCAP Lab streams uploads to owner-only files inside the state directory (or
  a private per-process temp directory). Uploads have five minutes to finish,
  and uploads and analysis workers share two active slots. The console retains
  at most 20 jobs for one hour. Temporary captures are removed after processing
  or when an upload is interrupted.
- Alert webhooks are strictly opt-in, do not follow redirects, have a 5-second
  timeout, at most 3 attempts, bounded queues/history and optional HMAC-SHA256
  signing via `webhook_secret`. Webhook URLs reject embedded userinfo
  (`user:pass@`) and fragments; stored/displayed host is host[:port] only (no
  userinfo/path/query/fragment), and transport errors are sanitized to
  `[webhook-url]` so URL/query tokens are never persisted or returned. Webhook
  URLs are operator-configured outbound destinations; review them like firewall
  rules (including loopback/link-local targets).
- Audit trail is append-only JSONL (rotated at startup and in-process when the
  active file exceeds 10 MiB) plus an in-memory ring; log ring and diagnostics
  bundle redact credential-like values. Diagnostics omit tokens/webhook secrets
  but still contain addresses, SNI/DNS names, host memory/small-VPS profile and
  evidence - treat them as sensitive operational data.
- No remote shell/code execution or arbitrary path reads. File access is
  limited to the configured config path, state directory backups (validated
  names), and uploaded PCAP temp files.

## WebUI update path (privilege boundary)

- Release checks are disabled by default for periodic use; a manual check is an
  explicit operator action and contacts only the fixed GitHub Releases API.
  Release-note text and payload URLs are treated as untrusted display data;
  links are built from the validated stable tag, and notes are rendered as
  escaped plain text with a bounded length. Demo and inspect runtimes never
  check, install or contact the network for updates.
- The Axion daemon never runs a privileged updater. It can only write a
  schema-checked `request.json` (stable version, operation id, timestamp) into a
  `root:axion 0730` request directory. Root-owned helper state lives in a
  separate `root:axion 0750` directory that the daemon cannot write. Helper
  state files are `0644` and contain no secrets.
- `axion-updater.service` is an on-demand root oneshot helper started by
  `axion-updater.path`. It runs with `NoNewPrivileges`, `ProtectHome`,
  `PrivateTmp`, `ProtectKernelTunables`, `ProtectKernelModules`, restricted
  address families and a 1200-second timeout. Its child installer needs write
  access to install paths and systemd, so filesystem sandboxing cannot be
  Strict.
- The helper treats the request as hostile: no symlink following, 4 KiB read
  cap, strict JSON schema, 10-minute expiry, strict `X.Y.Z` sanitization,
  strictly-newer-than-running version check, exclusive lock and a check that the
  protected installer copy is a root-owned regular file not writable by
  group/others. It never accepts URLs, paths, commands, environment variables or
  extra installer arguments from the request.
- The protected installer copy is root-owned and comes from the trusted
  install or the verified signed release archive. The installer independently
  verifies the Ed25519 manifest signature with its embedded public key and
  matching SHA-256 digests before extracting the archive, then validates archive
  members, ELF architecture, candidate `--version`, staged config validation,
  backups, atomic replacement, health/readiness and automatic rollback. No
  release without a signed manifest is eligible for WebUI installation.
- A compromised `axion` service account can therefore at most queue a signed
  newer release and restart the service (availability impact); it cannot choose
  a binary, download URL, install path or root command. Management-token
  holders are trusted operators: they can request a signed update and restart,
  which is equivalent to the documented CLI update capability.
- Update checks and apply requests are audited. Helper output can appear in the
  `axion-updater` journal; installer output never includes configuration tokens
  and the helper stores only a bounded sanitized error summary for the console.
- Automatic checks send `Axion/<version>` as User-Agent to GitHub; installs also
  download release assets from GitHub. Hosts with egress filtering must allow
  `api.github.com` and GitHub release asset hosts. No telemetry is sent.

## Live Demo / workbench boundaries

- Demo endpoints accept only a static scenario ID and numeric speed. They never
  accept paths or uploads, use no external commands, and create private
  monitor-only engines.
- `axion demo` permits a public bind only for this demo-only runtime with
  production controls denied; use a reverse proxy with TLS and rate limiting.
- `axion inspect --serve` serves one capture read-only on loopback; it has no
  capture socket, firewall access or outbound calls (real integrations are
  force-disabled).

## Detection limits as security boundaries

Do not treat heuristic labels as cryptographic identification:

- VLESS/Trojan/VMess/Shadowsocks (AEAD-2017/2022) and REALITY/XTLS inside TLS
  or AEAD are opaque; encrypted proxy streams cannot be reliably attributed to
  a specific protocol without keys.
- `opaque-encrypted-stream` (high-entropy TCP/UDP, bounded and port-independent,
  confidence <=0.22), `reality-suspected`, `xtls-suspected` and WebSocket/gRPC
  transport scores can have false positives and never auto-block. Legacy
  `vmess-suspected` rules migrate to `opaque-encrypted-stream`; no
  `shadowsocks-suspected` finding is fabricated.
- Only structurally decoded plaintext proxy handshakes enter the auto-block
  category by default. Verified `[[endpoint_policies]]` deny explicitly
  enrolled endpoints (IPv4/IPv6, CIDR/port, optional TCP/UDP transport) and
  earn no protocol-detection credit; global allowlist/ALLOW rules take
  precedence.
- ECH/DoH/DoT hide names; QUIC beyond Initial is encrypted.

## Logging and privacy

- Detection events include endpoints, ports, SNI/DNS names, structured
  findings, evidence and rule decision. Event history is in memory unless
  exported or persisted in alert state.
- Axion does not ship captured payloads to the API/console; flows store
  metadata, evidence and bounded handshake prefixes for classification, not a
  replayable packet store. Redaction happens at collection/serialization
  boundaries: proxy authentication values, SOCKS user IDs, VLESS identifiers,
  Trojan secrets, cookies, authorization headers, full URLs with queries and
  raw payloads are never persisted in ordinary logs, findings, events, exports,
  reports or webhooks. HTTP absolute-form targets and SNI/DNS names remain
  sensitive metadata; treat diagnostics/exports accordingly.
- Confidence scores are ranking aids until calibrated, not proof of malicious
  intent. Structured finding limitations and "what this does not prove" notes
  are preserved in Decision Trace/API so heuristic findings cannot be
  misrepresented as decrypted payload.
- Alert inbox/state and backups persist in the owner-only state directory
  (`0700`). The sample systemd unit creates `/var/lib/axion` via
  `StateDirectory=axion`; installer snapshots are root-only under
  `/var/lib/axion-install-backups`. Detection-quality summary imports and
  false-positive feedback stay in the browser; they are never uploaded or used
  as ground truth.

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
- Parser test coverage includes bounded AddressSanitizer fuzz campaigns.
  The classification code remains outside the scope of formal verification.
  See [Parser fuzzing](TESTING.md#parser-fuzzing).
- NFQUEUE uses one verdict loop; sustained overload can increase latency and
  queue-full drop/accept behaviour depends on configured fail mode.
- Enforcement is per packet: early fragments/first payloads may be accepted
  before reassembly/classification completes. Strict fragment handling needs
  kernel-side defragmentation and explicit policy.
- Console config editing requires `/etc/axion` writable by the service user;
  the packaged unit includes `ReadWritePaths=/etc/axion` by default. Remove it
  (and keep `/etc/axion` root-owned `0750`) for read-only deployments where
  configuration is managed externally; browser setup/console saves then fail.
- Public site/docs release metadata must not be confused with source code:
  generated content labels whether it came from the validated offline snapshot
  or a live GitHub Releases refresh, and published-versus-prepared status must
  match the actual GitHub release.

## Managed gateway, history and device boundaries

- Gateway mutation authority is separated from the main service: the default
  unit keeps only `CAP_NET_RAW`; the optional `axion-gateway-helper` root unit
  accepts typed operations over a root:axion socket (0660) in a 0750 runtime
  dir and uses root-only state (0700). No arbitrary commands, raw nft rules or
  caller-selected root paths are accepted; all specs are re-validated in the
  helper, validated with `nft -c -f` and applied only to the owned `inet
  axion*` table as one batch. Unrelated tables and the global ruleset are never
  flushed. Foreign or externally modified tables are refused. Confirmation
  tokens are 256-bit random, returned once, stored only as SHA-256 hash, never
  logged/audited, single-use and bound to revision/deadline plus a fresh new TCP
  management connection check. Watchdog is detached (`setsid`, no stdio, ignores
  SIGHUP) and restores snapshots even if the helper process dies; startup
  recovers pending state before gateway services enable.
- History stores only an explicit metadata allowlist (never payloads,
  credentials, full URLs, evidence/finding objects); hostnames require
  `retain_hostnames = true`. SQLite file/retention override are owner-only,
  bounded by age/disk caps with WAL checkpointing and graceful drain; failure
  paths drop/count records rather than blocking verdicts.
- Devices retain bounded passive evidence and operator edits in owner-only
  `devices.json`; ambiguous IP reuse or late MAC evidence suspends bindings
  with visible reasons and never transfers policy. Armed device policies require
  an active confirmed gateway and still require a gateway apply+confirm; no
  active scanning or enforcement in passive mode.
- Multi-queue NFQUEUE validates contiguous ranges and total queue slots, binds
  all sockets before activating rules, unwinds partial bind failures and never
  reports healthy when a worker failed; per-queue stats are bounded. The
  nftables `bypass` flag, kernel fail-open flag and parser-error policy remain
  independent and are tested separately.
