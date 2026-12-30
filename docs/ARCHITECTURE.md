# Architecture

Axion is a single Rust binary plus a reusable library (`src/lib.rs`). The hot
packet path is synchronous; Tokio is used for the management API, SSE,
signals, offline jobs and periodic maintenance. The operator console is a
compiled Svelte application embedded into the binary.

## Module map

```text
src/
├── main.rs                 CLI (start/status/rules/inspect/demo/config/doctor)
├── lib.rs                  library surface
├── config/                 TOML schema, defaults, validation, env overrides
├── capture/
│   ├── mod.rs              FrameSource trait, bounded pipeline, buffer pool
│   ├── af_packet.rs        native AF_PACKET + recvmmsg batching
│   └── libpcap.rs          runtime-loaded libpcap backend
├── packet/
│   ├── mod.rs              PacketView/Fragment types, link dispatch, pcap link types
│   ├── ethernet.rs         Ethernet II + VLAN/QinQ
│   ├── ip.rs               IPv4/IPv6 + extension headers/fragments
│   ├── transport.rs        TCP/UDP/ICMP views and flags
│   ├── fragment.rs         bounded IPv4/IPv6 fragment reassembly
│   └── pcap.rs             streaming classic pcap and pcapng reader
├── flow/
│   ├── mod.rs              five-tuple flows, direction, metadata, UDP window, GC,
│   │                       finalized flow-instance records and tuple reuse
│   └── reassembly.rs       TCP stream reconstruction
├── protocols/              pure bounded parsers and shared registry
│   ├── registry.rs         stable protocol IDs, families, layers, evidence
│   │                       strength, limitations, auto-action eligibility
│   ├── socks.rs            SOCKS4/4a/5 negotiation/request/reply/refusal stages
│   ├── http.rs             HTTP/1 framing, absolute-form, CONNECT stages, redaction
│   ├── tls.rs              multi-record ClientHello/ServerHello pairing
│   ├── quic.rs             QUIC v1/v2 Initial metadata reassembly
│   ├── vpn.rs              WireGuard/OpenVPN/IKEv2/NAT-T/DTLS/SSH/ESP structures
│   └── ...                 DNS, HTTP/2, plaintext VLESS/Trojan
├── dpi/                    classifier, structured findings, scores, detector trait
├── detection/              event gating and fingerprints
├── rules/                  rule compilation, finding-scoped matching, endpoint
│                           policies, precedence, ArcSwap hot reload, traces
├── engine/                 end-to-end packet pipeline, replay clock, verdicts
├── firewall/
│   ├── mod.rs              inline NFQUEUE verdict loop and shutdown
│   └── nfqueue.rs          netlink NFQUEUE client (no C dependency)
├── telemetry/              atomics, rate ring, event ring, /proc stats, observers
├── runtime.rs              control plane: capture/NFQUEUE supervisors, config
│                           apply/restore/backups, policy/hit snapshots
├── alerts.rs               bounded alert worker, inbox persistence, webhooks
├── integrations/           optional external integrations framework
│   ├── mod.rs              manager, bounded worker, health, backoff, URL validation
│   ├── pihole.rs           read-only Pi-hole v6 connector (ureq/rustls, sessions)
│   └── correlation.rs      bounded DNS-to-flow correlation (evidence/caveats)
├── wireguard/              optional built-in WireGuard ingress
│   ├── mod.rs              manager, persisted keys/peers, start/stop, NAT, config render
│   └── netlink.rs          kernel WireGuard generic-netlink client (no wg dependency)
├── audit.rs                bounded + append-only audit trail
├── diagnostics.rs          interface discovery, capabilities, doctor checks
├── logbuf.rs               bounded structured log ring + tracing layer
├── pcap_jobs.rs            bounded offline PCAP analysis jobs
├── samples.rs              embedded sample capture registry
├── inspect.rs              offline pcap inspection report
├── demo/                   isolated fixture replay, sessions, bounded ticker
├── util.rs                 random IDs, timestamps, atomic private writes
└── api/                    axum API, auth middleware, SSE, embedded console
    ├── mod.rs              router, session/auth, security headers, demo routes
    ├── auth.rs             token compare, sessions, host/origin validation
    ├── query.rs            overview, flows/events, detail, stream, exports
    ├── policy.rs           config, rule CRUD, endpoint-policy CRUD, lint,
    │                       simulation, catalog/registry
    ├── pcap.rs             PCAP Lab upload/sample/job lifecycle
    ├── system.rs           doctor, readiness/readiness-test, logs, audit,
    │                       diagnostics, capture/queue ctl
    ├── setup.rs            first-boot setup status/apply (loopback-only)
    ├── alerts.rs           alert config, inbox, ack, test delivery
    ├── integrations.rs     integrations/Pi-hole health, stats, queries,
    │                       correlations, config, test and refresh
    ├── wireguard.rs        WireGuard status/config/start/stop/restart and peers
    └── web/                committed Vite/Svelte build (rust-embed)
```

`web/` contains the Svelte 5 + TypeScript console source. `src/api/web/` is the
committed production build embedded with `rust-embed` so `cargo build` never
needs Node.js.

## Process model

```text
                       ┌───────────────────────────────┐
 capture workers ────► │ Engine (sync hot path)        │
 NFQUEUE loop    ────► │ parse → fragments → flows →   │
 pcap replay     ────► │ reassembly → DPI → rules      │
                       └───────────────┬───────────────┘
                                       │ snapshots / events
                       ┌───────────────▼───────────────┐
                       │ Telemetry (bounded rings)     │──► Alert worker ──► webhook (opt-in)
                       └───────────────┬───────────────┘
                                       │
                       ┌───────────────▼───────────────┐
 Runtime supervisors ─►│ axum API + SSE + embedded     │◄─► single-operator auth
 (capture, NFQUEUE,    │ Svelte console                │    (token/cookie + CSRF)
  config, audit, jobs) └───────────────┬───────────────┘
                                       │ read snapshots / on-demand correlation
                       ┌───────────────▼───────────────┐
                       │ IntegrationManager + worker   │──► Pi-hole v6 read-only API (optional)
                       │ (bounded cache/health/backoff)│    isolated from packet path
                       └───────────────────────────────┘
```

- **Hot path:** capture worker threads / one NFQUEUE verdict loop call into
  `Engine`. No Tokio task touches a flow lock while doing I/O.
- **Control plane:** `Runtime` supervises capture and NFQUEUE handles, owns the
  config file apply/backup/restore lock, pcap jobs, alerts, audit and log buffer.
  API handlers call blocking runtime operations via `spawn_blocking`.
- **Console:** static assets are public; all `/api/*` calls carry token/session
  credentials and same-origin checks. Browser sessions use HttpOnly cookies +
  CSRF headers; scripts use bearer headers.
- **State directory:** owner-only `0700` directory (default
  `$XDG_STATE_HOME/axion`, `~/.local/state/axion` or `/var/lib/axion`) stores
  `audit.jsonl`, `alerts-state.json`, `backups/`, `pcap-jobs/` temporary
  uploads and, when WireGuard is used, the owner-only `wireguard.json`
  key/peer state. The nftables helper's owner/snapshot state defaults to the
  separate root-only `/var/lib/axion-nft`. The installer keeps its known-good
  binary/config/unit snapshots under root-only
  `/var/lib/axion-install-backups` (`0700 root:root`, validated non-symlink),
  outside the service-writable state directory. If the runtime state directory
  is unavailable, the runtime degrades to memory-only and reports it (WireGuard
  refuses to start because it cannot persist keys).
- **First boot:** `install.sh` defaults to **Quick Monitor**, which writes a
  complete passive monitor config (`capture.backend = "auto"`, selected
  interface, generated token, `general.setup_wizard = false`) and a root-only
  `/etc/axion/axion.token` copy. The browser wizard path is installed with
  `--profile api-only`/`bootstrap`: a minimal config with
  `general.setup_wizard = true` and `capture.backend = "none"`. The console
  gates its normal shell on `/api/v1/setup` and the tokenless
  `POST /api/v1/setup/apply`, which requires a direct loopback connection
  (loopback TCP peer, explicit loopback `Host`, no reverse-proxy forwarding
  headers), writes validated TOML through `Runtime::apply_config_text`, starts
  capture/NFQUEUE/WireGuard as selected, and clears the flag; a data-path start
  failure restores the previous configuration. Quick Monitor explicitly
  validates the selected capture backend/interface so the wizard's
  `backend = "none"` cannot leak into a monitor config. `ApiToken` is shared by
  cloned API states so a token created by the wizard takes effect without a
  restart; bind changes still require one, and configured/setup tokens must be
  at least 12 characters.
- **Readiness:** `readiness_value` derives state (`setup_pending`,
  `waiting_for_traffic`, `monitoring`, `inline_dry_run`, `enforcing`,
  `api_only`, `degraded`, `stopped`, `error`), checks, warnings, observed scope,
  last packet, configured/effective/restart-pending mode and loss counters from
  live runtime and engine state. It also reads `/proc/meminfo` and includes
  `host_memory` and an advisory `small_vps_profile` (recommended vs configured
  `max_flows`, 64 KiB `max_reassembly_bytes`, queue/event/history limits, 16 KiB
  estimated flow working set, worst-case reassembly bound); recommendations are
  never auto-written, and configured worst-case memory above available host
  memory raises a `memory_budget` warning. An attached NFQUEUE loop that stops
  unexpectedly revokes enforcement capability, falls back to monitor and reports
  `error`. `POST /api/v1/readiness/test` sends a bounded harmless UDP probe
  bound to the selected interface and compares engine counters; it is
  intentionally separate from `/api/health` liveness.

## Integrations framework

External integrations are optional and live entirely outside the packet hot
path. `IntegrationManager` owns a bounded worker thread (one per enabled
integration; currently Pi-hole) and an `RwLock`-protected health/snapshot/cache
state. The worker performs blocking HTTP calls with bounded timeouts while
packet workers never wait on a lock held during I/O. `Runtime` owns the manager,
reconfigures it atomically on validated config apply and stops it on shutdown.
`axion inspect` and `axion demo` force real integrations disabled, so offline
workbenches and demos never make outbound calls.

Release checking and updates (`updates` module, `api::updates`) are separate
from the packet path. `UpdateService` caches GitHub release metadata in the
state directory and a background task only runs when `[updates] auto_check` is
enabled. Installing is a hand-off rather than an in-process action: the daemon
writes a version-only request to a group-writable directory and a root-owned
systemd oneshot helper validates it, runs the protected signed-release
installer and writes read-only helper state. That keeps the privileged update
boundary out of the capture/API process while reusing the installer's
verification, backup and rollback logic.

Adding an integration means adding a connector module plus its snapshot/health
types and API routes; core packet parsing, flow tracking, rules and enforcement
remain unchanged. Future integrations can share the health/backoff/config
patterns without changing the engine.

The Pi-hole connector (`integrations/pihole.rs`) speaks the Pi-hole v6 REST API:
`POST /api/auth` for optional session login, then read-only `GET` requests for
summary, top domains/clients, query types, upstreams, history, queries,
version and blocking state. TLS verification is always on (rustls + webpki
roots), redirects are rejected, URLs are validated (no embedded credentials,
query/fragment or traversal), responses are capped at 2 MiB, and external JSON
is validated/normalized into bounded structs. Sessions renew before expiry and
retry once on `401`. Failures retain the last good snapshot as `stale` and
exponential backoff caps at 300 s; recovery timestamps/counters are recorded.

DNS-to-flow correlation (`integrations/correlation.rs`) is computed on demand
with bounded input/output (2,000 recent flows, 2,000 queries, 500 results). It
combines cached Pi-hole queries with Axion-observed DNS A/AAAA answers (from
the existing DNS parser, now retaining `dns_answer_ips` separately) and flow
metadata (client/server, SNI/HTTP host, protocols, confidence, action/rule).
Associations are `confirmed` only when a wire-observed DNS answer matches the
flow destination and client plus the Pi-hole query client; otherwise they are
`inferred` with decaying confidence and caveats for caching/TTL, shared IPs,
NAT, blocked queries and incomplete observations. Correlation is display/API
evidence only and is never part of `RuleContext` or verdict evaluation.

## WireGuard ingress

The optional WireGuard ingress (`src/wireguard/`) turns Axion into a VPN
concentrator whose decrypted traffic feeds the ordinary DPI pipeline.

- `netlink.rs` is a minimal generic-netlink client for the kernel WireGuard
  family (`WG_CMD_GET_DEVICE`/`SET_DEVICE`): it encodes device/peer/allowed-IP
  attributes, pushes private keys, listen port, peers and allowed IPs, and
  parses peer handshake/endpoint/rx/tx statistics. No `wg`/`wg-quick` binary or
  C library is involved. Interface creation, address/MTU/up and route-state
  changes use `ip`; NAT and forwarding use `nft` plus
  `/proc/sys/net/ipv4/ip_forward`.
- `WireGuardManager` owns persisted state (server key, peer records) in
  `$state_dir/wireguard.json` (mode `0600`, atomic private write), an
  `RwLock`/`Mutex` runtime state (running, interface, active config, NAT,
  ownership) and serializes kernel changes. Private keys are only exposed
  through `client_config()` for a specific peer; `WireGuardSnapshot`/`PeerView`
  contain public keys and stats only.
- `Runtime` owns `Arc<WireGuardManager>`, starts it during `start_initial` when
  `wireguard.enabled`, and in passive mode redirects capture to the tunnel
  interface (`capture_config_for_wireguard`): interface override, `pcap_file`
  cleared, `none` backend promoted to `auto`. AF_PACKET detects the
  ARPHRD_NONE/RAWIP tunnel link type and reads raw IP; libpcap maps DLT_RAW to
  the existing raw-IP parser. Inline NFQUEUE mode keeps its own packet path.
- Start/stop are transactional: failures roll back the interface, NAT table and
  IPv4 forwarding change; stopping restores the configured capture interface.
  An adopted pre-existing WireGuard interface is left in place (Axion does
  not restore its previous configuration); an Axion-created one is deleted.
- Config apply/SIGHUP validates the WireGuard section (including against
  persisted peers) and reports interface-level changes as `restart_required`
  instead of silently half-applying them.
- `axion inspect`, `inspect --serve` and `axion demo` force WireGuard disabled.
  See [WIREGUARD.md](WIREGUARD.md).

## Packet flow

1. A `FrameSource` (AF_PACKET with `recvmmsg`/`MSG_WAITFORONE` batching,
   libpcap, pcap/pcapng replay, or NFQUEUE L3) yields a buffer. Live capture uses
   a bounded pool that reuses full-length buffers between frames (live backends
   overwrite the prefix and truncate to the received length, avoiding a
   per-packet zero-fill under the pool lock) and a bounded channel; the capture
   thread never blocks per frame on a full queue (`try_send`, immediate bounded
   drop + `capture_drops` increment, fast shutdown). AF_PACKET
   `PACKET_STATISTICS` and libpcap `pcap_stats` kernel drop counters are sampled
   about once per second and folded into `capture_drops`.
2. Workers call `Engine::process_link_frame` or `process_l3_frame`. Parsing is
   zero-copy: `PacketView` borrows the capture buffer. A malformed/unsupported
   L3 result is marked so fail-closed NFQUEUE can drop it and count an
   enforcement error.
3. IP fragments go through a global bounded `FragmentCache`; a completed payload
   is parsed as transport data. Conflicting overlaps drop the set; expiry scans
   are throttled to `timeout / 4` with incremental byte accounting and dropped
   entries are counted in `fragment_drops`.
4. `FlowTable::get_or_create` canonicalises the word pair (lower endpoint first),
   stores the first-seen source as the client, and returns a per-flow lock. A
   new SYN on a reused 5-tuple atomically checks and resets the entry,
   finalizes the previous flow instance with reason `tuple_reuse`, increments
   `flow_reuses`, and starts a fresh flow record. At capacity, eviction runs
   under an eviction lock and batches removals down to a 90% low watermark;
   garbage collection re-checks freshness/terminated state under the shard lock
   before removing.
5. `FlowState::observe` counts bytes/packets, records a packet-size histogram,
   tracks TCP flags, and feeds TCP payload bytes into the direction's
   `TcpReassembler`. TCP pending out-of-order segments are capped at 64 per
   direction as well as bytes; overflow clears pending data and marks the
   stream truncated. UDP retains a bounded window of up to 16 datagram lengths
   per direction plus a bounded flattened prefix, without duplicating every
   datagram's payload bytes.
6. `should_analyze` triggers bounded incremental reanalysis on new meaningful
   bytes while classification is incomplete or the flow is short (including
   one-byte terminators and split second flights). `MAX_INSPECT_BYTES` (64 KiB)
   per direction caps what the classifier sees and what is counted for
   reanalysis; incomplete/short reanalysis runs are bounded (256, with a
   512-byte growth re-trigger), and growth/confidence/time gates bound CPU
   afterwards. Once classification is stable it stops re-running for each
   packet.
7. `Classifier::analyze` runs built-in parsers and optional `ProtocolDetector`
   implementations. Each `Finding` is built from the shared protocol registry
   and carries `protocol`, `family`, `category`, `observed_layer`, `direction`,
   `handshake_stage`, `evidence_strength`, per-finding `confidence`/`score`,
   `reason_codes`, `limitation`, `time_first_seen_ms`, `auto_action_eligible`
   and `evidence`. Findings preserve first-seen time across reanalysis and are
   deduplicated per protocol/category for display.
8. The rule engine is evaluated with flow metadata, SNI/DNS, structured
   findings, categories and scores. Protocol/category/confidence selectors are
   finding-scoped; legacy rules without selectors use flow-level max
   confidence. Rules with `expires_ms` are skipped once the engine clock is past
   expiry (capture time during replay). Endpoint policies are evaluated
   independently and never create findings. `evaluate_with_trace` records every
   precedence step, matched finding, endpoint-policy provenance and reason codes
   for Decision Trace; the decision and action transitions are stored on the
   flow.
9. Management-port bypass is flow-direction aware: only the flow's
   server/destination TCP port in `firewall.bypass_tcp_ports` plus
   `bypass_cidrs` is exempt; a client-chosen source port 22/8787 cannot bypass
   rules or NFQUEUE. In monitor mode the verdict is recorded and every packet
   is accepted. In enforce mode with NFQUEUE, the verdict maps to
   `ACCEPT`/`DROP`; subsequent packets in a blocked flow are dropped too, and
   fail-closed mode drops parser-malformed/unsupported L3 payloads.
10. On close/timeout/eviction/tuple reuse/EOF, the engine finalizes a flow
    instance record (bounded retained deque plus a monotonic finalized total
    and `finalized_dropped`). `axion inspect --jsonl` streams these records
    directly; corpus/evaluation totals do not depend on the bounded event ring
    (`events_dropped`) or active-flow snapshots.
11. Offline replay enables the capture-timestamp clock. Missing timestamps
    inherit the previous capture time, backwards timestamps are clamped
    monotonic, identical timestamps are allowed, and reassembly expiry, flow
    duration, time-based rules/rule expiry, garbage collection and event
    ordering all use this clock so replay results are independent of replay
    speed. Runtime capture with `capture.pcap_file` enables the replay clock
    and a single-worker ordered pipeline; stopping capture resets the replay
    clock.

## Policy, config and reload

- `RuleStore` holds an `ArcSwap<PolicySnapshot>` containing the effective config,
  compiled rules, compiled endpoint policies (with expiry clock), thresholds,
  allow/block lists and bypass sets. The shared protocol registry is exposed
  through the classifier catalog and API. A policy
  generation increments on every successful swap; flows re-evaluate on the next
  packet instead of inheriting a stale verdict.
- `SIGHUP`, `POST /api/rules/reload`, and `Runtime::reload_policy_from_disk`
  validate + compile before swapping and keep the previous policy on failure.
- Console/API mutations write through `Runtime::apply_config_text`: validate →
  compile → lock → version check → backup current file → atomic private write →
  swap policy → apply dry-run/mode → audit. `restart_required` reports settings
  that only take effect after a process restart (capture, firewall/queue, API,
  sampling and engine limits).
- A failed write or compile restores the previous config file and keeps the
  previous policy active.
- `GET /api/v1/config` and diagnostics redact `api.token`; config edits must
  preserve the `__AXION_REDACTED__` placeholder to keep the existing token.

## Authentication and API routing

- `/api/health`, `/api/v1/session` and static console assets are special-cased
  in the auth middleware: `/api/health` and static assets are public, while
  `/api/v1/session` still validates `Host` (foreign Host returns `403
  bad_host`). All other `/api/*` routes pass through one guard:
  - optional token/bearer/cookie resolution (401 when a token is configured),
  - demo-only mutation rejection (403 `demo_read_only`),
  - read-only rejection when no token is configured (403 `read_only` for
    non-demo mutations),
  - origin/host checks, plus cookie CSRF and `allowed_hosts` validation,
  - security headers and body limits on every response.
- Sessions live in memory (max 64, 8-hour idle expiry) with rate-limited login
  per peer. Tokens are compared via SHA-256 digests in constant time. Session
  IDs/CSRF tokens and other random IDs use the OS CSPRNG (`getrandom` on Linux)
  and fail closed if unavailable; configured management tokens must be at least
  12 characters. Webhook URLs reject embedded userinfo/fragments, host display
  omits userinfo/path/query/fragment, and delivery errors are sanitized.
- Errors use `{error, code, details?}` consistently. The legacy `/api/*`
  endpoints share the same middleware and auth resolution.
- Demo-only mode (`axion demo`) uses a separate `ApiState` with a `DemoManager`
  and `demo_only = true`; production control routes are denied by default and
  demo handlers only accept static scenario IDs and bounded speeds.

## Demo replay

`axion demo` runs the same binary in a separate demo-only configuration. The
`demo` module accepts only static scenario IDs, embeds pcap/pcapng fixtures with
`include_bytes!`, and creates a private monitor-only `Engine` per session. One
Tokio ticker advances all sessions at their configured speed; no raw sockets,
NFQUEUE handles, firewall calls or request-supplied filesystem paths are used.
The console Demo Lab polls bounded session endpoints. In demo-only mode,
production mutation routes (`POST /api/mode`, `/api/dry-run`, `/api/rules/reload`
and the `/api/v1/*` control plane) are rejected. See [DEMOS.md](DEMOS.md).

## Offline paths

- `axion inspect --pcap FILE [--json]` replays through an isolated monitor-only
  engine and prints a report or JSON. Both `flows` and `flow_records` are capped
  at the requested limit (maximum 100,000) while `finalized_total` and
  `finalized_dropped` report complete streaming totals; pcapng inputs are
  limited to 64 interface blocks.
- `axion inspect --pcap FILE --serve [--bind LOOPBACK]` replays the capture,
  then serves the embedded console on loopback with no token, no capture socket,
  no firewall access and read-only mutations. It is intended for zero-privilege
  investigation of one capture.
- PCAP Lab jobs use the same inspection engine with streaming bounded uploads,
  cancellation, a 20-job/2-running cap and a one-hour expiry. Job reports are
  capped at 2,000 flows, detail GETs share an `Arc<InspectReport>` rather than
  deep-cloning, and `pcap_job` policy simulation truncates to its requested
  limit.
- Policy simulation evaluates a candidate rule set over retained flows, an
  embedded sample or a completed PCAP job without mutating live state.
- Runtime capture configured with `capture.pcap_file` uses the replay clock and
  a single-worker ordered pipeline; capture stop resets the replay clock.

## Concurrency and ordering

- Live capture has one bounded MPMC channel and N worker threads. Packet order
  is preserved per worker but not globally; flows are protected by per-flow
  mutexes, so out-of-order arrival is tolerated by TCP reassembly. The capture
  thread uses non-blocking `try_send`, immediately dropping/counting frames when
  the queue is full so a stalled pipeline cannot block kernel draining.
- The flow map is a sharded `DashMap<FlowKey, Arc<FlowEntry>>`; the expensive
  classifier runs while holding only that flow's mutex, not the map lock.
  Capacity eviction and GC serialise via an eviction lock and re-check
  freshness under the shard lock, so recently touched flows are never removed;
  tuple-reuse check/snapshot/reset runs under the flow mutex.
- NFQUEUE runs one ordered loop: receive a bounded batch, process each packet,
  then send all verdicts in one netlink datagram. Every recoverable packet ID
  receives a verdict; failed batches retry with bounded backoff. The worker
  parses the kernel UAPI attributes (`NFQA_PACKET_HDR=1`, `NFQA_TIMESTAMP=4`,
  `NFQA_PAYLOAD=10`) as raw L3 payloads. If the loop exits unexpectedly it
  revokes `can_enforce`, falls back to monitor and readiness reports `error`.
- The API reads snapshots; it never holds a flow lock while doing network I/O.
  Live SSE status streams are capped at 32 concurrent connections (`503
  stream_limit` beyond that), and the console falls back to polling.
- Alert matching and webhook delivery run on separate bounded queues/threads so
  packet processing never waits on disk or network.
- Rules are swapped with `ArcSwap`; packet processors take a cheap snapshot for
  each decision. Invalid reloads are rejected before the swap.

## Memory bounds

| Budget | Config / limit |
|---|---|
| Flow entries | `general.max_flows` (batched eviction to 90% low watermark under eviction lock; tuple reuse atomically finalizes old instance) |
| TCP stream prefix per direction | `general.max_reassembly_bytes` (classifier input capped at 64 KiB) |
| Pending out-of-order TCP | 64 segments per direction in addition to byte cap; overflow marks stream truncated |
| UDP datagrams per direction | 16-length bounded window; flattened prefix capped at 64 KiB without duplicating payload bytes |
| Finalized flow records | retained deque bounded at 65,536; finalized total and dropped counters monotonic |
| Fragment sets | `general.max_fragment_sets` (expiry scans throttled to `timeout / 4`) |
| Fragment payload memory | `general.max_fragment_bytes`; drops counted in `fragment_drops` |
| Capture channel | `capture.queue_capacity` frames; full queue drops immediately |
| Buffer pool | batch × workers × 2, clamped |
| Detection events | `general.event_capacity`; evictions counted in `events_dropped` |
| Rate history | `telemetry.history_seconds` / sampling interval |
| HTTP/DNS/TLS parser input | 64 KiB hard cap per direction (`MAX_INSPECT_BYTES`); bounded reanalysis runs |
| Auth sessions / live SSE | 64 sessions (LRU eviction, 8 h TTL); 32 concurrent SSE status streams (`503 stream_limit` beyond) |
| Log ring / audit ring | 2,000 / 4,096 entries (audit file rotates at 10 MiB at startup and in-process) |
| Alert inbox / deliveries | 500 / 200 records, queues 256 / 64 |
| PCAP jobs / uploads | 20 retained, 2 running, ≤64 MiB each, 1 h TTL, 2,000-flow report cap, pcapng ≤64 interface blocks |
| Diagnostics bundle | bounded config/log/audit/doctor snapshot plus host memory/small-VPS profile |
| Pi-hole integration | one worker, ≤2 MiB response, cache `max_cached_queries` (default 10,000, max 100,000), ≤1,440 history points, ≤50 top items, ≤64 upstreams/query types, ≤2,000 query page/correlation scan, ≤500 correlation results |

A capture queue overflow drops frames and increments `capture_drops`; it never
grows unbounded, and kernel AF_PACKET/libpcap drops sampled about once per
second are included too. Flow eviction, fragment expiry and GC run on the
telemetry maintenance tick (fragment expiry is throttled internally). Idle flows
use `general.flow_idle_timeout_seconds`; flows with a TCP reset or FINs from
both directions are collected after a short 2-second grace period. Telemetry
exposes `parser_truncations`, `reassembly_truncations`, `flow_expirations`,
`ambiguities`, `budget_exhaustions`, `finalized_flows`, `finalized_dropped`,
`events_dropped`, `fragment_drops`, `flow_reuses` and `last_packet_ms` so
truncation, budget pressure and visibility loss are visible rather than silent.

## Safety and hostile input

- Every parser checks lengths before indexing; no parser trusts IPv4 total
  length, IPv6 payload length, TCP data offset, UDP length, TLS handshake length,
  HTTP header length, DNS compression pointers or pcap record lengths.
- Truncated packets are retained only to the captured bytes and marked; header
  truncation is a parse error.
- DNS compression pointers are jump-limited; TLS/QUIC frame loops are count- and
  byte-limited.
- Fragment offset + length is capped at 65535; duplicate/overlapping conflicting
  fragments discard the set.
- TCP reassembly normalises sequence numbers against the first payload/SYN,
  trims retransmissions, queues gaps (bounded to 64 pending segments and the
  byte cap), and stops at the byte cap; overflow marks the stream truncated.
- SOCKS/HTTP/TLS/QUIC/VPN parsers are bounded and validate terminators,
  lengths, authority/port syntax, record sequences and opcode/length ranges;
  query strings, credentials and proxy authentication values are dropped at
  classification time and never serialized into findings/logs/exports.
- Config/API paths validate rule names, CIDRs, ports, file names (backup names,
  PCAP uploads), symlink targets, body sizes and interfaces. File writes use
  owner-only temporary files + atomic rename and reject symlinks.
- `unsafe` is limited to OS FFI in `capture/af_packet.rs`, `capture/libpcap.rs`,
  `firewall/nfqueue.rs`, `diagnostics.rs` capability/ifindex helpers, `/proc`
  clock ticks and Linux `getrandom` in `util.rs`. Each block documents the
  pointer/lifetime invariant. `random_hex` fails closed if the OS CSPRNG is
  unavailable (no predictable time/PID fallback).
- Parser panics would fail the process; tests exercise truncation and malformed
  paths, but this is not a formal proof.

## Extensibility

Built-in classifiers are ordinary Rust modules. Library users can implement
`dpi::ProtocolDetector` and register it with `dpi::Classifier`, then construct an
engine with `Engine::new_with_classifier`. This is a compile-time trait, not a
dynamic plugin system. Detectors return findings/evidence; scoring, event gating
and policy remain centralised.

## Integration non-goals and limits

- Pi-hole is read-only: Axion never modifies blocklists, DNS settings or host
  firewall rules for the integration and never depends on Pi-hole for packet
  processing.
- Pi-hole v6 query records do not expose resolved destination IPs; confirmed
  correlation requires a DNS answer observed by Axion itself.
- DNS correlation is supporting evidence and never triggers automatic blocking.
- Demo simulated Pi-hole data is deterministic, labelled `simulated: true` /
  `demo_simulated` and never presented as real telemetry.

## Deliberate non-goals

- No Xray/REALITY code, binaries, configs or subprocesses.
- No claim to decrypt ordinary TLS, ECH, IPsec, third-party WireGuard,
  Shadowsocks, or post-Initial QUIC. The built-in WireGuard ingress only
  exposes traffic from clients that terminate on Axion's own configured
  server; WireGuard observed on a physical link stays opaque.
- No predefined “block all proxies” magic rule: positive, eligible direct
  plaintext proxy evidence from a single finding can auto-block, while mimicry
  and protocol-neutral `opaque-encrypted-stream` categories require explicit
  operator policy. `[[endpoint_policies]]` can deny an enrolled endpoint
  explicitly (IPv4/IPv6, CIDR/port, optional TCP/UDP transport, source scope,
  expiry, rollback) but earns no protocol-detection credit; verified endpoints
  are blockable even when their encrypted inner protocol is unknown.
- No built-in TLS termination or multi-user RBAC; Axion is a single-operator
  local console/API behind your own TLS reverse proxy.
- No payload-byte retention: flows store metadata, evidence and bounded
  handshake prefixes for classification, not a replayable packet store.

## Gateway, history, devices and multi-queue modules

```text
src/
├── config/gateway.rs      typed Gateway/History/Devices config + validation
├── gateway/
│   ├── interfaces.rs      live getifaddrs/sysfs interface+zone binding model
│   ├── compiler.rs        pure deterministic nftables compiler/preview/diff/counters
│   └── helper.rs          root Unix-socket helper: lock/journal/watchdog/snapshot/confirm/rollback/startup/counters/conntrack
├── history/               SQLite WAL persistence writer, migrations, allowlist projection, queries/retention/purge
├── devices/               passive neighbor/flow/Pi-hole inventory, identity/suspension, persisted edits/undo/policy rules
├── firewall/              multi-queue NfQueue workers, stats/histograms, bind-all/unwind, runtime queue transitions
├── engine + flow          FlowContext (traffic source/interface/zone) and exactly-once finalization listeners
└── api/                   gateway.rs, history.rs, devices.rs versioned endpoints + console pages
```

Managed gateway transactions are coordinated by `Runtime` (helper requests,
NFQUEUE worker bind/transition/reconciliation and startup recovery before
data-path enablement), while `axion gateway-helper` alone has kernel mutation
privilege. Flow finalization emits each record once to nonblocking history and
device listeners outside table locks. Multi-queue workers share the existing
Engine flow table; each queue has an ordered socket/verdict worker with bounded
stats. See [GATEWAY.md](GATEWAY.md), [HISTORY.md](HISTORY.md),
[DEVICES.md](DEVICES.md), [BENCHMARKS.md](BENCHMARKS.md).
