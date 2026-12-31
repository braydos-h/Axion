# Architecture

Axion is a single Rust binary plus a reusable library (`src/lib.rs`). It is a
passive, detection-only DPI engine. The hot packet path is synchronous; Tokio
serves the management API, SSE, signals, offline jobs and periodic maintenance.
The operator console is a compiled Svelte application embedded into the binary.
There is no packet verdict or writing path: capture never blocks or alters
traffic.

## Module map

```text
src/
├── main.rs                 CLI (start/status/rules/inspect/config/doctor/readiness)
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
│   ├── fields.rs           redacted decoded header field projections
│   └── pcap.rs             streaming classic pcap and pcapng reader
├── flow/
│   ├── mod.rs              five-tuple flows, direction, metadata, UDP window,
│   │                       GC, finalized flow-instance records and tuple reuse
│   └── reassembly.rs       TCP stream reconstruction
├── protocols/              pure bounded parsers and shared registry
│   ├── registry.rs         stable protocol IDs, families, layers, evidence
│   │                       strength, limitations, auto_action_eligible metadata
│   ├── coverage.rs         V2Ray/Xray/Shadowsocks coverage matrix
│   ├── socks.rs            SOCKS4/4a/5 negotiation/request/reply/refusal stages
│   ├── http.rs             HTTP/1 framing, absolute-form, CONNECT stages, redaction
│   ├── http2.rs            bounded HTTP/2 frame and gRPC literal hints
│   ├── tls.rs              multi-record ClientHello/ServerHello pairing + JA3/3S/4
│   ├── quic.rs             QUIC v1/v2 Initial decryption/CRYPTO reassembly
│   ├── dns.rs              DNS query/response metadata
│   ├── plaintext_proxy.rs  plaintext VLESS/Trojan headers
│   ├── opaque.rs           protocol-neutral bounded opaque-stream analyzer
│   └── vpn.rs              WireGuard/OpenVPN/IKEv2/NAT-T/DTLS/SSH/ESP structures
├── dpi/                    classifier, structured findings, scores, detector trait
├── detection/              event gating and fingerprints
├── rules/                  rule compilation, finding-scoped matching, precedence,
│                           ArcSwap hot reload, Decision Trace
├── engine/                 end-to-end packet pipeline, replay clock, decisions
├── telemetry/              atomics, rate ring, event ring, /proc stats, observers
├── runtime.rs              control plane: capture supervisor, config apply/
│                           backups, audit, PCAP jobs, logs
├── audit.rs                bounded + append-only audit trail
├── diagnostics.rs          interface discovery, capabilities, doctor checks,
│                           host memory/small-VPS profile
├── logbuf.rs               bounded structured log ring + tracing layer
├── pcap_jobs.rs            bounded offline PCAP analysis jobs
├── samples.rs              embedded sample capture registry
├── inspect.rs              offline pcap inspection report/packet projection
├── util.rs                 random IDs, timestamps, atomic private writes
└── api/                    Axum API, auth middleware, SSE, embedded console
    ├── mod.rs              router, session/auth, security headers, legacy routes
    ├── auth.rs             token compare, sessions, host/origin validation
    ├── query.rs            overview, flows/events, detail, stream, exports
    ├── policy.rs           config, rule CRUD, lint, simulation, catalog/samples
    ├── pcap.rs             PCAP Lab upload/sample/job lifecycle
    ├── system.rs           doctor, readiness/readiness-test, logs, audit,
    │                       diagnostics, operations, monitor-only capture control
    ├── setup.rs            first-boot setup status/apply (loopback-only)
    └── web/                committed Vite/Svelte build (rust-embed)
```

`web/` contains the Svelte 5 + TypeScript console source. `src/api/web/` is the
committed production build embedded with `rust-embed`, so `cargo build` never
needs Node.js.

## Technology stack

| Layer | Technology |
|---|---|
| Engine and CLI | Rust 1.95+ (edition 2021), synchronous workers, custom bounded parsers/reassembly, `dashmap`, `parking_lot`, `arc-swap` |
| Management plane | Tokio, Axum 0.8, SSE, `serde`, `toml`/`toml_edit`, `tracing` |
| Operator console | Svelte 5, TypeScript, Vite, IBM Plex UI assets, embedded with `rust-embed` |
| Capture | Native Linux AF_PACKET with `recvmmsg`, optional runtime-loaded libpcap, pcap/pcapng reader |
| Crypto/fingerprints | `aes`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `md-5`; JA3/JA3S/JA4 and QUIC Initial key derivation |
| Tooling | Cargo, Criterion, Svelte Check, Vitest, ShellCheck, `cargo-fuzz` |

## Process model

```text
AF_PACKET / libpcap / pcap replay (passive, read-only)
        |
        v
bounded capture queue (drop + count when full)
        |
        v
worker threads -> Engine (sync hot path)
  parse -> fragments -> flows -> TCP/UDP reassembly -> DPI -> rules
        |
        v
snapshots / finalized flow records / structured events
        |
        v
Telemetry (bounded counters, rate history, event ring)
        |
        v
Runtime control plane + Axum API/SSE + embedded Svelte console
  (config apply/backups, capture control, PCAP jobs, logs, audit)
```

- **Hot path:** capture worker threads call into `Engine`. No Tokio task
  touches a flow lock while doing I/O.
- **Control plane:** `Runtime` supervises the passive capture pipeline, owns
  the config file apply/backup/restore lock, PCAP jobs, audit and log buffer.
  API handlers call blocking runtime operations via `spawn_blocking`.
- **Console:** static assets are public; all `/api/*` data/control calls carry
  token/session credentials and same-origin checks. Browser sessions use
  HttpOnly cookies + CSRF headers; scripts use bearer headers.
- **State directory:** owner-only `0700` directory (default
  `$XDG_STATE_HOME/axion`, `~/.local/state/axion` or `/var/lib/axion`) stores
  `audit.jsonl`, `backups/` and temporary PCAP uploads/jobs. If unavailable the
  runtime degrades to memory-only/temp storage and reports it. Installer
  snapshots live separately under root-only `/var/lib/axion-install-backups`.
- **First boot:** `install.sh` defaults to Quick Monitor, writing a complete
  passive config (`capture.backend = "auto"`, interface, loopback API, generated
  token, `setup_wizard = false`) and root-only `/etc/axion/axion.token`. The
  browser wizard is used with `--profile api-only`/`bootstrap`: a minimal config
  with `general.setup_wizard = true`, `capture.backend = "none"` and no token.
  The wizard accepts only `interface`, `backend`, `promiscuous`, `api_bind` and
  `api_token`; it validates, writes through `Runtime::apply_config_text`, starts
  capture as selected and clears the flag. A capture start failure restores the
  previous configuration. `ApiToken` is shared by cloned API states so a token
  created by the wizard takes effect without a restart; bind changes still need
  one. Configured/setup tokens must be at least 12 characters.
- **Readiness:** `readiness_value` derives state (`setup_pending`, `error`,
  `api_only`, `stopped`, `waiting_for_traffic`, `degraded`, `monitoring`),
  checks, warnings, observed scope, last packet, console URL/SSH command,
  next action and loss counters from live runtime/engine state. It reads
  `/proc/meminfo` and includes `host_memory` and an advisory
  `small_vps_profile` (recommended vs configured `max_flows`,
  `max_reassembly_bytes` capped at 64 KiB recommendation, `queue_capacity`,
  `event_capacity`, `history_seconds`, 16 KiB estimated flow working set,
  worst-case reassembly bound). Recommendations are never auto-written; a
  configured worst-case reassembly bound above available memory raises a
  warning. `POST /api/v1/readiness/test` sends a bounded harmless UDP probe
  bound to the selected interface and compares engine counters; a healthy
  `/api/health` endpoint is not readiness.

## Packet flow

1. A `FrameSource` (AF_PACKET with `recvmmsg`/`MSG_WAITFORONE` batching,
   runtime-loaded libpcap, or pcap/pcapng replay) yields a buffer. Live capture
   uses a bounded pool that reuses full-length buffers and a bounded channel;
   the capture thread never blocks per frame on a full queue (`try_send`,
   immediate drop + `capture_drops` increment). AF_PACKET `PACKET_STATISTICS`
   and libpcap `pcap_stats` drop counters are sampled about once per second and
   folded into `capture_drops`.
2. Workers call `Engine::process_link_frame` (live/replay) or
   `process_l3_frame` (raw IP). Parsing is zero-copy: `PacketView` borrows the
   capture buffer.
3. IP fragments go through a global bounded `FragmentCache`; a completed
   payload is parsed as transport data. Conflicting overlaps discard the set;
   expiry scans are throttled to `timeout / 4` with incremental byte accounting
   and dropped entries counted in `fragment_drops`.
4. `FlowTable::get_or_create` canonicalizes the endpoint pair, stores the
   first-seen source as client (or uses SYN/SYN-ACK flags to orient), and
   returns a per-flow lock. A new SYN on a reused 5-tuple atomically finalizes
   the previous flow instance with reason `tuple_reuse`, increments
   `flow_reuses`, and starts a fresh record. At capacity, eviction runs under an
   eviction lock and batches removals down to a 90% low watermark; GC re-checks
   freshness/terminated state under the shard lock.
5. `FlowState::observe` counts bytes/packets, records a packet-size histogram,
   tracks TCP flags, and feeds TCP payload into the direction's `TcpReassembler`.
   TCP pending out-of-order segments are capped at 64 per direction as well as
   bytes; overflow clears pending data and marks the stream truncated. UDP
   retains a bounded window of up to 16 datagram lengths per direction plus a
   bounded flattened prefix (up to the 64 KiB parser cap), without duplicating
   every datagram's payload bytes.
6. `should_analyze` triggers bounded incremental reanalysis on new meaningful
   bytes while classification is incomplete or the flow is short (including
   one-byte terminators and split second flights). `MAX_INSPECT_BYTES` (64 KiB)
   per direction caps classifier input and counted reanalysis bytes;
   incomplete/short reanalysis runs are bounded (256 runs, then growth-gated),
   and growth/confidence/time gates bound CPU afterwards.
7. `Classifier::analyze` runs built-in parsers and optional `ProtocolDetector`
   implementations. Each `Finding` is built from the shared protocol registry
   and carries `protocol`, `family`, `category`, `observed_layer`, `direction`,
   `handshake_stage`, `evidence_strength`, per-finding `confidence`/`score`,
   `reason_codes`, `limitation`, `time_first_seen_ms`, `auto_action_eligible`
   and `evidence`. Findings preserve first-seen time across reanalysis and are
   deduplicated per protocol/category for display; category scores combine with
   noisy-OR for ranking only.
8. The rule engine is evaluated with flow metadata, SNI/DNS, structured
   findings, categories and scores. Precedence: global allowlist -> allow rules
   when `allow_overrides` is on -> remaining rules by descending priority ->
   built-in monitor (`builtin:monitor-suspicion`, threshold
   `general.monitor_confidence`, reason code `builtin_monitor`) -> default
   allow (`default_allow`). Protocol/category/confidence selectors are
   finding-scoped; legacy rules without selectors use flow-level maximum
   confidence. Rules with `expires_ms` are skipped once the engine clock is
   past expiry. `evaluate_with_trace` records every step, matched finding,
   evidence and reason codes for Decision Trace.
9. Decisions are labels only: `allow`, `log` or `monitor`. Passive capture
   writes nothing back to the network; there is no queue/verdict path.
10. On close/timeout/eviction/tuple reuse/EOF, the engine finalizes a flow
    instance record (bounded retained deque plus monotonic totals and
    `finalized_dropped`). `axion inspect --jsonl` streams these records;
    corpus/evaluation totals do not depend on the bounded event ring
    (`events_dropped`) or active-flow snapshots.
11. Offline replay enables the capture-timestamp clock. Missing timestamps
    inherit the previous capture time, backwards timestamps are clamped
    monotonic, identical timestamps are allowed, and reassembly expiry, flow
    duration, time-based rules/rule expiry, GC and event ordering use this
    clock so replay is independent of speed. Runtime capture configured with
    `capture.pcap_file` enables the replay clock and single-worker ordered
    pipeline; stopping capture resets the replay clock.

## Policy, config and reload

- `RuleStore` holds an `ArcSwap<PolicySnapshot>` containing the effective
  config, compiled rules, thresholds and allowlist. The shared protocol registry
  is exposed through the classifier catalog and API. A policy generation
  increments on every successful swap; flows re-evaluate on the next packet
  instead of inheriting a stale verdict.
- `SIGHUP`, legacy `POST /api/rules/reload` and
  `Runtime::reload_policy_from_disk` validate and compile before swapping and
  keep the previous policy on failure.
- Console/API mutations write through `Runtime::apply_config_text`: validate ->
  compile -> lock -> version check -> backup current file -> atomic private
  write -> swap policy -> audit. `restart_required` reports settings that only
  take effect after a process restart (`capture`, `api`, `telemetry` sampling/
  rate-history, engine limits, logging).
- A failed write or compile restores the previous config file and keeps the
  previous policy active.
- `GET /api/v1/config` and diagnostics redact `api.token`; config edits preserve
  the `__AXION_REDACTED__` placeholder from the config-file token (not an
  environment override) on save.

## Authentication and API routing

- `/api/health`, `/api/v1/session` and static console assets are special-cased
  in the auth middleware: `/api/health` and static assets are public;
  `/api/v1/session` still validates `Host` (foreign Host returns `403
  bad_host`). All other `/api/*` routes pass through one guard: optional
  token/bearer/cookie resolution (`401 unauthorized` when a token is configured
  and absent), read-only rejection when no token is configured (`403 read_only`
  except side-effect-free validation/lint/simulation POSTs and direct-loopback
  first-boot setup), origin/host checks, cookie CSRF validation and security
  headers/body limits.
- Sessions live in memory (max 64, 8-hour idle expiry) with rate-limited login
  per peer (10 failed attempts/minute, at most 4,096 peers). Tokens are compared
  via SHA-256 digests in constant time. Session IDs/CSRF tokens and other random
  IDs use the OS CSPRNG (`getrandom` on Linux) and fail closed if unavailable;
  configured management tokens must be 12–1024 printable characters.
- Errors use `{error, code, details?}` consistently. Legacy `/api/*` endpoints
  share the same middleware and auth resolution.
- There is no demo runtime, update service, integration manager or enforcement
  control plane.

## Offline paths

- `axion inspect --pcap FILE [--json]` replays through an isolated label-only
  engine and prints a report or JSON. Both `flows` and `flow_records` are capped
  at the requested limit (maximum 100,000) while `finalized_total` and
  `finalized_dropped` report complete streaming totals; pcapng inputs are
  limited to 64 interface blocks.
- `axion inspect --pcap FILE --serve [--bind LOOPBACK]` replays the capture,
  then serves the embedded console on loopback with no token, no capture socket
  and read-only mutations. It is intended for zero-privilege investigation of
  one capture.
- PCAP Lab jobs use the same inspection engine with streaming bounded uploads
  (64 MiB cap), cancellation, a 20-job/2-running cap and a one-hour expiry. Job
  reports are capped at 2,000 flows and detail GETs share an
  `Arc<InspectReport>`. Reports include the first at most 1,000 capture-order
  packet observations plus `packet_timeline_omitted`.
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
- The flow map is a sharded `DashMap<FlowKey, Arc<FlowEntry>>`; classification
  runs while holding only that flow's mutex, not the map lock. Capacity eviction
  and GC serialize via an eviction lock and re-check freshness under the shard
  lock; tuple-reuse check/snapshot/reset runs under the flow mutex.
- The API reads snapshots; it never holds a flow lock while doing network I/O.
  Live SSE status streams are capped at 32 concurrent connections (`503
  stream_limit` beyond that), and the console falls back to polling.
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
| Buffer pool | batch x workers x 2, clamped |
| Detection events | `general.event_capacity`; evictions counted in `events_dropped` |
| Rate history | `telemetry.history_seconds` / `telemetry.sample_interval_ms` |
| Parser input | 64 KiB hard cap per direction (`MAX_INSPECT_BYTES`); bounded reanalysis runs |
| Auth sessions / live SSE | 64 sessions (LRU eviction, 8 h TTL); 32 concurrent SSE status streams |
| Log ring / audit ring | 2,000 / 4,096 entries (audit file rotates at 10 MiB at startup and in-process) |
| PCAP jobs / uploads | 20 retained, 2 running/uploading, 64 MiB each, 1 h TTL, 2,000-flow report cap, 1,000-packet timeline cap, pcapng 64 interface blocks |
| Diagnostics bundle | bounded config/log/audit/doctor snapshot plus host memory/small-VPS profile |

A capture queue overflow drops frames and increments `capture_drops`; it never
grows unbounded, and kernel AF_PACKET/libpcap drops are included. Flow eviction,
fragment expiry and GC run on the telemetry maintenance tick. Idle flows use
`general.flow_idle_timeout_seconds`; flows with a TCP reset or FINs from both
directions are collected after a short 2-second grace period. Telemetry exposes
`parser_truncations`, `reassembly_truncations`, `flow_expirations`,
`ambiguities`, `budget_exhaustions`, `finalized_flows`, `finalized_dropped`,
`events_dropped`, `fragment_drops`, `flow_reuses` and `last_packet_ms` so
truncation, budget pressure and visibility loss are visible rather than silent.

## Safety and hostile input

- Every parser checks lengths before indexing; no parser trusts IPv4 total
  length, IPv6 payload length, TCP data offset, UDP length, TLS handshake
  length, HTTP header length, DNS compression pointers or pcap record lengths.
- Truncated packets are retained only to captured bytes and marked; header
  truncation is a parse error.
- DNS compression pointers are jump-limited; TLS/QUIC frame loops are count- and
  byte-limited.
- Fragment offset + length is capped at 65535; duplicate/overlapping conflicting
  fragments discard the set.
- TCP reassembly normalizes sequence numbers against the first payload/SYN,
  trims retransmissions, queues gaps (bounded to 64 pending segments and the
  byte cap), and stops at the byte cap; overflow marks the stream truncated.
- SOCKS/HTTP/TLS/QUIC/VPN parsers are bounded and validate terminators, lengths,
  authority/port syntax, record sequences and opcode/length ranges; query
  strings, credentials and proxy authentication values are dropped at
  classification time and never serialized into findings/logs/exports.
- Config/API paths validate rule names, CIDRs, ports, file names (backup names,
  PCAP uploads), symlink targets, body sizes and interfaces. File writes use
  owner-only temporary files + atomic rename and reject symlinks.
- `unsafe` is limited to OS FFI in `capture/af_packet.rs`, `capture/libpcap.rs`,
  `diagnostics.rs` capability/ifaddr helpers, `/proc` clock ticks and Linux
  `getrandom` in `util.rs`. Each block documents its pointer/lifetime invariant.
  `random_hex` fails closed if the OS CSPRNG is unavailable.
- Parser panics fail the process; tests exercise truncation and malformed paths,
  but this is not a formal proof.

## Extensibility

Built-in classifiers are ordinary Rust modules. Library users can implement
`dpi::ProtocolDetector` and register it with `dpi::Classifier`, then construct an
engine with `Engine::new_with_classifier`. This is a compile-time trait, not a
dynamic plugin system. Detectors return findings/evidence; scoring, event gating
and policy remain centralized.

## Deliberate non-goals

- No Xray/REALITY code, binaries, configs or subprocesses.
- No claim to decrypt ordinary TLS, ECH, IPsec, third-party WireGuard,
  Shadowsocks or post-Initial QUIC. WireGuard protocol recognition inspects only
  the outer handshake; there is no VPN ingress/concentrator feature.
- No traffic enforcement, blocking, firewall management, endpoint policies,
  drop/reject actions, alert webhooks, integrations, traffic history, updater,
  demo runtime or release signing in this detection-only build.
- No built-in TLS termination or multi-user RBAC; Axion is a single-operator
  local console/API behind your own TLS reverse proxy.
- No payload-byte retention: flows store metadata, evidence and bounded
  handshake prefixes for classification, not a replayable packet store.

## Detection transparency views

The console derives Visibility and Packet Explorer from existing bounded
flow/catalog/PCAP job responses. The browser lab workload tooling is not
shipped in this detection-only tree; archived research notes, sanitized
aggregates and offline accuracy evaluation methodology remain under
`docs/research/` and [DETECTION-ACCURACY.md](DETECTION-ACCURACY.md). See
[Visibility](VISIBILITY.md) and [Packet Explorer](PACKET-EXPLORER.md).
