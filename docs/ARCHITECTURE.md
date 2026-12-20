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
│   ├── mod.rs              five-tuple flows, direction, metadata, GC
│   └── reassembly.rs       TCP stream reconstruction
├── protocols/              pure bounded parsers (TLS, HTTP, DNS, ...)
├── dpi/                    classifier, findings, scores, detector trait
├── detection/              event gating and fingerprints
├── rules/                  rule compilation, precedence, ArcSwap hot reload, traces
├── engine/                 end-to-end packet pipeline and verdicts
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
    ├── policy.rs           config, rule CRUD, lint, simulation, catalog
    ├── pcap.rs             PCAP Lab upload/sample/job lifecycle
    ├── system.rs           doctor, logs, audit, diagnostics, capture/queue ctl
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
  uploads and, when WireGuard is used, the owner-only `wireguard.json` key/peer
  state. If unavailable, the runtime degrades to memory-only and reports it
  (WireGuard refuses to start because it cannot persist keys).
- **First boot:** the installer writes a minimal bootstrap config with
  `general.setup_wizard = true`. The console gates its normal shell on
  `/api/v1/setup` and the loopback-only `POST /api/v1/setup/apply`, which writes
  the real TOML through `Runtime::apply_config_text`, starts capture/NFQUEUE/
  WireGuard as selected, and clears the flag. `ApiToken` is shared by cloned
  API states so a token created by the wizard takes effect without a restart;
  bind changes still require one.

## Integrations framework

External integrations are optional and live entirely outside the packet hot
path. `IntegrationManager` owns a bounded worker thread (one per enabled
integration; currently Pi-hole) and an `RwLock`-protected health/snapshot/cache
state. The worker performs blocking HTTP calls with bounded timeouts while
packet workers never wait on a lock held during I/O. `Runtime` owns the manager,
reconfigures it atomically on validated config apply and stops it on shutdown.
`axion inspect` and `axion demo` force real integrations disabled, so offline
workbenches and demos never make outbound calls.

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

1. A `FrameSource` (AF_PACKET, libpcap, pcap replay, or NFQUEUE L3) yields a
   buffer. Live capture uses a bounded pool and channel.
2. Workers call `Engine::process_link_frame` or `process_l3_frame`. Parsing is
   zero-copy: `PacketView` borrows the capture buffer.
3. IP fragments go through a global bounded `FragmentCache`; a completed payload
   is parsed as transport data. Conflicting overlaps drop the set.
4. `FlowTable::get_or_create` canonicalises the word pair (lower endpoint first),
   stores the first-seen source as the client, and returns a per-flow lock.
5. `FlowState::observe` counts bytes/packets, records a packet-size histogram,
   tracks TCP flags, and feeds TCP payload bytes into the direction's
   `TcpReassembler`. UDP datagrams are bounded first-datagram samples.
6. Analysis runs only when there is new contiguous payload and the previous
   classification is incomplete or enough new bytes arrived. Handshake parsers
   therefore see a complete first flight without re-running for every packet.
7. `Classifier::analyze` runs built-in parsers and optional `ProtocolDetector`
   implementations, producing `Finding`s with categories/confidence/evidence.
8. The rule engine is evaluated with flow metadata, SNI/DNS, categories and
   scores; `evaluate_with_trace` records each precedence step for the console's
   Decision Trace. The decision is stored on the flow.
9. In monitor mode the verdict is recorded and every packet is accepted. In
   enforce mode with NFQUEUE, the verdict maps to `ACCEPT`/`DROP`; subsequent
   packets in a blocked flow are dropped too.

## Policy, config and reload

- `RuleStore` holds an `ArcSwap<PolicySnapshot>` containing the effective config,
  compiled rules, thresholds, allow/block lists and bypass sets. A policy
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
  in the auth middleware. All other `/api/*` routes pass through one guard:
  - optional token/bearer/cookie resolution (401 when a token is configured),
  - demo-only mutation rejection (403 `demo_read_only`),
  - read-only rejection when no token is configured (403 `read_only` for
    non-demo mutations),
  - origin/host checks, plus cookie CSRF and `allowed_hosts` validation,
  - security headers and body limits on every response.
- Sessions live in memory (max 64, 8-hour idle expiry) with rate-limited login
  per peer. Tokens are compared via SHA-256 digests in constant time.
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
  engine and prints a report or JSON.
- `axion inspect --pcap FILE --serve [--bind LOOPBACK]` replays the capture,
  then serves the embedded console on loopback with no token, no capture socket,
  no firewall access and read-only mutations. It is intended for zero-privilege
  investigation of one capture.
- PCAP Lab jobs use the same inspection engine with streaming bounded uploads,
  cancellation, a 20-job/2-running cap and a one-hour expiry.
- Policy simulation evaluates a candidate rule set over retained flows, an
  embedded sample or a completed PCAP job without mutating live state.

## Concurrency and ordering

- Live capture has one bounded MPMC channel and N worker threads. Packet order
  is preserved per worker but not globally; flows are protected by per-flow
  mutexes, so out-of-order arrival is tolerated by TCP reassembly.
- The flow map is a sharded `DashMap<FlowKey, Arc<FlowEntry>>`; the expensive
  classifier runs while holding only that flow's mutex, not the map lock.
- NFQUEUE runs one ordered loop: receive a bounded batch, process each packet,
  then send all verdicts in one netlink datagram. Every recoverable packet ID
  receives a verdict; failed batches retry with bounded backoff. The worker
  parses the kernel UAPI attributes (`NFQA_PACKET_HDR=1`, `NFQA_TIMESTAMP=4`,
  `NFQA_PAYLOAD=10`) as raw L3 payloads.
- The API reads snapshots; it never holds a flow lock while doing network I/O.
- Alert matching and webhook delivery run on separate bounded queues/threads so
  packet processing never waits on disk or network.
- Rules are swapped with `ArcSwap`; packet processors take a cheap snapshot for
  each decision. Invalid reloads are rejected before the swap.

## Memory bounds

| Budget | Config / limit |
|---|---|
| Flow entries | `general.max_flows` (oldest-idle eviction) |
| TCP stream prefix per direction | `general.max_reassembly_bytes` |
| Pending out-of-order bytes per direction | same as reassembly cap |
| Fragment sets | `general.max_fragment_sets` |
| Fragment payload memory | `general.max_fragment_bytes` |
| Capture channel | `capture.queue_capacity` frames |
| Buffer pool | batch × workers × 2, clamped |
| Detection events | `general.event_capacity` |
| Rate history | `telemetry.history_seconds` / sampling interval |
| HTTP/DNS/TLS parser input | 64 KiB hard cap in the classifier |
| Auth sessions | 64 (LRU eviction, 8 h TTL) |
| Log ring / audit ring | 2,000 / 4,096 entries (audit file append-only) |
| Alert inbox / deliveries | 500 / 200 records, queues 256 / 64 |
| PCAP jobs / uploads | 20 retained, 2 running, ≤64 MiB each, 1 h TTL |
| Diagnostics bundle | bounded config/log/audit/doctor snapshot |
| Pi-hole integration | one worker, ≤2 MiB response, cache `max_cached_queries` (default 10,000, max 100,000), ≤1,440 history points, ≤50 top items, ≤64 upstreams/query types, ≤2,000 query page/correlation scan, ≤500 correlation results |

A capture queue overflow drops frames and increments `capture_drops`; it never
grows unbounded. Flow eviction and fragment expiry run on the telemetry
maintenance tick. Idle flows use `general.flow_idle_timeout_seconds`; flows with
a TCP reset or FINs from both directions are collected after a short 2-second
grace period.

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
  trims retransmissions, queues gaps, and stops at the byte cap.
- Config/API paths validate rule names, CIDRs, ports, file names (backup names,
  PCAP uploads), symlink targets, body sizes and interfaces. File writes use
  owner-only temporary files + atomic rename and reject symlinks.
- `unsafe` is limited to OS FFI in `capture/af_packet.rs`, `capture/libpcap.rs`,
  `firewall/nfqueue.rs`, `diagnostics.rs` capability/ifindex helpers and `/proc`
  clock ticks. Each block documents the pointer/lifetime invariant.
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
- No predefined “block all proxies” magic rule: direct plaintext proxy evidence
  can auto-block, while mimicry categories require explicit operator policy.
- No built-in TLS termination or multi-user RBAC; Axion is a single-operator
  local console/API behind your own TLS reverse proxy.
- No payload-byte retention: flows store metadata, evidence and bounded
  handshake prefixes for classification, not a replayable packet store.
