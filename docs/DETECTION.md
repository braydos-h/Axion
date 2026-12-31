# Detection methodology and limitations

Axion classifies only bytes and metadata that are observable on the wire. It
never decrypts TLS/QUIC application data, VPN payloads or encrypted proxy
tunnels. Every classification result is a structured `Finding` drawn from the
shared protocol registry (`src/protocols/registry.rs`, `/api/v1/catalog`), not a
single opaque flow score. Axion is detection-only: findings and rule decisions
are labels and events, never packet actions.

## Findings, scores, stages and evidence strength

Each `Finding` carries:

| Field | Meaning |
|---|---|
| `protocol` | Stable protocol ID from the shared registry (for example `socks5`, `http-connect`, `tls`, `reality-suspected`, `wireguard`). |
| `family` | Broad family used in evaluation/confusion matrices (`socks`, `http_proxy`, `vless`, `tls`, `ipsec`, ...). |
| `category` | `proxy`, `proxy_transport`, `obfuscation`, `encrypted`, `http`, `dns` or `application`. |
| `observed_layer` | Layer actually observed (`proxy`, `tls`, `http`, `dns`, `transport`, `application`, `vpn`, `heuristic`). |
| `direction` | `client_to_server`, `server_to_client` or `either`. |
| `handshake_stage` | What was actually decoded (greeting, request, auth outcome, reply, established, refused, client_hello, connect_request, connect_established, connect_auth_required, connect_refused, absolute_form_request, identification, ike_sa_init, ...). |
| `evidence_strength` | `deterministic_parser`, `structural_heuristic` or `weak_heuristic`. |
| `confidence` / `score` | Strength of **this finding only**, in `[0,1]`. Never borrowed from an unrelated finding on the same flow. |
| `reason_codes` | Machine-readable reasons such as `tls_version_paired`, `proxy_auth_challenge`, `socks_udp_shape_only`, `auto_action_eligible`, `no_protocol_detection_credit`. |
| `limitation` | What remains unknown even when the protocol is observed. |
| `time_first_seen_ms` | First observation time on the flow clock (capture timestamps during replay). |
| `auto_action_eligible` | Metadata: true only for complete, positive, deterministic direct proxy handshakes. In this detection-only build it does not cause automatic action. |
| `evidence` | Bounded human-readable supporting observations; no credentials/payloads. |

Findings are preserved through flows, events, Decision Trace, simulation and
APIs. For display, findings are deduplicated per protocol and category and
category scores combine with noisy-OR for ranking/monitoring:

```text
category_score = 1 - product(1 - confidence_i)
```

The rule engine matches selectors against **one finding**: when `protocols` or
`categories` is set, the same finding must satisfy protocol, category and
min/max confidence together. Rules without selectors compare confidence to the
flow-level maximum (legacy semantics).

### Built-in monitor labelling

`detection.enabled = true` enables the built-in monitor rule
`builtin:monitor-suspicion` (reason code `builtin_monitor`). It considers the
strongest finding in `proxy`, `proxy_transport` or `obfuscation` with
confidence `> 0` and labels it `monitor` when its confidence is at least
`general.monitor_confidence` (default `0.50`). It never labels findings in other
categories (`encrypted`, `http`, `dns`, `application`); those are metadata and require explicit
`monitor`/`log` rules if they should appear as events. Weak heuristics
(`opaque-encrypted-stream` 0.12–0.22, `reality-suspected` 0.15–0.28,
`xtls-suspected` 0.15, `websocket-transport` 0.32, `grpc-transport` 0.30) and
`http-forward` (0.42) stay below the default threshold and need explicit rules
with lower thresholds. The built-in rule never changes traffic.

`auto_action_eligible` is retained from the registry for complete deterministic
direct-proxy findings (SOCKS4/4a, SOCKS5, HTTP CONNECT, plaintext VLESS and
Trojan when complete/positive) and shown as metadata in findings/catalog/Decision
Trace. Nothing acts on it automatically.

### Detection coverage at a glance

| Signal | What is observable | Typical confidence | Built-in monitor (>= 0.50)? |
|---|---|---:|---|
| SOCKS5 negotiation / request | Greeting, method/auth outcome, request/reply/established/refused stages | 0.97 complete request; 0.72 other stages; 0.60 incomplete/invalid | Yes (all stages above 0.50) |
| SOCKS4 / 4a | Validated user terminator, sentinel address, bounded hostname and command | 0.97 complete request; 0.60-0.72 weaker stages | Yes (all stages above 0.50) |
| SOCKS5 UDP shape | SOCKS5 UDP request header shape only (`socks_udp_shape_only`); `auto_action_eligible = false` | 0.80 structural | Yes |
| HTTP CONNECT | Request line/headers, authority, IPv6/port, 2xx/407/refusal stages, inner TLS SNI | 0.97 | Yes; incomplete/truncated requests are never `auto_action_eligible` |
| HTTP forward proxy | Absolute-form request target; queries and credentials redacted | 0.42 structural | No (below threshold; explicit rule only) |
| Plaintext VLESS | Version, UUID, command and target | 0.84-0.95 | Yes |
| Plaintext Trojan | 56-hex password hash, command and target | 0.97 | Yes |
| TLS | ClientHello/ServerHello metadata, SNI, ALPN, offered vs negotiated version, JA3, JA3S and JA4 | 0.99 client hello; 0.94 server pairing; lower for partial/truncated records | No (category `encrypted`; metadata only) |
| QUIC Initial | Long header and reassembled CRYPTO/TLS ClientHello metadata | 0.40-0.99 | No (category `encrypted`; metadata only) |
| HTTP/1, HTTP/2, WebSocket, gRPC | Request/frame/handshake metadata | 0.80-0.99 | No (category `http`; metadata only) |
| WebSocket / gRPC transport | Upgrade or content-type hint; inner payload opaque | 0.30-0.32 transport hint | No (below threshold; explicit rule only) |
| Opaque encrypted stream (VMess, Shadowsocks, encrypted VLESS/Trojan) | Protocol-neutral, port-independent bounded high-entropy TCP/UDP analysis; never attributed to VMess/Shadowsocks | 0.12-0.22 weak | No (below threshold; explicit scoped rule only) |
| REALITY / XTLS | TLS mimicry and long-flow heuristics | 0.15-0.28 / 0.15 | No (below threshold) |
| WireGuard, OpenVPN, IKEv2, DTLS, SSH, ESP | Structural handshake/banner/transport metadata only | 0.72-0.97 structural | No (category `encrypted`; metadata only) |
| Popular application protocols (20) | FTP, SMTP, IMAP, POP3, NTP, DHCP, TFTP, SNMP, SMB, RDP, VNC, Telnet, SIP, RTSP, MQTT, Redis, Memcached, MySQL, PostgreSQL, STUN | 0.72-0.99 structural | No (category `application`; metadata only) |
| V2Ray/Xray VMess, VLESS-TLS/REALITY/XTLS/WS/gRPC/XHTTP, Trojan-TLS; Shadowsocks AEAD-2017/2022 TCP+UDP | Encrypted/obscured: deterministic recognition is unavailable except observable plaintext VLESS/Trojan headers; transport/TLS metadata or `opaque-encrypted-stream` only | n/a | No (explicit operator rule only; no protocol attribution) |

Traffic categories exposed to rules are `proxy`, `proxy_transport`,
`obfuscation`, `encrypted`, `http`, `dns` and `application`. Protocol IDs live in the shared
registry and are exposed live by `GET /api/v1/catalog` (including the
`proxy_coverage` matrix and `legacy_aliases` such as `vmess-suspected` ->
`opaque-encrypted-stream`); the full coverage matrix is in the section below and
in [RULES.md](RULES.md). `vmess-suspected` is no longer emitted; legacy rules
referencing it continue to match the protocol-neutral opaque-stream finding, and
no unsubstantiated `shadowsocks-suspected` finding is emitted.

## Incremental reanalysis and bounds

Flows are analyzed on new contiguous data rather than at a fixed large byte
gate. Classic protocol inspection is capped at `protocols::MAX_INSPECT_BYTES`
(64 KiB) per direction: the flow only counts bytes up to that cap when deciding
whether to re-analyze, and parsers receive at most that prefix. While
classification is incomplete or the flow is short, any meaningful new byte in
either direction triggers bounded reanalysis; this catches short second flights,
split greetings/headers, TLS records split across segments and a final one-byte
string/header terminator. Bounded reanalysis runs prevent a byte-at-a-time
incomplete stream from amplifying CPU (incomplete/short flows re-evaluate for at
most 256 runs, after which growth >=512 bytes can still re-trigger). Beyond
that, reanalysis is gated by confidence/growth/time (32 bytes when max
confidence is below 0.90, 1024 bytes, or 2 seconds with new data) and stops when
classification is stable. TCP reassembly is capped by
`general.max_reassembly_bytes`; parser input is capped at 64 KiB per direction;
per-flow CPU/memory state and event volume stay bounded. Truncation/budget
pressure is exposed via `parser_truncations`, `reassembly_truncations`,
`ambiguities`, `budget_exhaustions`, `flow_expirations`, `fragment_drops`,
`finalized_dropped` and `events_dropped`.

UDP retains a bounded window of the newest 16 datagram lengths per direction
plus a bounded flattened prefix (up to the 64 KiB parser cap) instead of only
the first datagram or duplicating every datagram's bytes. This lets
multi-datagram negotiations and DNS answers be parsed while keeping memory
bounded; dropped and truncated datagrams are counted.

TCP reassembly retains at most 64 pending segments per direction. Pending and
contiguous bytes share the configured `max_reassembly_bytes` budget. Exceeding
either cap clears pending data and marks the stream truncated. The IPv4/IPv6
fragment cache throttles expiry scans to `timeout / 4` with incremental byte
accounting, and dropped fragments are counted in `fragment_drops`.

## TLS

**What is parsed**

- TLS record headers and handshake framing across multiple records and TCP
  segments, pairing ClientHello and ServerHello.
- Legacy record/hello version, offered supported-versions, and negotiated
  ServerHello version (including downgrade/HelloRetryRequest handling); legacy
  `0x0303` alone is not treated as proof of TLS 1.3.
- SNI with ASCII hostname validation, ALPN protocols, cipher suites, extensions,
  supported groups, EC point formats, signature algorithms, key-share groups,
  GREASE values, ECH presence, PSK/resumption hints.
- JA3 canonical client strings use the legacy Hello version followed by the
  ordered cipher-suite, extension, supported-group and EC point format lists.
  GREASE entries are excluded from the first three lists. Empty lists retain
  their field separators. Axion exports the canonical string and its lowercase
  MD5. Previously recorded JA3 hashes can change when a ClientHello contained
  GREASE or its supported-group list was decoded incorrectly. Review rules or
  stored lookups that use older hashes. Raw parsing metadata retains the wire
  values and GREASE count.
- JA3S records the ServerHello legacy version, selected cipher suite and ordered
  non-GREASE extension IDs. JA4 uses the observable ClientHello version, SNI
  presence, counts, first ALPN and truncated SHA-256 digests of the canonical
  lists. It supports TLS over TCP and QUIC v1/v2 Initial ClientHello. Axion
  suppresses these fingerprints for malformed or incomplete Hellos and omits
  JA3S for a HelloRetryRequest.

**Specification references and licensing:** JA3 and JA3S follow Salesforce's
BSD-3-Clause format. JA4 follows FoxIO's BSD-3-Clause JA4 TLS client
fingerprinting format. Other FoxIO JA4+ methods such as JA4S, JA4H, JA4X and
JA4T are not implemented; those are licensed separately under the FoxIO License
1.1. Axion uses an independent Rust implementation written from the published
format descriptions and does not vendor reference code.

**Evidence:** handshake type, record/version pairing, number of
ciphers/extensions, SNI/ALPN, offered vs negotiated versions. Typical
confidence: 0.99 client hello, 0.94 server/pairing, lower for partial or
truncated records. TLS is category `encrypted` and metadata-only: it is never
built-in monitored at the default threshold.

Application payloads require the relevant session keys to inspect. The parser
observes handshake metadata and treats TLS ClientHello and ServerHello as
ordinary traffic. ECH can hide the inner SNI, resumption can omit handshake
details, and a missing ServerHello leaves negotiation unknown. A fingerprint
match alone cannot establish identity or malicious activity.

## QUIC Initial

Axion parses the QUIC long header and, for v1/v2 Initial packets, derives the
publicly specified Initial keys from the DCID (HKDF-SHA256), removes header
protection (AES-128), and decrypts the payload (AES-128-GCM). Axion reassembles
CRYPTO frames within an Initial packet, including duplicate and gap handling,
and parses a complete TLS ClientHello for SNI, ALPN and QUIC JA4 metadata. QUIC
v2 uses the key, IV and header-protection labels specified in RFC 9369. Retry,
version-negotiation and unknown-version packets yield header metadata.
Confidence: 0.99 with recovered ClientHello, 0.94 decrypted Initial, 0.84
Initial metadata, 0.55/0.40 weaker long-header states.

**Limitations:** only Initial keys are public. Handshake/0-RTT/1-RTT packets,
and any payload after the handshake, remain encrypted. A ClientHello split
across separate Initial packets can leave only QUIC header metadata.

## HTTP/1.1, CONNECT, WebSocket

The parser validates HTTP/1 framing and a bounded header set (up to 64 headers,
8 KiB per value, 64 KiB header block, 4 KiB request target): request/response
lines, status codes, Host/authority and port (including bracketed IPv6),
User-Agent, Content-Type, redirects and 407 proxy-authentication challenges.
Query strings and credentials are stripped at collection time and never stored
in findings, logs or exports.

- Complete `CONNECT target:port` requests (complete header block plus valid
  authority/port) are direct proxy evidence (0.97, `http-connect`, category
  `proxy`) with staged reporting: attempt/`connect_request`,
  `connect_established` on 2xx, `connect_auth_required` on 407,
  `connect_refused` on refusal, and `tls-in-connect` SNI (0.98) where inner TLS
  is visible. A CONNECT attempt does not prove tunnel success or the inner
  protocol; a refused/challenged CONNECT is still a proxy attempt.
  Incomplete/truncated CONNECT header blocks are monitor-only and never
  `auto_action_eligible`; response pairing preserves eligibility metadata only
  for a complete request.
- Absolute-form forwarding requests (`GET http://host/path`) are structural
  `http-forward` evidence at low confidence (0.42, category `proxy`, not
  `auto_action_eligible`): origin servers can legally receive absolute-form
  requests. It is below the default monitor threshold.
- WebSocket upgrade (`Upgrade: websocket` + `Connection: upgrade`) adds
  `websocket` HTTP metadata (0.96, category `http`) and a 0.32
  `proxy_transport` hint; the handshake alone is not proof of a proxy.
- Ordinary HTTP/1 requests/responses remain `http1` metadata (0.97 request,
  0.90 response, category `http`).

**Limitations:** HTTP/2+ HPACK/WebSocket extended CONNECT is not fully decoded;
header values may be truncated in capture; inner tunnel payload stays opaque.

## HTTP/2 and gRPC

Axion recognizes the HTTP/2 client preface and valid frame sequences, beginning
with SETTINGS for server-side captures. Frame types/counts are metadata.
Confidence is 0.99 for a preface, 0.82 for inferred frames. gRPC is a bounded
literal `application/grpc` hint in the header block (0.80, category `http`);
HPACK is not fully decoded and Huffman-encoded values may not be visible. A gRPC
finding is application metadata plus a 0.30 `proxy_transport` hint, never proof
on its own.

## DNS

Parses UDP and DNS-over-TCP framed messages across the bounded datagram window:
header flags, questions, A/AAAA/CNAME/NS/PTR answers. Compression pointers are
loop- and jump-limited. On port 53/5353 the finding is 0.97; off-port structural
matches are 0.62. DNS names and answer IPs are available to rule matching and
Visibility/PCAP metadata; reverse-direction responses trigger reanalysis so
answers are retained.

**Limitations:** DoH/DoT are TLS/HTTPS and hide names; DNS answers are metadata
only (no poisoning/cache logic).

## SOCKS4/4a and SOCKS5

SOCKS4/4a validation covers version/command, destination port/IPv4, a bounded
NUL-terminated user ID (unterminated user fields remain incomplete and never
reach the request stage), SOCKS4a sentinel/remote hostname validation, bounded
hostnames, reply/refusal structure and truncation controls. A complete valid
request is `socks4` at 0.97 (`auto_action_eligible = true`); weaker stages are
0.60–0.72.

SOCKS5 tracks negotiation stages in either direction and across split flights:
greeting + method list (`greeting`), method selection, username/password
authentication outcome (success/failure only; **no credential values are stored
or serialized**), request (CONNECT/BIND/UDP ASSOCIATE, IPv4/IPv6/domain and
port), reply and `connect_established`/refused outcomes. A complete request is
`socks5` at 0.97; incomplete/invalid requests are 0.60 and other stages 0.72.
Only a complete, structurally valid request has `auto_action_eligible = true`.
SOCKS5 UDP datagram headers (`socks5-udp`) are structural evidence at 0.80
(category `proxy`, `auto_action_eligible = false`, reason
`socks_udp_shape_only`); an isolated UDP shape is insufficient for protocol
proof but is above the default monitor threshold. Correlating UDP data to a
control association is bounded.

**Limitations:** only plaintext SOCKS handshakes are parsed; SOCKS can be
legitimate management software and operators can allowlist it. Tunnel payload
inside a successful SOCKS CONNECT stays opaque.

## Plaintext VLESS

VLESS request layout: version (currently 0), 16-byte UUID, addons length,
command (1/2/3), port, address type, address. Axion validates every field,
hostnames and address lengths. A structurally complete request with a v4-style
UUID scores 0.95; other valid UUIDs 0.84. The request is a direct proxy finding
(`auto_action_eligible = true` at the request stage); UUID/identifier values are
not persisted into logs/exports.

This only fires when a VLESS header is **visible** (plaintext, misconfigured
fallback, or capture after a terminating proxy). VLESS inside TLS/REALITY is not
visible. Axion does not claim to extract the UUID secret from encrypted
sessions.

## Plaintext Trojan

Trojan request layout: 56 hex characters (SHA-224 password hash), CRLF, command,
address type/address, port, CRLF. Every field is validated and the hash secret
is not retained; confidence is 0.97 (`auto_action_eligible = true`). Trojan
inside TLS is not visible.

## V2Ray, Xray and Shadowsocks — encrypted proxy streams

V2Ray and Xray are proxy platforms supporting multiple inner protocols and
transports, not individual wire protocols. VMess encrypts its authentication
and instruction headers (V2Fly VMess AEAD); VLESS is only observable when its
header is not wrapped in TLS/REALITY/XTLS; Trojan is only observable in
plaintext; Shadowsocks AEAD 2017 encrypts TCP chunk lengths and payloads and
protects UDP datagrams independently; Shadowsocks AEAD-2022 (SIP022) changes the
framing/authentication/UDP session handling and SIP023 adds extensible identity
headers. TLS/SNI, WebSocket upgrades and gRPC are transports or metadata, not
proof of proxy usage. Encrypted VMess/Shadowsocks streams cannot consistently be
distinguished from each other or from benign encrypted application data by
entropy or port alone.

### Protocol-neutral opaque-stream analysis

`src/protocols/opaque.rs` implements a bounded, protocol-neutral analyzer with
the registry ID `opaque-encrypted-stream` (`obfuscation`, `weak_heuristic`,
`auto_action_eligible = false`):

- **Port-independent by construction:** its API receives no port or hostname;
  confidence is never boosted for 80/443/8080/8443 or any proxy default port.
- **TCP and UDP:** TCP uses the flow tracker's contiguous reassembled prefix;
  UDP uses the bounded flattened datagram prefix (multiple datagrams retained in
  the flow window). Segmented/short prefixes are evaluated only once enough
  bytes exist (minimum 96 bytes in the larger direction).
- **Bounded:** at most 4096 bytes per direction, stack-local fixed-size byte
  histograms (no per-flow heap allocation), no payload retention.
- **Explicit outcomes:** `InsufficientData` (abstains), `StructuredOrLowEntropy`
  (abstains), or `EncryptedAmbiguous` (emits the weak finding).
- **Structured evidence:** reason codes include
  `opaque_encrypted_stream`, `opaque_no_protocol_signature`,
  `opaque_ambiguous_with_benign_encrypted`, `opaque_port_independent`,
  `opaque_bidirectional_high_entropy`, `opaque_sample_bounded`,
  `opaque_tcp_reassembled_prefix` and `opaque_udp_datagram_prefix`.
- **Low, bounded confidence:** 0.12–0.22 depending only on sample size and
  two-direction entropy (never borrowed from TLS or other findings). It stays
  below the default 0.50 monitor threshold and never auto-actions; explicit
  rules with a lower threshold are required to surface it.
- **No attribution:** Axion does not emit `vmess-suspected` anymore and does
  not emit a `shadowsocks-suspected` finding either. Evaluation of real
  OpenSSH/TLS/HTTP/HTTP2/high-entropy benign traffic and real VMess/Shadowsocks
  sessions showed no reliable protocol-specific differentiation from generic
  opaque streams, so a separate Shadowsocks signature would be fabricated.
  `vmess-suspected` remains in the registry as a deprecated legacy identifier;
  existing rules/configurations that select it are canonicalized to
  `opaque-encrypted-stream` at compile time (`legacy_aliases` in
  `/api/v1/catalog`) so they keep working without misattributing traffic.
- **No confidence inflation through TLS:** opaque analysis runs only when no
  stronger protocol parser produced a finding; TLS/QUIC/HTTP/VPN findings and
  the opaque finding never share confidence.

### Coverage matrix

The live matrix is exposed by `/api/v1/catalog` (`proxy_coverage`) and rendered
in the Policies page. Status meanings: deterministic recognition = positively
validated plaintext/observable structure; suspected/ambiguous = weak observation
(never proof); unsupported = no passive recognition.

| Platform / variant | Deterministic recognition | Suspected / ambiguous signal | Unsupported / limitation |
|---|---|---|---|
| VMess AEAD over TCP | None (encrypted auth/instruction headers) | `opaque-encrypted-stream` (weak) | No inner VMess identification without keys |
| VMess over TLS / WebSocket / gRPC | Outer TLS or cleartext WS/gRPC metadata only | `tls` / `websocket-transport` / `grpc-transport` weak hints; inner payload not separately scored when transport metadata is recognized | Inner VMess concealed; transport handshake is not proof |
| Plaintext VLESS | Deterministic `xray-vless` header | N/A | UUID not retained; encrypted VLESS invisible |
| VLESS over TLS / REALITY / XTLS Vision | None (outer TLS only) | Weak `reality-suspected` / `xtls-suspected` heuristics | REALITY mirrors real TLS; browsers match; no deterministic detection |
| VLESS over WebSocket / gRPC / XHTTP | None for VLESS; transport metadata only if cleartext | `websocket-transport` / `grpc-transport` weak hints | Transport handshake is not proof; XHTTP inner not decoded |
| Trojan over TLS | Plaintext `trojan-plaintext` only when visible | Outer TLS metadata only | Inner Trojan concealed; password hash never retained |
| Shadowsocks AEAD 2017 (AES-128-GCM, AES-256-GCM, ChaCha20-IETF-Poly1305) TCP/UDP | None (encrypted salt/chunks/datagrams) | `opaque-encrypted-stream` (weak; UDP datagram prefix) | No passive key validation or protocol-specific attribution |
| Shadowsocks AEAD-2022 (SIP022) TCP/UDP | None | `opaque-encrypted-stream` (weak) | No passive key validation |
| Shadowsocks 2022 extensible identity headers (SIP023) | None (encrypted/authenticated) | `opaque-encrypted-stream` (weak) | Identities cannot be verified without keys |
| Shadowsocks with transport/obfuscation plugins | Outer TLS/WebSocket metadata only if visible | `tls`/`websocket-transport` weak hints or `opaque-encrypted-stream` | Plugin-specific protocols are not parsed |

### Research context and honest limits

Primary references used to design and validate this coverage (implemented
independently; no external DPI engine or proxy core is embedded):

- V2Fly VMess protocol specification:
  <https://www.v2fly.org/en_US/developer/protocols/vmess.html>
- V2Fly transport specification:
  <https://www.v2fly.org/en_US/config/transport.html>
- Xray transport documentation:
  <https://xtls.github.io/en/config/transport.html>
- Xray REALITY documentation:
  <https://xtls.github.io/en/config/transports/reality.html>
- Xray VLESS specification and configuration:
  <https://xtls.github.io/en/config/inbounds/vless.html>
- Shadowsocks AEAD specification:
  <https://shadowsocks.org/doc/aead>
- Shadowsocks AEAD-2022 (SIP022): <https://shadowsocks.org/doc/sip022.html>
- Shadowsocks 2022 extensible identity headers (SIP023):
  <https://shadowsocks.org/doc/sip023.html>
- USENIX Security 2023, *How the Great Firewall of China Detects and Blocks
  Fully Encrypted Traffic*:
  <https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi>
- nDPI detection methodology (architectural comparison):
  <https://www.ntop.org/guides/nDPI/FAQ.html>

Axion implements these checks independently from published specifications and
does not embed Xray-core, V2Ray, nDPI or other DPI engines. The referenced
USENIX Security 2023 study estimated substantial collateral effects for broad
inferred classification rules. That estimate is not an accuracy guarantee for
Axion; Axion abstains rather than claims encrypted-proxy identification.
Statistical encrypted-traffic classification must always be evaluated against
substantial benign control traffic; controlled evaluation reports calibration
and held-out sessions separately and records abstention rates and false
positives. For suspected encrypted traffic, operators can create explicit
scoped `monitor` or `log` rules (for example `protocols =
["opaque-encrypted-stream"]` with a conservative threshold) and preview/
simulate in Policy Studio. Axion never blocks traffic.

## REALITY / XTLS

REALITY is designed to be indistinguishable from a real TLS connection to the
spoofed SNI. Observable TLS traits (TLS 1.3, GREASE, h2+http/1.1 ALPN, 32-byte
session IDs, ECH) are also used by browsers and uTLS clients. Axion therefore
exposes `reality-suspected` at 0.15–0.28 and `xtls-suspected` at 0.15 for
long-lived TLS 1.3 flows. Both are `obfuscation` and stay below the default 0.50
monitor threshold. Explicit rules can match them with a custom threshold at the
operator's risk, but a generic TLS trait or shared CDN/hostname is not evidence
of REALITY.

Our benign TLS fixture (Chrome-like GREASE + h2/http/1.1) intentionally triggers
the weak REALITY hypothesis; regression tests assert it produces no built-in
monitor event at default thresholds. XTLS "TLS-in-TLS" traffic is encrypted to a
passive observer.

## WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and ESP

Bounded structural recognizers report observable outer metadata in the
`encrypted` category with explicit `vpn`/`application`/`tls` layers:

- **WireGuard** (`wireguard`, confidence 0.97 handshake initiation/response,
  0.94 cookie, 0.72 transport shape): outer handshake message types 1–4 with
  length/reserved/mac structure. Only the outer handshake is visible; peer
  identity and inner traffic are encrypted. There is no WireGuard ingress or
  decryption feature in this build; WireGuard protocol recognition is passive
  metadata only.
- **OpenVPN** (`openvpn`, 0.82): bounded control-channel opcode/length/session
  structure and recognized data-channel shape. Control opcodes may be
  recognizable only before TLS wrapping; the data channel is opaque.
- **IKEv2 / NAT-T** (`ikev2`, 0.97): IKE header version/exchange/length and
  NAT-T port 4500 handling; negotiation metadata only, not proof of an
  established IPsec session.
- **DTLS** (`dtls`, 0.88): DTLS handshake record header version/epoch/sequence/
  length structure across bounded messages; application data stays encrypted.
- **SSH** (`ssh`, 0.97): identification banner exchange (`SSH-...`) only;
  forwarded traffic inside SSH is opaque.
- **ESP** (`esp`, 0.78): IP protocol 50 transport metadata; protocol 50 alone
  is not proof of an established IPsec session.

A port number, packet length, hosting provider, entropy value or long connection
alone cannot prove VPN use. All these findings are category `encrypted`,
metadata-only for the built-in monitor, and have `auto_action_eligible = false`.

## Popular application protocols

`src/protocols/application.rs` adds bounded, port-independent structural
recognition for twenty widely used application protocols in the `application`
category. All are `auto_action_eligible = false`, never trigger the built-in
monitor at default thresholds (the category is not security-relevant), and
never inspect credentials or payload content beyond the signature fields:

- **Text/line protocols (TCP):** FTP (220 banner or command sequence), SMTP
  (220 banner or mail commands), IMAP (greeting/capability or tagged command),
  POP3 (`+OK` status or maildrop commands), Telnet (IAC option negotiation),
  SIP (request/response start line), RTSP (request/response start line).
- **Framed/control protocols (TCP):** SMB (SMB1/SMB2/3 magic, optionally over
  NetBIOS session), RDP (TPKT/X.224 connection request/confirm), VNC (RFB
  version banner), MQTT (CONNECT/CONNACK), Redis (RESP array command),
  Memcached (text-protocol storage/retrieval or STAT/VERSION response), MySQL
  (protocol 10 server greeting), PostgreSQL (startup, SSL/GSSENC or cancel
  request), STUN (RFC 5389 magic cookie).
- **UDP protocols:** NTP (48-byte request/response header), DHCPv4 (BOOTP
  magic cookie plus bounded option 53 message type), TFTP (RRQ/WRQ/ERROR
  structure), SNMP (bounded ASN.1 message/PDU framing, v1/v2c/v3), STUN, and
  SIP.

These findings are metadata for Visibility, rules and offline reports. Matching
is based on observable structure rather than a port number alone; ambiguous
partial lines carry lower confidence or are marked `incomplete`. Encrypted
variants (FTPS, SMTPS, IMAPS, POP3S, SMB over QUIC, TLS-wrapped MySQL/PostgreSQL,
etc.) expose only existing TLS/QUIC metadata and are never claimed as plaintext
application protocols. Community strings, credentials, keys, values and message
contents are never recorded in findings.

## Transport and flow heuristics

- Packet-size histogram per direction (8 buckets), bytes/packets per direction,
  flow duration, first/last timestamps, TCP flags observed.
- WebSocket/gRPC transport findings are independent of payload contents.
- Opaque-encrypted-stream, REALITY and XTLS heuristics only see metadata/shape;
  they are not evidence of decryption or protocol identity.

## Replay, timestamps and finalized records

Offline replay (`axion inspect`, PCAP Lab) uses capture timestamps as the engine
clock for reassembly expiry, flow duration/GC, time-based rules (including
`expires_ms` rule expiry) and event ordering. Missing timestamps inherit the
previous capture time; backwards timestamps are clamped monotonic; identical
timestamps are allowed. Replay speed does not change results. Every flow
instance is finalized on close, idle/eval timeout, eviction, tuple reuse or EOF,
with a monotonic finalized total, a `finalized_dropped` counter for records lost
from the bounded retained deque, and bounded retained records; `axion inspect
--jsonl` streams these records for evaluation. `flow_reuses` counts atomic tuple
reuse. Inspect/PCAP Lab reports cap both `flows` and `flow_records` at the
requested limit (PCAP jobs at 2,000) while `finalized_total`/`finalized_dropped`
report complete streaming totals; pcapng inputs are limited to 64 interface
blocks. Running `axion start` with `capture.pcap_file` enables the same replay
clock with a single ordered worker and resets the replay clock when capture
stops.

## Event gating and deduplication

`detection::fingerprint` hashes sorted protocol names plus SNI/DNS names and
rounded scores. Automatic detection events are gated at
`general.monitor_confidence` for security-relevant findings (`proxy`,
`proxy_transport`, `obfuscation`) when `detection.enabled = true`, and include
the structured `findings` list plus legacy display fields. The engine suppresses
duplicate events for the same flow/fingerprint and emits when:

1. a new security-relevant fingerprint meets the monitor threshold, or
2. a rule with `log = true`, action `log` or action `monitor` matches a new
   fingerprint/rule/action state.

Events include timestamp, flow ID, endpoints, transport, protocol names,
categories, confidence, proxy score, structured findings, evidence (bounded),
matched rule/protocol/confidence, action, reason codes, SNI and DNS names.
Matching confidence values are scoped to the matched finding. There is no
blocked flag or enforcement state.

## Detection quality and false positives

`tests/detection_quality.rs` scores a labelled synthetic fixture set by exact
protocol, handshake stage and built-in monitor disposition (`MustMonitor` /
`MustNotMonitor`) rather than "any event exists". It checks no-secret/redaction
assertions, TLS offered vs negotiated pairing, CONNECT auth challenge reasons,
tuple reuse finalization, multi-datagram retention, opaque TCP/segmented/UDP
controls (port-independent, never attributed to VMess/Shadowsocks, never
built-in monitored) and segmented plaintext VLESS reassembly. These synthetic
fixtures are parser regression guards, not Internet-wide accuracy evidence.

Offline comparisons in [Testing and measurement](TESTING.md#offline-parser-compatibility)
measure agreement for individual parser fields. Detection precision, recall and
false-positive rates require labelled ground truth and a defined case
population. Console local feedback counts reflect operator review of selected
cases and are never ground truth. See [DETECTION-ACCURACY.md](DETECTION-ACCURACY.md).

- Direct proxy findings require structurally valid, fully parsed handshakes.
- Random payloads can theoretically collide with a plaintext parser; constrained
  field layouts make this unlikely, and explicit allowlists are available.
- Ordinary TLS/QUIC metadata, TLS mimicry, opaque-stream suspicion and VPN
  metadata are never built-in monitored at default thresholds; explicit rules
  with lower thresholds make that choice visible and auditable.
- IP fragment overlap conflicts discard the set; truncated input is not guessed.
- TCP retransmissions/out-of-order segments and tuple reuse are handled; data
  beyond the reassembly cap is not classified.
- Weak findings remain visible in `/api/v1/flows` (and legacy `/api/flows`)
  even below the event threshold, so operators can investigate without changing
  event thresholds. Confidence is a ranking aid until calibrated, not proof of
  malicious intent.
- Passive capture never alters packets. See [SECURITY.md](SECURITY.md) for
  redaction boundaries.

## Extending

Implement `axion::dpi::ProtocolDetector` and register it with
`Classifier::register`; pass the classifier via `Engine::new_with_classifier`.
Detectors must be bounded and return evidence. Registry metadata should be added
for stable IDs so engine, UI, docs and tests don't drift. No external executable
or plugin framework is involved.

## Research views

The Visibility view reports observed encryption layers and evidence without
treating confidence as probability. Offline evaluation design, metrics and
limitations are documented in [DETECTION-ACCURACY.md](DETECTION-ACCURACY.md)
and [RESEARCH-METHODOLOGY.md](RESEARCH-METHODOLOGY.md). See
[Visibility](VISIBILITY.md).
