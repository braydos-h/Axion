# Detection methodology and limitations

Axion classifies only bytes and metadata that are observable on the wire. It
never decrypts TLS/QUIC application data, VPN payloads or encrypted proxy
tunnels. Every classification result is a structured `Finding` drawn from the
shared protocol registry (`src/protocols/registry.rs`, `/api/v1/catalog`), not a
single opaque flow score.

## Findings, scores, stages and evidence strength

Each `Finding` carries:

| Field | Meaning |
|---|---|
| `protocol` | Stable protocol ID from the shared registry (for example `socks5`, `http-connect`, `tls`, `reality-suspected`, `wireguard`). |
| `family` | Broad family used in evaluation/confusion matrices (`socks`, `http_proxy`, `vless`, `tls`, `ipsec`, ...). |
| `category` | `proxy`, `proxy_transport`, `obfuscation`, `encrypted`, `http` or `dns`. |
| `observed_layer` | Layer actually observed (`proxy`, `tls`, `http`, `dns`, `transport`, `application`, `vpn`, `heuristic`). |
| `direction` | `client_to_server`, `server_to_client` or `either`. |
| `handshake_stage` | What was actually decoded (greeting, request, auth outcome, reply, established, refused, client_hello, connect_request, connect_established, connect_auth_required, connect_refused, absolute_form_request, identification, ike_sa_init, ...). |
| `evidence_strength` | `deterministic_parser`, `structural_heuristic` or `weak_heuristic`. |
| `confidence` / `score` | Strength of **this finding only**, in `[0,1]`. Never borrowed from an unrelated finding on the same flow. |
| `reason_codes` | Machine-readable reasons such as `tls_version_paired`, `proxy_auth_challenge`, `socks_udp_shape_only`, `auto_action_eligible`, `no_protocol_detection_credit`. |
| `limitation` | What remains unknown even when the protocol is observed. |
| `time_first_seen_ms` | First observation time on the flow clock (capture timestamps during replay). |
| `auto_action_eligible` | True only for complete, positive, deterministic direct proxy handshakes that may trigger the built-in automatic block. |
| `evidence` | Bounded human-readable supporting observations; no credentials/payloads. |

Findings are preserved through flows, events, webhooks, Decision Trace,
simulation and APIs. For display, findings are deduplicated per protocol and
category and category scores combine with noisy-OR for ranking/monitoring:

```text
category_score = 1 - product(1 - confidence_i)
```

The rule engine matches selectors against **one finding**: when `protocols` or
`categories` are set, the same finding must satisfy protocol, category and
min/max confidence together. Rules without selectors compare confidence to the
flow-level maximum (legacy semantics). Automatic blocking applies only to a
single finding with `auto_action_eligible = true` and `category = "proxy"`
whose own confidence is positive and `>= general.auto_block_confidence`
(default `0.92`). Noisy-OR aggregation, unrelated high-confidence findings,
weak heuristics and VPN metadata can never trigger the built-in block. A
threshold of `0` with no eligible positive finding does not block. Weak
categories (`proxy_transport`, `obfuscation`) and all non-proxy categories
require explicit rules.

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
the first datagram **or** duplicating every datagram's bytes. This lets
multi-datagram negotiations and DNS answers be parsed while keeping memory
bounded; dropped and truncated datagrams are counted.

TCP reassembly retains at most 64 pending segments per direction. Pending
and contiguous bytes share the configured `max_reassembly_bytes` budget.
Exceeding either cap clears pending data and marks the stream truncated. The IPv4/IPv6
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
  ordered cipher-suite, extension, supported-group and EC point format
  lists. GREASE entries are excluded from the first three lists. Empty lists
  retain their field separators. Axion exports the canonical string and its
  lowercase MD5. Previously recorded JA3 hashes can change when a ClientHello
  contained GREASE or its supported-group list was decoded incorrectly. Review
  rules or stored lookups that use older hashes. Raw parsing metadata retains
  the wire values and GREASE count.
- JA3S records the ServerHello legacy version, selected cipher suite and
  ordered non-GREASE extension IDs. JA4 uses the observable ClientHello
  version, SNI presence, counts, first ALPN and truncated SHA-256 digests of
  the canonical lists. It supports TLS over TCP and QUIC v1/v2 Initial
  ClientHello. Axion suppresses these fingerprints for malformed or incomplete
  Hellos and omits JA3S for a HelloRetryRequest.

**Specification references and licensing:** JA3 and JA3S follow Salesforce's
BSD-3-Clause format. JA4 follows FoxIO's BSD-3-Clause JA4 TLS client
fingerprinting format (`LICENSE-JA4`). Other FoxIO JA4+ methods such as JA4S,
JA4H, JA4X and JA4T are not implemented; those are licensed separately under
the FoxIO License 1.1. Axion uses an independent Rust implementation written
from the published format descriptions and does not vendor reference code.

**Evidence:** handshake type, record/version pairing, number of ciphers/
extensions, SNI/ALPN, offered vs negotiated versions.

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
and parses a complete TLS ClientHello for
SNI, ALPN and QUIC JA4 metadata. QUIC v2 uses the key, IV and header-protection
labels specified in RFC 9369. Retry, version-negotiation and unknown-version
packets yield header metadata.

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
  authority/port) are direct proxy evidence (0.97, `http-connect`) with staged
  reporting: attempt/`connect_request`, `connect_established` on 2xx,
  `connect_auth_required` on 407, `connect_refused` on refusal, and
  `tls-in-connect` SNI where inner TLS is visible. A CONNECT attempt does not
  prove tunnel success or the inner protocol; a refused/challenged CONNECT is
  still a proxy attempt. Incomplete/truncated CONNECT header blocks are
  monitor-only and never `auto_action_eligible`; response pairing preserves
  eligibility only for a complete request.
- Absolute-form forwarding requests (`GET http://host/path`) are structural
  `http-forward` evidence at low confidence (0.42, not auto-action eligible):
  origin servers can legally receive absolute-form requests.
- WebSocket upgrade (`Upgrade: websocket` + `Connection: upgrade`) adds
  `websocket` HTTP metadata and a 0.32 `proxy_transport` hint; the handshake
  alone is not proof of a proxy.
- Ordinary HTTP/1 requests/responses remain `http1` metadata.

**Limitations:** HTTP/2+ HPACK/WebSocket extended CONNECT is not fully decoded;
header values may be truncated in capture; inner tunnel payload stays opaque.

## HTTP/2 and gRPC

Axion recognises the HTTP/2 client preface and valid frame sequences, beginning
with SETTINGS for server-side captures. Frame types/counts are metadata.
gRPC is a bounded literal `application/grpc` hint in the header block; HPACK is
not fully decoded and Huffman-encoded values may not be visible. A gRPC finding
is application metadata plus a 0.30 `proxy_transport` hint, never a block on its
own.

## DNS

Parses UDP and DNS-over-TCP framed messages across the bounded datagram window:
header flags, questions, A/AAAA/CNAME/NS/PTR answers. Compression pointers are
loop- and jump-limited. On port 53/5353 the finding is 0.97; off-port
structural matches are 0.62 and never auto-block. DNS names and answer IPs are
available to rule matching and optional Pi-hole correlation; reverse-direction
responses trigger reanalysis so answers are retained.

**Limitations:** DoH/DoT are TLS/HTTPS and hide names; DNS answers are metadata
only (no poisoning/cache logic) and DNS-to-flow correlation never triggers
blocking.

## SOCKS4/4a and SOCKS5

SOCKS4/4a validation covers version/command, destination port/IPv4, a bounded
NUL-terminated user ID (unterminated user fields remain incomplete and never
reach the request stage), SOCKS4a sentinel/remote hostname validation, bounded
hostnames, reply/refusal structure and truncation controls. A complete valid
request is `socks4` at 0.95 (auto-action eligible only at the complete request
stage).

SOCKS5 tracks the negotiation stages in either direction and across split
flights: greeting + method list (`greeting`), method selection, username/
password authentication outcome (success/failure only; **no credential values
are stored or serialized**), request (CONNECT/BIND/UDP ASSOCIATE, IPv4/IPv6/
domain and port), reply and `connect_established`/refused outcomes. A complete
request is `socks5` at 0.97; greeting/negotiation alone is weaker (for example
0.72 at greeting) and an auth failure/method refusal remains observable without
being auto-block eligible unless a complete request was observed. SOCKS5 UDP
datagram headers (`socks5-udp`) are structural evidence only:
`auto_action_eligible = false`, reason `socks_udp_shape_only`; correlating UDP
data to a control association is bounded and an isolated UDP shape is
insufficient for default blocking.

**Limitations:** only plaintext SOCKS handshakes are parsed; SOCKS can be
legitimate management software and operators can allowlist it. Tunnel payload
inside a successful SOCKS CONNECT stays opaque.

## Plaintext VLESS

VLESS request layout: version (currently 0), 16-byte UUID, addons length,
command (1/2/3), port, address type, address. Axion validates every field,
hostnames and address lengths. A structurally complete request with a v4-style
UUID scores 0.95; other valid UUIDs 0.84. The request is a direct proxy finding
(auto-action eligible only at the complete request stage); UUID/identifier
values are not persisted into logs/exports.

This only fires when a VLESS header is **visible** (plaintext, misconfigured
fallback, or capture after a terminating proxy). VLESS inside TLS/REALITY is not
visible. Axion does not claim to extract the UUID secret from encrypted
sessions.

## Plaintext Trojan

Trojan request layout: 56 hex characters (SHA-224 password hash), CRLF, command,
address type/address, port, CRLF. Every field is validated and the hash secret
is not retained; confidence is 0.97. Trojan inside TLS is not visible.

## V2Ray, Xray and Shadowsocks — encrypted proxy streams

V2Ray and Xray are proxy platforms supporting multiple inner protocols and
transports, not individual wire protocols. VMess encrypts its authentication
and instruction headers (V2Fly VMess AEAD); VLESS is only observable when its
header is not wrapped in TLS/REALITY/XTLS; Trojan is only observable in
plaintext; Shadowsocks AEAD 2017 encrypts TCP chunk lengths and payloads and
protects UDP datagrams independently; Shadowsocks AEAD-2022 (SIP022) changes
the framing/authentication/UDP session handling and SIP023 adds extensible
identity headers. TLS/SNI, WebSocket upgrades and gRPC are transports or
metadata, not proof of proxy usage. Encrypted VMess/Shadowsocks streams cannot
consistently be distinguished from each other or from benign encrypted
application data by entropy or port alone.

### Protocol-neutral opaque-stream analysis

`src/protocols/opaque.rs` implements a bounded, protocol-neutral analyzer with
the registry ID `opaque-encrypted-stream` (`obfuscation`, `weak_heuristic`,
`auto_action_eligible = false`):

- **Port-independent by construction:** its API receives no port or hostname;
  confidence is never boosted for 80/443/8080/8443 or any proxy default port.
- **TCP and UDP:** TCP uses the flow tracker's contiguous reassembled prefix;
  UDP uses the bounded flattened datagram prefix (multiple datagrams retained
  in the flow window). Segmented/short prefixes are evaluated only once enough
  bytes exist (minimum 96 bytes in the larger direction).
- **Bounded:** at most 4096 bytes per direction, stack-local fixed-size byte
  histograms (no per-flow heap allocation), no payload retention.
- **Explicit outcomes:** `InsufficientData` (abstains), `StructuredOrLowEntropy`
  (abstains), or `EncryptedAmbiguous` (emits the weak finding). Structured text
  (printable ratio checks) and low-entropy data abstain.
- **Structured evidence:** reason codes include
  `opaque_encrypted_stream`, `opaque_no_protocol_signature`,
  `opaque_ambiguous_with_benign_encrypted`, `opaque_port_independent`,
  `opaque_bidirectional_high_entropy`, `opaque_sample_bounded`,
  `opaque_tcp_reassembled_prefix` and `opaque_udp_datagram_prefix`.
- **Low, bounded confidence:** 0.12–0.22 depending only on sample size and
  two-direction entropy (never borrowed from TLS or other findings). It never
  produces a detection event at the default 0.50 monitor threshold and never
  auto-blocks. Explicit rules or verified endpoint policies are required for
  enforcement.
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
in Policy Studio. Status meanings: deterministic recognition = positively
validated plaintext/observable structure; suspected = weak ambiguous
observation (never proof/auto-block); endpoint enforcement = explicit
operator-enrolled policy (no protocol-detection credit).

| Platform / variant | Deterministic recognition | Suspected / ambiguous signal | Endpoint policy | Unsupported / limitation |
|---|---|---|---|---|
| VMess AEAD over TCP | None (encrypted auth/instruction headers) | `opaque-encrypted-stream` (weak) | Yes (TCP/UDP, IPv4/IPv6) | No inner VMess identification without keys |
| VMess over TLS / WebSocket / gRPC | Outer TLS or cleartext WS/gRPC metadata only | `tls` / `websocket-transport` / `grpc-transport` weak hints; inner payload not scored when transport metadata is recognized | Yes | Inner VMess concealed; transport handshake is not proof |
| Plaintext VLESS | Deterministic `xray-vless` header | N/A | Yes | UUID not retained; encrypted VLESS invisible |
| VLESS over TLS / REALITY / XTLS Vision | None (outer TLS only) | Weak `reality-suspected` / `xtls-suspected` heuristics | Yes | REALITY mirrors real TLS; browsers match; no deterministic detection |
| VLESS over WebSocket / gRPC / XHTTP | None for VLESS; transport metadata only if cleartext | `websocket-transport` / `grpc-transport` weak hints | Yes | Transport handshake is not proof; XHTTP inner not decoded |
| Trojan over TLS | Plaintext `trojan-plaintext` only when visible | Outer TLS metadata only | Yes | Inner Trojan concealed; password hash never retained |
| Shadowsocks AEAD 2017 (AES-128-GCM, AES-256-GCM, ChaCha20-IETF-Poly1305) TCP/UDP | None (encrypted salt/chunks/datagrams) | `opaque-encrypted-stream` (weak; UDP datagram prefix) | Yes (UDP scope supported) | No passive key validation or protocol-specific attribution |
| Shadowsocks AEAD-2022 (SIP022) TCP/UDP | None | `opaque-encrypted-stream` (weak) | Yes | No passive key validation |
| Shadowsocks 2022 extensible identity headers (SIP023) | None (encrypted/authenticated) | `opaque-encrypted-stream` (weak) | Yes | Identities cannot be verified without keys |
| Shadowsocks with transport/obfuscation plugins | Outer TLS/WebSocket metadata only if visible | `tls`/`websocket-transport` weak hints or `opaque-encrypted-stream` | Yes | Plugin-specific protocols are not parsed |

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
USENIX Security 2023 study on detecting fully encrypted traffic estimated
approximately 0.6% collateral blocking under broad inferred classification
rules. That estimate is not an accuracy guarantee for Axion and is not used to
justify default blocking; Axion abstains rather than claims encrypted-proxy
identification, and requires verified endpoint policies or explicitly scoped
operator rules for enforcement. Statistical encrypted-traffic classification
must always be evaluated against substantial benign control traffic; the real
two-VPS lab reports calibration and held-out sessions separately and records
abstention rates, false positives and collateral impact.

For verified known endpoints, use `[[endpoint_policies]]` (IPv4/IPv6,
destination CIDR/port, optional TCP/UDP transport selector, source scope,
expiry, provenance and rollback). An endpoint policy blocks encrypted or
unknown inner protocols without earning protocol-detection credit or creating
a finding. For suspected encrypted traffic that is not a known endpoint,
operators can create an explicit scoped rule (for example `protocols =
["opaque-encrypted-stream"]` with a conservative threshold), preview/simulate
it in Policy Studio, start in monitor mode, review false-positive feedback and
only then enable a drop rule; blanket blocking is never enabled by default.

## REALITY / XTLS

REALITY is designed to be indistinguishable from a real TLS connection to the
stealed SNI. Observable TLS traits (TLS 1.3, GREASE, h2+http/1.1 ALPN, 32-byte
session IDs, ECH) are also used by browsers and uTLS clients. Axion therefore
exposes `reality-suspected` at 0.15-0.28 and `xtls-suspected` at 0.15 for
long-lived TLS 1.3 flows. Both are `obfuscation` and never auto-block. Explicit
rules can match them with a custom threshold at the operator's risk, but a
generic TLS trait or shared CDN/hostname is not evidence of REALITY.

Our benign TLS fixture (Chrome-like GREASE + h2/http/1.1) intentionally triggers
the weak REALITY hypothesis; regression tests assert it produces no event and no
block under default thresholds. The real-traffic lab evaluates an
installer-generator VLESS+REALITY+XTLS Vision profile with real xray/sing-box
transfers and reports passive abstentions honestly: outer TLS metadata is
observed, the encrypted inner protocol is unknown, and no protocol-identification
credit is claimed. XTLS "TLS-in-TLS" traffic is encrypted to a passive observer.
For an owner-controlled dedicated endpoint, use
[`[[endpoint_policies]]`](RULES.md#endpoint-policy-semantics) to deny the
enrolled address explicitly; that is endpoint policy, not protocol detection,
and earns no protocol-detection credit.

## WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and ESP

Bounded structural recognisers report observable outer metadata in the
`encrypted` category with explicit `vpn`/`application`/`tls` layers:

- **WireGuard** (`wireguard`): outer handshake message types 1-4 with length/
  reserved/mac structure. Only the outer handshake is visible; peer identity and
  inner traffic are encrypted. Axion's own WireGuard ingress terminates clients
  locally and inspects the decrypted inner packets through the ordinary capture
  pipeline; that is separate from recognizing outer WireGuard on a physical link.
- **OpenVPN** (`openvpn`): bounded control-channel opcode/length/session
  structure and recognized data-channel shape. Control opcodes may be
  recognizable only before TLS wrapping; the data channel is opaque. Hard-reset
  controls are validated structurally.
- **IKEv2 / NAT-T** (`ikev2`): IKE header version/exchange/length and NAT-T port
  4500 handling; negotiation metadata only, not proof of an established IPsec
  session.
- **DTLS** (`dtls`): DTLS handshake record header version/epoch/sequence/length
  structure across bounded messages; application data stays encrypted.
- **SSH** (`ssh`): identification banner exchange (`SSH-...`) only; forwarded
  traffic inside SSH is opaque.
- **ESP** (`esp`): IP protocol 50 transport metadata; protocol 50 alone is not
  proof of an established IPsec session.

A port number, packet length, hosting provider, entropy value or long connection
alone cannot prove VPN use. All these findings have `auto_action_eligible =
false` and never trigger the built-in block.

## Transport and flow heuristics

- Packet-size histogram per direction (8 buckets), bytes/packets per direction,
  flow duration, first/last timestamps, TCP flags observed.
- WebSocket/gRPC transport findings are independent of payload contents.
- Opaque-encrypted-stream, REALITY and XTLS heuristics only see metadata/shape;
  they are not evidence of decryption or protocol identity.

## Replay, timestamps and finalized records

Offline replay (`axion inspect`, PCAP Lab, demo) uses capture timestamps as the
engine clock for reassembly expiry, flow duration/GC, endpoint-policy expiry,
time-based rules (including `expires_ms` rule expiry) and event ordering.
Missing timestamps inherit the previous capture time; backwards timestamps are
clamped monotonic; identical timestamps are allowed. Replay speed does not
change results. Every flow instance is finalized on close, idle/eval timeout,
eviction, tuple reuse or EOF, with a monotonic finalized total, a
`finalized_dropped` counter for records lost from the bounded retained deque,
and bounded retained records; `axion inspect --jsonl` streams these records for
evaluation. `flow_reuses` counts atomic tuple reuse. Inspect/PCAP Lab reports
cap both `flows` and `flow_records` at the requested limit (PCAP jobs at 2,000)
while `finalized_total`/`finalized_dropped` report complete streaming totals;
pcapng inputs are limited to 64 interface blocks. Running `axion start` with
`capture.pcap_file` enables the same replay clock with a single ordered worker
and resets the replay clock when capture stops.

## Event gating and deduplication

`detection::fingerprint` hashes sorted protocol names plus SNI/DNS names.
Detection events are gated at `general.monitor_confidence` and include the
structured `findings` list plus legacy display fields. The engine suppresses
duplicate events for the same flow/fingerprint and emits on:
1. new security-relevant findings above the monitor threshold,
2. a new logging/monitor rule match,
3. the first actual block of a flow.

Events include timestamp, flow ID, endpoints, transport, protocol names,
categories, confidence, proxy score, structured findings, evidence (bounded),
matched rule/protocol/confidence, action, blocked flag, mode, SNI and DNS names.
Matching confidence values are scoped to the matched finding.

## Detection quality and false positives

`tests/detection_quality.rs` scores a labelled synthetic fixture set by exact
protocol, handshake stage and disposition (must/none auto-block), not just
"any event exists". It checks no-secret/redaction assertions, TLS offered vs
negotiated pairing, CONNECT auth challenge reasons, tuple reuse finalization,
multi-datagram retention, opaque TCP/segmented/UDP controls (port-independent,
never attributed to VMess/Shadowsocks, never auto-blocked) and segmented
plaintext VLESS reassembly. These synthetic fixtures are parser regression
guards, not Internet-wide accuracy evidence; real controlled lab sessions are
reported separately in `lab/reports/` and never relabeled as synthetic.

Offline comparisons in [Testing and measurement](TESTING.md#offline-parser-compatibility)
measure agreement for individual parser fields. Detection precision, recall,
and false-positive rates require labelled ground truth and a defined case
population. The console's local feedback review counts reflect operator
review of selected cases.

- Direct proxy findings require structurally valid, fully parsed handshakes.
- Random payloads can theoretically collide with a plaintext parser; constrained
  field layouts make this unlikely, and explicit allowlists are available.
- Ordinary TLS never blocks due to TLS mimicry or opaque-stream suspicion;
  endpoint policies deny only explicitly enrolled endpoints and are
  visible/auditable, with global allowlist and ALLOW-rule precedence.
- IP fragment overlap conflicts discard the set; truncated input is not guessed.
- TCP retransmissions/out-of-order segments and tuple reuse are handled; data
  beyond the reassembly cap is not classified.
- Weak findings remain visible in `/api/v1/flows` (and legacy `/api/flows`)
  even below the event threshold, so operators can investigate without
  auto-blocking. Confidence is a ranking aid until calibrated, not proof of
  malicious intent.
- Offline checks and the demo cannot enforce; passive capture never alters
  packets. See [SECURITY.md](SECURITY.md) for redaction boundaries.

## Extending

Implement `axion::dpi::ProtocolDetector` and register it with
`Classifier::register`; pass the classifier via `Engine::new_with_classifier`.
Detectors must be bounded and return evidence. Registry metadata should be added
for stable IDs so engine, UI, docs and tests don't drift. No external executable
or plugin framework is involved.

## Research views

The Detection Accuracy view reports supported labelled policy matrices separately from unavailable flow classification and enforcement outcomes. The Visibility view reports observed encryption layers and evidence without treating confidence as probability. See [Detection Accuracy](DETECTION-ACCURACY.md) and [Visibility](VISIBILITY.md).
