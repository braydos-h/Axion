export type DetectionGroupId = 'direct' | 'metadata' | 'transport' | 'weak' | 'unavailable';
export type Eligibility = 'yes' | 'explicit' | 'no' | 'unavailable';

export interface DetectionGroup {
  id: DetectionGroupId;
  label: string;
  summary: string;
}

export interface DetectionDemo {
  href: string;
  label: string;
}

export interface DetectionRow {
  id: string;
  group: DetectionGroupId;
  signal: string;
  evidence: string;
  category: string;
  score: string;
  autoBlock: string;
  eligibility: Eligibility;
  limitations: string;
  example: string;
  demo: DetectionDemo | null;
  guideHref: string;
  guideHeading: string;
  protocolLabels: string[];
}

export interface DetectionFilter {
  query: string;
  group: DetectionGroupId | 'all';
}

export const detectionGroups: DetectionGroup[] = [
  {
    id: 'direct',
    label: 'Direct proxy evidence',
    summary:
      'Decoded proxy handshakes in plaintext. These findings live in the proxy category and are the only category the built-in automatic policy can block when a score crosses the threshold.'
  },
  {
    id: 'metadata',
    label: 'Protocol metadata',
    summary:
      'Handshake and request metadata that tells you what protocol is present. A high recognition score here is not a proxy score and never blocks by itself.'
  },
  {
    id: 'transport',
    label: 'Transport hints',
    summary:
      'Application transports and flow-shape metadata. Common for normal apps and for proxies; available to explicit rules but never auto-blocked.'
  },
  {
    id: 'weak',
    label: 'Weak heuristics',
    summary:
      'Low-confidence hypotheses in the obfuscation category. They stay visible in flow metadata below the event threshold and never trigger automatic enforcement.'
  },
  {
    id: 'unavailable',
    label: 'Encrypted or unavailable observations',
    summary:
      'What Axion cannot classify from passive capture. The cell reads “Unavailable” rather than a misleading zero, and no policy rule can match fields that were never visible.'
  }
];

const guideBase = '/docs/detection/';

export const detectionRows: DetectionRow[] = [
  // Direct proxy evidence ----------------------------------------------------
  {
    id: 'socks5-request',
    group: 'direct',
    signal: 'SOCKS5 request',
    evidence: 'Version and stage, command, address type, requested host or IP, and port in plaintext.',
    category: 'proxy (socks5)',
    score: '0.97 for a complete request · 0.72 for a greeting alone',
    autoBlock: 'Yes — a complete request crosses the default 0.92 threshold; a greeting alone stays below it.',
    eligibility: 'yes',
    limitations:
      'Only a plaintext SOCKS5 handshake is parsed. SOCKS5 is an explicit proxy protocol, but legitimate apps can use it and may be allowlisted.',
    example:
      'A program opens a TCP connection to a SOCKS5 server on 198.51.100.108:1080 and asks it to connect to example.com:443. The request fields are readable on the wire.',
    demo: { href: '/demo/?scenario=socks5-proxy&step=evidence', label: 'SOCKS5 Proxy Detection' },
    guideHref: `${guideBase}#socks44a-and-socks5`,
    guideHeading: 'SOCKS4/4a and SOCKS5',
    protocolLabels: ['socks5', 'socks5-udp', 'proxy']
  },
  {
    id: 'socks4-request',
    group: 'direct',
    signal: 'SOCKS4/4a request',
    evidence: 'Version, command, destination port, IPv4 address, user ID, or a SOCKS4a hostname.',
    category: 'proxy (socks4)',
    score: '0.95',
    autoBlock: 'Yes — proxy category; 0.95 is above the default 0.92 threshold.',
    eligibility: 'yes',
    limitations: 'Plaintext only; SOCKS4a hostnames require the extended request form. Legitimate software can also use SOCKS4.',
    example:
      'A client asks a SOCKS4a server to connect to a hostname and port; Axion validates the request layout field by field.',
    demo: null,
    guideHref: `${guideBase}#socks44a-and-socks5`,
    guideHeading: 'SOCKS4/4a and SOCKS5',
    protocolLabels: ['socks4', 'proxy']
  },
  {
    id: 'http-connect',
    group: 'direct',
    signal: 'HTTP CONNECT',
    evidence: 'CONNECT request line, target host and port, and HTTP headers.',
    category: 'proxy (http-connect)',
    score: '0.97',
    autoBlock: 'Yes — proxy category; 0.97 is above the default 0.92 threshold.',
    eligibility: 'yes',
    limitations:
      'The CONNECT header block is observable; encrypted traffic inside the tunnel stays opaque. A TLS ClientHello inside the tunnel can still reveal SNI.',
    example:
      'A browser or tool asks an HTTP proxy to open a tunnel with “CONNECT example.com:443 HTTP/1.1”. Axion parses the target and classifies the handshake.',
    demo: { href: '/demo/?scenario=http-connect&step=evidence', label: 'HTTP CONNECT Detection' },
    guideHref: `${guideBase}#http11-connect-websocket`,
    guideHeading: 'HTTP/1.1, CONNECT, WebSocket',
    protocolLabels: ['http-connect', 'tls-in-connect', 'proxy']
  },
  {
    id: 'plaintext-vless',
    group: 'direct',
    signal: 'Plaintext VLESS',
    evidence: 'Version 0, 16-byte UUID, addons length, command, target address type, address and port.',
    category: 'proxy (xray-vless)',
    score: '0.95 validated v4-style UUID · 0.84 other valid UUIDs',
    autoBlock:
      'Yes — proxy category; 0.95 crosses the default 0.92 threshold, while 0.84 needs a lower threshold or an explicit rule.',
    eligibility: 'yes',
    limitations:
      'Only visible plaintext headers are parsed. VLESS inside TLS is not decryptable and does not expose these fields.',
    example:
      'A misconfigured or plaintext fallback client sends a VLESS header in the clear. Axion validates the version, UUID style, command and requested target.',
    demo: { href: '/demo/?scenario=vless-trojan&flow=vless&step=evidence', label: 'VLESS and Trojan Detection — VLESS flow' },
    guideHref: `${guideBase}#plaintext-vless`,
    guideHeading: 'Plaintext VLESS',
    protocolLabels: ['xray-vless', 'proxy']
  },
  {
    id: 'plaintext-trojan',
    group: 'direct',
    signal: 'Plaintext Trojan',
    evidence: '56-hex-character password hash, CRLF, command, address type/address, port and CRLF.',
    category: 'proxy (trojan-plaintext)',
    score: '0.97',
    autoBlock: 'Yes — proxy category; 0.97 is above the default 0.92 threshold.',
    eligibility: 'yes',
    limitations: 'Only plaintext headers are parsed. Trojan wrapped in TLS does not expose these fields.',
    example:
      'A plaintext Trojan request carries a validated 56-character hash, command and target. Axion checks every field before classifying it.',
    demo: { href: '/demo/?scenario=vless-trojan&flow=trojan&step=evidence', label: 'VLESS and Trojan Detection — Trojan flow' },
    guideHref: `${guideBase}#plaintext-trojan`,
    guideHeading: 'Plaintext Trojan',
    protocolLabels: ['trojan-plaintext', 'proxy']
  },

  // Protocol metadata --------------------------------------------------------
  {
    id: 'tls',
    group: 'metadata',
    signal: 'TLS ClientHello / ServerHello',
    evidence:
      'TLS version, SNI, ALPN, cipher suites, extensions, supported versions and groups, key-share group IDs, ECH presence and a JA3-style fingerprint.',
    category: 'encrypted (tls)',
    score: '0.99 protocol recognition — not a proxy score',
    autoBlock: 'No — TLS is ordinary encrypted traffic and is never a proxy finding by itself.',
    eligibility: 'no',
    limitations:
      'Application data stays encrypted. ECH can hide SNI. Browsers produce the same handshake traits, and weak REALITY-style metadata never auto-blocks.',
    example:
      'A browser opens HTTPS to www.example.com and offers TLS 1.3 with ALPN h2 and http/1.1. Axion reads the handshake metadata, not the page.',
    demo: { href: '/demo/?scenario=normal-https&step=evidence', label: 'Normal HTTPS Traffic' },
    guideHref: `${guideBase}#tls`,
    guideHeading: 'TLS',
    protocolLabels: ['tls', 'encrypted']
  },
  {
    id: 'quic-initial',
    group: 'metadata',
    signal: 'QUIC Initial',
    evidence:
      'QUIC long header plus CRYPTO frames decrypted with the public Initial keys: TLS ClientHello SNI, ALPN and handshake metadata.',
    category: 'encrypted (quic)',
    score: '0.84–0.99 metadata confidence — not a proxy score',
    autoBlock: 'No — encrypted application protocol metadata, not proxy evidence.',
    eligibility: 'no',
    limitations:
      'Only Initial packets use public keys. Handshake, 0-RTT and 1-RTT packets stay encrypted; fragmented QUIC across datagrams is not reassembled.',
    example:
      'The first QUIC packet reveals the ClientHello SNI and ALPN after removing header protection; later packets remain opaque.',
    demo: null,
    guideHref: `${guideBase}#quic-initial`,
    guideHeading: 'QUIC Initial',
    protocolLabels: ['quic', 'encrypted']
  },
  {
    id: 'http1',
    group: 'metadata',
    signal: 'HTTP/1.1 request',
    evidence: 'Request and response lines, method, path, Host, User-Agent, selected headers and content type.',
    category: 'http (http1)',
    score: '0.80–0.99 metadata range (documented HTTP group) — not a proxy score',
    autoBlock: 'No by itself — explicit rules can match HTTP metadata, method, host and port.',
    eligibility: 'no',
    limitations:
      'Visible only in cleartext. Header values may be truncated in capture. CONNECT is treated separately as direct proxy evidence.',
    example:
      'A cleartext request “GET / HTTP/1.1” with “Host: example.com” exposes its method, host and path to passive inspection.',
    demo: { href: '/demo/?scenario=dns-http&flow=http&step=evidence', label: 'DNS and HTTP Inspection — HTTP flow' },
    guideHref: `${guideBase}#http11-connect-websocket`,
    guideHeading: 'HTTP/1.1, CONNECT, WebSocket',
    protocolLabels: ['http1', 'http']
  },
  {
    id: 'http2',
    group: 'metadata',
    signal: 'HTTP/2',
    evidence: 'Client preface and valid frame sequences; frame types and counts; bounded literal header hints.',
    category: 'http (http2)',
    score: '0.80–0.99 metadata range (documented HTTP group) — not a proxy score',
    autoBlock: 'No by itself — HPACK is not fully decoded and frame metadata is not proxy evidence.',
    eligibility: 'no',
    limitations:
      'HPACK header blocks are not fully decoded; Huffman-encoded values may be invisible. Only a bounded literal hint such as application/grpc is surfaced.',
    example:
      'Axion recognises the HTTP/2 connection preface and SETTINGS frames, but it cannot read every compressed header value.',
    demo: null,
    guideHref: `${guideBase}#http2-and-grpc`,
    guideHeading: 'HTTP/2 and gRPC',
    protocolLabels: ['http2', 'http']
  },
  {
    id: 'dns',
    group: 'metadata',
    signal: 'DNS query and response',
    evidence: 'Header flags, questions, query type and A/AAAA/CNAME/NS/PTR answers, including names and query types.',
    category: 'dns',
    score: '0.97 on port 53 or 5353 · 0.62 off-port structural match',
    autoBlock: 'No — DNS is metadata; off-port matches never auto-block, and explicit rules match DNS names.',
    eligibility: 'no',
    limitations:
      'DoH and DoT hide names inside encrypted HTTP/TLS. DNS answers are used as metadata only; DNS-to-flow correlation never triggers blocking.',
    example:
      'A cleartext DNS query for www.example.com type A is visible on the wire, and its answer can help correlate a later flow.',
    demo: { href: '/demo/?scenario=dns-http&flow=dns&step=evidence', label: 'DNS and HTTP Inspection — DNS flow' },
    guideHref: `${guideBase}#dns`,
    guideHeading: 'DNS',
    protocolLabels: ['dns', 'dns']
  },

  // Transport hints ----------------------------------------------------------
  {
    id: 'websocket',
    group: 'transport',
    signal: 'WebSocket transport',
    evidence: 'HTTP Upgrade handshake with Upgrade: websocket and Connection: upgrade. Inner frames stay opaque.',
    category: 'proxy_transport',
    score: '0.32 transport score',
    autoBlock: 'Only via explicit rule — transport hints never auto-block.',
    eligibility: 'explicit',
    limitations:
      'The upgrade handshake alone is not evidence of a proxy, and WebSocket payloads are not interpreted as proxy content.',
    example:
      'A chat application and a proxy tunnel can both open with the same WebSocket upgrade handshake; the payload is what differs.',
    demo: null,
    guideHref: `${guideBase}#http11-connect-websocket`,
    guideHeading: 'HTTP/1.1, CONNECT, WebSocket',
    protocolLabels: ['websocket', 'websocket-transport', 'proxy_transport']
  },
  {
    id: 'grpc',
    group: 'transport',
    signal: 'gRPC transport',
    evidence: 'HTTP/2 frames plus a bounded literal application/grpc hint in the header block.',
    category: 'proxy_transport',
    score: '0.30 transport score',
    autoBlock: 'Only via explicit rule — transport hints never auto-block.',
    eligibility: 'explicit',
    limitations:
      'HPACK or Huffman encoding may hide the literal hint. A gRPC content-type is application evidence, not proof of tunneling.',
    example:
      'gRPC streams run over HTTP/2; when the literal content-type is visible, Axion records a weak transport hint.',
    demo: null,
    guideHref: `${guideBase}#http2-and-grpc`,
    guideHeading: 'HTTP/2 and gRPC',
    protocolLabels: ['grpc', 'grpc-transport', 'proxy_transport']
  },
  {
    id: 'flow-heuristics',
    group: 'transport',
    signal: 'Transport and flow shape',
    evidence: 'Packet-size histogram per direction, bytes and packets per direction, flow duration, timestamps and TCP flags.',
    category: 'supporting metadata',
    score: 'Not scored — supporting flow metadata',
    autoBlock: 'No — shape metadata is never a verdict on its own.',
    eligibility: 'no',
    limitations: 'Shape describes volume and timing, not payload or operator intent; bulk transfers and tunnels can look similar.',
    example:
      'A long-lived, asymmetric flow could be a tunnel or an ordinary download. Axion records the shape alongside protocol findings.',
    demo: null,
    guideHref: `${guideBase}#transport-and-flow-heuristics`,
    guideHeading: 'Transport and flow heuristics',
    protocolLabels: ['heuristic', 'metadata']
  },

  // Weak heuristics ----------------------------------------------------------
  {
    id: 'opaque-encrypted-stream',
    group: 'weak',
    signal: 'Opaque encrypted stream (VMess, Shadowsocks, encrypted proxy)',
    evidence:
      'Bounded, port-independent high-entropy TCP or UDP stream observed when no stronger protocol parser recognized the flow.',
    category: 'obfuscation',
    score: '0.12–0.22 evidence range (weak, ambiguous)',
    autoBlock: 'No — obfuscation findings never auto-block; explicit scoped rules or verified endpoint policies are required.',
    eligibility: 'no',
    limitations:
      'Protocol-neutral by design: encrypted VMess, Shadowsocks AEAD-2017/2022, encrypted VLESS/Trojan and benign encrypted data look alike without keys or an observable handshake. No VMess or Shadowsocks attribution is claimed, and no shadowsocks-suspected finding is emitted. Legacy rules selecting vmess-suspected migrate to this ID.',
    example:
      'A real VMess TCP session, a Shadowsocks transfer and a benign high-entropy UDP application can all raise the same weak opaque-stream observation. It stays below the monitor threshold by default and never blocks.',
    demo: null,
    guideHref: `${guideBase}#v2ray-xray-and-shadowsocks-encrypted-proxy-streams`,
    guideHeading: 'V2Ray, Xray and Shadowsocks — encrypted proxy streams',
    protocolLabels: ['opaque-encrypted-stream', 'vmess-suspected (legacy alias)', 'obfuscation']
  },
  {
    id: 'reality-suspected',
    group: 'weak',
    signal: 'REALITY (suspected)',
    evidence: 'TLS 1.3 mimicry traits: GREASE, h2 + http/1.1 ALPN, 32-byte session IDs, ECH presence.',
    category: 'obfuscation',
    score: '0.15–0.28 evidence range',
    autoBlock: 'No — obfuscation findings never auto-block; explicit rules can match at operator risk.',
    eligibility: 'no',
    limitations:
      'REALITY deliberately mimics real TLS, so ordinary browsers can match these traits. The benign TLS test fixture intentionally triggers this hypothesis with no event.',
    example:
      'A browser and a REALITY client can present nearly identical ClientHellos. The finding is a hypothesis for investigation, not proof.',
    demo: null,
    guideHref: `${guideBase}#reality-xtls`,
    guideHeading: 'REALITY / XTLS',
    protocolLabels: ['reality-suspected', 'obfuscation']
  },
  {
    id: 'xtls-suspected',
    group: 'weak',
    signal: 'XTLS (suspected)',
    evidence: 'Long-lived TLS 1.3 flow heuristic.',
    category: 'obfuscation',
    score: '0.15 evidence range',
    autoBlock: 'No — obfuscation findings never auto-block.',
    eligibility: 'no',
    limitations:
      'TLS-in-TLS traffic is encrypted to a passive observer. Axion does not claim to detect XTLS by decrypting it.',
    example:
      'A long TLS 1.3 connection resembles many normal downloads; the heuristic is weak and never enforces a block.',
    demo: null,
    guideHref: `${guideBase}#reality-xtls`,
    guideHeading: 'REALITY / XTLS',
    protocolLabels: ['xtls-suspected', 'obfuscation']
  },

  // Encrypted or unavailable ------------------------------------------------
  {
    id: 'tls-wrapped-proxies',
    group: 'unavailable',
    signal: 'TLS-wrapped VLESS, Trojan, VMess or Shadowsocks (AEAD-2017/2022)',
    evidence: 'Unavailable — only the outer TLS handshake metadata is visible; the proxy protocol is inside encrypted application data.',
    category: 'not observable',
    score: 'Unavailable',
    autoBlock: 'No — hidden payload fields cannot be matched or blocked; verified endpoint policies can explicitly deny known destinations without protocol-detection credit.',
    eligibility: 'unavailable',
    limitations:
      'Axion has no keys and does not attempt to decrypt TLS application payloads. Plaintext detectors do not fire; TLS/SNI, WebSocket and gRPC metadata are not proof of proxy usage, and Shadowsocks AEAD/2022 TCP/UDP stays opaque.',
    example:
      'A well-configured VLESS/REALITY/XTLS, Trojan-over-TLS, VMess-over-TLS or Shadowsocks endpoint looks like an encrypted connection. Operators block verified known endpoints with [[endpoint_policies]] (IPv4/IPv6, CIDR/port, TCP/UDP scope, expiry, rollback) and earn no DPI protocol-detection credit.',
    demo: null,
    guideHref: `${guideBase}#plaintext-vless`,
    guideHeading: 'Plaintext VLESS',
    protocolLabels: ['tls', 'encrypted', 'unavailable']
  },
  {
    id: 'ech',
    group: 'unavailable',
    signal: 'Encrypted ClientHello (ECH)',
    evidence: 'Unavailable — the inner SNI is encrypted; only outer TLS handshake metadata may be observed.',
    category: 'encrypted',
    score: 'Unavailable',
    autoBlock: 'No — the intended hostname is hidden from passive capture.',
    eligibility: 'unavailable',
    limitations: 'ECH can hide the intended hostname from Axion; do not read a missing SNI as a missing connection.',
    example:
      'With ECH, the outer ClientHello no longer carries the real hostname, so SNI-based rules cannot match it.',
    demo: null,
    guideHref: `${guideBase}#tls`,
    guideHeading: 'TLS',
    protocolLabels: ['tls', 'ech', 'unavailable']
  },
  {
    id: 'doh-dot',
    group: 'unavailable',
    signal: 'DNS over HTTPS or DNS over TLS',
    evidence: 'Unavailable — DNS names and questions are carried inside encrypted HTTP or TLS.',
    category: 'encrypted',
    score: 'Unavailable',
    autoBlock: 'No — plaintext DNS parsing does not apply.',
    eligibility: 'unavailable',
    limitations:
      'Only the outer TLS or HTTP carrier metadata may be visible. Axion does not decrypt DoH or DoT payloads.',
    example:
      'A DoH resolver query looks like ordinary encrypted HTTPS traffic; the queried name is not visible without keys.',
    demo: null,
    guideHref: `${guideBase}#dns`,
    guideHeading: 'DNS',
    protocolLabels: ['doh', 'dot', 'encrypted', 'unavailable']
  },
  {
    id: 'quic-later',
    group: 'unavailable',
    signal: 'QUIC Handshake, 0-RTT and 1-RTT',
    evidence: 'Unavailable — only Initial packets use public keys; later packet payloads remain encrypted.',
    category: 'encrypted',
    score: 'Unavailable',
    autoBlock: 'No — no plaintext fields are available.',
    eligibility: 'unavailable',
    limitations:
      'Fragmented QUIC across multiple datagrams is not reassembled. Version negotiation and unknown versions yield header metadata only.',
    example:
      'After the Initial exchange, QUIC application data cannot be read. HTTP/3 requests and responses stay opaque.',
    demo: null,
    guideHref: `${guideBase}#quic-initial`,
    guideHeading: 'QUIC Initial',
    protocolLabels: ['quic', 'encrypted', 'unavailable']
  },
  {
    id: 'h2-hpack',
    group: 'unavailable',
    signal: 'HTTP/2 header values behind HPACK',
    evidence: 'Unavailable — compressed or Huffman-encoded headers are not fully decoded; only a bounded literal hint may appear.',
    category: 'partially unavailable',
    score: 'Unavailable',
    autoBlock: 'No — gRPC detection is only a bounded literal hint.',
    eligibility: 'unavailable',
    limitations:
      'A gRPC request with Huffman-encoded headers may not expose the literal content-type. Missing hints weaken detection but never crash the parser.',
    example:
      'Two HTTP/2 streams can carry the same headers, but one encodes them so the literal application/grpc is not visible to Axion.',
    demo: null,
    guideHref: `${guideBase}#http2-and-grpc`,
    guideHeading: 'HTTP/2 and gRPC',
    protocolLabels: ['http2', 'hpack', 'grpc', 'unavailable']
  }
];

export const eligibilityLabels: Record<Eligibility, string> = {
  yes: 'Auto-block eligible',
  explicit: 'Explicit rule only',
  no: 'Not auto-blocked',
  unavailable: 'Not observable'
};

function haystack(row: DetectionRow): string {
  return [
    row.signal,
    row.evidence,
    row.category,
    row.score,
    row.autoBlock,
    row.limitations,
    row.example,
    row.guideHeading,
    row.protocolLabels.join(' '),
    row.demo?.label ?? '',
    row.group
  ]
    .join(' ')
    .toLowerCase();
}

export function normalizeSearchTokens(query: string): string[] {
  return String(query ?? '')
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 8);
}

export function filterDetectionRows(rows: DetectionRow[], filter: DetectionFilter): DetectionRow[] {
  const tokens = normalizeSearchTokens(filter.query);
  return rows.filter((row) => {
    if (filter.group !== 'all' && row.group !== filter.group) return false;
    if (tokens.length === 0) return true;
    const hay = haystack(row);
    return tokens.every((token) => hay.includes(token));
  });
}

export function isValidGroup(value: unknown): value is DetectionGroupId {
  return typeof value === 'string' && detectionGroups.some((group) => group.id === value);
}

export function isValidEligibility(value: unknown): value is Eligibility {
  return typeof value === 'string' && value in eligibilityLabels;
}
