<script lang="ts">
  import { BookOpen, Shield, SlidersHorizontal, Terminal } from '@lucide/svelte';

  const matrix = [
    { signal: 'SOCKS5 request', visible: 'Full plaintext CONNECT/ASSOCIATE request', confidence: '0.97', auto: 'Yes' },
    { signal: 'SOCKS4/4a request', visible: 'Full plaintext request', confidence: '0.97 request / 0.72 greeting', auto: 'Yes on request' },
    { signal: 'HTTP CONNECT', visible: 'Request line and headers', confidence: '0.97', auto: 'Yes' },
    { signal: 'Plaintext VLESS', visible: 'Version, UUID, command, target', confidence: '0.84–0.95', auto: 'Yes' },
    { signal: 'Plaintext Trojan', visible: '56-hex password hash, command, target', confidence: '0.97', auto: 'Yes' },
    { signal: 'TLS', visible: 'ClientHello/ServerHello metadata, SNI, ALPN, JA3-style fingerprint', confidence: '0.99 transport', auto: 'No — encrypted app' },
    { signal: 'QUIC Initial', visible: 'Header and decrypted TLS ClientHello carried in Initial', confidence: '0.84–0.99', auto: 'No — encrypted app' },
    { signal: 'HTTP/1, HTTP/2, WebSocket, gRPC', visible: 'Request, frame and handshake metadata', confidence: '0.80–0.99', auto: 'No by themselves' },
    { signal: 'WebSocket transport', visible: 'HTTP upgrade; inner payload stays encrypted/opaque', confidence: '0.32 transport score', auto: 'Only via explicit rule' },
    { signal: 'gRPC transport', visible: 'HTTP/2 and application/grpc hint', confidence: '0.30 transport score', auto: 'Only via explicit rule' },
    { signal: 'VMess', visible: 'Opaque high-entropy stream heuristic', confidence: '0.16–0.20', auto: 'No' },
    { signal: 'REALITY', visible: 'TLS that mimics browsing plus uTLS-like traits', confidence: '0.15–0.28', auto: 'No' },
    { signal: 'XTLS', visible: 'TLS 1.3 long-flow heuristic', confidence: '0.15', auto: 'No' },
    { signal: 'TLS-wrapped VLESS/Trojan/VMess/Xray', visible: 'Not decryptable without keys', confidence: 'n/a', auto: 'n/a' },
  ];

  const fields = [
    ['name', 'Unique rule name. Shown in events and Decision Trace.'],
    ['priority', 'Higher numbers evaluate first (after ALLOW rules when allow_overrides is on).'],
    ['action', 'allow, drop, reject, log or monitor. reject is enforced as DROP by NFQUEUE.'],
    ['src_cidrs / dst_cidrs', 'CIDR lists matched against either endpoint (OR within the list).'],
    ['ports', 'Ports matched against either source or destination port.'],
    ['src_ports', 'Ports matched against the source port only.'],
    ['transports', 'tcp, udp, icmp, icmpv6.'],
    ['protocols', 'Classifier labels such as socks5, http-connect, xray-vless, trojan-plaintext, tls.'],
    ['categories', 'proxy, proxy_transport, obfuscation, encrypted, http, dns.'],
    ['sni / dns', 'Case-insensitive globs (* and ?) against observed SNI or DNS names.'],
    ['direction', 'either, client_to_server or server_to_client.'],
    ['min_confidence / max_confidence', 'Bounds on the strongest finding confidence [0, 1].'],
    ['min_bytes / min_duration_ms', 'Flow-volume or duration thresholds.'],
  ];
</script>

<div class="page-header">
  <div>
    <h2>Reference</h2>
    <p>The honest scope of Axion, how to write rules, and the shortcuts that make the console faster.</p>
  </div>
</div>

<div class="notice info" style="margin-bottom: 16px">
  <Shield size={16} />
  <div>
    <strong>Observable evidence, not black-box threat scores.</strong>
    Axion never decrypts TLS, QUIC application data, VMess or REALITY. Confidence values describe observable protocol facts and heuristics; they are not proof that a person or application is malicious. Heuristic categories never auto-block on their own.
  </div>
</div>

<section class="panel">
  <div class="panel-head"><h3>Detection matrix</h3><span class="muted small">what is actually visible</span></div>
  <div class="table-wrap">
    <table class="data">
      <thead><tr><th>Signal</th><th>What is actually visible</th><th>Typical confidence</th><th>Auto-block?</th></tr></thead>
      <tbody>
        {#each matrix as row}
          <tr>
            <td class="strong">{row.signal}</td>
            <td class="small">{row.visible}</td>
            <td class="mono small nowrap">{row.confidence}</td>
            <td class="small"><span class="badge {row.auto === 'Yes' || row.auto === 'Yes on request' ? 'warn' : row.auto.startsWith('No') ? 'ok' : ''}">{row.auto}</span></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="panel-body" style="border-top: 1px solid var(--line)">
    <p class="muted small">The default auto-block threshold is 0.92 and applies only to the proxy category from decoded handshakes. TLS mimicry, WebSocket/gRPC transports and opaque stream heuristics live in separate categories and cannot auto-block without an explicit rule. Synthetic fixtures are regression guards, not evidence of Internet-wide accuracy.</p>
  </div>
</section>

<div class="grid two mt-16">
  <section class="panel">
    <div class="panel-head"><h3>Rule fields</h3><SlidersHorizontal size={15} class="muted" /></div>
    <div class="panel-body">
      <dl class="kv">
        {#each fields as [field, description]}
          <dt class="mono small">{field}</dt>
          <dd class="small">{description}</dd>
        {/each}
      </dl>
    </div>
  </section>

  <div class="stack">
    <section class="panel">
      <div class="panel-head"><h3>Shortcuts</h3><Terminal size={15} class="muted" /></div>
      <div class="panel-body">
        <dl class="kv">
          <dt><span class="code-inline">Ctrl / ⌘ K</span></dt><dd>Open the command palette (jump to any screen or action).</dd>
          <dt><span class="code-inline">?</span></dt><dd>Open this Reference page.</dd>
          <dt><span class="code-inline">Esc</span></dt><dd>Close a modal, drawer or the command palette.</dd>
          <dt>Row click</dt><dd>Flows and detections open an evidence/Decision Trace drawer with a URL you can share.</dd>
        </dl>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head"><h3>Inspect safely</h3><BookOpen size={15} class="muted" /></div>
      <div class="panel-body stack tight small">
        <p><strong>Demo Lab</strong> replays embedded captures through a private monitor-only engine. It needs no root and has no capture or firewall access.</p>
        <p><strong>PCAP Lab</strong> runs a supplied capture through an isolated monitor-only engine and keeps the upload in a private temporary directory until the job is deleted or expires.</p>
        <p><strong>Capture &amp; Enforcement</strong> shows real preflight results but never edits your nftables rules. Inline verdicts are per packet; early packets or fragments may pass before classification.</p>
        <p><strong>Encrypted traffic stays opaque</strong> unless a plaintext handshake or observable metadata identifies the protocol. The UI keeps that limitation visible instead of turning low-confidence heuristics into blocking verdicts.</p>
      </div>
    </section>
  </div>
</div>
