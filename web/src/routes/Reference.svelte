<script lang="ts">
  import { onMount } from 'svelte';
  import { BookOpen, RefreshCw, Shield, SlidersHorizontal, Terminal } from '@lucide/svelte';
  import { apiFetch } from '../lib/session.svelte';
  import type { Catalog } from '../lib/types';
  import { evidenceStrengthLabel } from '../lib/findings';
  import { titleCase } from '../lib/format';

  let catalog = $state<Catalog | null>(null);
  let catalogError = $state<string | null>(null);
  let loading = $state(true);

  async function loadCatalog() {
    loading = true;
    try {
      catalog = await apiFetch<Catalog>('/api/v1/catalog');
      catalogError = null;
    } catch (err) {
      catalogError = err instanceof Error ? err.message : 'Unable to load protocol registry';
    } finally {
      loading = false;
    }
  }

  onMount(() => void loadCatalog());

  const registry = $derived(catalog?.protocol_registry ?? []);
  const findingScope = $derived(
    catalog?.match_semantics?.finding_scoped ??
      'When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.',
  );
  const legacySemantics = $derived(
    catalog?.match_semantics?.legacy ??
      'Rules without protocol/category selectors compare min/max confidence to the flow-level maximum and never borrow a finding confidence for a protocol claim.',
  );

  const fields = $derived<[string, string][]>([
    ['name', 'Unique rule name. Shown in events and Decision Trace.'],
    ['priority', 'Higher numbers evaluate first (after ALLOW rules when allow_overrides is on).'],
    ['action', 'allow, drop, reject, log or monitor. reject is enforced as DROP by NFQUEUE.'],
    ['src_cidrs / dst_cidrs', 'CIDR lists matched against either endpoint (OR within the list).'],
    ['ports', 'Ports matched against either source or destination port.'],
    ['src_ports', 'Ports matched against the source port only.'],
    ['transports', (catalog?.transports ?? ['tcp', 'udp', 'icmp', 'icmpv6']).join(', ') + '.'],
    ['protocols', `Finding-scoped protocol IDs from the live registry (${(catalog?.protocols ?? []).slice(0, 8).join(', ') || 'loading…'}…).`],
    ['categories', `Finding-scoped categories: ${(catalog?.categories ?? ['proxy', 'proxy_transport', 'obfuscation', 'encrypted', 'http', 'dns']).join(', ')}.`],
    ['sni / dns', 'Case-insensitive globs (* and ?) against observed SNI or DNS names.'],
    ['direction', 'either, client_to_server or server_to_client.'],
    ['min_confidence / max_confidence', `${findingScope} ${legacySemantics}`],
    ['min_bytes / min_duration_ms', 'Flow-volume or duration thresholds.'],
  ]);
</script>

<div class="page-header">
  <div>
    <h2>Reference</h2>
    <p>The honest scope of Axion, how protocol findings work, how to write rules, and the shortcuts that make the console faster.</p>
  </div>
  <div class="page-actions">
    <button class="btn" type="button" onclick={() => void loadCatalog()} disabled={loading}>
      {#if loading}<span class="spinner"></span>{:else}<RefreshCw size={14} />{/if} Refresh registry
    </button>
  </div>
</div>

<div class="notice info" style="margin-bottom: 16px">
  <Shield size={16} />
  <div>
    <strong>Observable evidence, not black-box threat scores.</strong>
    Axion never decrypts TLS, QUIC application data, VMess or REALITY. Each finding carries its own protocol, handshake stage, evidence strength, confidence, reason codes and limitation; a confidence score is a ranking until calibrated and is not proof that a person or application is malicious. Only direct, deterministic proxy handshakes are eligible for built-in automatic action.
  </div>
</div>

<section class="panel">
  <div class="panel-head">
    <div>
      <h3>Detection matrix</h3>
      <div class="sub">Live protocol registry from <span class="mono">/api/v1/catalog</span> · what is actually observable</div>
    </div>
    <span class="muted small">{registry.length} protocol entr{registry.length === 1 ? 'y' : 'ies'}</span>
  </div>
  {#if catalogError}
    <div class="panel-body">
      <div class="notice warn"><span>{catalogError}</span><button class="btn small" onclick={() => void loadCatalog()}>Retry</button></div>
    </div>
  {:else if loading && registry.length === 0}
    <div class="panel-body"><div class="skeleton" style="height: 120px"></div></div>
  {:else if registry.length === 0}
    <div class="panel-body"><p class="muted small">No protocol registry entries were returned by this build.</p></div>
  {:else}
    <div class="table-wrap">
      <table class="data">
        <thead>
          <tr><th>Protocol ID</th><th>Family / layer</th><th>Evidence strength</th><th>Auto-action eligible</th><th>Limitation</th></tr>
        </thead>
        <tbody>
          {#each registry as entry (entry.id)}
            <tr>
              <td>
                <div class="strong mono">{entry.id}</div>
                <div class="small muted">{entry.description}</div>
              </td>
              <td class="small">
                <span class="pill">{entry.category}</span>
                <div class="muted">{titleCase(entry.family)} · {titleCase(entry.layer)}</div>
              </td>
              <td class="small">{evidenceStrengthLabel(entry.evidence_strength)}</td>
              <td class="small">
                {#if entry.auto_action_eligible}
                  <span class="badge warn">eligible (deterministic proxy)</span>
                {:else}
                  <span class="badge ok">no — evidence only</span>
                {/if}
              </td>
              <td class="small muted">{entry.limitation}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <div class="panel-body" style="border-top: 1px solid var(--line)">
    <p class="muted small">
      Confidence values are assigned per finding from the observed layer and evidence strength; they are not borrowed from unrelated findings on the same flow.
      The default auto-block threshold applies only to proxy-category findings with direct deterministic evidence. TLS, QUIC, WebSocket/gRPC transports, endpoint policies and opaque-stream heuristics cannot auto-block on their own.
      A known endpoint or operator endpoint policy never proves which encrypted protocol was inside a connection. Synthetic fixtures are regression guards, not evidence of Internet-wide accuracy.
    </p>
    {#if catalog?.finding_fields?.length}
      <p class="muted small mt-8">
        Finding fields exposed by the API: <span class="mono">{catalog.finding_fields.join(', ')}</span>.
      </p>
    {/if}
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
      {#if catalog?.match_semantics?.endpoint_policies}
        <div class="notice info small mt-12">
          <span><strong>Endpoint policies:</strong> {catalog.match_semantics.endpoint_policies}</span>
        </div>
      {/if}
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
