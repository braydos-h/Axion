<script lang="ts">
  import { onMount } from 'svelte';
  import { RefreshCw } from '@lucide/svelte';
  import { apiFetch } from '../lib/session.svelte';
  import { formatBytes, titleCase } from '../lib/format';
  import { evidenceStrengthLabel } from '../lib/findings';
  import { router } from '../lib/router.svelte';
  import { status } from '../lib/status.svelte';
  import { encryptionObservation, summarizeVisibility, visibilityGroups, matchesVisibility, type EncryptionObservation, type VisibilityFilter } from '../lib/visibility';
  import VisibilityGroups from '../lib/VisibilityGroups.svelte';
  import type { Catalog, Flow, ListResponse } from '../lib/types';
  import FlowDrawer from '../lib/FlowDrawer.svelte';

  let flows = $state<Flow[]>([]);
  let total = $state(0);
  let catalog = $state<Catalog | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let loadGeneration = 0;
  let selected = $state<VisibilityFilter | null>(null);
  let samples = $state<{ time: number; flows: number; unknown: number; identified: number; encrypted: number }[]>([]);
  let selectedFlow = $state<number | null>(null);
  const labels: Record<EncryptionObservation, string> = { encrypted: 'Encrypted layer observed', plaintext: 'Plaintext layer observed', mixed: 'Mixed observed layers', unknown: 'Encryption unknown' };
  const kinds: EncryptionObservation[] = ['encrypted', 'plaintext', 'mixed', 'unknown'];
  const summary = $derived(summarizeVisibility(flows));
  const matching = $derived(selected === null ? flows : flows.filter(flow => matchesVisibility(flow, selected!)));
  const families = $derived(visibilityGroups(flows, 'family'));
  const strengths = $derived(visibilityGroups(flows, 'strength'));
  const zones = $derived(visibilityGroups(flows, 'zone'));
  const abstentions = $derived(visibilityGroups(flows, 'abstention'));
  const selectionLabel = $derived(selected ? (selected.kind === 'encryption' ? labels[selected.value as EncryptionObservation] : selected.value) : 'All sampled flows');

  async function load() {
    const generation = ++loadGeneration;
    loading = true;
    try {
      const [response, registry] = await Promise.all([
        apiFetch<ListResponse<Flow>>('/api/v1/flows?limit=1000&sort=last_seen&order=desc'),
        apiFetch<Catalog>('/api/v1/catalog'),
      ]);
      if (generation !== loadGeneration) return;
      flows = response.items;
      const current = summarizeVisibility(response.items);
      samples = [...samples, { time: Date.now(), flows: current.flows, unknown: current.states.unknown.flows,
        identified: current.identified, encrypted: current.states.encrypted.flows + current.states.mixed.flows }].slice(-60);
      total = response.total;
      catalog = registry;
      error = null;
    } catch (err) {
      if (generation === loadGeneration) error = err instanceof Error ? err.message : 'Unable to load visibility';
    } finally { if (generation === loadGeneration) loading = false; }
  }
  onMount(() => {
    void load();
    const timer = window.setInterval(() => { if (!status.paused) void load(); }, 30000);
    return () => window.clearInterval(timer);
  });
</script>

<div class="page-header">
  <div><h2>Encrypted traffic visibility</h2><p>Observed layers, evidence and labels are separate dimensions.</p></div>
  <div class="page-actions"><button class="btn" type="button" onclick={() => void load()} disabled={loading}><RefreshCw size={14} /> Refresh</button></div>
</div>
<div class="notice info" style="margin-bottom: 16px">This is an operational snapshot, not an accuracy study. TLS or QUIC identification does not reveal the encrypted application. Confidence scores are not calibrated probabilities. Labels describe observed evidence only and never alter traffic.</div>
{#if error}
  <div class="notice warn" role="alert">{error} <button class="btn small" onclick={() => void load()}>Retry</button></div>
{:else if loading && !catalog}
  <p role="status">Loading visibility…</p>
{:else}
  <p class="muted small">Most recent {summary.flows} of {total} currently retained flow snapshots (maximum 1,000). Bytes are cumulative per sampled flow, not a lifetime traffic total. Refresh creates a new snapshot.</p>
  <section class="panel"><div class="panel-head"><div><h3>Observed encryption layers</h3><div class="sub">Select a row to inspect sampled flows</div></div></div>
    <div class="table-wrap"><table class="data"><thead><tr><th>Observation</th><th>Flows</th><th>Bytes in those flows</th></tr></thead><tbody>
      {#each kinds as kind}<tr><td><button class="btn small" aria-pressed={selected?.kind === 'encryption' && selected.value === kind} onclick={() => selected = selected?.kind === 'encryption' && selected.value === kind ? null : { kind: 'encryption', value: kind }}>{labels[kind]}</button></td><td><meter min="0" max={Math.max(1, summary.flows)} value={summary.states[kind].flows} aria-label={`${labels[kind]} flow count`}></meter> {summary.states[kind].flows}</td><td><meter min="0" max={Math.max(1, summary.bytes)} value={summary.states[kind].bytes} aria-label={`${labels[kind]} bytes`}></meter> {formatBytes(summary.states[kind].bytes)}</td></tr>{/each}
    </tbody></table></div>
    <div class="panel-body small muted">Mixed means both layers were observed on the same flow, not that encrypted content was decrypted. Plaintext means a plaintext layer was observed; it does not prove all traffic on the flow was plaintext. Unknown includes insufficient and unsupported evidence.</div>
  </section>
  <section class="panel"><div class="panel-head"><h3>Evidence in this sample</h3></div><div class="table-wrap"><table class="data"><tbody>
    <tr><th>Sampled flows / bytes</th><td>{summary.flows} / {formatBytes(summary.bytes)}</td></tr>
    <tr><th>Sensor observed bytes since start</th><td>{status.data?.metrics ? formatBytes(status.data.metrics.bytes_total) : 'Unavailable'}</td></tr>
    <tr><th>Sensor active / finalized flow instances</th><td>{status.data?.metrics ? `${status.data.metrics.active_flows} / ${status.data.metrics.finalized_flows ?? 'unavailable'}` : 'Unavailable'}</td></tr>
    <tr><th>Deterministic or structural observation / insufficient</th><td>{summary.identified} / {summary.insufficient}</td></tr>
    <tr><th>Flows with deterministic / structural / weak evidence</th><td>{summary.deterministic} / {summary.structural} / {summary.weak}</td></tr>
    <tr><th>Insufficient evidence rate (operational proxy)</th><td>{summary.flows ? `${summary.insufficient} / ${summary.flows} (${(100 * summary.insufficient / summary.flows).toFixed(1)}%)` : 'Unavailable (no flows)'}</td></tr>
  </tbody></table></div><div class="panel-body muted small">Sensor counters are cumulative or current operational counters and use a different scope from the sampled flow rows. Evidence categories can overlap on a flow. A weak hint alone is counted as insufficient for identification. This operational proxy is not an explicit engine abstention event.</div></section>
  <div class="grid two">
    <VisibilityGroups title="Protocol families" rows={families} note="A flow may occur in more than one family." onselect={(value) => selected = { kind: 'family', value }} />
    <VisibilityGroups title="Finding evidence strength" rows={strengths} note="A flow may contain more than one strength." onselect={(value) => selected = { kind: 'strength', value }} />
    <VisibilityGroups title="Network zones" rows={zones} note="Missing zone metadata is shown as not recorded." onselect={(value) => selected = { kind: 'zone', value }} />
    <VisibilityGroups title="Insufficient evidence" rows={abstentions} note="Reasons describe the recorded snapshot, not verified ground truth." onselect={(value) => selected = { kind: 'abstention', value }} />
  </div>
  <section class="panel"><div class="panel-head"><div><h3>Flow drilldown</h3><div class="sub">{selectionLabel} · {matching.length} matches</div></div><button class="btn small" onclick={() => selected = null}>Show all</button></div>
    {#if matching.length === 0}<div class="panel-body muted">No matching flows in this snapshot.</div>{:else}
      <div class="table-wrap"><table class="data"><thead><tr><th>Flow</th><th>Observed protocols</th><th>Observation</th><th>Label</th><th></th></tr></thead><tbody>
        {#each matching.slice(0, 100) as flow (flow.id)}<tr><td>{flow.client} → {flow.server}</td><td>{flow.detected_protocols.join(', ') || 'Unclassified'}</td><td>{labels[encryptionObservation(flow)]}</td><td>{flow.action}</td><td><button class="btn small" onclick={() => selectedFlow = flow.id}>Evidence and trace</button></td></tr>{/each}
      </tbody></table></div><div class="panel-body small muted">Showing up to 100 matching flows. Labels describe observed evidence and do not alter traffic. <button class="btn small" onclick={() => router.navigate('flows')}>Open flow search</button></div>
    {/if}
  </section>
  <section class="panel"><div class="panel-head"><div><h3>Observability matrix</h3><div class="sub">Live shared protocol registry · counts are sampled flow instances</div></div></div>
    <div class="table-wrap"><table class="data"><thead><tr><th>Protocol</th><th>Flows</th><th>Observable metadata / method</th><th>Evidence</th><th>Limitations / encrypted fields</th><th>Built-in monitor</th></tr></thead><tbody>
      {#each catalog?.protocol_registry ?? [] as entry (entry.id)}<tr><td>{entry.id}<div class="small muted">{titleCase(entry.family)} · {entry.layer}</div></td><td>{flows.filter(f => (f.findings ?? []).some(item => item.protocol === entry.id)).length}</td><td>{entry.description}</td><td>{evidenceStrengthLabel(entry.evidence_strength)}</td><td>{entry.limitation}</td><td>{entry.auto_action_eligible ? 'Eligible when finding qualifies' : 'No'}</td></tr>{/each}
    </tbody></table></div>

  </section>
  <section class="panel"><div class="panel-head"><div><h3>Snapshot trends</h3><div class="sub">Recent samples collected while this page is open; newest ten shown</div></div></div>
    <div class="panel-body small muted">These points are overlapping snapshots of currently retained flows, not new independent flows. Missing earlier points were not recorded. Encrypted includes mixed observed layers. Coverage is deterministic or structural observation, not verified accuracy.</div>
    {#if samples.length}<div class="table-wrap"><table class="data"><caption>Recent live visibility snapshots</caption><thead><tr><th>Time</th><th>Sampled flows</th><th>Unknown encryption</th><th>Observed coverage</th><th>Encrypted layer observed</th></tr></thead><tbody>
      {#each samples.slice(-10).reverse() as sample, index (`${sample.time}-${index}`)}<tr><td>{new Date(sample.time).toLocaleTimeString()}</td><td>{sample.flows}</td><td>{sample.unknown} / {sample.flows}</td><td>{sample.identified} / {sample.flows}</td><td>{sample.encrypted} / {sample.flows}</td></tr>{/each}
    </tbody></table></div>{/if}
  </section>
{/if}
{#if selectedFlow !== null}<FlowDrawer flowId={selectedFlow} onclose={() => selectedFlow = null} />{/if}
