<script lang="ts">
  import Disclosure from '../lib/Disclosure.svelte';
  import PacketExplorer from '../lib/PacketExplorer.svelte';
  import DisclosureControls from '../lib/DisclosureControls.svelte';
  import TableColumns from '../lib/TableColumns.svelte';
  import { display } from '../lib/display.svelte';
  import FingerprintFields from '../lib/FingerprintFields.svelte';
  import { onMount } from 'svelte';
  import {
    Copy,
    Download,
    FlaskConical,
    Play,
    RefreshCw,
    Trash2,
    TriangleAlert,
    Upload,
    X,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import Modal from '../lib/Modal.svelte';
  import type {
    DetectionEvent,
    Flow,
    PcapJobDetail,
    PcapJobSummary,
    SampleSummary,
  } from '../lib/types';
  import {
    formatBytes,
    formatDateTime,
    formatDurationMs,
    formatNumber,
    formatTime,
    percent,
  } from '../lib/format';

  let samples = $state<SampleSummary[]>([]);
  let jobs = $state<PcapJobSummary[]>([]);
  let selectedId = $state<string | null>(null);
  let detail = $state<PcapJobDetail | null>(null);
  let detailLoading = $state(false);
  let tab = $state<'flows' | 'events' | 'packets'>('flows');

  function onTabKey(event: KeyboardEvent) {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const tabs = ['flows', 'events', 'packets'] as const;
    const offset = event.key === 'ArrowRight' ? 1 : -1;
    tab = tabs[(tabs.indexOf(tab) + offset + tabs.length) % tabs.length];
    document.getElementById(`pcap-tab-${tab}`)?.focus();
  }
  let selectedFlow = $state<Flow | null>(null);
  let selectedEvent = $state<DetectionEvent | null>(null);
  let uploading = $state(false);
  let dragActive = $state(false);
  let error = $state<string | null>(null);
  let samplesError = $state<string | null>(null);
  let jobsLoaded = $state(false);
  let samplesLoading = $state(true);
  let deleteTarget = $state<PcapJobSummary | null>(null);
  let deleting = $state(false);
  let fileInput: HTMLInputElement | undefined = $state();
  let startingSample = $state<string | null>(null);

  async function loadJobs() {
    try {
      const payload = await apiFetch<{ jobs: PcapJobSummary[] }>('/api/v1/pcap/jobs');
      jobs = payload.jobs;
      error = null;
    } catch (err) {
      error = err instanceof Error ? err.message : 'Unable to list PCAP jobs';
    } finally {
      jobsLoaded = true;
    }
  }

  async function loadSamples() {
    samplesLoading = true;
    try {
      const payload = await apiFetch<{ samples: SampleSummary[] }>('/api/v1/samples');
      samples = payload.samples;
      samplesError = null;
    } catch (err) {
      samplesError = err instanceof Error ? err.message : 'Unable to load embedded samples';
    } finally {
      samplesLoading = false;
    }
  }

  async function loadDetail(id: string) {
    detailLoading = true;
    try {
      detail = await apiFetch<PcapJobDetail>(`/api/v1/pcap/jobs/${id}`);
      selectedFlow = detail.report?.flows[0] ?? null;
      selectedEvent = detail.report?.events[0] ?? null;
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Unable to load job');
    } finally {
      detailLoading = false;
    }
  }

  function selectJob(id: string) {
    selectedId = id;
    detail = null;
    selectedFlow = null;
    selectedEvent = null;
    void loadDetail(id);
  }

  onMount(() => {
    void loadJobs();
    void loadSamples();
    const timer = window.setInterval(() => {
      if (status.paused) return;
      const active = jobs.some((job) => job.status === 'queued' || job.status === 'running');
      if (active) {
        void loadJobs().then(() => {
          if (selectedId && detail && ['queued', 'running'].includes(detail.status)) {
            void loadDetail(selectedId);
          }
        });
      }
    }, 1500);
    return () => window.clearInterval(timer);
  });

  async function uploadFile(file: File) {
    if (!file) return;
    if (!session.canManage) {
      toasts.error('Unlock management to upload captures');
      return;
    }
    uploading = true;
    const form = new FormData();
    form.append('file', file, file.name);
    try {
      const job = await apiFetch<PcapJobSummary>('/api/v1/pcap/jobs', { method: 'POST', body: form });
      toasts.ok(`Queued ${job.name}`);
      await loadJobs();
      selectJob(job.id);
    } catch (err) {
      const errObj = err as { message?: string; details?: unknown };
      toasts.error(errObj.message ?? 'Upload failed');
    } finally {
      uploading = false;
      if (fileInput) fileInput.value = '';
    }
  }

  async function onFileInput(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (file) await uploadFile(file);
  }

  async function onDrop(event: DragEvent) {
    event.preventDefault();
    dragActive = false;
    if (!session.canManage) {
      toasts.error('Unlock management to upload captures');
      return;
    }
    const file = event.dataTransfer?.files?.[0];
    if (file) await uploadFile(file);
  }

  async function startSample(sample: SampleSummary) {
    if (!session.canManage) {
      toasts.error('Unlock management to run sample analyses');
      return;
    }
    startingSample = sample.id;
    try {
      const job = await apiFetch<PcapJobSummary>(`/api/v1/pcap/samples/${sample.id}`, { method: 'POST' });
      toasts.ok(`Queued sample ${sample.name}`);
      await loadJobs();
      selectJob(job.id);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Could not start sample job');
    } finally {
      startingSample = null;
    }
  }

  async function cancelJob(job: PcapJobSummary) {
    if (!session.canManage) return;
    try {
      await apiFetch(`/api/v1/pcap/jobs/${job.id}/cancel`, { method: 'POST' });
      toasts.ok('Cancellation requested');
      await loadJobs();
      if (selectedId === job.id) await loadDetail(job.id);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Cancel failed');
    }
  }

  async function deleteJob() {
    const job = deleteTarget;
    if (!job || deleting) return;
    deleting = true;
    try {
      await apiFetch(`/api/v1/pcap/jobs/${job.id}`, { method: 'DELETE' });
      toasts.ok('Job and temporary capture removed');
      if (selectedId === job.id) {
        selectedId = null;
        detail = null;
      }
      deleteTarget = null;
      await loadJobs();
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      deleting = false;
    }
  }

  function rowKey(event: KeyboardEvent, run: () => void) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      run();
    }
  }

  async function copyJobId(id: string) {
    try {
      await navigator.clipboard.writeText(id);
      toasts.ok('Job ID copied — paste it into Policies → Simulate');
    } catch {
      toasts.error('Clipboard is unavailable');
    }
  }

  function exportReport() {
    if (!detail?.report) return;
    const blob = new Blob([JSON.stringify(detail.report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${detail.name.replace(/\.[^.]+$/, '')}-axion-report.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
  }

  const report = $derived(detail?.report ?? null);
  const statusBadge = (jobStatus: string) => {
    switch (jobStatus) {
      case 'completed': return 'ok';
      case 'failed': return 'danger';
      case 'cancelled': return '';
      case 'running':
      case 'queued': return 'info';
      default: return '';
    }
  };
</script>

<div class="page-header">
  <div>
    <h2>PCAP Lab</h2>
    <p>Replay a capture through an isolated, monitor-only Axion engine. Captures are stored in a private temporary directory and removed with the job.</p>
  </div>
  <div class="page-actions">
    <DisclosureControls scope="pcap" label="PCAP Lab detail sections" />
    <button class="btn" onclick={() => void loadJobs()}><RefreshCw size={14} /> Refresh</button>
    <button class="btn primary" onclick={() => fileInput?.click()} disabled={!session.canManage || uploading}>
      {#if uploading}<span class="spinner"></span>{:else}<Upload size={14} />{/if} Upload capture
    </button>
    <input bind:this={fileInput} type="file" accept=".pcap,.pcapng,application/vnd.tcpdump.pcap,application/octet-stream" style="display: none" onchange={onFileInput} />
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void loadJobs()}>Retry</button></div>
{/if}

<div class="grid side-main">
  <section class="panel">
    <div class="panel-head">
      <div><h3>Upload or try a sample</h3><div class="sub">pcap and pcapng · up to 64 MiB per upload</div></div>
    </div>
    <div class="panel-body stack">
      <div
        class="card"
        style="border-style: dashed; text-align: center; padding: 24px 16px; background: {dragActive ? 'var(--accent-soft)' : 'var(--bg-2)'}"
        role="button"
        tabindex={session.canManage ? 0 : -1}
        aria-disabled={!session.canManage}
        ondragover={(event) => { event.preventDefault(); if (session.canManage) dragActive = true; }}
        ondragleave={() => (dragActive = false)}
        ondrop={onDrop}
        onclick={() => session.canManage && fileInput?.click()}
        onkeydown={(event) => {
          if ((event.key === 'Enter' || event.key === ' ') && session.canManage) {
            event.preventDefault();
            fileInput?.click();
          }
        }}
      >
        <Upload size={22} class="muted" />
        <div class="strong mt-8">Drop a capture here</div>
        <div class="muted small mt-4">Captures are analyzed offline; no packets are captured or enforced.</div>
        {#if !session.canManage}<div class="notice info small mt-12">Unlock management to upload captures.</div>{/if}
      </div>

      {#if samplesError}
        <div class="notice danger small"><TriangleAlert size={14} /><span>{samplesError}</span><button class="btn small" onclick={() => void loadSamples()}>Retry</button></div>
      {/if}
      <Disclosure scope="pcap" section="samples" title="Embedded samples">
          <div class="stack tight">
            {#if samplesLoading && samples.length === 0}
              <div class="skeleton" style="height: 54px"></div>
              <div class="skeleton" style="height: 54px"></div>
            {/if}
            {#each samples as sample (sample.id)}
              <div class="card" style="padding: 10px 12px">
                <div class="row between top">
                  <div class="grow">
                    <div class="row wrap"><strong class="small">{sample.name}</strong><span class="muted small">{formatBytes(sample.bytes)}</span></div>
                    <div class="muted small mt-4">{sample.description}</div>
                  </div>
                  <button class="btn small" onclick={() => void startSample(sample)} disabled={!session.canManage || startingSample !== null}>
                    {#if startingSample === sample.id}<span class="spinner"></span>{:else}<Play size={12} />{/if} Analyze
                  </button>
                </div>
              </div>
            {/each}
          </div>
      </Disclosure>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <div><h3>Recent analyses</h3><div class="sub">{jobs.length} jobs retained · completed jobs expire after an hour</div></div>
    </div>
    <TableColumns scope="pcap" label="Analysis table columns" />
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>Capture</th><th>Status</th>{#if display.column('pcap', 'frames')}<th class="right">Frames</th>{/if}{#if display.column('pcap', 'flows')}<th class="right">Flows</th>{/if}{#if display.column('pcap', 'events')}<th class="right">Events</th>{/if}{#if display.column('pcap', 'created')}<th>Created</th>{/if}<th>Actions</th></tr></thead>
        <tbody>
          {#if !jobsLoaded && jobs.length === 0}
            <tr>{#each Array(3 + display.visibleColumns('pcap')) as _}<td><div class="skeleton" style="width: 70%"></div></td>{/each}</tr>
          {:else if jobs.length === 0}
            <tr><td colspan={3 + display.visibleColumns('pcap')} class="empty-row">
              <EmptyState title="No capture analyses yet" message="Upload a pcap/pcapng or run an embedded sample to inspect it with the real engine." />
            </td></tr>
          {:else}
            {#each jobs as job (job.id)}
              <tr
                class="clickable {selectedId === job.id ? 'selected' : ''}"
                tabindex="0"
                role="link"
                aria-label={`Open capture analysis ${job.name}`}
                onclick={() => selectJob(job.id)}
                onkeydown={(keyEvent) => rowKey(keyEvent, () => selectJob(job.id))}
              >
                <td>
                  <div class="strong small">{job.name}</div>
                  <div class="mono faint small">{job.id}</div>
                </td>
                <td>
                  <span class="badge {statusBadge(job.status)}">{job.status}</span>
                  {#if job.status === 'running'}<div class="muted small mt-4">{formatNumber(job.progress_records)} frames</div>{/if}
                </td>
                {#if display.column('pcap', 'frames')}<td class="num">{job.records ?? job.progress_records ?? 0}</td>{/if}
                {#if display.column('pcap', 'flows')}<td class="num">{job.flows ?? '—'}</td>{/if}
                {#if display.column('pcap', 'events')}<td class="num">{job.detections ?? '—'}</td>{/if}
                {#if display.column('pcap', 'created')}<td class="mono muted small">{formatTime(job.created_ms)}</td>{/if}
                <td>
                  <div class="row" style="justify-content: flex-end">
                    {#if ['queued', 'running'].includes(job.status)}
                      <button class="btn ghost icon small" title="Cancel job" aria-label={`Cancel job ${job.name}`} disabled={!session.canManage} onclick={(event) => { event.stopPropagation(); void cancelJob(job); }}><X size={13} /></button>
                    {/if}
                    <button class="btn ghost icon small" title="Delete job and capture" aria-label={`Delete job ${job.name}`} disabled={!session.canManage} onclick={(event) => { event.stopPropagation(); deleteTarget = job; }}><Trash2 size={13} /></button>
                  </div>
                </td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </section>
</div>

{#if selectedId}
  <section class="panel mt-16">
    <div class="panel-head">
      <div>
        <h3>{detail?.name ?? 'Loading analysis…'}</h3>
        <div class="sub">
          {#if detail}
            job <span class="mono">{detail.id}</span> · created {formatDateTime(detail.created_ms)}
            {#if detail.finished_ms} · finished in {formatDurationMs(detail.finished_ms - detail.created_ms)}{/if}
          {:else}Fetching job result…{/if}
        </div>
      </div>
      <div class="row wrap">
        {#if detail?.report}
          <button class="btn small" onclick={() => void copyJobId(detail!.id)}><Copy size={13} /> Copy job ID</button>
          <button class="btn small" onclick={() => router.navigate('policies', { job: detail!.id })}><FlaskConical size={13} /> Open Policy Studio</button>
          <button class="btn small" onclick={exportReport}><Download size={13} /> Export report</button>
        {/if}
        <button class="btn ghost small" onclick={() => { selectedId = null; detail = null; }}><X size={13} /> Close</button>
      </div>
    </div>

    {#if detailLoading && !detail}
      <div class="panel-body"><div class="skeleton" style="height: 180px"></div></div>
    {:else if detail?.status === 'failed'}
      <div class="panel-body"><div class="notice danger"><strong>Analysis failed.</strong> {detail.error ?? 'Unknown error'}</div></div>
    {:else if detail?.status === 'cancelled'}
      <div class="panel-body"><div class="notice warn"><strong>Analysis cancelled.</strong> {formatNumber(detail.progress_records)} frame(s) had been processed before cancellation. The temporary upload is removed.</div></div>
    {:else if detail && !detail.report}
      <div class="panel-body">
        <div class="notice info"><span class="spinner"></span> <span>Analysis is {detail.status}. Frames processed: {formatNumber(detail.progress_records)}. This view refreshes automatically.</span></div>
      </div>
    {:else if detail && report}
      <div class="panel-body">
        <div class="kpi-row six">
          <div class="kpi-card"><div class="kpi-label">Frames</div><div class="kpi-value">{formatNumber(report.records)}</div><div class="kpi-sub">{report.link_types.join(', ') || '—'}</div></div>
          <div class="kpi-card"><div class="kpi-label">Packets</div><div class="kpi-value">{formatNumber(report.metrics.packets_total)}</div><div class="kpi-sub">{formatBytes(report.metrics.bytes_total)}</div></div>
          <div class="kpi-card"><div class="kpi-label">Flows</div><div class="kpi-value">{report.flows.length}</div><div class="kpi-sub">reported</div></div>
          <div class="kpi-card"><div class="kpi-label">Detections</div><div class="kpi-value">{report.metrics.detections_total}</div><div class="kpi-sub">{report.events.length} retained</div></div>
          <div class="kpi-card"><div class="kpi-label">Parse errors</div><div class="kpi-value">{report.metrics.parse_errors}</div><div class="kpi-sub">malformed frames</div></div>
          <div class="kpi-card"><div class="kpi-label">Fragment drops</div><div class="kpi-value">{report.metrics.fragment_drops}</div><div class="kpi-sub">conflicting/expired</div></div>
        </div>
        <div class="notice info small mt-12">
          This is an offline replay through a fresh monitor-only engine. A drop verdict is a policy evaluation, not enforced packet handling. The capture is synthetic or supplied by you; results do not predict Internet-wide accuracy.
        </div>

        <div class="tabs mt-16" role="tablist" aria-label="PCAP Lab results">
          <button id="pcap-tab-flows" role="tab" aria-selected={tab === 'flows'} aria-controls="pcap-panel-flows" tabindex={tab === 'flows' ? 0 : -1} class={tab === 'flows' ? 'active' : ''} onclick={() => (tab = 'flows')} onkeydown={onTabKey}>Flows ({report.flows.length})</button>
          <button id="pcap-tab-events" role="tab" aria-selected={tab === 'events'} aria-controls="pcap-panel-events" tabindex={tab === 'events' ? 0 : -1} class={tab === 'events' ? 'active' : ''} onclick={() => (tab = 'events')} onkeydown={onTabKey}>Detections ({report.events.length})</button>
          <button id="pcap-tab-packets" role="tab" aria-selected={tab === 'packets'} aria-controls="pcap-panel-packets" tabindex={tab === 'packets' ? 0 : -1} class={tab === 'packets' ? 'active' : ''} onclick={() => (tab = 'packets')} onkeydown={onTabKey}>Packet Explorer</button>
        </div>

        <div role="tabpanel" id={`pcap-panel-${tab}`} aria-labelledby={`pcap-tab-${tab}`} tabindex="0">
        {#if tab === 'flows'}
          <div class="grid main-side mt-12">
            <div class="table-wrap" style="border: 1px solid var(--line); border-radius: 8px">
              <table class="data">
                <thead><tr><th>Client</th><th>Server</th><th>Protocols</th><th>SNI / host</th><th class="right">Bytes</th><th>Action</th></tr></thead>
                <tbody>
                  {#if report.flows.length === 0}
                    <tr><td colspan="6" class="empty-row">No flows decoded from this capture.</td></tr>
                  {/if}
                  {#each report.flows as flow (flow.id)}
                    <tr
                      class="clickable {selectedFlow?.id === flow.id ? 'selected' : ''}"
                      tabindex="0"
                      role="link"
                      aria-label={`Inspect flow ${flow.id}`}
                      onclick={() => (selectedFlow = flow)}
                      onkeydown={(keyEvent) => rowKey(keyEvent, () => (selectedFlow = flow))}
                    >
                      <td class="mono small">{flow.client}</td>
                      <td class="mono small">{flow.server}</td>
                      <td>{#each flow.detected_protocols.slice(0, 2) as protocol}<span class="pill">{protocol}</span>{/each}</td>
                      <td class="small truncate" style="max-width: 190px">{flow.sni ?? flow.http_host ?? flow.dns_names[0] ?? '—'}</td>
                      <td class="num">{formatBytes(flow.total_bytes)}</td>
                      <td><span class="pill {flow.action}">{flow.action}</span></td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
            <div class="card">
              {#if selectedFlow}
                <div class="row between"><strong>Flow #{selectedFlow.id}</strong><span class="pill {selectedFlow.action}">{selectedFlow.action}</span></div>
                <dl class="kv mt-8">
                  <dt>Flow</dt><dd class="mono small">{selectedFlow.client} → {selectedFlow.server}</dd>
                  <dt>Protocols</dt><dd>{#each selectedFlow.detected_protocols as p}<span class="pill">{p}</span>{:else}<span class="muted">unknown</span>{/each}</dd>
                  <dt>Confidence</dt><dd class="mono">{percent(selectedFlow.confidence)}</dd>
                  <dt>Proxy score</dt><dd class="mono">{selectedFlow.proxy_score.toFixed(2)}</dd>
                  <dt>Bytes</dt><dd class="mono">{formatBytes(selectedFlow.client_bytes)} ↑ / {formatBytes(selectedFlow.server_bytes)} ↓</dd>
                  <dt>Matched rule</dt><dd class="mono">{selectedFlow.matched_rule ?? 'default'}</dd>
                </dl>
                {#if selectedFlow.incomplete}
                  <p class="notice warn small mt-8">Incomplete stream. Some metadata may be unavailable.</p>
                {/if}
                <Disclosure scope="pcap" section="flowProtocol" title="Application protocol metadata">
                  <dl class="kv">
                    {#if selectedFlow.sni}<dt>SNI</dt><dd class="mono wrap-any">{selectedFlow.sni}</dd>{/if}
                    {#if selectedFlow.http_host}<dt>HTTP host</dt><dd class="mono wrap-any">{selectedFlow.http_host}</dd>{/if}
                    {#if selectedFlow.dns_names.length}<dt>DNS</dt><dd class="mono wrap-any">{selectedFlow.dns_names.join(', ')}</dd>{/if}
                    {#if !selectedFlow.sni && !selectedFlow.http_host && !selectedFlow.dns_names.length}
                      <dt>Metadata</dt><dd class="muted">None observed.</dd>
                    {/if}
                  </dl>
                </Disclosure>
                <Disclosure scope="pcap" section="flowFingerprints" title="TLS and QUIC fingerprints">
                  <dl class="kv"><FingerprintFields flow={selectedFlow} canonical /></dl>
                </Disclosure>
                {#if selectedFlow.evidence.length > 0}
                  <Disclosure scope="pcap" section="flowEvidence" title="Flow evidence">
                    <ul class="stack tight small">
                      {#each selectedFlow.evidence as item}<li>{item}</li>{/each}
                    </ul>
                  </Disclosure>
                {/if}
              {:else}
                <p class="muted small">Select a flow to inspect its decoded metadata and evidence.</p>
              {/if}
            </div>
          </div>
        {:else if tab === 'events'}
          <div class="grid main-side mt-12">
            <div class="table-wrap" style="border: 1px solid var(--line); border-radius: 8px">
              <table class="data">
                <thead><tr><th>Flow</th><th>Findings</th><th class="right">Conf.</th><th>Action</th><th>Rule</th></tr></thead>
                <tbody>
                  {#if report.events.length === 0}
                    <tr><td colspan="5" class="empty-row">No detection events were emitted for this capture.</td></tr>
                  {/if}
                  {#each report.events as event (event.id)}
                    <tr
                      class="clickable {selectedEvent?.id === event.id ? 'selected' : ''}"
                      tabindex="0"
                      role="link"
                      aria-label={`Inspect detection ${event.id}`}
                      onclick={() => (selectedEvent = event)}
                      onkeydown={(keyEvent) => rowKey(keyEvent, () => (selectedEvent = event))}
                    >
                      <td class="mono small">{event.src}:{event.src_port} → {event.dst}:{event.dst_port}</td>
                      <td>{#each event.protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{/each}</td>
                      <td class="num">{percent(event.confidence)}</td>
                      <td><span class="pill {event.action}">{event.action}</span></td>
                      <td class="mono small">{event.matched_rule ?? 'default'}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
            <div class="card">
              {#if selectedEvent}
                <div class="row between"><strong>Detection #{selectedEvent.id}</strong><span class="pill {selectedEvent.action}">{selectedEvent.action}</span></div>
                <p class="muted small mt-8">{selectedEvent.evidence[0] ?? 'No evidence summary.'}</p>
                <Disclosure scope="pcap" section="eventEvidence" title="Detection evidence">
                  <ul class="stack tight small">
                    {#each selectedEvent.evidence as item}<li>{item}</li>{/each}
                  </ul>
                </Disclosure>
              {:else}
                <p class="muted small">Select a detection to see its evidence.</p>
              {/if}
            </div>
          </div>
        {:else}
          {#key detail.id}
            <PacketExplorer packets={report.packet_timeline ?? []} omitted={report.packet_timeline_omitted ?? 0} />
          {/key}
        {/if}
        </div>
      </div>
    {/if}
  </section>
{/if}

{#if deleteTarget}
  <Modal title="Delete capture analysis?" onclose={() => (deleteTarget = null)}>
    <div class="stack">
      <p>Delete <strong>{deleteTarget.name}</strong> and its temporary upload/report from this Axion instance? This cannot be undone.</p>
      <div class="row between">
        <button class="btn" onclick={() => (deleteTarget = null)} disabled={deleting}>Cancel</button>
        <button class="btn danger" onclick={() => void deleteJob()} disabled={deleting}>
          {#if deleting}<span class="spinner"></span>{/if} Delete analysis
        </button>
      </div>
    </div>
  </Modal>
{/if}
