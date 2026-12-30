<script lang="ts">
  import Disclosure from '../lib/Disclosure.svelte';
  import DisclosureControls from '../lib/DisclosureControls.svelte';
  import TableColumns from '../lib/TableColumns.svelte';
  import { display } from '../lib/display.svelte';
  import { onMount } from 'svelte';
  import {
    ArrowUpRight,
    Download,
    Filter,
    Flag,
    RefreshCw,
    Search,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { downloadFile } from '../lib/api';
  import { toasts } from '../lib/toasts.svelte';
  import Drawer from '../lib/Drawer.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import FindingList from '../lib/FindingList.svelte';
  import { correlationLabel, correlationTone } from '../lib/integrations';
  import type {
    Catalog,
    DetectionEvent,
    ListResponse,
    ProtocolRegistryEntry,
  } from '../lib/types';
  import {
    actionTone,
    formatDateTime,
    formatTime,
    percent,
    titleCase,
  } from '../lib/format';
  import { decisionQuestion, decisionSourceLabel } from '../lib/findings';
  import { detectionMethodCategories } from '../lib/detectionMethods';
  import {
    addFeedback,
    loadFeedback,
    type FalsePositiveFeedback,
  } from '../lib/feedback';

  function msToLocalInput(ms: string | undefined): string {
    if (!ms) return '';
    const value = Number(ms);
    if (!Number.isFinite(value) || value <= 0) return '';
    const date = new Date(value);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function localInputToMs(value: string): string {
    if (!value) return '';
    const ms = new Date(value).getTime();
    return Number.isFinite(ms) ? String(ms) : '';
  }

  function fromQuery(query: Record<string, string>) {
    return {
      q: query.q ?? '',
      action: query.action ?? '',
      protocol: query.protocol ?? '',
      category: query.category ?? '',
      rule: query.rule ?? '',
      min_confidence: query.min_confidence ?? '',
      max_confidence: query.max_confidence ?? '',
      blocked: query.blocked ?? '',
      since_ms: msToLocalInput(query.since_ms),
      until_ms: msToLocalInput(query.until_ms),
    };
  }

  let filters = $state(fromQuery(router.route.query));
  let response = $state<ListResponse<DetectionEvent> | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let lastKey = '';
  let selectedId = $derived(router.route.query.event ? Number(router.route.query.event) : null);
  let detailEvent = $state<DetectionEvent | null>(null);
  let detailLoading = $state(false);
  let detailError = $state<string | null>(null);
  let detailNonce = $state(0);
  let catalog = $state<Catalog | null>(null);
  let feedbackItems = $state<FalsePositiveFeedback[]>([]);

  function paramsFrom(query: Record<string, string>): URLSearchParams {
    const params = new URLSearchParams();
    for (const key of ['q', 'action', 'protocol', 'category', 'rule', 'min_confidence', 'max_confidence', 'blocked', 'since_ms', 'until_ms']) {
      if (query[key]) params.set(key, query[key]);
    }
    params.set('limit', query.limit ?? '200');
    params.set('offset', query.offset ?? '0');
    return params;
  }

  let loadGeneration = 0;

  async function load(silent = false) {
    const generation = ++loadGeneration;
    if (!silent) loading = true;
    try {
      const next = await apiFetch<ListResponse<DetectionEvent>>(`/api/v1/events?${paramsFrom(router.route.query).toString()}`);
      if (generation !== loadGeneration) return;
      response = next;
      error = null;
    } catch (err) {
      if (generation !== loadGeneration) return;
      error = err instanceof Error ? err.message : 'Unable to load detections';
    } finally {
      if (generation === loadGeneration) loading = false;
    }
  }

  $effect(() => {
    const query = router.route.query;
    const key = JSON.stringify(query);
    if (key === lastKey) return;
    lastKey = key;
    filters = fromQuery(query);
    void load();
  });

  onMount(() => {
    feedbackItems = loadFeedback();
    void apiFetch<Catalog>('/api/v1/catalog')
      .then((value) => (catalog = value))
      .catch(() => {});
    const timer = window.setInterval(() => {
      if (!status.paused) void load(true);
    }, 4000);
    return () => window.clearInterval(timer);
  });

  $effect(() => {
    const id = selectedId;
    void detailNonce;
    detailEvent = null;
    detailError = null;
    if (!id) {
      detailLoading = false;
      return;
    }
    detailLoading = true;
    let cancelled = false;
    void apiFetch<{ event: DetectionEvent }>(`/api/v1/events/${id}`)
      .then((detail) => {
        if (!cancelled && selectedId === id) detailEvent = detail.event;
      })
      .catch((err) => {
        if (!cancelled && selectedId === id) {
          detailError = err instanceof Error ? err.message : 'Unable to load event detail';
        }
      })
      .finally(() => {
        if (!cancelled && selectedId === id) detailLoading = false;
      });
    return () => {
      cancelled = true;
    };
  });

  function rowKey(event: KeyboardEvent, run: () => void) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      run();
    }
  }

  function apply(overrides: Record<string, string | number | undefined> = {}) {
    const source: Record<string, string | number | undefined> = { ...filters, ...overrides };
    if (typeof source.since_ms === 'string' && source.since_ms) source.since_ms = localInputToMs(source.since_ms);
    if (typeof source.until_ms === 'string' && source.until_ms) source.until_ms = localInputToMs(source.until_ms);
    const query: Record<string, string> = {};
    for (const [key, value] of Object.entries(source)) {
      if (value !== '' && value !== undefined && value !== null) query[key] = String(value);
    }
    router.navigate('detections', query, true);
    lastKey = JSON.stringify(router.route.query);
    void load();
  }

  function reset() {
    filters = fromQuery({});
    router.navigate('detections', {}, true);
    lastKey = JSON.stringify(router.route.query);
    void load();
  }

  function openEvent(id: number) {
    router.setQuery({ event: id });
  }

  function closeEvent() {
    router.setQuery({ event: undefined });
  }

  async function exportEvents(format: 'csv' | 'jsonl') {
    const params = paramsFrom(router.route.query);
    params.set('format', format);
    params.delete('limit');
    params.delete('offset');
    try {
      const result = await downloadFile(`/api/v1/export/events?${params.toString()}`, `axion-events.${format}`);
      const exported = result.headers.get('x-axion-exported');
      const total = result.headers.get('x-axion-total');
      if (result.headers.get('x-axion-truncated') === 'true') {
        toasts.warn(`Exported ${exported ?? 'the first 10,000'} of ${total ?? 'more'} matching events (export limit 10,000)`);
      } else {
        toasts.ok(`Exported ${exported ?? ''} detections as ${format.toUpperCase()}`.replace('  ', ' '));
      }
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Export failed');
    }
  }

  function eventKey(id: number): string {
    return `event:${id}`;
  }

  function isEventFlagged(id: number): boolean {
    return feedbackItems.some((item) => item.key === eventKey(id));
  }

  function flagEvent(event: DetectionEvent) {
    const result = addFeedback({
      kind: 'event',
      eventId: event.id,
      flowId: event.flow_id,
      protocols: event.protocols ?? [],
      summary: `${event.src}:${event.src_port} → ${event.dst}:${event.dst_port} · ${event.protocols.join(', ') || event.transport}`,
    });
    feedbackItems = result.items;
    if (result.added) {
      toasts.ok('Flagged locally — pending review. Stored in this browser only; never uploaded.');
    } else {
      toasts.warn('This event is already flagged locally.');
    }
  }

  function stop(event: Event) {
    event.stopPropagation();
  }

  const detailedFilters = $derived([filters.min_confidence, filters.max_confidence, filters.since_ms, filters.until_ms].some(Boolean));
  const columnCount = $derived(4 + display.visibleColumns('detections'));
  const items = $derived(response?.items ?? []);
  const selected = $derived(selectedId ? detailEvent : null);
  const selectedFlagged = $derived(selected ? isEventFlagged(selected.id) : false);
  const registry = $derived<ProtocolRegistryEntry[]>(catalog?.protocol_registry ?? []);
  const total = $derived(response?.total ?? 0);
  const offset = $derived(response?.offset ?? 0);
  const limit = $derived(response?.limit ?? 200);
  const protocolFacet = $derived(Object.keys(response?.facets.protocol ?? {}).sort());
  const actionFacet = $derived(Object.keys(response?.facets.action ?? {}).sort());
  const categoryFacet = $derived(Object.keys(response?.facets.category ?? {}).sort());
  const ruleFacet = $derived(
    Object.keys(response?.facets.rule ?? {}).sort(),
  );

  function page(delta: number) {
    const query = { ...router.route.query };
    const next = Math.max(0, Number(query.offset ?? 0) + delta * Number(query.limit ?? 200));
    if (next === 0) delete query.offset;
    else query.offset = String(next);
    router.navigate('detections', query, true);
  }

  function openFlow(flowId: number) {
    router.navigate('flows', { flow: flowId });
  }

  function eventRuleText(event: DetectionEvent): string {
    if (event.matched_rule) return decisionSourceLabel(event.matched_rule, null, null);
    return 'Policy default / allowlist (open flow trace for the exact rule)';
  }
</script>

<div class="page-header">
  <div>
    <h2>Detections</h2>
    <p>Every event carries structured findings, per-finding confidence and the rule behind it. Confidence ranks observed evidence — it is not a threat label.</p>
  </div>
  <div class="page-actions">
    <DisclosureControls scope="detections" label="Detection page sections" />
    <button class="btn" onclick={() => void load(true)}><RefreshCw size={14} /> Refresh</button>
    <button class="btn" onclick={() => void exportEvents('csv')}><Download size={14} /> CSV</button>
    <button class="btn" onclick={() => void exportEvents('jsonl')}><Download size={14} /> JSONL</button>
  </div>
</div>

{#if error}
  <div class="notice danger" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}

<section class="panel">
  <form class="toolbar" onsubmit={(event) => { event.preventDefault(); apply(); }}>
    <div class="row grow" style="min-width: 220px">
      <Search size={15} class="muted" />
      <input class="input search" placeholder="Search host, SNI, DNS, evidence, rule…" bind:value={filters.q} aria-label="Search detections" />
    </div>
    <select class="select small" bind:value={filters.action} onchange={() => apply()} aria-label="Action">
      <option value="">All actions</option>
      {#each actionFacet as action}<option value={action}>{titleCase(action)}</option>{/each}
      {#if filters.action && !actionFacet.includes(filters.action)}<option value={filters.action}>{filters.action}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.protocol} onchange={() => apply()} aria-label="Protocol">
      <option value="">All protocols</option>
      {#each protocolFacet as protocol}<option value={protocol}>{protocol}</option>{/each}
      {#if filters.protocol && !protocolFacet.includes(filters.protocol)}<option value={filters.protocol}>{filters.protocol}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.category} onchange={() => apply()} aria-label="Category">
      <option value="">All categories</option>
      {#each categoryFacet as category}<option value={category}>{titleCase(category)}</option>{/each}
      {#if filters.category && !categoryFacet.includes(filters.category)}<option value={filters.category}>{filters.category}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.rule} onchange={() => apply()} aria-label="Matched rule">
      <option value="">All rules</option>
      {#each ruleFacet as rule}<option value={rule}>{rule}</option>{/each}
      {#if filters.rule && !ruleFacet.includes(filters.rule)}<option value={filters.rule}>{filters.rule}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.blocked} onchange={() => apply()} aria-label="Enforced">
      <option value="">Any enforcement</option>
      <option value="true">Enforced drop</option>
      <option value="false">Not enforced</option>
    </select>
    <Disclosure scope="detections" section="filters" title={detailedFilters ? 'Advanced filters (active)' : 'Advanced filters'} inline>
      <div class="row wrap">
    <input class="input small" style="width: 120px" placeholder="Min conf. 0–1" bind:value={filters.min_confidence} aria-label="Minimum confidence" />
    <input class="input small" style="width: 120px" placeholder="Max conf. 0–1" bind:value={filters.max_confidence} aria-label="Maximum confidence" />
    <input class="input small" style="width: 190px" type="datetime-local" bind:value={filters.since_ms} aria-label="Since (local time)" title="Only detections at or after this time" />
    <input class="input small" style="width: 190px" type="datetime-local" bind:value={filters.until_ms} aria-label="Until (local time)" title="Only detections at or before this time" />
      </div>
    </Disclosure>
    <button class="btn primary small" type="submit"><Filter size={13} /> Apply</button>
    <button class="btn ghost small" type="button" onclick={reset}>Reset</button>
  </form>

  <TableColumns scope="detections" label="Detection table columns" />
  <div class="table-wrap">
    <table class="data">
      <thead>
        <tr>{#if display.column('detections', 'time')}<th>Time</th>{/if}<th>Flow</th><th>Method / category</th>{#if display.column('detections', 'dns')}<th>DNS correlation</th>{/if}{#if display.column('detections', 'evidence')}<th>Evidence</th>{/if}<th>Confidence</th><th>Action</th>{#if display.column('detections', 'rule')}<th>Rule</th>{/if}{#if display.column('detections', 'feedback')}<th>Local feedback</th>{/if}</tr>
      </thead>
      <tbody>
        {#if loading && !response}
          {#each Array(5) as _}<tr>{#each Array(columnCount) as _}<td><div class="skeleton" style="width: 70%"></div></td>{/each}</tr>{/each}
        {:else if items.length === 0}
          <tr><td colspan={columnCount} class="empty-row">
            <EmptyState
              title={total === 0 ? 'No detections yet' : 'No detections match these filters'}
              message={total === 0 ? (session.demoEnabled ? 'Detections appear when the classifier scores a flow or a rule logs a decision. The Demo Lab is the fastest way to see this populate.' : 'Detections appear when the classifier scores a flow or a rule logs a decision. Inspect a capture in PCAP Lab or wait for captured traffic.') : 'Clear a filter or widen the confidence threshold.'}
            />
          </td></tr>
        {:else}
          {#each items as event (event.id)}
            {@const methods = detectionMethodCategories(event, registry)}
            <tr
              class="clickable {selectedId === event.id ? 'selected' : ''}"
              tabindex="0"
              role="link"
              aria-label={`Open detection ${event.id}`}
              onclick={() => openEvent(event.id)}
              onkeydown={(keyEvent) => rowKey(keyEvent, () => openEvent(event.id))}
            >
              {#if display.column('detections', 'time')}<td class="mono muted nowrap">{formatTime(event.ts_ms)}</td>{/if}
              <td>
                <div class="mono small">{event.src}:{event.src_port} → {event.dst}:{event.dst_port}</div>
                <div class="muted small">flow #{event.flow_id} · {event.transport}</div>
              </td>
              <td>
                {#if methods.length > 0}
                  <div class="method-list">
                    {#each methods as method (`${method.protocol}-${method.category}`)}
                      <div class="method-item">
                        <span class="pill">{method.protocol}</span>
                        {#if method.category}
                          <span class="badge plain" title={`Category for ${method.protocol}`}>{titleCase(method.category)}</span>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {:else}
                  <span class="muted small">—</span>
                {/if}
                {#if !methods.some((method) => method.category) && event.categories.length > 0}
                  <div class="row wrap mt-4">
                    {#each event.categories.slice(0, 2) as category}<span class="pill heuristic">{titleCase(category)}</span>{/each}
                  </div>
                {/if}
                {#if (event.findings ?? []).length > 0}
                  <div class="muted small mt-4">{event.findings?.length} structured finding{event.findings?.length === 1 ? '' : 's'}</div>
                {/if}
              </td>
              {#if display.column('detections', 'dns')}<td style="max-width: 170px">
                {#if event.dns_correlations && event.dns_correlations.length > 0}
                  {@const correlation = event.dns_correlations[0]}
                  <div class="small truncate strong" title={correlation.evidence.join(' · ')}>{correlation.domain}</div>
                  <span class="badge {correlationTone(correlation.association)}">{correlation.association}</span>
                {:else}
                  <span class="muted small">—</span>
                {/if}
              </td>{/if}
              {#if display.column('detections', 'evidence')}<td style="max-width: 320px"><div class="truncate" title={event.evidence.join(' · ')}>{event.evidence[0] ?? '—'}</div></td>{/if}
              <td class="num">{percent(event.confidence)}</td>
              <td><span class="pill {event.action}">{event.action}</span>{#if event.blocked}<span class="badge danger" style="margin-left: 3px">enforced</span>{/if}</td>
              {#if display.column('detections', 'rule')}<td class="mono small">{event.matched_rule ?? 'default'}</td>{/if}
              {#if display.column('detections', 'feedback')}<td>
                <button
                  class="btn small ghost no-row-open"
                  type="button"
                  disabled={isEventFlagged(event.id)}
                  onclick={(clickEvent) => { stop(clickEvent); flagEvent(event); }}
                  onkeydown={(keyEvent) => keyEvent.stopPropagation()}
                  title="Store local false-positive feedback in this browser only"
                  aria-label={isEventFlagged(event.id) ? `Event ${event.id} already flagged locally` : `Flag event ${event.id} as false positive locally`}
                >
                  <Flag size={12} /> {isEventFlagged(event.id) ? 'Flagged' : 'Flag FP'}
                </button>
              </td>{/if}
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
  <div class="pagination">
    <span>Showing {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {total} events</span>
    <div class="row">
      <button class="btn small" disabled={offset === 0} onclick={() => page(-1)}>Previous</button>
      <button class="btn small" disabled={offset + limit >= total} onclick={() => page(1)}>Next</button>
    </div>
  </div>
</section>

{#if selectedId}
  <Drawer title={`Detection #${selectedId}`} subtitle={selected ? formatDateTime(selected.ts_ms) : 'Loading…'} onclose={closeEvent} width="wide">
    {#if selected}
      <div class="row wrap between">
        <div class="row wrap">
          <span class="pill {selected.action}" style="font-size: 12px; padding: 3px 9px">{titleCase(selected.action)}</span>
          {#if selected.blocked}<span class="badge danger">enforced drop</span>{:else if ['drop', 'reject'].includes(selected.action)}<span class="badge warn">not enforced</span>{/if}
          <span class="badge plain">{selected.mode}</span>
        </div>
        <div class="row wrap">
          <button class="btn small ghost" type="button" onclick={() => flagEvent(selected)} disabled={selectedFlagged} title="Store local false-positive feedback in this browser only">
            <Flag size={13} /> {selectedFlagged ? 'Flagged (pending review)' : 'Flag false positive (local)'}
          </button>
          <button class="btn small" onclick={() => openFlow(selected.flow_id)}>Open flow trace <ArrowUpRight size={13} /></button>
        </div>
      </div>

      <div class="section-title">{decisionQuestion(selected.action)}</div>
      <div class="card">
        <dl class="kv">
          <dt>Action</dt><dd><span class="pill {selected.action}">{selected.action}</span></dd>
          <dt>Matched rule / source</dt><dd class="mono">{eventRuleText(selected)}</dd>
          {#if selected.matched_protocol}
            {@const matchedMethod = detectionMethodCategories(selected, registry).find((method) => method.protocol === selected.matched_protocol)}
            <dt>Matched finding</dt>
            <dd>
              <span class="pill">{selected.matched_protocol}</span>
              {#if matchedMethod?.category}
                <span class="badge plain">{titleCase(matchedMethod.category)}</span>
              {/if}
              {#if selected.matched_confidence !== null && selected.matched_confidence !== undefined}
                <span class="mono small">{percent(selected.matched_confidence, 1)} ({Number(selected.matched_confidence).toFixed(2)})</span>
              {/if}
            </dd>
          {/if}
          {#if (selected.reason_codes ?? []).length > 0}
            <dt>Reason codes</dt>
            <dd>{#each selected.reason_codes ?? [] as code}<span class="pill heuristic">{code}</span>{/each}</dd>
          {/if}
          <dt>Flow confidence (aggregate)</dt><dd class="mono">{percent(selected.confidence, 1)}</dd>
          <dt>Flow proxy heuristic</dt><dd class="mono">{selected.proxy_score.toFixed(2)} <span class="muted small">(ranking aid only)</span></dd>
          <dt>Flow</dt><dd class="mono">{selected.src}:{selected.src_port} → {selected.dst}:{selected.dst_port}</dd>
          <dt>Methods &amp; categories</dt>
          <dd>
            <div class="row wrap">
              {#each detectionMethodCategories(selected, registry) as method (`${method.protocol}-${method.category}`)}
                <span class="method-item">
                  <span class="pill">{method.protocol}</span>
                  {#if method.category}<span class="badge plain">{titleCase(method.category)}</span>{/if}
                </span>
              {:else}
                <span class="muted">none</span>
              {/each}
            </div>
          </dd>
          {#if selected.sni}<dt>SNI</dt><dd class="mono">{selected.sni}</dd>{/if}
          {#if selected.dns_names.length}<dt>DNS</dt><dd class="mono">{selected.dns_names.join(', ')}</dd>{/if}
        </dl>
      </div>

      <div class="mt-12"><DisclosureControls scope="detection" label="Detection detail sections" /></div>

      <Disclosure scope="detection" section="findings" title="Structured findings">
        <FindingList
          findings={selected.findings ?? []}
          {registry}
          matchedProtocol={selected.matched_protocol ?? null}
        />
      </Disclosure>

      {#if selected.evidence.length > 0}
        <Disclosure scope="detection" section="evidence" title="Event evidence">
          <div class="stack tight">
            {#each selected.evidence as item}
              <div class="notice"><span class="mono small">›</span><span class="wrap-any">{item}</span></div>
            {/each}
          </div>
        </Disclosure>
      {/if}

      {#if selected.dns_correlations && selected.dns_correlations.length > 0}
        <Disclosure scope="detection" section="correlation" title="Pi-hole DNS correlation evidence">
          <div class="notice info small">
            <span>Correlation is supporting evidence only and never triggers automatic traffic blocking or changes this decision.</span>
          </div>
          <div class="stack tight mt-8">
            {#each selected.dns_correlations as item (`${item.flow_id}-${item.domain}`)}
              <div class="card">
                <div class="row wrap between">
                  <div class="row wrap">
                    <span class="strong">{item.domain}</span>
                    <span class="badge {correlationTone(item.association)}">{correlationLabel(item.association)}</span>
                    {#if item.simulated}<span class="badge demo">DEMO DATA</span>{/if}
                    {#if item.pihole_blocked}<span class="pill drop">{item.pihole_status}</span>{/if}
                  </div>
                  <span class="mono small">confidence {percent(item.confidence, 1)}</span>
                </div>
                <div class="small muted mt-8">{item.client_ip} · Pi-hole query {item.query_id !== null ? `#${item.query_id}` : 'record'} at {formatTime(item.dns_timestamp_ms)}{#if item.resolved_ips.length} · resolved {item.resolved_ips.join(', ')}{/if}</div>
                <ul class="stack tight small mt-8">
                  {#each item.evidence as line}<li>› {line}</li>{/each}
                </ul>
                {#if item.caveats.length > 0}
                  <ul class="stack tight small muted mt-8">
                    {#each item.caveats as line}<li>⚠ {line}</li>{/each}
                  </ul>
                {/if}
              </div>
            {/each}
          </div>
        </Disclosure>
      {/if}

      <div class="section-title">What this does not prove</div>
      <ul class="evidence-limits stack tight small muted">
        <li>The payload inside TLS/QUIC was not decrypted; findings come from observable metadata and decoded handshakes.</li>
        <li>Each finding has its own confidence; the aggregate flow confidence and proxy heuristic are ranking aids, not protocol proof.</li>
        <li>In monitor mode or dry-run, the action is a policy outcome and no packet was dropped.</li>
        <li>A known endpoint or operator endpoint policy does not prove which encrypted protocol was inside the connection.</li>
      </ul>
    {:else if detailLoading && !detailError}
      <div class="stack"><div class="skeleton" style="height: 34px"></div><div class="skeleton" style="height: 140px"></div></div>
    {:else if detailError}
      <div class="notice danger" role="alert">Could not load event detail: {detailError} <button class="btn small" type="button" onclick={() => (detailNonce += 1)}>Retry</button></div>
    {:else}
      <div class="notice info">This event is no longer in the bounded recent buffer. <a href="#/detections" onclick={closeEvent}>Return to the inbox</a>.</div>
    {/if}
  </Drawer>
{/if}

<style>
  .method-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .method-item {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }
  .method-item .pill {
    margin: 0;
  }
  .mt-4 { margin-top: 4px; }
</style>
