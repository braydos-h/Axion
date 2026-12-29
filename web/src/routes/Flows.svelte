<script lang="ts">
  import Disclosure from '../lib/Disclosure.svelte';
  import DisclosureControls from '../lib/DisclosureControls.svelte';
  import TableColumns from '../lib/TableColumns.svelte';
  import { display } from '../lib/display.svelte';
  import { onMount } from 'svelte';
  import { Download, Filter, RefreshCw, Search, X } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { status } from '../lib/status.svelte';
  import { router } from '../lib/router.svelte';
  import { downloadFile } from '../lib/api';
  import { toasts } from '../lib/toasts.svelte';
  import FlowDrawer from '../lib/FlowDrawer.svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import type { Flow, ListResponse } from '../lib/types';
  import { correlationTone } from '../lib/integrations';
  import {
    actionTone,
    formatBytes,
    formatDurationMs,
    formatNumber,
    formatTime,
    percent,
    titleCase,
  } from '../lib/format';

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
      protocol: query.protocol ?? '',
      action: query.action ?? '',
      category: query.category ?? '',
      blocked: query.blocked ?? '',
      ip: query.ip ?? '',
      port: query.port ?? '',
      min_confidence: query.min_confidence ?? '',
      max_confidence: query.max_confidence ?? '',
      since_ms: msToLocalInput(query.since_ms),
      until_ms: msToLocalInput(query.until_ms),
      sort: query.sort ?? 'last_seen',
      order: query.order ?? 'desc',
    };
  }

  let filters = $state(fromQuery(router.route.query));
  let response = $state<ListResponse<Flow> | null>(null);
  let loading = $state(true);
  let refreshing = $state(false);
  let error = $state<string | null>(null);
  let flowParam = $derived(router.route.query.flow ? Number(router.route.query.flow) : null);
  let lastQueryKey = '';
  let loadGeneration = 0;

  function buildParams(query: Record<string, string>): URLSearchParams {
    const params = new URLSearchParams();
    for (const key of ['q', 'protocol', 'action', 'category', 'blocked', 'ip', 'port', 'min_confidence', 'max_confidence', 'since_ms', 'until_ms', 'sort', 'order']) {
      const value = query[key];
      if (value) params.set(key, value);
    }
    params.set('limit', query.limit ?? '100');
    params.set('offset', query.offset ?? '0');
    return params;
  }

  async function load(silent = false) {
    const query = router.route.query;
    const generation = ++loadGeneration;
    if (!silent) loading = true;
    else refreshing = true;
    try {
      const params = buildParams(query);
      const next = await apiFetch<ListResponse<Flow>>(`/api/v1/flows?${params.toString()}`);
      if (generation !== loadGeneration) return;
      response = next;
      error = null;
    } catch (err) {
      if (generation !== loadGeneration) return;
      error = err instanceof Error ? err.message : 'Unable to load flows';
    } finally {
      if (generation === loadGeneration) {
        loading = false;
        refreshing = false;
      }
    }
  }

  $effect(() => {
    const query = router.route.query;
    const key = JSON.stringify(query);
    if (key === lastQueryKey) return;
    lastQueryKey = key;
    filters = fromQuery(query);
    void load();
  });

  onMount(() => {
    const timer = window.setInterval(() => {
      if (!status.paused) void load(true);
    }, 4000);
    return () => window.clearInterval(timer);
  });

  function rowKey(event: KeyboardEvent, run: () => void) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      run();
    }
  }

  function applyFilters(overrides: Record<string, string | number | undefined> = {}) {
    const query: Record<string, string> = {};
    const source: Record<string, string | number | undefined> = { ...filters, ...overrides };
    if (typeof source.since_ms === 'string' && source.since_ms) {
      source.since_ms = localInputToMs(source.since_ms);
    }
    if (typeof source.until_ms === 'string' && source.until_ms) {
      source.until_ms = localInputToMs(source.until_ms);
    }
    for (const [key, value] of Object.entries(source)) {
      if (value !== '' && value !== undefined && value !== null && value !== 'last_seen') {
        query[key] = String(value);
      } else if (key === 'sort' && value === 'last_seen') {
        query.sort = 'last_seen';
      }
    }
    if ((source.order ?? 'desc') === 'desc') delete query.order;
    // A new filter always starts at page one.
    router.navigate('flows', query, true);
    lastQueryKey = JSON.stringify(router.route.query);
    void load();
  }

  function resetFilters() {
    filters = fromQuery({});
    router.navigate('flows', {}, true);
    lastQueryKey = JSON.stringify(router.route.query);
    void load();
  }

  function openFlow(id: number) {
    router.setQuery({ flow: id });
  }

  function closeFlow() {
    router.setQuery({ flow: undefined });
  }

  function page(delta: number) {
    const query = { ...router.route.query };
    const limit = Number(query.limit ?? 100);
    const current = Number(query.offset ?? 0);
    const next = Math.max(0, current + delta * limit);
    if (next === 0) delete query.offset;
    else query.offset = String(next);
    router.navigate('flows', query, true);
  }

  async function exportFlows(format: 'csv' | 'jsonl') {
    const params = buildParams(router.route.query);
    params.set('format', format);
    params.delete('limit');
    params.delete('offset');
    try {
      const result = await downloadFile(`/api/v1/export/flows?${params.toString()}`, `axion-flows.${format}`);
      const exported = result.headers.get('x-axion-exported');
      const total = result.headers.get('x-axion-total');
      if (result.headers.get('x-axion-truncated') === 'true') {
        toasts.warn(`Exported ${exported ?? 'the first 10,000'} of ${total ?? 'more'} matching flows (export limit 10,000)`);
      } else {
        toasts.ok(`Exported ${exported ?? ''} flows as ${format.toUpperCase()}`.replace('  ', ' '));
      }
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Export failed');
    }
  }

  const detailedFilters = $derived([filters.ip, filters.port, filters.min_confidence, filters.max_confidence, filters.since_ms, filters.until_ms, filters.sort !== 'last_seen', filters.order !== 'desc'].some(Boolean));
  const columnCount = $derived(6 + display.visibleColumns('flows'));
  const items = $derived(response?.items ?? []);
  const total = $derived(response?.total ?? 0);
  const offset = $derived(response?.offset ?? 0);
  const limit = $derived(response?.limit ?? 100);
  const protocolFacet = $derived(Object.keys(response?.facets.protocol ?? {}).sort());
  const actionFacet = $derived(Object.keys(response?.facets.action ?? {}).sort());
  const categoryFacet = $derived(Object.keys(response?.facets.category ?? {}).sort());
</script>

<div class="page-header">
  <div>
    <h2>Flows</h2>
    <p>Search observed flows and open any row to see the Decision Trace: evidence, thresholds and the ordered rules considered.</p>
  </div>
  <div class="page-actions">
    <DisclosureControls scope="flows" label="Flow list sections" />
    {#if refreshing}<span class="spinner"></span>{/if}
    <button class="btn" onclick={() => void load(true)}><RefreshCw size={14} /> Refresh</button>
    <button class="btn" onclick={() => void exportFlows('csv')}><Download size={14} /> CSV</button>
    <button class="btn" onclick={() => void exportFlows('jsonl')}><Download size={14} /> JSONL</button>
  </div>
</div>

{#if error}
  <div class="notice danger" role="alert" style="margin-bottom: 14px"><span class="grow">{error}</span><button class="btn small" onclick={() => void load()}>Retry</button></div>
{/if}

<section class="panel">
  <form class="toolbar" onsubmit={(event) => { event.preventDefault(); applyFilters(); }}>
    <div class="row grow" style="min-width: 220px">
      <Search size={15} class="muted" />
      <input class="input search" placeholder="Search IP, SNI, DNS, host, protocol, rule, evidence…" bind:value={filters.q} aria-label="Search flows" />
    </div>
    <select class="select small" bind:value={filters.protocol} aria-label="Protocol" onchange={() => applyFilters()}>
      <option value="">All protocols</option>
      {#each protocolFacet as protocol}<option value={protocol}>{protocol}</option>{/each}
      {#if filters.protocol && !protocolFacet.includes(filters.protocol)}<option value={filters.protocol}>{filters.protocol}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.action} aria-label="Action" onchange={() => applyFilters()}>
      <option value="">All actions</option>
      {#each actionFacet as action}<option value={action}>{titleCase(action)}</option>{/each}
      {#if filters.action && !actionFacet.includes(filters.action)}<option value={filters.action}>{filters.action}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.category} aria-label="Category" onchange={() => applyFilters()}>
      <option value="">All categories</option>
      {#each categoryFacet as category}<option value={category}>{titleCase(category)}</option>{/each}
      {#if filters.category && !categoryFacet.includes(filters.category)}<option value={filters.category}>{filters.category}</option>{/if}
    </select>
    <select class="select small" bind:value={filters.blocked} aria-label="Blocked state" onchange={() => applyFilters()}>
      <option value="">Any outcome</option>
      <option value="true">Enforced drop</option>
      <option value="false">Not enforced</option>
    </select>
    <Disclosure scope="flows" section="filters" title={detailedFilters ? 'Advanced filters (active)' : 'Advanced filters'} inline>
      <div class="row wrap">
    <input class="input small" style="width: 140px" placeholder="IP or CIDR" bind:value={filters.ip} aria-label="IP or CIDR" />
    <input class="input small" style="width: 82px" placeholder="Port" bind:value={filters.port} aria-label="Port" inputmode="numeric" />
    <input class="input small" style="width: 118px" placeholder="Min conf. 0–1" bind:value={filters.min_confidence} aria-label="Minimum confidence" />
    <input class="input small" style="width: 118px" placeholder="Max conf. 0–1" bind:value={filters.max_confidence} aria-label="Maximum confidence" />
    <input class="input small" style="width: 190px" type="datetime-local" bind:value={filters.since_ms} aria-label="Since (local time)" title="Only flows last seen at or after this time" />
    <input class="input small" style="width: 190px" type="datetime-local" bind:value={filters.until_ms} aria-label="Until (local time)" title="Only flows last seen at or before this time" />
    <select class="select small" bind:value={filters.sort} aria-label="Sort by" onchange={() => applyFilters()}>
      <option value="last_seen">Last seen</option>
      <option value="started">Started</option>
      <option value="bytes">Bytes</option>
      <option value="packets">Packets</option>
      <option value="confidence">Confidence</option>
      <option value="proxy">Proxy score</option>
      <option value="duration">Duration</option>
      <option value="sni">SNI</option>
    </select>
    <button class="btn small" type="button" onclick={() => applyFilters({ order: filters.order === 'desc' ? 'asc' : 'desc' })} title="Toggle sort direction">
      {filters.order === 'desc' ? '↓ Desc' : '↑ Asc'}
    </button>
      </div>
    </Disclosure>
    <button class="btn primary small" type="submit"><Filter size={13} /> Apply</button>
    <button class="btn ghost small" type="button" onclick={resetFilters}>Reset</button>
  </form>

  <TableColumns scope="flows" label="Flow table columns" />
  <div class="table-wrap">
    <table class="data">
      <thead>
        <tr>
          <th>Flow</th>{#if display.column('flows', 'seen')}<th>Last seen</th>{/if}<th>Client</th><th>Server</th><th>Protocols</th>{#if display.column('flows', 'target')}<th>SNI / host / DNS</th>{/if}{#if display.column('flows', 'dns')}<th>DNS correlation</th>{/if}
          {#if display.column('flows', 'bytes')}<th class="right">Bytes</th>{/if}<th class="right">Confidence</th><th>Action</th>{#if display.column('flows', 'rule')}<th>Matched rule</th>{/if}
        </tr>
      </thead>
      <tbody>
        {#if loading && !response}
          {#each Array(6) as _}
            <tr>{#each Array(columnCount) as _}<td><div class="skeleton" style="width: 70%"></div></td>{/each}</tr>
          {/each}
        {:else if items.length === 0}
          <tr><td colspan={columnCount} class="empty-row">
            <EmptyState
              title={total === 0 && !Object.values(router.route.query).length ? 'No flows yet' : 'No flows match these filters'}
              message={total === 0 && !Object.values(router.route.query).length ? (session.demoEnabled ? 'Start passive capture or replay a fixture in the Demo Lab. Flows appear here as packets are processed.' : 'Start passive capture or inspect a capture with PCAP Lab. Flows appear here as packets are processed.') : 'Try a broader query or reset the filters.'}
            />
          </td></tr>
        {:else}
          {#each items as flow (flow.id)}
            <tr
              class="clickable {flowParam === flow.id ? 'selected' : ''}"
              tabindex="0"
              role="link"
              aria-label={`Open flow ${flow.id}`}
              onclick={() => openFlow(flow.id)}
              onkeydown={(keyEvent) => rowKey(keyEvent, () => openFlow(flow.id))}
            >
              <td class="mono">#{flow.id}</td>
              {#if display.column('flows', 'seen')}<td class="mono muted nowrap">{formatTime(flow.last_seen_ms)}</td>{/if}
              <td class="mono small">{flow.client}</td>
              <td class="mono small">{flow.server}</td>
              <td>
                {#each flow.detected_protocols.slice(0, 3) as protocol}<span class="pill">{protocol}</span>{:else}<span class="muted small">{flow.protocol}</span>{/each}
                {#if flow.detected_protocols.length > 3}<span class="faint small">+{flow.detected_protocols.length - 3}</span>{/if}
              </td>
              {#if display.column('flows', 'target')}<td class="small truncate" style="max-width: 230px" title={flow.sni ?? flow.http_host ?? flow.dns_names.join(', ') ?? ''}>
                {flow.sni ?? flow.http_host ?? flow.dns_names[0] ?? '—'}
              </td>{/if}
              {#if display.column('flows', 'dns')}<td style="max-width: 190px">
                {#if flow.dns_correlations && flow.dns_correlations.length > 0}
                  {@const correlation = flow.dns_correlations[0]}
                  <div class="small truncate strong" title={correlation.evidence.join(' · ')}>{correlation.domain}</div>
                  <span class="badge {correlationTone(correlation.association)}">{correlation.association}{correlation.simulated ? ' · demo' : ''}</span>
                {:else}
                  <span class="muted small">—</span>
                {/if}
              </td>{/if}
              {#if display.column('flows', 'bytes')}<td class="num">{formatBytes(flow.total_bytes)}</td>{/if}
              <td class="num">{percent(flow.confidence)}</td>
              <td>
                <span class="pill {flow.action}">{flow.action}</span>
                {#if flow.blocked}<span class="badge danger" style="margin-left: 3px">enforced</span>{/if}
              </td>
              {#if display.column('flows', 'rule')}<td class="mono small truncate" style="max-width: 180px">{flow.matched_rule ?? '—'}</td>{/if}
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  </div>
  <div class="pagination">
    <span>Showing {total === 0 ? 0 : offset + 1}–{Math.min(offset + limit, total)} of {formatNumber(total)} flows</span>
    <div class="row">
      <button class="btn small" disabled={offset === 0} onclick={() => page(-1)}>Previous</button>
      <button class="btn small" disabled={offset + limit >= total} onclick={() => page(1)}>Next</button>
    </div>
  </div>
</section>

{#if flowParam}
  <FlowDrawer flowId={flowParam} onclose={closeFlow} />
{/if}
