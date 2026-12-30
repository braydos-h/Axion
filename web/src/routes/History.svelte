<script lang="ts">
  import { onMount } from 'svelte';
  import { ChevronRight, Database, RefreshCw, Search, Trash2, TriangleAlert, X } from '@lucide/svelte';
  import EmptyState from '../lib/EmptyState.svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import { formatBytes, formatNumber, timeAgo } from '../lib/format';

  interface HistoryRecord {
    run_id: string;
    flow_instance_id: number;
    started_ms: number;
    ended_ms: number;
    src_ip: string;
    dst_ip: string;
    src_port: number;
    dst_port: number;
    protocol: string;
    upload_bytes: number;
    download_bytes: number;
    verdict: string;
    blocked: boolean;
    matched_rule: string | null;
    primary_protocol: string | null;
    hostname: string | null;
    interface: string | null;
    zone: string | null;
    traffic_source: string;
    final_reason: string;
  }
  interface HistoryStats {
    enabled: boolean;
    available: boolean;
    writer_alive: boolean;
    sqlite_version: string;
    sqlite_version_ok: boolean;
    journal_mode: string;
    schema_version: number;
    max_age_days: number;
    max_bytes_mb: number;
    db_bytes: number;
    wal_bytes: number;
    disk_bytes: number;
    max_bytes: number;
    queue_depth: number;
    queue_capacity: number;
    enqueued: number;
    flushed_records: number;
    dropped_queue_full: number;
    dropped_db_unavailable: number;
    dropped_disk_limit: number;
    write_failures: number;
    pruned_age: number;
    pruned_disk: number;
    purged_rows: number;
    last_successful_flush_ms: number | null;
    last_error: string | null;
    total_records: number;
    oldest_ended_ms: number | null;
    newest_ended_ms: number | null;
    duration?: string;
    daily_totals_definition?: string;
    durability_note?: string;
  }
  interface HistoryList {
    enabled: boolean;
    available: boolean;
    records: HistoryRecord[];
    totals: {
      flows: number;
      upload_bytes: number;
      download_bytes: number;
      upload_packets: number;
      download_packets: number;
    };
    next_cursor: string | null;
    has_more: boolean;
    returned: number;
    limit: number;
    error?: string;
    definition_notes?: string[];
    stats?: HistoryStats;
  }
  interface DailyRow {
    day_utc: string;
    flows: number;
    upload_bytes: number;
    download_bytes: number;
    upload_packets: number;
    download_packets: number;
  }
  interface Filters {
    from_ms: string;
    to_ms: string;
    address: string;
    src: string;
    dst: string;
    port: string;
    protocol: string;
    rule: string;
    verdict: string;
    blocked: string;
    traffic_source: string;
    zone: string;
    interface: string;
    limit: string;
  }
  type TimePreset = 'all' | '15m' | '1h' | '24h' | '7d' | '30d' | 'custom';
  type FilterKey = keyof Filters | 'time';
  interface FilterChip {
    key: FilterKey;
    label: string;
    value: string;
  }

  const TIME_PRESETS: { value: TimePreset; label: string }[] = [
    { value: 'all', label: 'All time' },
    { value: '15m', label: 'Last 15 minutes' },
    { value: '1h', label: 'Last hour' },
    { value: '24h', label: 'Last 24 hours' },
    { value: '7d', label: 'Last 7 days' },
    { value: '30d', label: 'Last 30 days' },
    { value: 'custom', label: 'Custom range…' },
  ];
  const PRESET_SPAN_MS: Record<TimePreset, number> = {
    all: 0,
    '15m': 15 * 60_000,
    '1h': 60 * 60_000,
    '24h': 24 * 60 * 60_000,
    '7d': 7 * 24 * 60 * 60_000,
    '30d': 30 * 24 * 60 * 60_000,
    custom: 0,
  };

  function emptyFilters(): Filters {
    return {
      from_ms: '',
      to_ms: '',
      address: '',
      src: '',
      dst: '',
      port: '',
      protocol: '',
      rule: '',
      verdict: '',
      blocked: '',
      traffic_source: '',
      zone: '',
      interface: '',
      limit: '100',
    };
  }

  const pad2 = (value: number) => String(value).padStart(2, '0');

  function msToLocalInput(ms: string | number | null | undefined): string {
    if (ms === '' || ms === null || ms === undefined) return '';
    const value = Number(ms);
    if (!Number.isFinite(value) || value <= 0) return '';
    const date = new Date(value);
    return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  }

  function localInputToMs(value: string, endOfMinute = false): number | null {
    if (!value) return null;
    const ms = new Date(value).getTime();
    if (!Number.isFinite(ms)) return null;
    return endOfMinute && value.length <= 16 ? ms + 59_999 : ms;
  }

  function formatHistoryDate(ms: number): string {
    try {
      return new Date(ms).toLocaleDateString([], { year: 'numeric', month: 'short', day: '2-digit' });
    } catch {
      return String(ms);
    }
  }

  function formatHistoryClock(ms: number): string {
    try {
      return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    } catch {
      return '';
    }
  }

  function formatHistoryTime(ms: number): string {
    return `${formatHistoryDate(ms)}, ${formatHistoryClock(ms)}`;
  }

  function formatRangeTime(ms: number): string {
    try {
      return new Date(ms).toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
    } catch {
      return String(ms);
    }
  }

  function buildChips(source: Filters): FilterChip[] {
    const chips: FilterChip[] = [];
    if (source.from_ms || source.to_ms) {
      const from = source.from_ms ? Number(source.from_ms) : null;
      const to = source.to_ms ? Number(source.to_ms) : null;
      let value = '';
      if (from !== null && to !== null) value = `${formatRangeTime(from)} → ${formatRangeTime(to)}`;
      else if (from !== null) value = `after ${formatRangeTime(from)}`;
      else if (to !== null) value = `before ${formatRangeTime(to)}`;
      chips.push({ key: 'time', label: 'Ended', value });
    }
    const simple: [keyof Filters, string][] = [
      ['address', 'IP'],
      ['src', 'Source'],
      ['dst', 'Destination'],
      ['port', 'Port'],
      ['protocol', 'Protocol'],
      ['rule', 'Rule'],
      ['verdict', 'Verdict'],
    ];
    for (const [key, label] of simple) {
      const value = source[key].trim();
      if (value) chips.push({ key, label, value });
    }
    if (source.blocked === 'true') chips.push({ key: 'blocked', label: 'Blocked', value: 'blocked' });
    else if (source.blocked === 'false') chips.push({ key: 'blocked', label: 'Blocked', value: 'allowed' });
    if (source.traffic_source) chips.push({ key: 'traffic_source', label: 'Source', value: source.traffic_source });
    if (source.zone) chips.push({ key: 'zone', label: 'Zone', value: source.zone });
    if (source.interface) chips.push({ key: 'interface', label: 'Interface', value: source.interface });
    return chips;
  }

  let stats = $state<HistoryStats | null>(null);
  let listing = $state<HistoryList | null>(null);
  let daily = $state<DailyRow[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let filterError = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let advancedOpen = $state(false);
  let timePreset = $state<TimePreset>('all');
  let customFrom = $state('');
  let customTo = $state('');
  let filters = $state<Filters>(emptyFilters());
  let applied = $state<Filters>(emptyFilters());
  let purgeConfirm = $state<'all' | 'old' | null>(null);
  let purgeCutoffLocal = $state('');
  let retentionAge = $state(30);
  let retentionBytes = $state(256);
  let retentionInitialized = $state(false);
  let loadGeneration = 0;
  let dailyGeneration = 0;

  const canManage = $derived(session.canManage);
  const activeChips = $derived(buildChips(applied));
  const hasActiveFilters = $derived(activeChips.length > 0 || applied.limit !== '100' || timePreset !== 'all');
  const advancedFilterCount = $derived(
    [applied.src, applied.dst, applied.port, applied.protocol, applied.rule, applied.blocked, applied.traffic_source, applied.zone, applied.interface].filter(
      (value) => value.trim() !== '',
    ).length,
  );
  const lossTotal = $derived(
    stats
      ? stats.dropped_queue_full + stats.dropped_db_unavailable + stats.dropped_disk_limit + stats.write_failures
      : 0,
  );
  const retentionDirty = $derived(
    !!stats && (Number(retentionAge) !== stats.max_age_days || Number(retentionBytes) !== stats.max_bytes_mb),
  );
  const purgeCutoffMs = $derived(localInputToMs(purgeCutoffLocal));
  const purgeCutoffLabel = $derived(
    purgeCutoffMs !== null ? formatHistoryTime(purgeCutoffMs) : 'Enter a valid cutoff date and time',
  );

  function queryString(cursor: string | null): string {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(applied)) {
      const text = String(value ?? '').trim();
      if (text !== '') params.set(key, text);
    }
    if (cursor) params.set('cursor', cursor);
    return params.toString();
  }

  async function loadStats(silent = false) {
    try {
      const res = await apiFetch<{ stats: HistoryStats }>('/api/v1/history/stats');
      stats = res.stats;
      if (!retentionInitialized && res.stats?.enabled) {
        retentionAge = res.stats.max_age_days;
        retentionBytes = res.stats.max_bytes_mb;
        retentionInitialized = true;
      }
    } catch (err) {
      if (!silent) error = err instanceof Error ? err.message : 'Unable to load history stats';
    }
  }

  async function loadPage(reset = true) {
    const nextCursor = reset ? null : (listing?.next_cursor ?? null);
    if (!reset && !nextCursor) return;
    const generation = ++loadGeneration;
    busy = reset ? 'query' : 'next';
    try {
      const qs = queryString(nextCursor);
      const page = await apiFetch<HistoryList>(`/api/v1/history?${qs}`);
      if (generation !== loadGeneration) return;
      error = null;
      if (reset) {
        listing = { ...page, returned: page.records.length };
      } else if (listing) {
        listing = {
          ...page,
          records: [...listing.records, ...page.records],
          returned: listing.records.length + page.records.length,
        };
      }
      if (page.stats) stats = page.stats;
    } catch (err) {
      if (generation !== loadGeneration) return;
      error = err instanceof Error ? err.message : 'Unable to query history';
    } finally {
      if (generation === loadGeneration) busy = null;
    }
  }

  async function loadDaily() {
    const generation = ++dailyGeneration;
    try {
      const params = new URLSearchParams();
      if (applied.from_ms) params.set('from_ms', applied.from_ms);
      if (applied.to_ms) params.set('to_ms', applied.to_ms);
      const res = await apiFetch<{ daily: DailyRow[]; enabled: boolean }>(`/api/v1/history/daily?${params.toString()}`);
      if (generation === dailyGeneration) daily = res.daily ?? [];
    } catch {
      if (generation === dailyGeneration) daily = [];
    }
  }

  async function refresh(silent = false) {
    if (!silent) loading = true;
    try {
      await loadStats(silent);
      if (stats?.enabled) {
        await Promise.all([loadPage(true), loadDaily()]);
      } else {
        listing = null;
        daily = [];
      }
    } finally {
      loading = false;
    }
  }

  function changeTimePreset(next: TimePreset) {
    filterError = null;
    if (next === 'custom') {
      customFrom = msToLocalInput(filters.from_ms);
      customTo = msToLocalInput(filters.to_ms);
      timePreset = 'custom';
      return;
    }
    timePreset = next;
    if (next === 'all') {
      filters.from_ms = '';
      filters.to_ms = '';
    } else {
      const to = Date.now();
      filters.from_ms = String(to - PRESET_SPAN_MS[next]);
      filters.to_ms = String(to);
    }
    applyFilters();
  }

  function applyFilters() {
    filterError = null;
    if (timePreset === 'custom') {
      if (customFrom && localInputToMs(customFrom) === null) {
        filterError = 'Enter a valid start date and time.';
        return;
      }
      if (customTo && localInputToMs(customTo, true) === null) {
        filterError = 'Enter a valid end date and time.';
        return;
      }
      const from = localInputToMs(customFrom);
      const to = localInputToMs(customTo, true);
      if (from !== null && to !== null && from > to) {
        filterError = 'Start time must be before end time.';
        return;
      }
      filters.from_ms = from === null ? '' : String(from);
      filters.to_ms = to === null ? '' : String(to);
    } else if (timePreset !== 'all') {
      const to = Date.now();
      filters.from_ms = String(to - PRESET_SPAN_MS[timePreset]);
      filters.to_ms = String(to);
    }
    const portText = filters.port.trim();
    if (portText) {
      const port = Number(portText);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        filterError = 'Port must be a whole number between 1 and 65535.';
        return;
      }
    }
    applied = { ...filters };
    void Promise.all([loadPage(true), loadDaily()]);
  }

  function resetFilters() {
    filterError = null;
    filters = emptyFilters();
    applied = emptyFilters();
    timePreset = 'all';
    customFrom = '';
    customTo = '';
    void Promise.all([loadPage(true), loadDaily()]);
  }

  function clearFilter(key: FilterKey) {
    filterError = null;
    if (key === 'time') {
      timePreset = 'all';
      customFrom = '';
      customTo = '';
      filters.from_ms = '';
      filters.to_ms = '';
    } else {
      filters[key] = key === 'limit' ? '100' : '';
    }
    applyFilters();
  }

  async function applyRetention() {
    if (!canManage) {
      toasts.error('Management authentication is required to update retention.');
      return;
    }
    const age = Number(retentionAge);
    const bytes = Number(retentionBytes);
    if (!Number.isInteger(age) || age < 1 || age > 3650) {
      toasts.error('Max age must be a whole number of days between 1 and 3650.');
      return;
    }
    if (!Number.isInteger(bytes) || bytes < 1 || bytes > 1_048_576) {
      toasts.error('Max disk must be a whole number of MiB between 1 and 1048576.');
      return;
    }
    busy = 'retention';
    try {
      const res = await apiFetch<{ stats: HistoryStats }>('/api/v1/history/retention', {
        method: 'POST',
        body: JSON.stringify({ max_age_days: age, max_bytes_mb: bytes }),
      });
      stats = res.stats;
      toasts.ok('History retention limits updated and persisted.');
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Retention update failed');
    } finally {
      busy = null;
    }
  }

  function askPurgeOld() {
    purgeCutoffLocal = msToLocalInput(Date.now() - 7 * 86_400_000);
    purgeConfirm = 'old';
  }

  async function runPurge() {
    if (!canManage) {
      toasts.error('Management authentication is required to purge history.');
      return;
    }
    if (!purgeConfirm) return;
    let body: { all: boolean; before_ms?: number };
    if (purgeConfirm === 'all') {
      body = { all: true };
    } else {
      const cutoff = localInputToMs(purgeCutoffLocal);
      if (cutoff === null || cutoff <= 0) {
        toasts.error('Enter a valid cutoff date and time.');
        return;
      }
      body = { all: false, before_ms: cutoff };
    }
    busy = 'purge';
    try {
      const res = await apiFetch<{ purge: { deleted_rows: number } }>('/api/v1/history/purge', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      toasts.ok(`Purged ${res.purge.deleted_rows} history record(s).`);
      purgeConfirm = null;
      await refresh(true);
    } catch (err) {
      toasts.error(err instanceof Error ? err.message : 'Purge failed');
    } finally {
      busy = null;
    }
  }

  onMount(() => {
    void refresh();
    const timer = window.setInterval(async () => {
      const wasEnabled = stats?.enabled ?? false;
      await loadStats(true);
      if (!wasEnabled && stats?.enabled) {
        void Promise.all([loadPage(true), loadDaily()]);
      }
    }, 10_000);
    return () => window.clearInterval(timer);
  });
</script>

<div class="page stack">
  <div class="page-header">
    <div>
      <h2>Traffic History</h2>
      <p>Search finalized traffic flows and review daily totals.</p>
    </div>
    <div class="page-actions">
      <button class="btn outline" type="button" onclick={() => refresh()} disabled={loading || !!busy}>
        <RefreshCw size={14} /> Refresh
      </button>
    </div>
  </div>

  {#if error}
    <div class="notice danger" role="alert">
      <TriangleAlert size={15} />
      <span class="grow">{error}</span>
      <button class="btn small outline" type="button" onclick={() => refresh()} disabled={loading}>Retry</button>
    </div>
  {/if}

  {#if loading && !stats}
    <div class="panel">
      <div class="panel-body row"><span class="spinner"></span><span class="muted">Loading traffic history…</span></div>
    </div>
  {:else if stats && !stats.enabled}
    <div class="notice info">
      <Database size={16} />
      <div class="stack tight">
        <div><strong>Traffic history is disabled.</strong> Persistence is disabled and opt-in via <code>[history] enabled = true</code>. No traffic history is retained while disabled.</div>
        <div class="small muted">Enable it in the configuration and restart Axion to record finalized flows.</div>
        <pre class="code-block" style="max-width: 220px">[history]
enabled = true</pre>
      </div>
    </div>
  {:else if stats?.enabled}
    {#if stats.last_error}
      <div class="notice warn"><TriangleAlert size={15} /><span>{stats.last_error}</span></div>
    {:else if !stats.available}
      <div class="notice warn"><TriangleAlert size={15} /><span>History storage is currently unavailable. Queries and writes may fail until storage recovers.</span></div>
    {/if}

    <section class="panel">
      <form class="toolbar history-toolbar" onsubmit={(event) => { event.preventDefault(); applyFilters(); }}>
        <select class="select small" value={timePreset} onchange={(event) => changeTimePreset(event.currentTarget.value as TimePreset)} aria-label="Time range">
          {#each TIME_PRESETS as preset (preset.value)}
            <option value={preset.value}>{preset.label}</option>
          {/each}
        </select>
        {#if timePreset === 'custom'}
          <input class="input small" style="width: 190px" type="datetime-local" bind:value={customFrom} aria-label="From (local time)" title="From (local time)" />
          <span class="muted small">to</span>
          <input class="input small" style="width: 190px" type="datetime-local" bind:value={customTo} aria-label="To (local time)" title="To (local time, includes the selected minute)" />
        {/if}
        <input class="input small mono" style="width: 150px" bind:value={filters.address} placeholder="IP address" aria-label="IP address" />
        <select class="select small" bind:value={filters.verdict} onchange={() => applyFilters()} aria-label="Verdict">
          <option value="">Any verdict</option>
          <option value="allow">Allow</option>
          <option value="drop">Drop</option>
          <option value="reject">Reject</option>
          <option value="monitor">Monitor</option>
          <option value="log">Log</option>
        </select>
        <button class="btn primary small" type="submit" disabled={busy === 'query'}>
          <Search size={13} /> {busy === 'query' ? 'Searching…' : 'Search'}
        </button>
        {#if hasActiveFilters}
          <button class="btn ghost small" type="button" onclick={resetFilters}>Reset</button>
        {/if}
        <button
          class="btn ghost small"
          type="button"
          onclick={() => (advancedOpen = !advancedOpen)}
          aria-expanded={advancedOpen}
          aria-controls="history-advanced-filters"
        >
          {advancedOpen ? 'Hide filters' : 'More filters'}
          {#if advancedFilterCount > 0}<span class="badge accent">{advancedFilterCount}</span>{/if}
        </button>
      </form>

      {#if advancedOpen}
        <div id="history-advanced-filters" class="advanced-body">
          <div class="row wrap">
            <input class="input small" style="width: 115px" list="history-protocols" bind:value={filters.protocol} placeholder="Protocol" aria-label="Protocol" />
            <datalist id="history-protocols">
              {#each ['tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre'] as protocol}
                <option value={protocol}></option>
              {/each}
            </datalist>
            <select class="select small" bind:value={filters.blocked} onchange={() => applyFilters()} aria-label="Blocked state">
              <option value="">Blocked: any</option>
              <option value="true">Blocked</option>
              <option value="false">Allowed</option>
            </select>
            <input class="input small mono" style="width: 135px" bind:value={filters.src} placeholder="Source IP" aria-label="Source IP" />
            <input class="input small mono" style="width: 135px" bind:value={filters.dst} placeholder="Destination IP" aria-label="Destination IP" />
            <input class="input small mono" style="width: 90px" inputmode="numeric" bind:value={filters.port} placeholder="Port" aria-label="Port" />
            <input class="input small" style="width: 145px" bind:value={filters.rule} placeholder="Matched rule" aria-label="Matched rule" />
            <select class="select small" bind:value={filters.traffic_source} onchange={() => applyFilters()} aria-label="Traffic source">
              <option value="">Source: any</option>
              <option value="live">Live</option>
              <option value="replay">Replay</option>
              <option value="synthetic">Synthetic / demo</option>
            </select>
            <input class="input small" style="width: 120px" bind:value={filters.zone} placeholder="Zone" aria-label="Zone" />
            <input class="input small" style="width: 125px" bind:value={filters.interface} placeholder="Interface" aria-label="Interface" />
            <select class="select small" bind:value={filters.limit} onchange={() => applyFilters()} aria-label="Page size">
              <option value="25">25 per page</option>
              <option value="50">50 per page</option>
              <option value="100">100 per page</option>
              <option value="250">250 per page</option>
              <option value="500">500 per page</option>
            </select>
          </div>
        </div>
      {/if}

      {#if filterError}
        <div class="chips-body" role="alert"><div class="notice danger small"><TriangleAlert size={14} /><span>{filterError}</span></div></div>
      {/if}

      {#if activeChips.length > 0}
        <div class="chips-body active-filters">
          <span class="small muted">Applied:</span>
          {#each activeChips as chip (chip.key)}
            <span class="filter-chip">
              <strong>{chip.label}:</strong> <span>{chip.value}</span>
              <button type="button" aria-label={`Remove ${chip.label} filter`} title={`Remove ${chip.label} filter`} onclick={() => clearFilter(chip.key)}>
                <X size={12} />
              </button>
            </span>
          {/each}
          <button class="btn ghost small" type="button" onclick={resetFilters}>Clear all</button>
        </div>
      {/if}
    </section>

    <section class="panel">
      <div class="panel-head">
        <div>
          <h3>Results</h3>
          <div class="sub">
            {#if listing}
              {formatNumber(listing.records.length)} of {formatNumber(listing.totals.flows)} flows · ↑ {formatBytes(listing.totals.upload_bytes)} · ↓ {formatBytes(listing.totals.download_bytes)}
            {:else}
              Loading…
            {/if}
          </div>
        </div>
        {#if listing?.has_more}
          <button class="btn small outline" type="button" onclick={() => loadPage(false)} disabled={busy === 'next'}>
            {busy === 'next' ? 'Loading…' : 'Load more'}
          </button>
        {/if}
      </div>
      {#if listing && !listing.available && listing.error}
        <div class="panel-body"><div class="notice info">{listing.error}</div></div>
      {:else}
        <div class="table-wrap">
          <table class="data">
            <thead>
              <tr>
                <th>Ended</th>
                <th>Client</th>
                <th>Server</th>
                <th>Proto</th>
                <th>Verdict</th>
                <th>Rule</th>
                <th class="right">Upload</th>
                <th class="right">Download</th>
                <th>Zone / interface</th>
              </tr>
            </thead>
            <tbody>
              {#if loading && !listing}
                {#each Array(5) as _}
                  <tr>
                    {#each Array(9) as _}<td><div class="skeleton" style="width: 70%"></div></td>{/each}
                  </tr>
                {/each}
              {:else if listing && listing.records.length === 0}
                <tr>
                  <td colspan="9" class="empty-row">
                    <EmptyState
                      title={hasActiveFilters ? 'No matching traffic history' : 'No history yet'}
                      message={hasActiveFilters ? 'Try a wider time range or remove a filter.' : 'Finalized flows appear here after traffic is captured and persisted.'}
                    >
                      {#if hasActiveFilters}
                        <button class="btn small outline" type="button" onclick={resetFilters}>Clear filters</button>
                      {/if}
                    </EmptyState>
                  </td>
                </tr>
              {:else if listing}
                {#each listing.records as row (row.run_id + ':' + row.flow_instance_id)}
                  <tr>
                    <td class="small nowrap">
                      <div>{formatHistoryDate(row.ended_ms)}</div>
                      <div class="muted">{formatHistoryClock(row.ended_ms)}</div>
                      {#if row.traffic_source !== 'live'}<div class="muted">{row.traffic_source}</div>{/if}
                    </td>
                    <td class="mono small">
                      {row.src_ip}:{row.src_port}
                    </td>
                    <td class="mono small server-cell">
                      {row.dst_ip}:{row.dst_port}
                      {#if row.hostname}<div class="small muted truncate" title={row.hostname}>{row.hostname}</div>{/if}
                    </td>
                    <td>
                      {row.protocol}{#if row.primary_protocol}<span class="badge plain" style="margin-left: 4px">{row.primary_protocol}</span>{/if}
                    </td>
                    <td>
                      <span class="pill {row.verdict}">{row.verdict}</span>
                      {#if row.blocked}<span class="badge danger" style="margin-left: 3px">blocked</span>{/if}
                    </td>
                    <td class="small"><span class="truncate" style="display: inline-block; max-width: 150px" title={row.matched_rule ?? ''}>{row.matched_rule ?? '—'}</span></td>
                    <td class="num small nowrap">{formatBytes(row.upload_bytes)}</td>
                    <td class="num small nowrap">{formatBytes(row.download_bytes)}</td>
                    <td class="small muted nowrap">{row.zone ?? '—'} / {row.interface ?? '—'}</td>
                  </tr>
                {/each}
              {/if}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <div class="grid two collapse-grid">
      <details class="disclosure">
        <summary>
          <ChevronRight size={15} aria-hidden="true" />
          <span>Daily totals</span>
          <span class="small muted disclosure-meta">Finalized flows by UTC day</span>
        </summary>
        <div class="disclosure-content">
          <div class="table-wrap">
            <table class="data">
              <thead>
                <tr>
                  <th>Day (UTC)</th>
                  <th class="right">Flows</th>
                  <th class="right">Upload</th>
                  <th class="right">Download</th>
                  <th class="right">Packets</th>
                </tr>
              </thead>
              <tbody>
                {#each daily as row (row.day_utc)}
                  <tr>
                    <td class="mono nowrap">{row.day_utc}</td>
                    <td class="num">{formatNumber(row.flows)}</td>
                    <td class="num mono nowrap">{formatBytes(row.upload_bytes)}</td>
                    <td class="num mono nowrap">{formatBytes(row.download_bytes)}</td>
                    <td class="num mono small nowrap">{formatNumber(row.upload_packets)} / {formatNumber(row.download_packets)}</td>
                  </tr>
                {/each}
                {#if daily.length === 0}
                  <tr><td colspan="5" class="empty-row">No finalized traffic in this range.</td></tr>
                {/if}
              </tbody>
            </table>
          </div>
        </div>
      </details>

      <details class="disclosure">
        <summary>
          <ChevronRight size={15} aria-hidden="true" />
          <span>Retention &amp; purge</span>
          <span class="badge {stats.available ? 'ok' : 'danger'}">{stats.available ? 'available' : 'unavailable'}</span>
          <span class="small muted disclosure-meta">{formatBytes(stats.disk_bytes)} / {stats.max_bytes_mb} MiB</span>
        </summary>
        <div class="disclosure-content stack">
          <div class="row wrap" style="align-items: flex-end">
            <div class="field" style="max-width: 150px">
              <label for="ret-age">Max age (days)</label>
              <input id="ret-age" class="input" type="number" min="1" max="3650" bind:value={retentionAge} />
            </div>
            <div class="field" style="max-width: 170px">
              <label for="ret-bytes">Max disk (MiB)</label>
              <input id="ret-bytes" class="input" type="number" min="1" max="1048576" bind:value={retentionBytes} />
            </div>
            <button class="btn primary" type="button" onclick={applyRetention} disabled={!canManage || busy === 'retention' || !retentionDirty}>
              <Database size={14} /> {busy === 'retention' ? 'Saving…' : 'Save retention'}
            </button>
          </div>
          {#if !canManage}
            <div class="hint">Sign in with the management token to change retention or purge history.</div>
          {/if}
          <div class="row wrap">
            <button class="btn outline" type="button" onclick={askPurgeOld} disabled={!canManage || !!busy}>
              <Trash2 size={14} /> Purge before date…
            </button>
            <button class="btn danger" type="button" onclick={() => (purgeConfirm = 'all')} disabled={!canManage || !!busy}>
              <Trash2 size={14} /> Purge all history
            </button>
          </div>
          {#if purgeConfirm}
            <div class="notice danger stack tight" role="alert">
              {#if purgeConfirm === 'all'}
                <div><strong>Purge ALL persisted traffic history?</strong> This permanently deletes {stats ? formatNumber(stats.total_records) : 'all'} stored flow record(s) and cannot be undone.</div>
              {:else}
                <div>
                  <strong>Purge records ended before a cutoff</strong>
                  <div class="small">This permanently deletes matching records and cannot be undone.</div>
                </div>
                <div class="row wrap" style="align-items: flex-end">
                  <div class="field" style="max-width: 260px">
                    <label for="purge-before">Cutoff (local time)</label>
                    <input id="purge-before" class="input" type="datetime-local" bind:value={purgeCutoffLocal} />
                  </div>
                  <span class="small muted" style="padding-bottom: 8px">Records ending before <strong>{purgeCutoffLabel}</strong></span>
                </div>
              {/if}
              <div class="row wrap">
                <button
                  class="btn danger"
                  type="button"
                  onclick={runPurge}
                  disabled={busy === 'purge' || (purgeConfirm === 'old' && purgeCutoffMs === null)}
                >
                  {busy === 'purge' ? 'Purging…' : purgeConfirm === 'all' ? 'Confirm purge all' : 'Confirm purge'}
                </button>
                <button class="btn ghost" type="button" onclick={() => (purgeConfirm = null)} disabled={busy === 'purge'}>Cancel</button>
              </div>
            </div>
          {/if}
          <div class="small muted">
            Overrides are stored in the state directory and applied on restart; <code>[history]</code> remains the baseline.
            SQLite {stats.sqlite_version} · {stats.journal_mode || 'mode ?'} · schema v{stats.schema_version} · {lossTotal > 0 ? `${formatNumber(lossTotal)} lost/failed` : 'no loss recorded'} · last flush {stats.last_successful_flush_ms ? timeAgo(stats.last_successful_flush_ms) : 'never'}.
          </div>
        </div>
      </details>
    </div>
  {/if}
</div>

<style>
  .history-toolbar:last-child {
    border-bottom: 0;
  }
  .advanced-body,
  .chips-body {
    padding: 10px 12px;
    border-bottom: 1px solid var(--line);
  }
  .advanced-body:last-child,
  .chips-body:last-child {
    border-bottom: 0;
  }
  .active-filters {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .filter-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 4px 3px 10px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: var(--panel-2);
    font-size: 12px;
    color: var(--muted);
    max-width: 100%;
  }
  .filter-chip strong {
    color: var(--text-2);
    font-weight: 600;
  }
  .filter-chip > span {
    overflow-wrap: anywhere;
  }
  .filter-chip button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    flex: none;
    padding: 0;
    border: 0;
    border-radius: 999px;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
  }
  .filter-chip button:hover {
    background: var(--panel-3);
    color: var(--text);
  }
  .collapse-grid .disclosure {
    margin: 0;
  }
  .disclosure > summary {
    flex-wrap: wrap;
  }
  .disclosure-meta {
    font-weight: 400;
    min-width: 0;
  }
  .server-cell {
    max-width: 220px;
  }
</style>
