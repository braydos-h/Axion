<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { ArrowRight, ChevronRight, Link, RotateCcw, Search } from '@lucide/svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import {
    detectionGroups,
    detectionRows,
    eligibilityLabels,
    filterDetectionRows,
    isValidGroup,
    normalizeSearchTokens,
    type DetectionGroupId,
    type DetectionRow
  } from '#lib/content/detection';
  import { announce } from '#lib/utils/announce';

  type GroupFilter = DetectionGroupId | 'all';

  let query = $state('');
  let group = $state<GroupFilter>('all');
  let expandedId = $state<string | null>(null);
  let searchInput: HTMLInputElement | undefined = $state();
  let hydrated = $state(false);

  const visibleRows = $derived(filterDetectionRows(detectionRows, { query, group }));
  const visibleCount = $derived(visibleRows.length);
  const totalCount = detectionRows.length;
  const activeFilters = $derived(query.trim().length > 0 || group !== 'all');
  const grouped = $derived(
    detectionGroups
      .map((item) => ({
        group: item,
        rows: visibleRows.filter((row) => row.group === item.id)
      }))
      .filter((section) => section.rows.length > 0)
  );

  function sanitizeQuery(raw: string | null): string {
    return String(raw ?? '')
      .replace(/[\u0000-\u001f\u007f]/g, ' ')
      .replace(/\s+/g, ' ')
      .trimStart()
      .slice(0, 80);
  }

  function syncUrl(): void {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams();
    if (query.trim()) params.set('q', query.trim());
    if (group !== 'all') params.set('group', group);
    const qs = params.toString();
    const next = `${window.location.pathname}${qs ? `?${qs}` : ''}`;
    try {
      window.history.replaceState(window.history.state, '', next);
    } catch {
      // ignore
    }
  }

  function autoDetail(text: string): string {
    const stripped = text.replace(/^(Yes|No|Only via explicit rule)\s*(by itself)?\s*—\s*/i, '').trim();
    const cleaned = stripped || text;
    return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
  }

  function toggleRow(id: string): void {
    expandedId = expandedId === id ? null : id;
  }

  function setGroup(next: GroupFilter): void {
    if (group === next) return;
    group = next;
    expandedId = null;
    syncUrl();
    const label = next === 'all' ? 'all categories' : detectionGroups.find((item) => item.id === next)?.label ?? 'all categories';
    announce(`Filtered to ${label}. Showing ${visibleCount} of ${totalCount} signals.`);
  }

  function onQueryInput(event: Event): void {
    query = (event.currentTarget as HTMLInputElement).value.slice(0, 80);
    expandedId = null;
    syncUrl();
  }

  function resetFilters(): void {
    query = '';
    group = 'all';
    expandedId = null;
    syncUrl();
    announce(`Search and filters reset. Showing ${totalCount} of ${totalCount} signals.`);
    queueMicrotask(() => searchInput?.focus());
  }

  function rowTargetId(rowId: string, isMobile: boolean): string {
    return isMobile ? `signal-m-${rowId}` : `signal-${rowId}`;
  }

  function expandFromHash(hash: string): void {
    if (!hash.startsWith('#signal-')) return;
    const id = hash.slice('#signal-'.length);
    const row = detectionRows.find((item) => item.id === id);
    if (!row) return;
    expandedId = id;
    void tick().then(() => {
      const isMobile = typeof window !== 'undefined' && window.matchMedia('(max-width: 760px)').matches;
      const container = document.getElementById(rowTargetId(id, isMobile));
      if (!container) return;
      container.scrollIntoView({ block: 'start' });
      const toggle = container.querySelector<HTMLButtonElement>('.signal-toggle');
      toggle?.focus({ preventScroll: true });
    });
  }

  onMount(() => {
    const params = new URLSearchParams(window.location.search);
    query = sanitizeQuery(params.get('q'));
    const rawGroup = params.get('group');
    group = isValidGroup(rawGroup) ? rawGroup : 'all';
    hydrated = true;
    if (window.location.hash) expandFromHash(window.location.hash);
    const onHashChange = () => expandFromHash(window.location.hash);
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  });

  function detailId(row: DetectionRow, variant: 'desktop' | 'mobile'): string {
    return `detail-${variant}-${row.id}`;
  }

  const demoLinkHref = (row: DetectionRow): string => (row.demo ? href(row.demo.href) : '');
</script>

<Seo
  title="What can Axion see? Detection matrix | Axion"
  description="A searchable detection matrix for Axion: direct proxy evidence, protocol metadata, transport hints, weak heuristics and what stays unavailable in encrypted traffic. Scores, thresholds and limitations for each signal."
  path="/detection/"
/>

<div class="detection-page">
  <section class="detection-hero">
    <div class="container">
      <p class="eyebrow">
        <span class="eyebrow-line" aria-hidden="true"></span>
        Detection and limits
      </p>
      <h1>What can Axion see?</h1>
      <p class="detection-lead">
        Axion reports what observable bytes and metadata support — and says “Unavailable” when encryption hides
        the rest. This matrix groups every documented signal by what it actually is, how confident it can be,
        and whether it can ever trigger automatic enforcement.
      </p>
      <div class="hero-notes">
        <p>
          <strong>Eligible is not automatic.</strong> Only findings in the <code>proxy</code> category at or
          above the configured auto-block threshold (default <code>0.92</code>) can be blocked by the built-in
          policy — explicit rules and global allowlists are evaluated first, so eligible findings are still
          subject to the configured policy and threshold. A 0.99 TLS recognition score is metadata confidence,
          not a proxy score, and never justifies a proxy block.
        </p>
        <div class="hero-links">
          <a class="link-arrow" href={href('/docs/detection/')}>
            Detection methodology
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
          <a class="link-arrow" href={href('/docs/testing/#fixtures')}>
            Testing and fixture scope
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>
      </div>
    </div>
  </section>

  <section class="section model-section" aria-labelledby="model-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="model-heading">Structured evidence, scoped rules and operator policy</h2>
        <p>
          The engine does not collapse findings into one opaque flow score. Each observation keeps its own
          provenance, and operator policy stays separate from detection.
        </p>
      </div>
      <div class="model-grid">
        <article class="panel model-card">
          <h3>Per-finding fields</h3>
          <p>
            Protocol ID, family, category, observed layer, direction, handshake stage, evidence strength,
            per-finding confidence/score, reason codes, limitation, first seen, auto-action eligibility and
            bounded evidence flow through flows, events, webhooks, Decision Trace, simulation and APIs.
          </p>
        </article>
        <article class="panel model-card">
          <h3>Finding-scoped matching</h3>
          <p>
            Protocol, category and min/max confidence selectors must be satisfied by the <em>same</em> finding.
            A REALITY hypothesis at 0.20 cannot borrow a TLS 0.99 confidence to pass a 0.90 rule; a threshold of
            0 with no eligible evidence never triggers a built-in block. Rules without selectors keep legacy
            flow-level semantics, and incomplete/truncated HTTP CONNECT headers are never auto-action eligible.
          </p>
        </article>
        <article class="panel model-card">
          <h3>Policy, expiry and readiness</h3>
          <p>
            Rules accept optional <code>expires_ms</code>: expired rules are skipped with a
            Decision Trace <code>rule expired</code> step, enabling temporary ALLOW exceptions; expiry is passive
            and rollback remains config-backup restore or endpoint-policy deletion. Enrolled endpoint denies
            (<code>endpoint:&lt;id&gt;</code>) are explicit operator policy, not protocol detection, and earn no
            protocol-detection credit. Readiness and visibility checks separately report whether packets actually
            reach the engine instead of treating a live HTTP API as proof.
          </p>
        </article>
      </div>
    </div>
  </section>

  <section class="section matrix-section" aria-labelledby="matrix-heading">
    <div class="container">
      <h2 id="matrix-heading" class="sr-only">Detection matrix</h2>

      <div class="matrix-toolbar">
        <div class="search-field">
          <label for="detection-search">Search signals, evidence and limitations</label>
          <div class="search-input-wrap">
            <Search size={17} strokeWidth={1.8} aria-hidden="true" />
            <input
              id="detection-search"
              bind:this={searchInput}
              type="search"
              value={query}
              maxlength="80"
              placeholder="Search: SOCKS5, QUIC, ECH, never auto-blocks…"
              autocomplete="off"
              spellcheck="false"
              oninput={onQueryInput}
            />
            {#if query}
              <button
                type="button"
                class="clear-query"
                aria-label="Clear search query"
                onclick={() => {
                  query = '';
                  expandedId = null;
                  syncUrl();
                  searchInput?.focus();
                }}
              >
                ×
              </button>
            {/if}
          </div>
        </div>

        <div class="group-filters" role="group" aria-label="Filter signals by category">
          <button
            type="button"
            class="group-chip"
            class:active={group === 'all'}
            aria-pressed={group === 'all'}
            onclick={() => setGroup('all')}
          >
            All
          </button>
          {#each detectionGroups as item (item.id)}
            <button
              type="button"
              class="group-chip"
              class:active={group === item.id}
              aria-pressed={group === item.id}
              onclick={() => setGroup(item.id)}
            >
              {item.label}
            </button>
          {/each}
        </div>

        <div class="toolbar-meta">
          <p class="result-count" role="status" aria-live="polite">
            Showing {visibleCount} of {totalCount} signals
          </p>
          {#if activeFilters}
            <button type="button" class="btn btn-ghost btn-sm reset-btn" onclick={resetFilters}>
              <RotateCcw size={14} strokeWidth={1.9} aria-hidden="true" />
              Reset filters
            </button>
          {/if}
        </div>
      </div>

      {#if visibleCount === 0}
        <div class="matrix-empty" role="status">
          <div class="empty-icon" aria-hidden="true">
            <Search size={20} strokeWidth={1.8} />
          </div>
          <h2>No signals match {query.trim() ? `“${query.trim()}”` : 'this filter'}</h2>
          <p>
            {query.trim() && normalizeSearchTokens(query).length > 1
              ? 'Try fewer or broader words, or switch to All categories.'
              : 'Try a broader term such as SOCKS5, TLS, DNS, VMess or Unavailable, or reset the filters to see every signal.'}
          </p>
          <button type="button" class="btn btn-primary" onclick={resetFilters}>
            <RotateCcw size={15} strokeWidth={1.9} aria-hidden="true" />
            Reset filters
          </button>
        </div>
      {:else}
        <!-- Desktop: semantic table -->
        <div class="matrix-table-wrap only-desktop">
          <table class="matrix-table">
            <caption class="sr-only">
              Axion detection matrix grouped by direct proxy evidence, protocol metadata, transport hints, weak
              heuristics and unavailable observations.
            </caption>
            <thead>
              <tr>
                <th scope="col">Signal</th>
                <th scope="col">Visible evidence</th>
                <th scope="col">Category</th>
                <th scope="col">Score / range</th>
                <th scope="col">Automatic blocking</th>
                <th scope="col">Limitations</th>
              </tr>
            </thead>
            {#each grouped as section (section.group.id)}
              <tbody>
                <tr class="group-row">
                  <th colspan="6" scope="colgroup">
                    <span class="group-title">{section.group.label}</span>
                    <span class="group-count mono">{section.rows.length}</span>
                    <p>{section.group.summary}</p>
                  </th>
                </tr>
                {#each section.rows as row (row.id)}
                  {@const expanded = expandedId === row.id}
                  <tr class="signal-row" class:expanded class:eligible-yes={row.eligibility === 'yes'} id={`signal-${row.id}`}>
                    <th scope="row">
                      <div class="signal-cell">
                        <button
                          type="button"
                          class="signal-toggle"
                          aria-expanded={expanded}
                          aria-controls={detailId(row, 'desktop')}
                          onclick={() => toggleRow(row.id)}
                        >
                          <ChevronRight class="toggle-chevron" size={15} strokeWidth={2} aria-hidden="true" />
                          <span>{row.signal}</span>
                        </button>
                        <a class="row-anchor" href={`#signal-${row.id}`} aria-label={`Link to ${row.signal}`}>
                          <Link size={13} strokeWidth={1.9} aria-hidden="true" />
                        </a>
                      </div>
                    </th>
                    <td>{row.evidence}</td>
                    <td><code class="category-code">{row.category}</code></td>
                    <td class="score-cell">{row.score}</td>
                    <td>
                      <span class="elig-pill elig-pill--{row.eligibility}">{eligibilityLabels[row.eligibility]}</span>
                      <span class="auto-detail">{autoDetail(row.autoBlock)}</span>
                    </td>
                    <td>{row.limitations}</td>
                  </tr>
                  {#if expanded}
                    <tr class="detail-row" id={detailId(row, 'desktop')}>
                      <td colspan="6">
                        <div class="detail-grid">
                          <div class="detail-item">
                            <span class="detail-label">Plain-language example</span>
                            <p>{row.example}</p>
                          </div>
                          <div class="detail-item">
                            <span class="detail-label">Matching guided demo</span>
                            {#if row.demo}
                              <a class="link-arrow" href={demoLinkHref(row)}>
                                {row.demo.label}
                                <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                              </a>
                            {:else}
                              <p class="muted">No matching guided demo — this signal is not one of the seven committed examples.</p>
                            {/if}
                          </div>
                          <div class="detail-item">
                            <span class="detail-label">Detection guide heading</span>
                            <a class="link-arrow" href={href(row.guideHref)}>
                              {row.guideHeading}
                              <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                            </a>
                          </div>
                        </div>
                      </td>
                    </tr>
                  {/if}
                {/each}
              </tbody>
            {/each}
          </table>
        </div>

        <!-- Mobile: labelled records -->
        <div class="matrix-cards only-mobile">
          {#each grouped as section (section.group.id)}
            <section class="matrix-group" aria-labelledby={`m-group-${section.group.id}`}>
              <div class="m-group-head">
                <h2 id={`m-group-${section.group.id}`}>{section.group.label}</h2>
                <span class="group-count mono">{section.rows.length}</span>
                <p>{section.group.summary}</p>
              </div>
              <ul class="signal-list">
                {#each section.rows as row (row.id)}
                  {@const expanded = expandedId === row.id}
                  <li class="signal-card" class:expanded id={`signal-m-${row.id}`}>
                    <div class="card-head">
                      <button
                        type="button"
                        class="signal-toggle"
                        aria-expanded={expanded}
                        aria-controls={detailId(row, 'mobile')}
                        onclick={() => toggleRow(row.id)}
                      >
                        <ChevronRight class="toggle-chevron" size={15} strokeWidth={2} aria-hidden="true" />
                        <span>{row.signal}</span>
                      </button>
                      <a class="row-anchor" href={`#signal-${row.id}`} aria-label={`Link to ${row.signal}`}>
                        <Link size={13} strokeWidth={1.9} aria-hidden="true" />
                      </a>
                    </div>
                    <dl class="signal-fields">
                      <div><dt>Visible evidence</dt><dd>{row.evidence}</dd></div>
                      <div><dt>Category</dt><dd><code class="category-code">{row.category}</code></dd></div>
                      <div><dt>Score / range</dt><dd>{row.score}</dd></div>
                      <div>
                        <dt>Automatic blocking</dt>
                        <dd>
                          <span class="elig-pill elig-pill--{row.eligibility}">{eligibilityLabels[row.eligibility]}</span>
                          <span class="auto-detail">{autoDetail(row.autoBlock)}</span>
                        </dd>
                      </div>
                      <div><dt>Limitations</dt><dd>{row.limitations}</dd></div>
                    </dl>
                    {#if expanded}
                      <div class="card-detail" id={detailId(row, 'mobile')}>
                        <div class="detail-item">
                          <span class="detail-label">Plain-language example</span>
                          <p>{row.example}</p>
                        </div>
                        <div class="detail-item">
                          <span class="detail-label">Matching guided demo</span>
                          {#if row.demo}
                            <a class="link-arrow" href={demoLinkHref(row)}>
                              {row.demo.label}
                              <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                            </a>
                          {:else}
                            <p class="muted">No matching guided demo — this signal is not one of the seven committed examples.</p>
                          {/if}
                        </div>
                        <div class="detail-item">
                          <span class="detail-label">Detection guide heading</span>
                          <a class="link-arrow" href={href(row.guideHref)}>
                            {row.guideHeading}
                            <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                          </a>
                        </div>
                      </div>
                    {/if}
                  </li>
                {/each}
              </ul>
            </section>
          {/each}
        </div>
      {/if}

      <div class="matrix-foot">
        <p>
          Scores and ranges are documented classifier outputs for specific evidence layouts. They are not
          probabilities of malicious intent, Internet-wide accuracy figures or performance claims. The public
          regression test covers a small synthetic fixture set — see
          <a class="link-subtle" href={href('/docs/testing/#fixtures')}>Testing: fixtures</a>
          for scope, and
          <a class="link-subtle" href={href('/docs/detection/#detection-quality-and-false-positives')}>Detection quality and false positives</a>
          for how overlaps and truncated captures are handled.
        </p>
      </div>
    </div>
  </section>
</div>

<style>
  .detection-page {
    background: var(--bg);
  }

  .detection-hero {
    padding-top: clamp(36px, 4.6vw, 62px);
    padding-bottom: clamp(28px, 3.4vw, 46px);
    border-bottom: 1px solid var(--border);
  }

  .detection-hero h1 {
    margin-top: 16px;
    font-size: clamp(36px, 4.2vw, 54px);
    line-height: 1.06;
    letter-spacing: -0.038em;
  }

  .detection-lead {
    margin-top: 16px;
    max-width: 760px;
    color: var(--body);
    font-size: var(--lead);
    line-height: 1.58;
  }

  .hero-notes {
    display: grid;
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 0.8fr);
    gap: 16px 40px;
    align-items: start;
    margin-top: 22px;
    padding-top: 18px;
    border-top: 1px solid var(--border);
  }

  .hero-notes p {
    color: var(--secondary);
    font-size: 13.5px;
    line-height: 1.66;
  }

  .hero-notes strong {
    color: var(--text);
    font-weight: 600;
  }

  .hero-notes code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 4px;
  }

  .hero-links {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
  }

  .hero-links .link-arrow {
    font-size: 14px;
  }

  .model-section {
    padding-block: clamp(36px, 4.4vw, 60px);
    border-bottom: 1px solid var(--border);
  }

  .model-section .section-head p {
    max-width: 720px;
    color: var(--secondary);
    font-size: 14.5px;
    line-height: 1.62;
  }

  .model-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 16px;
    margin-top: 18px;
  }

  .model-card {
    padding: 18px;
  }

  .model-card h3 {
    font-size: 15.5px;
    letter-spacing: -0.01em;
  }

  .model-card p {
    margin-top: 8px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.62;
  }

  .model-card code {
    font-family: var(--mono);
    font-size: 0.92em;
  }

  .matrix-section {
    padding-top: clamp(28px, 3.4vw, 44px);
    padding-bottom: clamp(56px, 6vw, 92px);
  }

  .matrix-toolbar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 12px 20px;
    flex-wrap: wrap;
    margin-bottom: 18px;
  }

  .search-field {
    flex: 1 1 320px;
    max-width: 460px;
    min-width: 0;
  }

  .search-field label {
    display: block;
    margin-bottom: 6px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .search-input-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }

  .search-input-wrap > :global(svg) {
    position: absolute;
    left: 12px;
    color: var(--secondary);
    pointer-events: none;
  }

  .search-input-wrap input {
    width: 100%;
    height: 44px;
    padding: 0 38px 0 38px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
    color: var(--text);
    font-size: 14.5px;
    appearance: none;
  }

  .search-input-wrap input::placeholder {
    color: var(--secondary);
    opacity: 0.85;
  }

  .search-input-wrap input:hover {
    border-color: var(--edge);
  }

  .search-input-wrap input:focus {
    border-color: var(--accent);
  }

  .search-input-wrap input::-webkit-search-cancel-button {
    display: none;
  }

  .clear-query {
    position: absolute;
    right: 6px;
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    border: 0;
    border-radius: 6px;
    background: transparent;
    color: var(--secondary);
    font-size: 20px;
    line-height: 1;
  }

  .clear-query:hover {
    background: var(--raised);
    color: var(--text);
  }

  .group-filters {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    flex: 1 1 100%;
    order: 3;
  }

  .group-chip {
    display: inline-flex;
    align-items: center;
    min-height: 36px;
    padding: 5px 11px;
    border: 1px solid var(--border);
    border-radius: 999px;
    background: var(--panel);
    color: var(--body);
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 500;
    line-height: 1.25;
    transition:
      background-color var(--motion-quick) var(--easing),
      border-color var(--motion-quick) var(--easing),
      color var(--motion-quick) var(--easing);
  }

  .group-chip:hover {
    border-color: var(--edge);
    color: var(--text);
    background: var(--raised);
  }

  .group-chip.active {
    border-color: rgba(110, 168, 255, 0.55);
    background: var(--selected);
    color: var(--text);
  }

  .toolbar-meta {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-left: auto;
    min-height: 44px;
  }

  .result-count {
    color: var(--secondary);
    font-size: 13px;
    white-space: nowrap;
  }

  .reset-btn {
    min-height: 36px;
  }

  .only-mobile {
    display: none;
  }

  .matrix-table-wrap {
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
    overflow-x: auto;
  }

  .matrix-table {
    width: 100%;
    min-width: 1040px;
    border-collapse: collapse;
    font-size: 13px;
    line-height: 1.55;
  }

  .matrix-table thead th {
    padding: 11px 14px;
    background: var(--strip);
    border-bottom: 1px solid var(--border);
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-align: left;
    text-transform: uppercase;
    white-space: nowrap;
    vertical-align: bottom;
  }

  .group-row th {
    padding: 16px 14px 12px;
    background: var(--bg);
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
    text-align: left;
    font-weight: 500;
  }

  .matrix-table thead + tbody .group-row th {
    border-top: 0;
  }

  .group-title {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.005em;
  }

  .group-count {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 22px;
    height: 20px;
    margin-left: 8px;
    padding: 0 6px;
    border: 1px solid var(--border);
    border-radius: 99px;
    color: var(--secondary);
    font-size: 10.5px;
    font-weight: 500;
    vertical-align: 1px;
  }

  .group-row p {
    margin-top: 4px;
    max-width: 860px;
    color: var(--secondary);
    font-family: var(--sans);
    font-size: 12.5px;
    line-height: 1.55;
    letter-spacing: 0;
    text-transform: none;
  }

  .signal-row th,
  .signal-row td {
    padding: 13px 14px;
    border-top: 1px solid rgba(29, 42, 59, 0.8);
    text-align: left;
    vertical-align: top;
    font-weight: 400;
    color: var(--body);
  }

  .signal-row.expanded th,
  .signal-row.expanded td {
    background: rgba(19, 28, 42, 0.55);
  }

  .signal-row:not(.expanded):hover th,
  .signal-row:not(.expanded):hover td {
    background: rgba(19, 28, 42, 0.32);
  }

  .signal-cell {
    display: flex;
    align-items: flex-start;
    gap: 7px;
  }

  .signal-toggle {
    display: inline-flex;
    align-items: flex-start;
    gap: 5px;
    min-height: 24px;
    padding: 0;
    border: 0;
    border-radius: 4px;
    background: transparent;
    color: var(--text);
    font-family: var(--sans);
    font-size: 13.5px;
    font-weight: 600;
    line-height: 1.45;
    text-align: left;
  }

  .signal-toggle:hover {
    color: var(--accent-hover);
  }

  .signal-toggle :global(.toggle-chevron) {
    flex: none;
    margin-top: 2px;
    color: var(--secondary);
    transition: transform var(--motion-change) var(--easing), color var(--motion-quick) var(--easing);
  }

  .signal-toggle:hover :global(.toggle-chevron),
  .signal-toggle[aria-expanded='true'] :global(.toggle-chevron) {
    color: var(--accent);
  }

  .signal-toggle[aria-expanded='true'] :global(.toggle-chevron) {
    transform: rotate(90deg);
  }

  .row-anchor {
    display: inline-grid;
    place-items: center;
    flex: none;
    width: 24px;
    height: 24px;
    margin-top: -1px;
    border-radius: 5px;
    color: var(--secondary);
    opacity: 0.65;
  }

  .row-anchor:hover {
    color: var(--accent-hover);
    background: var(--raised);
    opacity: 1;
  }

  .score-cell {
    color: var(--text) !important;
    font-family: var(--mono);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    min-width: 128px;
  }

  .category-code {
    display: inline-block;
    padding: 1px 5px;
    border: 1px solid var(--border);
    border-radius: 5px;
    background: var(--raised);
    color: var(--body);
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.5;
    white-space: nowrap;
  }

  .elig-pill {
    display: inline-flex;
    align-items: center;
    margin-bottom: 5px;
    padding: 2px 7px;
    border: 1px solid var(--border);
    border-radius: 5px;
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.02em;
    line-height: 1.4;
    white-space: nowrap;
  }

  .elig-pill--yes {
    color: var(--allow);
    border-color: var(--allow-line);
    background: var(--allow-soft);
  }

  .elig-pill--explicit {
    color: var(--threshold);
    border-color: var(--threshold-line);
    background: var(--threshold-soft);
  }

  .elig-pill--no {
    color: var(--monitor);
    border-color: var(--monitor-line);
    background: var(--monitor-soft);
  }

  .elig-pill--unavailable {
    color: var(--secondary);
    border-color: var(--edge);
    background: var(--raised);
  }

  .auto-detail {
    display: block;
    color: var(--body);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .detail-row td {
    padding: 0 14px 15px;
    background: rgba(19, 28, 42, 0.55);
    border-top: 0;
  }

  .detail-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr) minmax(0, 0.85fr);
    gap: 14px 22px;
    padding: 13px 14px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--strip);
  }

  .detail-label {
    display: block;
    margin-bottom: 5px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 0.09em;
    text-transform: uppercase;
  }

  .detail-item p {
    color: var(--body);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .detail-item .muted {
    color: var(--secondary);
  }

  .detail-item .link-arrow {
    font-size: 12.5px;
  }

  .matrix-foot {
    margin-top: 18px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.65;
    max-width: 880px;
  }

  .matrix-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 8px;
    padding: 52px 20px;
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
  }

  .empty-icon {
    display: grid;
    place-items: center;
    width: 46px;
    height: 46px;
    margin-bottom: 4px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--strip);
    color: var(--secondary);
  }

  .matrix-empty h2 {
    font-size: 21px;
    letter-spacing: -0.015em;
    overflow-wrap: anywhere;
  }

  .matrix-empty p {
    max-width: 460px;
    color: var(--body);
    font-size: 14px;
    line-height: 1.58;
  }

  .matrix-empty .btn {
    margin-top: 8px;
  }

  /* Mobile labelled records */
  .matrix-group + .matrix-group {
    margin-top: 26px;
  }

  .m-group-head {
    margin-bottom: 10px;
  }

  .m-group-head h2 {
    display: inline;
    font-size: 17px;
    letter-spacing: -0.01em;
  }

  .m-group-head p {
    margin-top: 5px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .signal-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .signal-card {
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
    overflow: hidden;
    scroll-margin-top: 12px;
  }

  .signal-card.expanded {
    border-color: var(--edge);
  }

  .card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
    padding: 12px 12px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--strip);
  }

  .card-head .signal-toggle {
    min-height: 28px;
    font-size: 14px;
  }

  .card-head .row-anchor {
    width: 30px;
    height: 30px;
    margin-top: -2px;
    opacity: 0.6;
  }

  .signal-fields {
    margin: 0;
    padding: 4px 12px 10px;
  }

  .signal-fields > div {
    padding: 9px 0;
    border-top: 1px solid rgba(29, 42, 59, 0.72);
  }

  .signal-fields > div:first-child {
    border-top: 0;
  }

  .signal-fields dt {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    margin-bottom: 4px;
  }

  .signal-fields dd {
    margin: 0;
    color: var(--body);
    font-size: 13px;
    line-height: 1.58;
    overflow-wrap: anywhere;
  }

  .signal-fields .elig-pill {
    margin-bottom: 6px;
  }

  .card-detail {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 12px;
    border-top: 1px solid var(--border);
    background: var(--strip);
  }

  .card-detail .detail-item p {
    font-size: 12.5px;
  }

  @media (max-width: 900px) {
    .model-grid {
      grid-template-columns: minmax(0, 1fr);
    }
    .hero-notes {
      grid-template-columns: minmax(0, 1fr);
      gap: 14px;
    }

    .hero-links {
      flex-direction: row;
      flex-wrap: wrap;
      gap: 8px 20px;
    }
  }

  @media (max-width: 760px) {
    .detection-hero {
      padding-top: 28px;
      padding-bottom: 24px;
    }

    .detection-hero h1 {
      font-size: clamp(32px, 9vw, 42px);
    }

    .detection-lead {
      font-size: 16.5px;
    }

    .matrix-section {
      padding-top: 22px;
      padding-bottom: 52px;
    }

    .only-desktop {
      display: none;
    }

    .only-mobile {
      display: block;
    }

    .matrix-toolbar {
      align-items: stretch;
      margin-bottom: 14px;
    }

    .search-field {
      flex-basis: 100%;
      max-width: none;
    }

    .group-filters {
      flex-wrap: nowrap;
      overflow-x: auto;
      padding-bottom: 4px;
      margin-inline: calc(-1 * var(--gutter));
      padding-inline: var(--gutter);
      scrollbar-width: thin;
    }

    .group-chip {
      flex: none;
      min-height: 40px;
    }

    .toolbar-meta {
      margin-left: 0;
      justify-content: space-between;
      width: 100%;
      order: 2;
    }

    .group-filters {
      order: 3;
    }

    .matrix-foot {
      font-size: 12.5px;
    }
  }
</style>
