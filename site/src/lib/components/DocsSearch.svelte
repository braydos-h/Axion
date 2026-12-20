<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { Search } from '@lucide/svelte';
  import { assetUrl } from '#lib/config/site';
  import { guidePath } from '#lib/content/guides';
  import { highlightParts, searchDocs, tokenizeQuery, type SearchIndex, type SearchResult } from '#lib/content/search';

  let query = $state('');
  let open = $state(false);
  let index = $state<SearchIndex | null>(null);
  let loading = $state(false);
  let loadError = $state(false);
  let activeIndex = $state(0);
  let inputEl: HTMLInputElement | undefined = $state();
  let listEl: HTMLUListElement | undefined = $state();
  let rootEl: HTMLDivElement | undefined = $state();
  let loadPromise: Promise<void> | null = null;

  const trimmedQuery = $derived(query.trim());
  const results = $derived(index && trimmedQuery ? searchDocs(index, trimmedQuery, 12) : []);
  const hasResults = $derived(results.length > 0);
  const exampleQueries = ['NFQUEUE', 'policy precedence', 'demo'];

  async function ensureIndex(): Promise<void> {
    if (index || loading) return loadPromise ?? Promise.resolve();
    loading = true;
    loadError = false;
    loadPromise = (async () => {
      try {
        const response = await fetch(assetUrl('docs/search-index.json'), { cache: 'force-cache' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data = (await response.json()) as SearchIndex;
        if (!data || !Array.isArray(data.entries)) throw new Error('Malformed search index');
        index = data;
      } catch {
        loadError = true;
      } finally {
        loading = false;
      }
    })();
    return loadPromise;
  }

  function openPanel(): void {
    open = true;
    void ensureIndex();
  }

  function setQuery(next: string): void {
    query = next.slice(0, 80);
    open = true;
    activeIndex = 0;
    void ensureIndex();
  }

  function closePanel(): void {
    open = false;
  }

  function resultHref(result: SearchResult): string {
    return guidePath(result.guideSlug, result.headingId);
  }

  function goToResult(result: SearchResult): void {
    const target = resultHref(result);
    closePanel();
    query = '';
    void goto(target);
  }

  function onInput(event: Event): void {
    setQuery((event.currentTarget as HTMLInputElement).value);
  }

  function onFocus(): void {
    openPanel();
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (!open) openPanel();
      if (results.length > 0) {
        activeIndex = (activeIndex + 1) % results.length;
        scrollActiveIntoView();
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (results.length > 0) {
        activeIndex = (activeIndex - 1 + results.length) % results.length;
        scrollActiveIntoView();
      }
    } else if (event.key === 'Enter') {
      if (!open) openPanel();
      if (results.length > 0) {
        event.preventDefault();
        const chosen = results[Math.min(activeIndex, results.length - 1)];
        goToResult(chosen);
      }
    } else if (event.key === 'Escape') {
      if (open) {
        event.preventDefault();
        closePanel();
      } else if (query) {
        event.preventDefault();
        query = '';
      } else {
        inputEl?.blur();
      }
    } else if (event.key === 'Tab') {
      closePanel();
    }
  }

  function scrollActiveIntoView(): void {
    queueMicrotask(() => {
      const item = listEl?.querySelector<HTMLElement>(`#docs-search-option-${activeIndex}`);
      item?.scrollIntoView({ block: 'nearest' });
    });
  }

  function onDocumentPointerDown(event: PointerEvent): void {
    if (!open || !rootEl) return;
    if (event.target instanceof Node && !rootEl.contains(event.target)) closePanel();
  }

  function onGlobalKeydown(event: KeyboardEvent): void {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key !== '/') return;
    const target = event.target as HTMLElement | null;
    const tag = target?.tagName?.toLowerCase() ?? '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return;
    if (document.querySelector('dialog[open]')) return;
    event.preventDefault();
    inputEl?.focus();
    inputEl?.select();
    openPanel();
  }

  onMount(() => {
    document.addEventListener('pointerdown', onDocumentPointerDown);
    window.addEventListener('keydown', onGlobalKeydown);
    if (window.location.hash === '#docs-search') {
      queueMicrotask(() => {
        inputEl?.focus();
        openPanel();
      });
    }
    return () => {
      document.removeEventListener('pointerdown', onDocumentPointerDown);
      window.removeEventListener('keydown', onGlobalKeydown);
    };
  });

  function runExample(example: string): void {
    setQuery(example);
    inputEl?.focus();
  }
</script>

<div class="docs-search" id="docs-search" bind:this={rootEl} data-docs-search>
  <label class="sr-only" for="docs-search-input">Search documentation</label>
  <div class="search-box" class:open>
    <Search size={17} strokeWidth={1.8} aria-hidden="true" />
    <input
      id="docs-search-input"
      bind:this={inputEl}
      type="search"
      role="combobox"
      aria-expanded={open}
      aria-controls="docs-search-results"
      aria-autocomplete="list"
      aria-activedescendant={open && hasResults ? `docs-search-option-${activeIndex}` : undefined}
      placeholder="Search the documentation…"
      autocomplete="off"
      spellcheck="false"
      value={query}
      oninput={onInput}
      onfocus={onFocus}
      onkeydown={onKeydown}
    />
    <span class="shortcut-hint" aria-hidden="true"><kbd class="kbd">/</kbd></span>
  </div>

  {#if open}
    <div class="search-panel" role="region" aria-label="Documentation search">
      {#if loading && !index}
        <p class="panel-status">Loading the search index…</p>
      {:else if loadError}
        <p class="panel-status panel-status--error">
          The search index could not be loaded. Check your connection to this site and try again, or browse the
          guides in the sidebar.
        </p>
      {:else if !trimmedQuery}
        <div class="panel-hint">
          <p>Search guide titles, headings and excerpts. Try one of these:</p>
          <div class="example-row">
            {#each exampleQueries as example (example)}
              <button type="button" class="example-chip" onclick={() => runExample(example)}>{example}</button>
            {/each}
          </div>
        </div>
      {:else}
        <div class="panel-head">
          <span role="status" aria-live="polite">
            {results.length} {results.length === 1 ? 'result' : 'results'} for “{trimmedQuery}”
          </span>
          {#if results.length > 0}
            <span class="panel-keys"><kbd class="kbd">↑</kbd><kbd class="kbd">↓</kbd> move <kbd class="kbd">Enter</kbd> open <kbd class="kbd">Esc</kbd> close</span>
          {/if}
        </div>
        {#if results.length === 0}
          <div class="panel-empty">
            <p>No guides match “{trimmedQuery}”.</p>
            <p class="muted">
              Try fewer or broader terms{tokenizeQuery(trimmedQuery).length > 1 ? ', or search one word at a time' : ''}.
            </p>
          </div>
        {:else}
          <ul id="docs-search-results" class="results-list" role="listbox" aria-label="Search results" bind:this={listEl}>
            {#each results as result, i (result.guideSlug + result.headingId + result.order)}
              <li
                role="option"
                id={`docs-search-option-${i}`}
                class="result-item"
                class:active={i === activeIndex}
                aria-selected={i === activeIndex}
                onmouseenter={() => (activeIndex = i)}
              >
                <a href={resultHref(result)} tabindex="-1" onclick={(event) => { event.preventDefault(); goToResult(result); }}>
                  <span class="result-top">
                    <span class="result-guide">{result.guideTitle}</span>
                    <span class="result-heading">{result.heading}</span>
                  </span>
                  {#if result.excerpt}
                    <span class="result-excerpt">
                      {#each highlightParts(result.excerpt, trimmedQuery) as part, index (index)}
                        {#if part.match}<mark>{part.text}</mark>{:else}{part.text}{/if}
                      {/each}
                    </span>
                  {/if}
                </a>
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
    </div>
  {/if}
</div>

<style>
  .docs-search {
    position: relative;
    width: 100%;
    max-width: 520px;
  }

  .search-box {
    position: relative;
    display: flex;
    align-items: center;
    gap: 8px;
    height: 44px;
    padding: 0 10px 0 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
    transition: border-color var(--motion-quick) var(--easing);
  }

  .search-box:hover {
    border-color: var(--edge);
  }

  .search-box:focus-within {
    border-color: var(--accent);
  }

  .search-box > :global(svg) {
    flex: none;
    color: var(--secondary);
  }

  .search-box input {
    flex: 1;
    min-width: 0;
    height: 100%;
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--text);
    font-size: 14.5px;
    outline: none;
    appearance: none;
  }

  .search-box input::placeholder {
    color: var(--secondary);
  }

  .search-box input::-webkit-search-cancel-button {
    display: none;
  }

  .shortcut-hint {
    flex: none;
  }

  .search-panel {
    position: absolute;
    top: calc(100% + 6px);
    left: 0;
    right: 0;
    z-index: 40;
    max-height: min(68vh, 520px);
    overflow-y: auto;
    border: 1px solid var(--edge);
    border-radius: 10px;
    background: var(--panel);
    box-shadow: 0 20px 54px rgba(0, 0, 0, 0.52);
  }

  .panel-status,
  .panel-hint,
  .panel-empty {
    padding: 14px 14px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.58;
  }

  .panel-status--error {
    color: var(--threshold);
  }

  .panel-hint p {
    color: var(--secondary);
    font-size: 13px;
  }

  .example-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    margin-top: 9px;
  }

  .example-chip {
    min-height: 32px;
    padding: 4px 10px;
    border: 1px solid var(--border);
    border-radius: 999px;
    background: var(--raised);
    color: var(--text);
    font-family: var(--mono);
    font-size: 12px;
  }

  .example-chip:hover {
    border-color: var(--accent);
    color: var(--accent-hover);
  }

  .panel-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
    flex-wrap: wrap;
    padding: 9px 12px;
    border-bottom: 1px solid var(--border);
    color: var(--secondary);
    font-size: 12px;
  }

  .panel-keys {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    white-space: nowrap;
  }

  .panel-keys .kbd {
    height: 19px;
    min-width: 19px;
    font-size: 10px;
  }

  .panel-empty p + p {
    margin-top: 4px;
  }

  .muted {
    color: var(--secondary);
  }

  .results-list {
    list-style: none;
    padding: 5px;
    margin: 0;
  }

  .result-item {
    border-radius: 7px;
  }

  .result-item.active {
    background: var(--selected);
  }

  .result-item a {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 9px 10px;
    color: var(--body);
    text-decoration: none;
    border-radius: 7px;
  }

  .result-top {
    display: flex;
    align-items: baseline;
    gap: 8px;
    flex-wrap: wrap;
  }

  .result-guide {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    letter-spacing: 0.03em;
    text-transform: uppercase;
  }

  .result-heading {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    line-height: 1.35;
  }

  .result-item.active .result-heading {
    color: var(--accent-hover);
  }

  .result-excerpt {
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .result-excerpt mark {
    background: rgba(240, 185, 91, 0.25);
    color: var(--text);
    border-radius: 2px;
    padding: 0 1px;
  }

  @media (max-width: 760px) {
    .docs-search {
      max-width: none;
    }

    .shortcut-hint {
      display: none;
    }

    .panel-keys {
      display: none;
    }

    .search-panel {
      position: static;
      margin-top: 6px;
      max-height: 56vh;
      box-shadow: none;
    }
  }
</style>
