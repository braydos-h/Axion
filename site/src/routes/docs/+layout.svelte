<script lang="ts">
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import { goto } from '$app/navigation';
  import { ChevronDown } from '@lucide/svelte';
  import DocsSearch from '#lib/components/DocsSearch.svelte';
  import { basePath, href } from '#lib/config/site';
  import {
    docsReleaseMismatch,
    docsRevision,
    getGuide,
    groupedGuides,
    guides,
    guidePath
  } from '#lib/content/guides';

  let { children }: { children: Snippet } = $props();

  function slugFromPath(pathname: string): string {
    let path = pathname;
    if (basePath && path.startsWith(basePath)) path = path.slice(basePath.length);
    const match = path.match(/^\/docs\/([^/]+)\/?$/);
    if (!match) return '';
    try {
      return decodeURIComponent(match[1]);
    } catch {
      return '';
    }
  }

  const currentSlug = $derived(slugFromPath(page.url.pathname));
  const currentGuide = $derived(currentSlug ? getGuide(currentSlug) : undefined);

  function onPickerChange(event: Event): void {
    const value = (event.currentTarget as HTMLSelectElement).value;
    if (!value) {
      void goto(href('/docs/'));
      return;
    }
    if (getGuide(value)) void goto(guidePath(value));
  }

  const grouped = groupedGuides();
</script>

<div class="docs-shell">
  <div class="container">
    <div class="docs-topbar">
      <DocsSearch />
      <div class="guide-picker">
        <label class="sr-only" for="docs-guide-picker">Choose a guide</label>
        <div class="picker-shell">
          <select id="docs-guide-picker" value={currentSlug} onchange={onPickerChange}>
            <option value="">All guides</option>
            {#each grouped as section (section.group.id)}
              <optgroup label={section.group.label}>
                {#each section.guides as item (item.slug)}
                  <option value={item.slug}>{item.navLabel}</option>
                {/each}
              </optgroup>
            {/each}
          </select>
          <ChevronDown size={17} strokeWidth={1.9} aria-hidden="true" />
        </div>
      </div>
    </div>

    <div class="docs-grid">
      <aside class="docs-sidebar" aria-label="Documentation navigation">
        <a class="sidebar-home" href={href('/docs/')} aria-current={!currentSlug ? 'page' : undefined}>
          All guides
          <span class="home-count mono">{guides.length}</span>
        </a>

        {#each grouped as section (section.group.id)}
          <div class="nav-group">
            <h2>{section.group.label}</h2>
            <ul>
              {#each section.guides as item (item.slug)}
                <li>
                  <a
                    href={guidePath(item.slug)}
                    aria-current={currentSlug === item.slug ? 'page' : undefined}
                  >
                    {item.navLabel}
                  </a>
                </li>
              {/each}
            </ul>
          </div>
        {/each}

        <div class="revision-note">
          <span class="revision-label mono">Guide revision</span>
          <p>{docsRevision.label}</p>
          {#if docsReleaseMismatch.differs && docsReleaseMismatch.releaseTag && docsReleaseMismatch.releaseDocsUrl}
            <p class="revision-mismatch">
              Published release: <code>{docsReleaseMismatch.releaseTag}</code>.
              <a href={docsReleaseMismatch.releaseDocsUrl} target="_blank" rel="noopener noreferrer">
                Read the docs at {docsReleaseMismatch.releaseTag}
              </a>
            </p>
          {/if}
        </div>
      </aside>

      <div class="docs-main">
        {@render children()}
      </div>
    </div>
  </div>
</div>

<style>
  .docs-shell {
    background: var(--bg);
    padding-bottom: clamp(56px, 6vw, 92px);
  }

  .docs-topbar {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    padding-block: clamp(22px, 2.8vw, 34px) 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: clamp(22px, 2.8vw, 34px);
  }

  .guide-picker {
    display: none;
    flex: 1 1 200px;
    min-width: 0;
  }

  .picker-shell {
    position: relative;
  }

  .picker-shell select {
    width: 100%;
    height: 44px;
    padding: 0 38px 0 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
    color: var(--text);
    font-size: 14px;
    appearance: none;
    cursor: pointer;
  }

  .picker-shell :global(svg) {
    position: absolute;
    right: 12px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--secondary);
    pointer-events: none;
  }

  .docs-grid {
    display: grid;
    grid-template-columns: 236px minmax(0, 1fr);
    gap: clamp(28px, 3.6vw, 48px);
    align-items: start;
  }

  .docs-sidebar {
    min-width: 0;
    font-size: 13.5px;
  }

  .sidebar-home {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 36px;
    padding: 6px 10px;
    margin-bottom: 12px;
    border: 1px solid var(--border);
    border-radius: 7px;
    color: var(--text);
    font-weight: 600;
    text-decoration: none;
    background: var(--panel);
  }

  .sidebar-home:hover {
    border-color: var(--edge);
    color: var(--accent-hover);
  }

  .sidebar-home[aria-current='page'] {
    border-color: rgba(110, 168, 255, 0.45);
    background: var(--selected);
  }

  .home-count {
    font-size: 11px;
    color: var(--secondary);
    font-weight: 500;
  }

  .nav-group + .nav-group {
    margin-top: 18px;
  }

  .nav-group h2 {
    margin: 0 0 5px;
    padding: 0 8px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.11em;
    text-transform: uppercase;
  }

  .nav-group ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .nav-group a {
    display: flex;
    align-items: center;
    min-height: 34px;
    padding: 5px 8px;
    border-radius: 6px;
    color: var(--body);
    text-decoration: none;
    line-height: 1.35;
    transition: background-color var(--motion-quick) var(--easing), color var(--motion-quick) var(--easing);
  }

  .nav-group a:hover {
    background: var(--raised);
    color: var(--text);
  }

  .nav-group a[aria-current='page'] {
    background: var(--selected);
    color: var(--text);
    box-shadow: inset 2px 0 0 var(--accent);
    font-weight: 500;
  }

  .revision-note {
    margin-top: 24px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
  }

  .revision-label {
    display: block;
    color: var(--secondary);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .revision-note p {
    margin-top: 6px;
    color: var(--body);
    font-size: 12px;
    line-height: 1.55;
  }

  .revision-note code {
    font-family: var(--mono);
    font-size: 0.95em;
    color: var(--text);
  }

  .revision-mismatch a {
    color: var(--accent);
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 2px;
  }

  .revision-mismatch a:hover {
    color: var(--accent-hover);
  }

  .docs-main {
    min-width: 0;
  }

  @media (max-width: 980px) {
    .docs-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .docs-sidebar {
      display: none;
    }

    .guide-picker {
      display: block;
    }

    .docs-topbar {
      align-items: flex-start;
    }

    :global(.docs-search) {
      flex: 1 1 300px;
    }
  }

  @media (max-width: 760px) {
    .docs-topbar {
      padding-top: 18px;
      padding-bottom: 14px;
      margin-bottom: 20px;
    }
  }
</style>
