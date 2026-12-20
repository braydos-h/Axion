<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { ArrowLeft, ArrowRight, ArrowUpRight, ChevronRight, Info } from '@lucide/svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import {
    adjacentGuides,
    docsReleaseMismatch,
    docsRevision,
    guideGroups,
    guidePath,
    type GuideRecord
  } from '#lib/content/guides';
  import { copyText } from '#lib/utils/clipboard';
  import { announce } from '#lib/utils/announce';
  import type { PageProps } from './$types';

  let { data }: PageProps = $props();
  const guide = $derived(data.guide as GuideRecord);
  const group = $derived(guideGroups.find((item) => item.id === guide.group));
  const pager = $derived(adjacentGuides(guide.slug));
  const minutes = $derived(Math.max(1, Math.round(guide.wordCount / 210)));

  let articleEl: HTMLElement | undefined = $state();
  const timers = new Set<ReturnType<typeof setTimeout>>();

  function schedule(fn: () => void, ms: number): void {
    const timer = setTimeout(() => {
      timers.delete(timer);
      fn();
    }, ms);
    timers.add(timer);
  }

  async function handleCodeCopy(button: HTMLButtonElement): Promise<void> {
    const block = button.closest('.code-block');
    const codeEl = block?.querySelector('pre code');
    const text = codeEl?.textContent ?? '';
    const ok = await copyText(text);
    if (ok) {
      button.textContent = 'Copied';
      button.dataset.copied = 'true';
      announce('Code copied.');
      schedule(() => {
        button.textContent = 'Copy';
        delete button.dataset.copied;
      }, 2200);
    } else {
      if (codeEl) {
        try {
          const range = document.createRange();
          range.selectNodeContents(codeEl);
          const selection = window.getSelection();
          selection?.removeAllRanges();
          selection?.addRange(range);
        } catch {
          // the code block remains selectable even if programmatic selection fails
        }
      }
      button.textContent = 'Copy failed — selected';
      button.dataset.copied = 'false';
      announce('Copy failed. The code is selected; press Control+C or Command+C to copy it.');
      schedule(() => {
        button.textContent = 'Copy';
      }, 3400);
    }
  }

  function enhanceCodeBlocks(root: HTMLElement): void {
    for (const block of root.querySelectorAll<HTMLElement>('.code-block')) {
      const head = block.querySelector<HTMLElement>('.code-head');
      if (!head || head.querySelector('.code-copy')) continue;
      const lang = block.dataset.lang || 'code';
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'code-copy';
      button.textContent = 'Copy';
      button.setAttribute('aria-label', `Copy ${lang} code sample`);
      button.addEventListener('click', () => {
        void handleCodeCopy(button);
      });
      head.appendChild(button);
    }
  }

  $effect(() => {
    const slug = guide.slug;
    void slug;
    if (typeof window === 'undefined') return;
    void tick().then(() => {
      if (articleEl) enhanceCodeBlocks(articleEl);
    });
  });

  onDestroy(() => {
    for (const timer of timers) clearTimeout(timer);
    timers.clear();
  });
</script>

<Seo
  title={`${guide.title} | Axion Docs`}
  description={guide.description}
  path={`/docs/${guide.slug}/`}
  type="article"
/>

<article class="guide">
  <header class="guide-head">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <a href={href('/docs/')}>Documentation</a>
      <ChevronRight size={13} strokeWidth={2} aria-hidden="true" />
      <span>{group?.label ?? 'Guides'}</span>
    </nav>
    <h1>{guide.title}</h1>
    <div class="guide-meta">
      <span class="meta-pill mono">{guide.navLabel}</span>
      <span class="meta-item">~{minutes} min read</span>
      <span class="meta-dot" aria-hidden="true">·</span>
      <span class="meta-item">Docs revision: <strong>{docsRevision.label}</strong></span>
      <span class="meta-dot" aria-hidden="true">·</span>
      <a class="source-link" href={guide.sourceUrl} target="_blank" rel="noopener noreferrer">
        Source: docs/{guide.file}
        <ArrowUpRight size={13} strokeWidth={1.9} aria-hidden="true" />
      </a>
    </div>
  </header>

  {#if docsReleaseMismatch.differs && docsReleaseMismatch.releaseTag && docsReleaseMismatch.releaseDocsUrl}
    <div class="revision-banner">
      <Info size={16} strokeWidth={1.8} aria-hidden="true" />
      <p>
        This guide describes the <strong>v{docsReleaseMismatch.docsVersion}</strong> source tree. Running the
        published release <code>{docsReleaseMismatch.releaseTag}</code>? Read the
        <a href={docsReleaseMismatch.releaseDocsUrl} target="_blank" rel="noopener noreferrer">
          matching docs at tag {docsReleaseMismatch.releaseTag}
        </a>.
      </p>
    </div>
  {/if}

  {#if guide.toc.length > 0}
    <details class="toc-mobile">
      <summary>
        <span>On this page</span>
        <span class="toc-count mono">{guide.toc.length}</span>
      </summary>
      <nav aria-label="On this page">
        <ul>
          {#each guide.toc as item (item.id)}
            <li class:level-3={item.level === 3}>
              <a href={`#${item.id}`}>{item.text}</a>
            </li>
          {/each}
        </ul>
      </nav>
    </details>
  {/if}

  <div class="guide-layout">
    <div class="guide-main">
      <div class="prose" bind:this={articleEl}>
        {@html guide.html}
      </div>

      <nav class="guide-pager" aria-label="Guide pagination">
        {#if pager.previous}
          <a class="pager-card" href={guidePath(pager.previous.slug)}>
            <span class="pager-label">
              <ArrowLeft size={14} strokeWidth={1.9} aria-hidden="true" />
              Previous guide
            </span>
            <span class="pager-title">{pager.previous.title}</span>
          </a>
        {:else}
          <span class="pager-spacer"></span>
        {/if}
        {#if pager.next}
          <a class="pager-card pager-card--next" href={guidePath(pager.next.slug)}>
            <span class="pager-label">
              Next guide
              <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
            </span>
            <span class="pager-title">{pager.next.title}</span>
          </a>
        {/if}
      </nav>

      <div class="guide-foot-links">
        <a class="link-subtle" href={guide.sourceUrl} target="_blank" rel="noopener noreferrer">
          View this guide’s source on GitHub
        </a>
        <span aria-hidden="true">·</span>
        <a class="link-subtle" href={href('/docs/')}>All guides</a>
      </div>
    </div>

    {#if guide.toc.length > 0}
      <aside class="guide-toc" aria-label="On this page">
        <span class="toc-title">On this page</span>
        <nav>
          <ul>
            {#each guide.toc as item (item.id)}
              <li class:level-3={item.level === 3}>
                <a href={`#${item.id}`}>{item.text}</a>
              </li>
            {/each}
          </ul>
        </nav>
        <a class="toc-top-link" href="#main-content">Back to top</a>
      </aside>
    {/if}
  </div>
</article>

<style>
  .guide {
    min-width: 0;
  }

  .guide-head {
    padding-bottom: 18px;
    margin-bottom: 20px;
    border-bottom: 1px solid var(--border);
  }

  .breadcrumb {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .breadcrumb a {
    color: var(--secondary);
    text-decoration: none;
  }

  .breadcrumb a:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .breadcrumb :global(svg) {
    color: var(--edge);
  }

  .guide-head h1 {
    margin-top: 10px;
    font-size: clamp(30px, 3.4vw, 42px);
    line-height: 1.1;
    letter-spacing: -0.032em;
  }

  .guide-meta {
    display: flex;
    align-items: center;
    gap: 6px 8px;
    flex-wrap: wrap;
    margin-top: 12px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .meta-pill {
    padding: 2px 7px;
    border: 1px solid var(--border);
    border-radius: 5px;
    background: var(--panel);
    color: var(--body);
    font-family: var(--mono);
    font-size: 10.5px;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .meta-item strong {
    color: var(--body);
    font-weight: 500;
  }

  .meta-dot {
    color: var(--edge);
  }

  .source-link {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    color: var(--accent);
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
    overflow-wrap: anywhere;
  }

  .source-link:hover {
    color: var(--accent-hover);
  }

  .revision-banner {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    margin-bottom: 20px;
    padding: 10px 12px;
    border: 1px solid var(--threshold-line);
    border-radius: 9px;
    background: var(--threshold-soft);
    color: var(--body);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .revision-banner :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .revision-banner code {
    font-family: var(--mono);
    font-size: 0.94em;
    color: var(--text);
  }

  .revision-banner a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .toc-mobile {
    display: none;
    margin-bottom: 18px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
  }

  .toc-mobile summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 44px;
    padding: 10px 12px;
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    list-style: none;
  }

  .toc-mobile summary::-webkit-details-marker {
    display: none;
  }

  .toc-count {
    color: var(--secondary);
    font-size: 11px;
    font-weight: 500;
  }

  .toc-mobile nav {
    padding: 4px 12px 12px;
    border-top: 1px solid var(--border);
  }

  .toc-mobile ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .toc-mobile li a {
    display: block;
    padding: 6px 0;
    color: var(--body);
    font-size: 13px;
    line-height: 1.45;
    text-decoration: none;
  }

  .toc-mobile li.level-3 a {
    padding-left: 14px;
    color: var(--secondary);
    font-size: 12.5px;
  }

  .toc-mobile a:hover {
    color: var(--accent-hover);
  }

  .guide-layout {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 190px;
    gap: clamp(24px, 3vw, 40px);
    align-items: start;
  }

  .guide-main {
    min-width: 0;
  }

  .guide-toc .toc-title {
    display: block;
    margin-bottom: 8px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .guide-toc ul {
    list-style: none;
    margin: 0;
    padding: 0 0 0 10px;
    border-left: 1px solid var(--border);
  }

  .guide-toc li a {
    display: block;
    padding: 4px 0;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.45;
    text-decoration: none;
  }

  .guide-toc li.level-3 a {
    padding-left: 10px;
    font-size: 12px;
    color: var(--secondary);
    opacity: 0.88;
  }

  .guide-toc li a:hover {
    color: var(--accent-hover);
  }

  .toc-top-link {
    display: inline-block;
    margin-top: 12px;
    color: var(--secondary);
    font-size: 12px;
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .toc-top-link:hover {
    color: var(--accent-hover);
  }

  .guide-pager {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    margin-top: 40px;
    padding-top: 20px;
    border-top: 1px solid var(--border);
  }

  .pager-card {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
    text-decoration: none;
    transition: border-color var(--motion-quick) var(--easing), background-color var(--motion-quick) var(--easing);
  }

  .pager-card:hover {
    border-color: var(--edge);
    background: var(--raised);
  }

  .pager-card--next {
    text-align: right;
    align-items: flex-end;
  }

  .pager-label {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }

  .pager-title {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    line-height: 1.35;
  }

  .pager-card:hover .pager-title {
    color: var(--accent-hover);
  }

  .guide-foot-links {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 18px;
    color: var(--secondary);
    font-size: 12.5px;
  }

  .guide-foot-links a {
    padding: 4px 0;
  }

  @media (max-width: 1080px) {
    .guide-layout {
      grid-template-columns: minmax(0, 1fr);
    }

    .guide-toc {
      display: none;
    }

    .toc-mobile {
      display: block;
    }
  }

  @media (max-width: 760px) {
    .guide-head h1 {
      font-size: clamp(27px, 8.2vw, 34px);
    }

    .guide-meta {
      gap: 5px 7px;
      font-size: 12px;
    }

    .guide-pager {
      grid-template-columns: minmax(0, 1fr);
      margin-top: 32px;
    }

    .pager-spacer {
      display: none;
    }

    .pager-card--next {
      text-align: left;
      align-items: flex-start;
    }
  }
</style>
