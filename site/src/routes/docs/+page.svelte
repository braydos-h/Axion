<script lang="ts">
  import { ArrowRight, Info } from '@lucide/svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import repoMeta from '#lib/content/generated/repo.json';
  import {
    docsReleaseMismatch,
    docsRevision,
    groupedGuides,
    guidePath
  } from '#lib/content/guides';

  const groups = groupedGuides();

  function readingMinutes(words: number): number {
    return Math.max(1, Math.round(words / 210));
  }
</script>

<Seo
  title="Documentation | Axion"
  description="Axion documentation built from the repository guides: operator console, live demos, architecture, detection methodology, rules reference, deployment, security, upgrades, HTTP API and development workflow."
  path="/docs/"
/>

<div class="docs-index">
  <header class="docs-index-head">
    <p class="eyebrow">
      <span class="eyebrow-line" aria-hidden="true"></span>
      Documentation
    </p>
    <h1>Documentation</h1>
    <p class="docs-index-lead">
      Operator guides, protocol and rule references, deployment notes and the contribution workflow. Every guide
      is generated from the Axion repository’s Markdown sources, with links rewritten for this site and
      repository-only files linked to GitHub.
    </p>
    <p class="docs-source-line">
      Built from <strong>{docsRevision.label}</strong>
      <span aria-hidden="true">·</span>
      <a href={docsRevision.docsUrl} target="_blank" rel="noopener noreferrer">Browse docs sources on GitHub</a>
    </p>
  </header>

  {#if docsReleaseMismatch.differs && docsReleaseMismatch.releaseTag && docsReleaseMismatch.releaseDocsUrl}
    <div class="revision-banner">
      <Info size={17} strokeWidth={1.8} aria-hidden="true" />
      <p>
        These guides describe the <strong>v{docsReleaseMismatch.docsVersion}</strong> source tree, while the
        newest published stable release is <code>{docsReleaseMismatch.releaseTag}</code>. If you are running that
        release, read the
        <a href={docsReleaseMismatch.releaseDocsUrl} target="_blank" rel="noopener noreferrer">docs at tag {docsReleaseMismatch.releaseTag}</a>
        as your primary reference.
      </p>
    </div>
  {/if}

  <div class="search-tip">
    <p>
      Find a section quickly with the search field above or press <kbd class="kbd">/</kbd>. Try
      <span class="mono">NFQUEUE</span>, <span class="mono">policy precedence</span> or
      <span class="mono">demo</span>.
    </p>
  </div>

  {#each groups as section (section.group.id)}
    <section class="guide-group" aria-labelledby={`group-${section.group.id}`}>
      <div class="group-head">
        <h2 id={`group-${section.group.id}`}>{section.group.label}</h2>
        <span class="group-count mono">{section.guides.length} guide{section.guides.length === 1 ? '' : 's'}</span>
      </div>
      <p class="group-desc">{section.group.description}</p>
      <ul class="guide-grid">
        {#each section.guides as guide (guide.slug)}
          <li>
            <a class="guide-card" href={guidePath(guide.slug)}>
              <span class="guide-card-top">
                <span class="guide-nav-label mono">{guide.navLabel}</span>
                <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
              </span>
              <h3>{guide.title}</h3>
              <p>{guide.description}</p>
              <span class="guide-meta mono">
                {guide.headingCount} sections · ~{readingMinutes(guide.wordCount)} min read
              </span>
            </a>
          </li>
        {/each}
      </ul>
    </section>
  {/each}

  <div class="docs-index-foot">
    <p>
      Looking for the console? Start with the <a class="link-subtle" href={href('/console/')}>console tour</a> or
      try the <a class="link-subtle" href={href('/demo/')}>browser Demo Lab</a>. Repository policies live in
      <a class="link-subtle" href={repoMeta.links.contributing} target="_blank" rel="noopener noreferrer">CONTRIBUTING.md</a>
      and <a class="link-subtle" href={repoMeta.links.security} target="_blank" rel="noopener noreferrer">SECURITY.md</a>.
    </p>
  </div>
</div>

<style>
  .docs-index {
    min-width: 0;
  }

  .docs-index-head h1 {
    margin-top: 12px;
    font-size: clamp(34px, 3.8vw, 48px);
    line-height: 1.08;
    letter-spacing: -0.035em;
  }

  .docs-index-lead {
    margin-top: 14px;
    max-width: 740px;
    color: var(--body);
    font-size: 16.5px;
    line-height: 1.62;
  }

  .docs-source-line {
    display: flex;
    align-items: baseline;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 12px;
    color: var(--secondary);
    font-size: 12.5px;
  }

  .docs-source-line strong {
    color: var(--body);
    font-weight: 500;
  }

  .docs-source-line a {
    color: var(--accent);
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .revision-banner {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    margin-top: 18px;
    padding: 11px 13px;
    border: 1px solid var(--threshold-line);
    border-radius: 9px;
    background: var(--threshold-soft);
    color: var(--body);
    font-size: 13px;
    line-height: 1.58;
  }

  .revision-banner :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .revision-banner code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
  }

  .revision-banner a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .search-tip {
    margin-top: 14px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.6;
  }

  .search-tip .mono {
    color: var(--body);
    font-family: var(--mono);
    font-size: 0.94em;
  }

  .guide-group {
    margin-top: 34px;
    padding-top: 22px;
    border-top: 1px solid var(--border);
  }

  .group-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .group-head h2 {
    font-size: 22px;
    letter-spacing: -0.02em;
  }

  .group-count {
    color: var(--secondary);
    font-size: 11px;
    white-space: nowrap;
  }

  .group-desc {
    margin-top: 5px;
    color: var(--secondary);
    font-size: 13.5px;
    line-height: 1.6;
    max-width: 640px;
  }

  .guide-grid {
    list-style: none;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    margin-top: 14px;
  }

  .guide-card {
    display: flex;
    flex-direction: column;
    height: 100%;
    padding: 15px 16px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
    color: var(--body);
    text-decoration: none;
    transition:
      border-color var(--motion-quick) var(--easing),
      background-color var(--motion-quick) var(--easing);
  }

  .guide-card:hover {
    border-color: var(--edge);
    background: var(--raised);
  }

  .guide-card-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    color: var(--accent);
  }

  .guide-nav-label {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }

  .guide-card:hover .guide-card-top :global(svg) {
    transform: translateX(2px);
  }

  .guide-card-top :global(svg) {
    flex: none;
    transition: transform var(--motion-quick) var(--easing);
  }

  .guide-card h3 {
    margin-top: 7px;
    color: var(--text);
    font-size: 16.5px;
    line-height: 1.3;
    letter-spacing: -0.015em;
  }

  .guide-card:hover h3 {
    color: var(--accent-hover);
  }

  .guide-card p {
    margin-top: 6px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.58;
    flex: 1;
  }

  .guide-meta {
    margin-top: 10px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
  }

  .docs-index-foot {
    margin-top: 34px;
    padding-top: 18px;
    border-top: 1px solid var(--border);
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.65;
  }

  @media (max-width: 1060px) {
    .guide-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 760px) {
    .docs-index-head h1 {
      font-size: 34px;
    }

    .docs-index-lead {
      font-size: 15.5px;
    }

    .guide-group {
      margin-top: 28px;
      padding-top: 20px;
    }

    .group-head h2 {
      font-size: 20px;
    }
  }
</style>
