<script lang="ts">
  import { ArrowRight, BookOpen, Search } from '@lucide/svelte';
  import Logo from '#lib/components/Logo.svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
</script>

<Seo
  title="This page could not be found | Axion"
  description="The requested page could not be found on the Axion website. Return home, browse the documentation or search the guides."
  path="/404/"
  noindex={true}
/>

<section class="not-found">
  <div class="container not-found-inner">
    <div class="mark-wrap">
      <Logo variant="square" size={74} />
    </div>
    <p class="eyebrow not-found-eyebrow">
      <span class="eyebrow-line" aria-hidden="true"></span>
      404 · Not found
    </p>
    <h1>This page could not be found.</h1>
    <p class="not-found-lead">
      The link may be out of date, or the page may live in the documentation. Nothing was captured, blocked or
      changed — this is a static page.
    </p>

    <div class="not-found-actions">
      <a class="btn btn-primary" href={href('/')}>
        Return home
        <ArrowRight size={16} strokeWidth={2} aria-hidden="true" />
      </a>
      <a class="btn btn-secondary" href={href('/docs/')}>
        <BookOpen size={16} strokeWidth={1.9} aria-hidden="true" />
        Browse documentation
      </a>
    </div>

    <div class="not-found-search">
      <a class="search-link" href={href('/docs/#docs-search')}>
        <Search size={15} strokeWidth={1.9} aria-hidden="true" />
        Search the documentation guides
        <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
      </a>
    </div>

    <nav class="not-found-links" aria-label="Popular destinations">
      <a href={href('/demo/')}>Demo Lab</a>
      <a href={href('/console/')}>Console tour</a>
      <a href={href('/detection/')}>Detection matrix</a>
      <a href={href('/download/')}>Download</a>
      <a href={href('/releases/')}>Releases</a>
    </nav>
  </div>
</section>

<style>
  .not-found {
    background:
      radial-gradient(680px 340px at 50% 0%, rgba(110, 168, 255, 0.08), transparent 70%),
      var(--bg);
    padding-block: clamp(56px, 8vw, 112px) clamp(72px, 9vw, 128px);
  }

  .not-found-inner {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    max-width: 680px;
  }

  .mark-wrap {
    display: grid;
    place-items: center;
    width: 92px;
    height: 92px;
    margin-bottom: 22px;
    border: 1px solid var(--border);
    border-radius: 22px;
    background: var(--panel);
    box-shadow: var(--shadow-panel);
  }

  .not-found-eyebrow {
    justify-content: center;
  }

  .not-found h1 {
    margin-top: 14px;
    font-size: clamp(32px, 4.4vw, 52px);
    line-height: 1.08;
    letter-spacing: -0.035em;
  }

  .not-found-lead {
    margin-top: 14px;
    max-width: 520px;
    color: var(--body);
    font-size: 16.5px;
    line-height: 1.62;
  }

  .not-found-actions {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 26px;
  }

  .not-found-search {
    margin-top: 16px;
  }

  .search-link {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-height: 40px;
    padding: 4px 8px;
    color: var(--accent);
    font-size: 14px;
    font-weight: 500;
    text-decoration: none;
    border-radius: 6px;
  }

  .search-link:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .not-found-links {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px 16px;
    flex-wrap: wrap;
    margin-top: 26px;
    padding-top: 20px;
    border-top: 1px solid var(--border);
    width: 100%;
  }

  .not-found-links a {
    display: inline-flex;
    align-items: center;
    min-height: 36px;
    padding: 4px 6px;
    color: var(--secondary);
    font-size: 13px;
  }

  .not-found-links a:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  @media (max-width: 420px) {
    .not-found-actions {
      flex-direction: column;
      align-items: stretch;
      width: 100%;
    }

    .not-found-actions .btn {
      width: 100%;
    }
  }
</style>
