<script lang="ts">
  import { page } from '$app/state';
  import Logo from '#lib/components/Logo.svelte';
  import { href } from '#lib/config/site';
</script>

<svelte:head>
  <title>Error | Axion</title>
  <meta name="robots" content="noindex" />
</svelte:head>

<section class="error-page">
  <div class="container error-inner">
    <Logo variant="square" size={62} />
    <p class="eyebrow">
      <span class="eyebrow-line" aria-hidden="true"></span>
      Error {page.status}
    </p>
    <h1>{page.status === 404 ? 'This page could not be found.' : 'Something went wrong.'}</h1>
    <p class="error-lead">
      {page.error?.message || 'The requested page could not be rendered. Return home or browse the documentation.'}
    </p>
    <div class="error-actions">
      <a class="btn btn-primary" href={href('/')}>Return home</a>
      <a class="btn btn-secondary" href={href('/docs/')}>Documentation</a>
    </div>
  </div>
</section>

<style>
  .error-page {
    padding-block: clamp(56px, 8vw, 104px);
    background: var(--bg);
  }

  .error-inner {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 12px;
    max-width: 620px;
  }

  .error-inner h1 {
    font-size: clamp(30px, 4vw, 44px);
    letter-spacing: -0.03em;
    line-height: 1.1;
  }

  .error-lead {
    color: var(--body);
    font-size: 16px;
    line-height: 1.6;
  }

  .error-actions {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    justify-content: center;
    margin-top: 8px;
  }
</style>
