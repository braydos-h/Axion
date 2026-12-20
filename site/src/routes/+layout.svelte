<script lang="ts">
  import '../app.css';
  import { onMount, type Snippet } from 'svelte';
  import Header from '#lib/components/Header.svelte';
  import Footer from '#lib/components/Footer.svelte';
  import { assetUrl } from '#lib/config/site';
  import { liveAnnouncement } from '#lib/utils/announce';

  let { children }: { children: Snippet } = $props();

  onMount(() => {
    document.documentElement.dataset.hydrated = 'true';
  });
</script>

<svelte:head>
  <link rel="icon" type="image/svg+xml" href={assetUrl('favicon.svg')} />
  <meta name="theme-color" content="#080b11" />
  <link
    rel="preload"
    href={assetUrl('fonts/ibm-plex-sans-latin-400-normal.woff2')}
    as="font"
    type="font/woff2"
    crossorigin="anonymous"
  />
  <link
    rel="preload"
    href={assetUrl('fonts/ibm-plex-sans-latin-600-normal.woff2')}
    as="font"
    type="font/woff2"
    crossorigin="anonymous"
  />
</svelte:head>

<a class="skip-link" href="#main-content">Skip to content</a>
<Header />
<main id="main-content" tabindex="-1">
  {@render children()}
</main>
<Footer />
<div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
  {#key $liveAnnouncement.id}{$liveAnnouncement.text}{/key}
</div>

<style>
  main:focus {
    outline: none;
  }
</style>
