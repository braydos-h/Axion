<script lang="ts">
  import { absoluteUrl, site } from '#lib/config/site';

  let {
    title,
    description = site.description,
    path = '/',
    type = 'website',
    noindex = false
  }: {
    title: string;
    description?: string;
    path?: string;
    type?: string;
    noindex?: boolean;
  } = $props();

  const canonical = $derived(absoluteUrl(path));
  const ogImage = $derived(absoluteUrl('/og-card.png'));
</script>

<svelte:head>
  <title>{title}</title>
  <meta name="description" content={description} />
  <link rel="canonical" href={canonical} />
  {#if noindex}
    <meta name="robots" content="noindex" />
  {:else}
    <meta name="robots" content="index,follow" />
  {/if}
  <meta property="og:site_name" content="Axion" />
  <meta property="og:type" content={type} />
  <meta property="og:title" content={title} />
  <meta property="og:description" content={description} />
  <meta property="og:url" content={canonical} />
  <meta property="og:image" content={ogImage} />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta property="og:image:alt" content="Axion — See why a flow was flagged. Deep packet inspection for Linux." />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content={title} />
  <meta name="twitter:description" content={description} />
  <meta name="twitter:image" content={ogImage} />
</svelte:head>
