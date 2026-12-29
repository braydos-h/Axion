<script lang="ts">
  import type { Flow } from './types';

  let { flow, canonical = false }: { flow: Flow; canonical?: boolean } = $props();
</script>

{#if flow.tls_ja3}<dt>JA3</dt><dd class="mono wrap-any">{flow.tls_ja3}</dd>{/if}
{#if canonical && flow.tls_ja3_string}<dt>JA3 string</dt><dd class="mono wrap-any">{flow.tls_ja3_string}</dd>{/if}
{#if flow.tls_ja3s}<dt>JA3S</dt><dd class="mono wrap-any">{flow.tls_ja3s}</dd>{/if}
{#if canonical && flow.tls_ja3s_string}<dt>JA3S string</dt><dd class="mono wrap-any">{flow.tls_ja3s_string}</dd>{/if}
{#if flow.tls_ja4}<dt>JA4 (TLS)</dt><dd class="mono wrap-any">{flow.tls_ja4}</dd>{/if}
{#if flow.quic_ja4}<dt>JA4 (QUIC)</dt><dd class="mono wrap-any">{flow.quic_ja4}</dd>{/if}
{#if !flow.tls_ja3 && !flow.tls_ja3s && !flow.tls_ja4 && !flow.quic_ja4}
  <dt>Fingerprints</dt><dd class="muted">None observed for this flow.</dd>
{/if}
