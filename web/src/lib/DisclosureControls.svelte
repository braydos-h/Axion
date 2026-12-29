<script lang="ts">
  import { display } from './display.svelte';
  import type { DisplayScope } from './display';

  let { scope, label }: { scope: DisplayScope; label: string } = $props();
</script>

<div class="row wrap no-print" role="group" aria-label={label}>
  <button type="button" class="btn small ghost" onclick={() => display.setAll(scope, true)}>Expand all</button>
  <button type="button" class="btn small ghost" onclick={() => display.setAll(scope, false)}>Collapse all</button>
</div>
