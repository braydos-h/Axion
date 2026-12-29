<script lang="ts">
  import type { Snippet } from 'svelte';
  import { ChevronRight } from '@lucide/svelte';
  import type { DisplayScope } from './display';
  import { display } from './display.svelte';

  let { scope, section, title, children, inline = false, print = false }: {
    scope: DisplayScope;
    section: string;
    title: string;
    children: Snippet;
    inline?: boolean;
    print?: boolean;
  } = $props();
</script>

<details
  class="disclosure {inline ? 'inline' : ''} {section === 'raw' ? 'no-print' : ''}"
  open={print || display.open(scope, section)}
  ontoggle={(event) => { if (!print) display.setOpen(scope, section, event.currentTarget.open); }}
>
  <summary><ChevronRight size={15} aria-hidden="true" /> <span>{title}</span></summary>
  <div class="disclosure-content">{@render children()}</div>
</details>
