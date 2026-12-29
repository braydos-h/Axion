<script lang="ts">
  import { optionalColumns, type TableScope } from './display';
  import { display } from './display.svelte';

  let { scope, label }: { scope: TableScope; label: string } = $props();
</script>

<details class="table-columns no-print">
  <summary>{label}</summary>
  <div class="row wrap">
    {#each Object.entries(optionalColumns[scope]) as [key, [name]] (key)}
      <label class="checkbox">
        <input type="checkbox" checked={display.column(scope, key)} onchange={(event) => display.setColumn(scope, key, event.currentTarget.checked)} />
        {name}
      </label>
    {/each}
  </div>
</details>
