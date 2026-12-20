<script lang="ts">
  import CopyButton from './CopyButton.svelte';

  let {
    code,
    lang = 'bash',
    label = 'code',
    ariaDescription = ''
  }: {
    code: string;
    lang?: string;
    label?: string;
    ariaDescription?: string;
  } = $props();
</script>

<div class="code-block">
  <div class="code-head">
    <span class="code-lang">{lang}</span>
    <CopyButton
      text={code}
      label="Copy"
      copiedLabel="Copied"
      variant="code"
      ariaLabel={`Copy ${ariaDescription || label} code`}
    />
  </div>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <pre tabindex="0" role="region" aria-label={`Code sample (${lang})`}><code class="language-{lang}">{code}</code></pre>
</div>
