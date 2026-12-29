<script lang="ts">
  import Disclosure from './Disclosure.svelte';
  import {
    addCompatibilityRun, comparisonLabels, comparisonOutcomes, comparisonTotals, COMPATIBILITY_MAX_BYTES,
    parseCompatibilityReport, type CompatibilityReport,
  } from './compatibility';
  import { formatDateTime, formatNumber } from './format';

  let history = $state<CompatibilityReport[]>([]);
  let selection = $state(0);
  const report = $derived(history[selection] ?? null);
  let error = $state('');
  let reading = $state(false);
  let generation = 0;
  const totals = $derived(report ? comparisonTotals(report) : null);
  const protocols = $derived([...new Set(report?.fields.map((row) => row.protocol) ?? [])].sort());

  async function importReport(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    input.value = '';
    const current = ++generation;
    reading = true;
    error = '';
    try {
      if (file.size > COMPATIBILITY_MAX_BYTES) throw new Error('Select a sanitized report no larger than 2 MiB.');
      const next = parseCompatibilityReport(await file.text());
      if (current === generation) {
        history = addCompatibilityRun(history, next);
        selection = 0;
      }
    } catch (cause) {
      if (current === generation) error = cause instanceof Error ? cause.message : 'Unable to read compatibility report.';
    } finally {
      if (current === generation) reading = false;
    }
  }

  function clear() {
    generation += 1;
    history = [];
    selection = 0;
    error = '';
    reading = false;
  }
</script>

<div class="stack mt-16" role="group" aria-labelledby="compatibility-title">
  <h4 id="compatibility-title">Parser compatibility</h4>
  <p class="hint">Import a sanitized differential report to review parser agreement. The report stays in this page. Detection precision and recall use the labeled summaries above.</p>
  <div class="row wrap">
    <label class="small muted" for="compatibility-file">Sanitized report JSON</label>
    <input id="compatibility-file" class="input small" type="file" accept=".json,application/json" onchange={(event) => void importReport(event)} />
    {#if report || error || reading}<button class="btn small" type="button" onclick={clear}>Clear compatibility report</button>{/if}
  </div>
  {#if reading}<p class="muted small" role="status">Reading compatibility report…</p>{/if}
  {#if error}<div class="notice danger" role="alert">{error}</div>{/if}
  {#if report && totals}
    {#if history.length > 1}
      <div class="row wrap">
        <label for="compatibility-run" class="small muted">Imported run history</label>
        <select id="compatibility-run" class="input small" bind:value={selection}>
          {#each history as run, index}
            <option value={index}>{formatDateTime(Date.parse(run.generated_at))} · {run.corpus.length} fixtures · {run.regressions.length} regressions</option>
          {/each}
        </select>
      </div>
    {/if}
    <div class="row wrap">
      <span class="small muted">Generated {formatDateTime(Date.parse(report.generated_at))}</span>
      <span class="small muted">{report.fields.length} field summaries · {report.corpus.length} fixtures</span>
    </div>
    <div class="row wrap" aria-label="Comparison totals">
      {#each comparisonOutcomes as result}
        <span class="badge {result === 'test_execution_failure' && totals[result] > 0 ? 'danger' : 'plain'}">
          {comparisonLabels[result]} <strong>{formatNumber(totals[result])}</strong>
        </span>
      {/each}
    </div>
    {#if totals.test_execution_failure || totals.invalid_or_incomplete_capture || totals.confirmed_axion_discrepancy || report.regressions.length}
      <div class="notice warn" role="status">Review failures, capture limitations, or discrepancies before using this run as compatibility evidence.</div>
    {/if}
    <div class="row wrap">
      <strong class="small">Tested protocols</strong>
      {#each protocols as protocol}<span class="pill">{protocol}</span>{:else}<span class="small muted">No field comparisons reported.</span>{/each}
    </div>
    <div class="row wrap">
      <strong class="small">Engine versions</strong>
      {#each Object.entries(report.engines) as [engine, version]}<span class="pill">{engine} {version}</span>{:else}<span class="small muted">No engine versions reported.</span>{/each}
    </div>
    <p class="small muted">
      {#if report.baseline}
        Reviewed baseline {report.baseline.label} · {formatDateTime(Date.parse(report.baseline.reviewed_at))} · {report.regressions.length} regressions
      {:else}
        No reviewed baseline recorded for this run.
      {/if}
    </p>
    <Disclosure scope="detections" section="compatibilityFields" title="Compared fields">
      {#if report.fields.length > 0}
        <div class="table-wrap">
          <table class="data" aria-label="Field comparison results">
            <thead><tr><th scope="col">Protocol</th><th scope="col">Field</th>{#each comparisonOutcomes as result}<th scope="col" class="right">{comparisonLabels[result]}</th>{/each}</tr></thead>
            <tbody>
              {#each report.fields as row}
                <tr><td class="mono">{row.protocol}</td><td class="mono">{row.field}</td>{#each comparisonOutcomes as result}<td class="num">{formatNumber(row.counts[result] ?? 0)}</td>{/each}</tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="muted small">No field comparisons reported.</p>
      {/if}
    </Disclosure>
    <Disclosure scope="detections" section="corpus" title="Corpus provenance">
      {#each report.corpus as fixture}
        <div class="card mt-8">
          <strong class="mono wrap-any">{fixture.id}</strong>
          <dl class="kv mt-8">
            <dt>Source</dt><dd class="wrap-any">{fixture.source_repository} · {fixture.path}</dd>
            <dt>Revision</dt><dd class="mono wrap-any">{fixture.commit}</dd>
            <dt>SHA-256</dt><dd class="mono wrap-any">{fixture.sha256}</dd>
            <dt>License</dt><dd class="wrap-any">{fixture.license}{fixture.redistribution ? ` · ${fixture.redistribution}` : ''}</dd>
            {#if fixture.protocols?.length}<dt>Protocols</dt><dd>{fixture.protocols.join(', ')}</dd>{/if}
            {#if fixture.reference_versions}
              <dt>Fixture reference versions</dt>
              <dd>{Object.entries(fixture.reference_versions).map(([engine, version]) => `${engine} ${version}`).join(', ')}</dd>
            {/if}
            {#if fixture.limitations.length}<dt>Known limitations</dt><dd class="wrap-any">{fixture.limitations.join(' · ')}</dd>{/if}
          </dl>
        </div>
      {:else}
        <p class="muted small">No fixture provenance was supplied.</p>
      {/each}
    </Disclosure>
    <Disclosure scope="detections" section="regressions" title="Regressions against the reviewed baseline">
      {#if report.regressions.length > 0}
        <div class="table-wrap">
          <table class="data" aria-label="Reviewed baseline regressions">
            <thead><tr><th scope="col">Fixture</th><th scope="col">Field</th><th scope="col">Engine</th><th scope="col">Reviewed outcome</th><th scope="col">Current outcome</th><th scope="col">Matches observed / required</th></tr></thead>
            <tbody>
              {#each report.regressions as row}
                <tr><td>{row.fixture}</td><td class="mono">{row.protocol}.{row.field}</td><td>{row.engine}</td><td>{comparisonLabels[row.previous]}</td><td>{comparisonLabels[row.current]}</td><td>{row.observed_matches ?? '—'} / {row.minimum_matches ?? '—'}</td></tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else if report.baseline}
        <p class="muted small">No regressions reported against the reviewed baseline.</p>
      {:else}
        <p class="muted small">No reviewed baseline recorded for this run.</p>
      {/if}
    </Disclosure>
  {/if}
</div>
