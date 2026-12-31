<script lang="ts">
  import { importAccuracy, summarize, compareRuns, wilson, ratio, csv, type AccuracyRun, type Filters } from '../lib/accuracy';
  import { formatQualityCount, formatQualityRatio } from '../lib/quality';

  let runs = $state<AccuracyRun[]>([]);
  let selected = $state('');
  let comparison = $state('');
  let error = $state('');
  let reading = $state(false);
  let selectedCell = $state('');
  let filters = $state<Filters>({ browser:'', scenario:'', protocol:'', evidence:'', min:'', max:'', expectedDecision:'', observedDecision:'' });
  const run = $derived(runs.find(r => r.run === selected) ?? null);
  const baseline = $derived(runs.find(r => r.run === comparison) ?? null);
  const metrics = $derived(run ? summarize(run, filters) : null);
  const comparisonResult = $derived(run && baseline ? compareRuns(baseline,run) : null);
  const policy = $derived(run?.source === 'legacy' ? run.policy : metrics?.policy ?? null);
  const policyTotal = $derived(policy && Object.values(policy).every(v=>v !== null) ? policy.tp! + policy.fp! + policy.tn! + policy.fn! : 0);
  const options = (items: (string | null)[]) => [...new Set(items.filter((x): x is string => !!x))].sort();
  const browsers = $derived(options(run?.flows.map(f => f.browser) ?? []));
  const scenarios = $derived(options(run?.flows.map(f => f.scenario) ?? []));
  const protocols = $derived(options(run?.flows.map(f => f.protocol) ?? []));
  const evidence = $derived(options(run?.flows.map(f => f.evidence) ?? []));
  const expected = $derived(options(run?.flows.map(f => f.expectedDecision) ?? []));
  const observed = $derived(options(run?.flows.map(f => f.simulatedDecision) ?? []));
  const protocolRows = $derived.by(() => {
    const groups = new Map<string,{name:string; n:number; yes:number}>();
    for (const f of metrics?.scored ?? []) { const name=f.protocol ?? 'Unknown', g=groups.get(name) ?? {name,n:0,yes:0}; g.n++; if(f.observed?.includes(name))g.yes++; groups.set(name,g); }
    return [...groups.values()].sort((a,b)=>a.name.localeCompare(b.name));
  });
  const browserRows = $derived.by(() => {
    const groups = new Map<string,{name:string; n:number; yes:number}>();
    for (const f of metrics?.scored ?? []) { const name=f.browser, g=groups.get(name) ?? {name,n:0,yes:0}; g.n++; if(f.protocol && f.observed?.includes(f.protocol))g.yes++; groups.set(name,g); }
    return [...groups.values()].sort((a,b)=>a.name.localeCompare(b.name));
  });
  const evidenceRows = $derived.by(() => {
    const counts = new Map<string,number>();
    for (const f of metrics?.scored ?? []) { const key=f.evidence ?? 'Not recorded'; counts.set(key,(counts.get(key) ?? 0)+1); }
    return [...counts.entries()].sort(([a],[b])=>a.localeCompare(b));
  });
  const scoreRows = $derived.by(() => {
    const counts=[0,0,0,0,0]; let missing=0;
    for(const f of metrics?.scored ?? []) { if(f.confidence===null)missing++; else counts[Math.min(4,Math.floor(f.confidence*5))]++; }
    return {counts,missing};
  });
  const latency = $derived.by(() => {
    const values=(metrics?.scored ?? []).map(f=>f.latency).filter((x):x is number=>x!==null).sort((a,b)=>a-b);
    const p=(q:number)=>values.length ? values[Math.ceil(q*values.length)-1] : null;
    return { n:values.length, p50:p(.5), p95:p(.95), p99:p(.99) };
  });
  async function importFiles(event: Event) {
    const input=event.currentTarget as HTMLInputElement;
    const files=Array.from(input.files ?? []); input.value='';
    if(!files.length)return;
    reading=true; error='';
    try {
      if(files.length + runs.length > 10 || files.reduce((n,f)=>n+f.size,0) > 128*1024*1024) throw new Error('Import at most ten reports and 128 MiB at a time.');
      const added:AccuracyRun[]=[];
      for(const file of files) { if(file.size > 64*1024*1024) throw new Error(`${file.name}: report exceeds 64 MiB.`); const parsed=importAccuracy(await file.text()); if([...runs,...added].some(r=>r.run===parsed.run)) throw new Error(`${file.name}: this run ID is already imported.`); added.push(parsed); }
      runs=[...runs,...added]; selected=added[0].run;
    } catch(e) { error=e instanceof Error ? e.message : 'Could not read report.'; }
    finally { reading=false; }
  }
  function download(format:'json'|'csv') {
    if(!run || !metrics)return;
    const p=run.source === 'legacy' ? run.policy : metrics.policy, aggregate={schema:1, sessions:run.sessions, eligible:run.source === 'legacy' ? null : metrics.scored.length, recognized:run.source === 'legacy' ? null : metrics.recognized, unclassified:run.source === 'legacy' ? null : metrics.unclassified, other_only:run.source === 'legacy' ? null : metrics.otherOnly, excluded:run.source === 'legacy' ? null : metrics.excluded, policy_kind:run.source === 'legacy' ? 'legacy_binary_default_block' : 'offline_simulated', policy:p};
    const body=format==='csv'?csv(run,filters):JSON.stringify(aggregate,null,2)+'\n';
    const url=URL.createObjectURL(new Blob([body],{type:format==='csv'?'text/csv':'application/json'}));
    const a=document.createElement('a');a.href=url;a.download=`axion-accuracy-aggregate.${format}`;a.click();URL.revokeObjectURL(url);
  }
</script>

<div class="page-header"><div><h2>Detection Accuracy</h2><p>Independently labelled evaluation reports, processed locally in this browser.</p></div></div>
<div class="notice info" style="margin-bottom: 16px">Operational traffic without independently verified labels cannot establish accuracy. Detection confidence is an evidence score, not a calibrated probability.</div>
<section class="panel"><div class="panel-head"><div><h3>Evaluation reports</h3><div class="sub">Import browser summaries or supported legacy laboratory summaries; reports are never uploaded.</div></div></div>
  <div class="panel-body stack">
    <label for="accuracy-import">Import report JSON</label><input id="accuracy-import" class="input" type="file" accept="application/json,.json" multiple onchange={importFiles}/>
    {#if reading}<p role="status">Reading reports…</p>{/if}
    {#if error}<div class="notice warn" role="alert">{error}</div>{/if}
    {#if !run && !reading && !error}<p class="muted">No evaluation imported. Select a report to review the measurements it actually contains.</p>{/if}
    {#if run}
      <div class="row wrap"><label for="accuracy-run">Evaluation run</label><select id="accuracy-run" class="select" bind:value={selected}>{#each runs as r (r.run)}<option value={r.run}>{r.run} · {r.version ?? 'version unavailable'} · {r.cohort}</option>{/each}</select><button class="btn small" onclick={() => download('json')}>Export aggregate JSON</button><button class="btn small" onclick={() => download('csv')}>Export aggregate CSV</button></div>
      <p class="small muted">Origin: {run.origin} · Cohort: {run.cohort} · Axion: {run.version ?? 'not recorded'} · Sessions: {formatQualityCount(run.sessions)} · Completed: {formatQualityCount(run.completed)} · Excluded sessions: {formatQualityCount(run.excludedSessions)}</p>
      {#each run.warnings as warning}<div class="notice warn">{warning}</div>{/each}
    {/if}
  </div>
</section>
{#if run && metrics}
  {#if run.flows.length}
    <section class="panel"><div class="panel-head"><div><h3>Flow filters</h3><div class="sub">Filtering occurs after duplicate removal. Blank filters include all records.</div></div></div>
      <div class="panel-body filter-grid">
        <label>Browser<select class="select" bind:value={filters.browser}><option value="">All</option>{#each browsers as x}<option value={x}>{x}</option>{/each}</select></label>
        <label>Scenario<select class="select" bind:value={filters.scenario}><option value="">All</option>{#each scenarios as x}<option value={x}>{x}</option>{/each}</select></label>
        <label>Expected protocol<select class="select" bind:value={filters.protocol}><option value="">All</option>{#each protocols as x}<option value={x}>{x}</option>{/each}</select></label>
        <label>Evidence strength<select class="select" bind:value={filters.evidence}><option value="">All</option>{#each evidence as x}<option value={x}>{x}</option>{/each}</select></label>
        <label>Minimum score<input class="input" type="number" min="0" max="1" step="0.05" bind:value={filters.min}/></label>
        <label>Maximum score<input class="input" type="number" min="0" max="1" step="0.05" bind:value={filters.max}/></label>
        <label>Expected decision<select class="select" bind:value={filters.expectedDecision}><option value="">All</option>{#each expected as x}<option value={x}>{x}</option>{/each}</select></label>
        <label>Simulated decision<select class="select" bind:value={filters.observedDecision}><option value="">All</option>{#each observed as x}<option value={x}>{x}</option>{/each}</select></label>
      </div>
    </section>
  {/if}
  <section class="panel"><div class="panel-head"><div><h3>Protocol identification</h3><div class="sub">Expected outer protocol appearing among findings; not multiclass accuracy.</div></div></div>
    <div class="panel-body">
      {#if metrics.scored.length}
        {@const interval=wilson(metrics.recognized,metrics.scored.length)}
        <p>Recognized <strong>{metrics.recognized} / {metrics.scored.length}</strong> ({formatQualityRatio(ratio(metrics.recognized,metrics.scored.length))}).
        {#if interval}95% Wilson interval: {formatQualityRatio(interval[0])}–{formatQualityRatio(interval[1])}.{/if}</p>
        <p class="small muted">{metrics.unclassified} with no finding; {metrics.otherOnly} with other findings only; {metrics.excluded} excluded; {metrics.duplicates} duplicate records and {metrics.conflicts} conflicting duplicate groups. Shared runs, workloads and connections may be correlated, so the interval's independence assumption may fail.</p>
        <div class="grid two"><div><h4>By expected protocol</h4>{#each protocolRows as row (row.name)}<p>{row.name}: {row.yes} / {row.n}</p>{/each}</div><div><h4>By browser</h4>{#each browserRows as row (row.name)}<p>{row.name}: {row.yes} / {row.n}</p>{/each}</div></div>
      {:else}<p class="muted">Unavailable: no complete, matched flows with independently verified labels.</p>{/if}
      <p class="small muted">Expected-protocol presence does not measure precision or false positives; other layers may coexist and independent negative labels are absent. An endpoint-policy denial earns no protocol-identification credit.</p>
    </div>
  </section>
  <section class="panel"><div class="panel-head"><div><h3>Coverage and evidence</h3><div class="sub">Eligible flow observations only; missing measurements remain unavailable.</div></div></div>
    <div class="panel-body">
      <p>Any-finding coverage: {metrics.scored.length-metrics.unclassified} / {metrics.scored.length} ({formatQualityRatio(ratio(metrics.scored.length-metrics.unclassified,metrics.scored.length))}). Weak hints are included; this is not identification coverage. True abstention is unavailable without an explicit engine state.</p>
      <div class="grid two">
        <div><h4>Evidence strength</h4>{#each evidenceRows as [label,n]}<p>{label.replaceAll('_',' ')}: {n}</p>{:else}<p class="muted">Unavailable.</p>{/each}</div>
        <div><h4>Confidence score distribution</h4>{#each scoreRows.counts as n,i}<p>{(i*.2).toFixed(1)}–{((i+1)*.2).toFixed(1)}: {n}</p>{/each}<p class="small muted">Missing: {scoreRows.missing}. Scores are not probabilities.</p></div>
      </div>
      <p>Classification latency from flow start: {latency.n ? `p50 ${latency.p50} ms · p95 ${latency.p95} ms · p99 ${latency.p99} ms (${latency.n} observations)` : 'Unavailable'}. Percentiles use nearest-rank. Capture timestamps include userspace queueing and scheduling; these are not parser execution times or precise wire latency.</p>
    </div>
  </section>
  <section class="panel"><div class="panel-head"><div><h3>Policy decision evaluation</h3><div class="sub">{run.source === 'browser' ? 'Offline simulated preview' : 'Historical binary default-block policy decisions'}; actual enforcement is a separate outcome.</div></div></div>
    <div class="panel-body">
      {#if policy && policyTotal}
        <table class="data"><caption>Policy decision confusion matrix</caption><thead><tr><th>Expected</th><th>Block</th><th>No block</th></tr></thead><tbody>
          <tr><th>Block</th><td><button class="btn small" onclick={() => selectedCell='True positives: expected and observed block'}>TP {policy.tp}</button></td><td><button class="btn small" onclick={() => selectedCell='False negatives: expected block, observed no block'}>FN {policy.fn}</button></td></tr>
          <tr><th>No block</th><td><button class="btn small" onclick={() => selectedCell='False positives: expected no block, observed block'}>FP {policy.fp}</button></td><td><button class="btn small" onclick={() => selectedCell='True negatives: expected and observed no block'}>TN {policy.tn}</button></td></tr>
        </tbody></table>
        {#if selectedCell}<p role="status" class="small">{selectedCell}</p>{/if}
        {@const p=policy.tp!+policy.fp!}{@const r=policy.tp!+policy.fn!}{@const n=policy.fp!+policy.tn!}{@const f1=2*policy.tp!+policy.fp!+policy.fn!}
        <p class="small">Precision {policy.tp} / {p}: {formatQualityRatio(ratio(policy.tp!,p))} · Recall {policy.tp} / {r}: {formatQualityRatio(ratio(policy.tp!,r))} · F1 {2*policy.tp!} / {f1}: {formatQualityRatio(ratio(2*policy.tp!,f1))} · False-positive rate {policy.fp} / {n}: {formatQualityRatio(ratio(policy.fp!,n))}.</p>
        {@const interval=wilson(policy.fp!,n)}<p class="small muted">95% Wilson false-positive interval: {#if interval}{formatQualityRatio(interval[0])}–{formatQualityRatio(interval[1])}{:else}unavailable{/if}. Zero observed false positives do not prove a zero underlying rate.</p>
      {:else}<p class="muted">Unavailable: no complete labelled policy decisions.</p>{/if}
      <p class="small muted">Actual enforcement accuracy is unavailable unless the report independently records real enforcement. A simulated drop is never an enforced drop.</p>
    </div>
  </section>
  <section class="panel"><div class="panel-head"><div><h3>Version and run comparison</h3><div class="sub">Descriptive comparison of matching labelled flow composition.</div></div></div><div class="panel-body">
    <label for="accuracy-baseline">Baseline run</label> <select id="accuracy-baseline" class="select" bind:value={comparison}><option value="">Select baseline</option>{#each runs.filter(r => r.run !== run!.run) as candidate (candidate.run)}<option value={candidate.run}>{candidate.run} · {candidate.version ?? 'version unavailable'}</option>{/each}</select>
    {#if baseline}{#if comparisonResult}<p>Expected-protocol recognition changed from {formatQualityRatio(comparisonResult.baseline)} to {formatQualityRatio(comparisonResult.candidate)} ({(comparisonResult.difference*100).toFixed(1)} percentage points).</p><p class="small muted">Descriptive only; matching composition does not guarantee independent samples or establish a causal version effect.</p>{:else}<p class="muted">Comparison unavailable: runs must have different IDs, known versions, matching origin/cohort and identical eligible browser-version, workload and expected-protocol composition, without repeated capture identities.</p>{/if}{/if}
  </div></section>
{/if}
<style>
  .filter-grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
  .filter-grid label {display:flex;flex-direction:column;gap:5px}
</style>
