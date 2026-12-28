<script lang="ts">
  import type { Finding, ProtocolRegistryEntry } from './types';
  import {
    directionLabel,
    evidenceStrengthLabel,
    findingConfidenceLabel,
    stageLabel,
  } from './findings';
  import { formatDurationMs, titleCase } from './format';

  let {
    findings = [],
    registry = [],
    matchedProtocol = null,
    startedMs = null,
  }: {
    findings?: Finding[];
    registry?: ProtocolRegistryEntry[];
    matchedProtocol?: string | null;
    startedMs?: number | null;
  } = $props();

  const registryById = $derived(new Map((registry ?? []).map((entry) => [entry.id, entry])));

  function firstSeen(finding: Finding): string | null {
    if (!finding.time_first_seen_ms || startedMs === null || startedMs === undefined) return null;
    if (finding.time_first_seen_ms <= 0) return null;
    return `+${formatDurationMs(Math.max(0, finding.time_first_seen_ms - startedMs))} from flow start`;
  }
</script>

{#if findings.length === 0}
  <div class="notice info small">
    <span>No structured findings were recorded for this flow. It may be an older record, an unsupported protocol, or traffic with no decoded handshake. Absence of a finding is not evidence of benign traffic.</span>
  </div>
{:else}
  <div class="finding-list">
    {#each findings as finding, index (`${finding.protocol}-${finding.handshake_stage ?? ''}-${index}`)}
      {@const meta = registryById.get(finding.protocol)}
      <article class="finding-card">
        <header class="finding-head">
          <div class="row wrap">
            <span class="pill strong">{finding.protocol}</span>
            {#if matchedProtocol && matchedProtocol === finding.protocol}
              <span class="badge accent">matched decision finding</span>
            {/if}
            {#if finding.auto_action_eligible}
              <span class="badge warn">auto-action eligible</span>
            {:else}
              <span class="badge plain">observation only — not auto-block eligible</span>
            {/if}
          </div>
          <span class="mono small confidence">{findingConfidenceLabel(finding.confidence)}</span>
        </header>

        <dl class="kv finding-kv">
          <dt>Protocol</dt>
          <dd class="mono">{finding.protocol}{#if finding.family || meta?.family} · {finding.family || meta?.family}{/if}</dd>
          <dt>Category</dt>
          <dd>{finding.category || meta?.category || 'unknown'}</dd>
          <dt>Observed layer</dt>
          <dd>{finding.observed_layer || meta?.layer || 'unknown'}</dd>
          <dt>Handshake stage</dt>
          <dd>{stageLabel(finding.handshake_stage)}</dd>
          <dt>Direction</dt>
          <dd>{directionLabel(finding.direction)}</dd>
          <dt>Evidence strength</dt>
          <dd>{evidenceStrengthLabel(finding.evidence_strength ?? meta?.evidence_strength)}</dd>
          <dt>Confidence (this finding)</dt>
          <dd class="mono">{findingConfidenceLabel(finding.confidence)}</dd>
          {#if firstSeen(finding)}
            <dt>First seen</dt>
            <dd class="mono small">{firstSeen(finding)}</dd>
          {/if}
          {#if finding.score !== undefined && Math.abs((finding.score ?? 0) - finding.confidence) > 0.0005}
            <dt>Score</dt>
            <dd class="mono">{finding.score.toFixed(2)}</dd>
          {/if}
        </dl>

        {#if meta?.description}
          <p class="small muted meta-note">{meta.description}</p>
        {/if}

        {#if (finding.reason_codes ?? []).length > 0}
          <div class="row wrap mt-8">
            {#each finding.reason_codes ?? [] as code}
              <span class="pill heuristic">{code}</span>
            {/each}
          </div>
        {/if}

        <div class="finding-evidence">
          <div class="small muted strong">Evidence</div>
          {#if finding.evidence.length > 0}
            <ul class="stack tight small">
              {#each finding.evidence as line}
                <li>› {line}</li>
              {/each}
            </ul>
          {:else}
            <div class="small muted">No evidence lines recorded.</div>
          {/if}
        </div>

        {#if finding.limitation || meta?.limitation}
          <div class="notice small finding-limit">
            <span><strong>Limitation:</strong> {finding.limitation || meta?.limitation}</span>
          </div>
        {/if}
      </article>
    {/each}
  </div>
{/if}

<style>
  .finding-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .finding-card {
    border: 1px solid var(--line);
    border-radius: 10px;
    background: var(--bg-2);
    padding: 12px 13px;
  }
  .finding-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 9px;
  }
  .confidence {
    color: var(--accent-strong);
    white-space: nowrap;
  }
  .finding-kv {
    grid-template-columns: 150px minmax(0, 1fr);
    font-size: 12px;
  }
  .meta-note {
    margin-top: 8px;
    line-height: 1.5;
  }
  .finding-evidence {
    margin-top: 10px;
    border-top: 1px solid var(--line);
    padding-top: 9px;
  }
  .finding-evidence ul {
    margin-top: 5px;
    list-style: none;
  }
  .finding-evidence li {
    overflow-wrap: anywhere;
  }
  .finding-limit {
    margin-top: 9px;
  }
  @media (max-width: 720px) {
    .finding-kv {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
