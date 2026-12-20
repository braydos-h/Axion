<script lang="ts">
  import { onDestroy } from 'svelte';
  import { ArrowRight, Info } from '@lucide/svelte';
  import VerdictBadge from './VerdictBadge.svelte';
  import { HTTP_COMPARISON, compareDemoPath } from '#lib/demo/content';
  import type { CompareProfile } from '#lib/demo/types';
  import { href } from '#lib/config/site';
  import { announce } from '#lib/utils/announce';

  let {
    profile = $bindable<CompareProfile>('inspection'),
    context = 'page',
    demoLink = false,
    showContextNote = true,
    onprofilechange
  }: {
    profile?: CompareProfile;
    context?: string;
    demoLink?: boolean;
    showContextNote?: boolean;
    onprofilechange?: (next: CompareProfile) => void;
  } = $props();

  const model = HTTP_COMPARISON;
  const radioName = $derived(`http-compare-profile-${context}`);
  const active = $derived(model.profiles[profile]);
  const demoHref = $derived(
    compareDemoPath('dns-http', { flow: 'http', step: 'policy', compare: true, profile })
  );

  let flash = $state(false);
  let flashTimer: ReturnType<typeof setTimeout> | undefined;

  onDestroy(() => {
    if (flashTimer) clearTimeout(flashTimer);
  });

  function choose(next: CompareProfile) {
    if (next === profile) return;
    profile = next;
    flash = true;
    if (flashTimer) clearTimeout(flashTimer);
    flashTimer = setTimeout(() => {
      flash = false;
    }, 700);
    onprofilechange?.(next);
    const selected = model.profiles[next];
    announce(
      `${selected.label} selected. Matched rule ${selected.rule}. Action ${selected.action}. ${selected.effect}.`
    );
  }
</script>

<div class="http-compare">
  <div class="request-side">
    <div class="mini-label">
      <span>Same HTTP sample</span>
      <span class="mono">benign_http.pcap</span>
    </div>
    <div class="request-card">
      <div class="endpoints">
        <span class="endpoint">
          <span class="endpoint-label">Client</span>
          <code>{model.request.client}</code>
        </span>
        <ArrowRight size={16} strokeWidth={1.8} aria-hidden="true" />
        <span class="endpoint endpoint--right">
          <span class="endpoint-label">Server</span>
          <code>{model.request.server}</code>
        </span>
      </div>
      <div class="request-lines" aria-label="Observed HTTP request">
        <div class="request-line">
          <span class="method">{model.request.method}</span>
          <span>{model.request.target}</span>
          <span class="version">{model.request.version}</span>
        </div>
        <div class="request-line">
          <span class="header-name">Host:</span>
          <span>{model.request.host}</span>
        </div>
      </div>
    </div>
    <p class="request-note">
      The client, server, request line and Host header stay identical. Switching profiles changes only the
      policy-dependent fields.
    </p>
  </div>

  <div class="profile-side">
    <fieldset class="profile-fieldset">
      <legend class="mini-label">Policy profile</legend>
      <div class="profile-options">
        <label class="profile-option" class:selected={profile === 'inspection'}>
          <input
            type="radio"
            name={radioName}
            value="inspection"
            checked={profile === 'inspection'}
            onchange={() => choose('inspection')}
          />
          <span class="radio-dot" aria-hidden="true"></span>
          <span class="option-text">
            <span class="option-title">Inspection</span>
            <span class="option-sub mono">demo-monitor-http</span>
          </span>
        </label>
        <label class="profile-option" class:selected={profile === 'enforcement'}>
          <input
            type="radio"
            name={radioName}
            value="enforcement"
            checked={profile === 'enforcement'}
            onchange={() => choose('enforcement')}
          />
          <span class="radio-dot" aria-hidden="true"></span>
          <span class="option-text">
            <span class="option-title">Enforcement example</span>
            <span class="option-sub mono">log-http-requests</span>
          </span>
        </label>
      </div>
    </fieldset>

    <dl class="compare-fields" aria-label={`Result for the ${active.label} profile`}>
      <div class="compare-row" class:flash>
        <dt>Matched rule</dt>
        <dd><code>{active.rule}</code></dd>
      </div>
      <div class="compare-row" class:flash>
        <dt>Action</dt>
        <dd><VerdictBadge action={active.action} /></dd>
      </div>
      <div class="compare-row compare-row--stack" class:flash>
        <dt>Why it matched</dt>
        <dd class="reason">{active.reason}</dd>
      </div>
      <div class="compare-row">
        <dt>Actual effect in demo</dt>
        <dd class="effect">No packets dropped</dd>
      </div>
    </dl>

    {#if showContextNote}
      <p class="context-note">
        <Info size={15} strokeWidth={1.8} aria-hidden="true" />
        <span>
          Both profiles are built-in demo examples running in monitor mode. There is no Apply action here and
          no packet is dropped.
        </span>
      </p>
    {/if}

    {#if demoLink}
      <div class="compare-actions">
        <a class="link-arrow" href={demoHref}>
          Open this comparison in Demo Lab
          <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
        </a>
        <a class="subtle-link" href={href('/docs/rules/#precedence')}>Rule precedence</a>
      </div>
    {/if}
  </div>
</div>

<style>
  .http-compare {
    display: grid;
    grid-template-columns: minmax(0, 0.86fr) minmax(0, 1.14fr);
    gap: clamp(20px, 2.6vw, 32px);
    padding: clamp(18px, 2.4vw, 28px);
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    box-shadow: var(--shadow-panel);
  }

  .mini-label {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 10px;
    padding: 0;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .mini-label .mono {
    letter-spacing: 0.02em;
    text-transform: none;
    color: var(--secondary);
    font-size: 11.5px;
  }

  .request-card {
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
    overflow: hidden;
  }

  .endpoints {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    color: var(--secondary);
  }

  .endpoint {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .endpoint--right {
    text-align: right;
  }

  .endpoint-label {
    font-family: var(--mono);
    font-size: 10.5px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--secondary);
  }

  .endpoint code {
    color: var(--text);
    font-family: var(--mono);
    font-size: 12.5px;
    font-weight: 500;
    white-space: nowrap;
  }

  .request-lines {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 14px;
    font-family: var(--mono);
    font-size: 13.5px;
    line-height: 1.45;
    color: var(--text);
    overflow-x: auto;
  }

  .request-line {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    white-space: nowrap;
  }

  .method {
    color: var(--accent);
    font-weight: 500;
  }

  .version,
  .header-name {
    color: var(--secondary);
  }

  .request-note {
    margin-top: 12px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.55;
  }

  .profile-fieldset {
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }

  .profile-fieldset legend {
    padding: 0;
  }

  .profile-options {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }

  .profile-option {
    position: relative;
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: 58px;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--bg);
    cursor: pointer;
    transition:
      border-color var(--motion-quick) var(--easing),
      background-color var(--motion-quick) var(--easing);
  }

  .profile-option:hover {
    border-color: var(--edge);
    background: var(--panel);
  }

  .profile-option.selected {
    border-color: var(--accent);
    background: var(--selected);
  }

  .profile-option:focus-within {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .profile-option input {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    margin: 0;
    opacity: 0;
    cursor: pointer;
  }

  .radio-dot {
    position: relative;
    flex: none;
    width: 16px;
    height: 16px;
    border: 1.5px solid var(--edge);
    border-radius: 50%;
    background: var(--panel);
  }

  .profile-option.selected .radio-dot {
    border-color: var(--accent);
  }

  .profile-option.selected .radio-dot::after {
    content: '';
    position: absolute;
    inset: 3px;
    border-radius: 50%;
    background: var(--accent);
  }

  .option-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .option-title {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    line-height: 1.25;
  }

  .option-sub {
    color: var(--secondary);
    font-size: 11.5px;
    overflow-wrap: anywhere;
  }

  .compare-fields {
    margin: 0;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--bg);
    overflow: hidden;
  }

  .compare-row {
    display: grid;
    grid-template-columns: minmax(120px, 0.8fr) minmax(0, 1.2fr);
    align-items: center;
    gap: 12px;
    padding: 10px 13px;
    transition: background-color var(--motion-change) var(--easing);
  }

  .compare-row + .compare-row {
    border-top: 1px solid var(--border);
  }

  .compare-row--stack {
    align-items: start;
  }

  .compare-row.flash {
    background: var(--accent-soft);
  }

  .compare-row dt {
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.4;
  }

  .compare-row dd {
    margin: 0;
    color: var(--text);
    font-size: 13.5px;
    line-height: 1.45;
    text-align: right;
    min-width: 0;
  }

  .compare-row dd code {
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
    overflow-wrap: anywhere;
  }

  .compare-row dd.reason {
    color: var(--body);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .compare-row dd.effect {
    color: var(--allow);
    font-weight: 500;
  }

  .context-note {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin-top: 13px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .context-note :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--secondary);
  }

  .compare-actions {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px 18px;
    flex-wrap: wrap;
    margin-top: 14px;
  }

  .subtle-link {
    color: var(--secondary);
    font-size: 13px;
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .subtle-link:hover {
    color: var(--accent-hover);
  }

  @media (max-width: 880px) {
    .http-compare {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 520px) {
    .endpoints {
      flex-direction: column;
      align-items: flex-start;
      gap: 8px;
    }

    .endpoints > :global(svg) {
      display: none;
    }

    .endpoint--right {
      text-align: left;
    }

    .profile-options {
      grid-template-columns: minmax(0, 1fr);
    }

    .compare-row {
      grid-template-columns: minmax(0, 1fr);
      gap: 4px;
    }

    .compare-row dd {
      text-align: left;
    }
  }

  @media (max-width: 360px) {
    .endpoints {
      flex-direction: column;
      align-items: flex-start;
    }

    .endpoint--right {
      text-align: left;
    }

    .endpoints > :global(svg) {
      display: none;
    }
  }
</style>
