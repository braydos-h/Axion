<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowLeft,
    ArrowRight,
    Check,
    CheckCircle2,
    Copy,
    Eye,
    EyeOff,
    KeyRound,
    Lock,
    Network,
    Plug,
    RefreshCw,
    Router,
    ShieldCheck,
    Sparkles,
    TriangleAlert,
    Waypoints,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { router } from '../lib/router.svelte';
  import {
    backendLabel,
    enforcementBlockedReason,
    generateManagementToken,
    initialBackend,
    interfaceLabel,
    interfaceRecommendationReason,
    privateBind,
    recommendInterface,
    sshForwardCommand,
  } from '../lib/setup';
  import {
    READINESS_STATE_GUIDE,
    configuredEffectiveLabel,
    formatLastPacket,
    formatScopeDirections,
    modeLabel,
    readinessStateMeta,
    restartPendingReasons,
    visibilityResultView,
  } from '../lib/readiness';
  import type {
    Readiness,
    ReadinessTestResult,
    SetupApplyResult,
    SetupStatus,
  } from '../lib/types';

  const steps = [
    { id: 'welcome', label: 'Welcome', title: 'Your sensor, configured in the browser', blurb: 'The installer only put the binary and service in place. Everything else happens here.' },
    { id: 'traffic', label: 'Traffic', title: 'Choose what Axion should watch', blurb: 'Pick the interface and capture backend. API-only is an explicit choice and inspects no traffic.' },
    { id: 'access', label: 'Access & mode', title: 'Decide how Axion runs and who can manage it', blurb: 'Monitor is safe by default. Secure the console before exposing it beyond loopback.' },
    { id: 'extras', label: 'Optional', title: 'Optional services', blurb: 'WireGuard can bring remote client traffic into the DPI pipeline. Pi-hole adds DNS visibility.' },
    { id: 'review', label: 'Finish', title: 'Review and start', blurb: 'Axion will write the configuration, start the data path and open the console.' },
  ] as const;

  let status = $state<SetupStatus | null>(null);
  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let view = $state<'quick' | 'advanced' | 'result' | 'cancelled'>('quick');
  let step = $state(0);

  let iface = $state('');
  let backend = $state('auto');
  let promiscuous = $state(true);

  let mode = $state('monitor');
  let dryRun = $state(false);
  let tokenEnabled = $state(true);
  let token = $state('');
  let tokenVisible = $state(false);
  let apiBind = $state('127.0.0.1:8787');

  let wireguardEnabled = $state(false);
  let wireguardEndpoint = $state('');
  let wireguardNat = $state(true);

  let piholeEnabled = $state(false);
  let piholeUrl = $state('');
  let piholePassword = $state('');

  let applying = $state(false);
  let applyError = $state<string | null>(null);
  let result = $state<SetupApplyResult | null>(null);
  let loginAfterSetup = $state<boolean | null>(null);
  let copied = $state(false);
  let sshCopied = $state(false);
  let advancedSshCopied = $state(false);
  let resultSshCopied = $state(false);
  let appliedToken = $state('');
  let appliedTokenEnabled = $state(false);
  let appliedViaQuick = $state(false);

  let readiness = $state<Readiness | null>(null);
  let readinessError = $state<string | null>(null);
  let readinessLoading = $state(false);
  let visibilityChecking = $state(false);
  let visibilityResult = $state<ReadinessTestResult | null>(null);
  let visibilityError = $state<string | null>(null);

  function hostFromLocation(): string {
    try {
      if (typeof window === 'undefined') return 'HOST';
      const host = window.location.hostname;
      if (!host || ['localhost', '127.0.0.1', '::1', '[::1]'].includes(host)) return 'HOST';
      return host;
    } catch {
      return 'HOST';
    }
  }

  const selectedInterface = $derived(
    status?.interfaces.find((entry) => entry.name === iface) ?? null,
  );
  const recommended = $derived(
    status ? recommendInterface(status.interfaces, status.current.interface, status.required) : null,
  );
  const recommendedReason = $derived(
    status ? interfaceRecommendationReason(recommended, status.interfaces) : '',
  );
  const quickBackend = $derived(
    status ? initialBackend(status.current.backend, status.required) : 'auto',
  );
  const quickBind = $derived(status ? privateBind(status.current.api_bind) : '127.0.0.1:8787');
  const quickSshCommand = $derived(sshForwardCommand(quickBind, hostFromLocation()));
  const advancedSshCommand = $derived(sshForwardCommand(apiBind, hostFromLocation()));
  const resultSshCommand = $derived(
    readiness?.ssh_forward_command ||
      sshForwardCommand(readiness?.console_url?.replace(/^https?:\/\//, '').replace(/\/$/, '') || quickBind, hostFromLocation()),
  );
  const resultConsoleUrl = $derived(
    readiness?.console_url || `http://${quickBind}/`,
  );
  const enforceBlocked = $derived(
    status ? enforcementBlockedReason(status.capabilities) : null,
  );
  const bindChanged = $derived(
    !!status && apiBind.trim() !== status.current.api_bind,
  );
  const tokenInvalid = $derived(
    tokenEnabled && token.trim().length > 0 && token.trim().length < 12,
  );
  const canContinue = $derived.by(() => {
    if (!status) return false;
    if (step === 1) return !!iface.trim();
    if (step === 2) return !tokenEnabled || (token.trim().length >= 12 && !!apiBind.trim());
    return true;
  });

  const stateMeta = $derived(readiness ? readinessStateMeta(readiness.state) : null);
  const visibilityView = $derived(visibilityResultView(visibilityResult));
  const readyHeading = $derived.by(() => {
    switch (readiness?.state) {
      case 'enforcing':
        return 'Axion is enforcing policy.';
      case 'inline_dry_run':
        return 'Axion is evaluating policy in dry-run.';
      case 'degraded':
        return 'Configuration saved — visibility degraded.';
      case 'api_only':
        return 'Axion is running API-only (no traffic inspected).';
      case 'monitoring':
        return 'Axion is monitoring.';
      default:
        return readiness?.ready ? 'Axion is monitoring.' : 'Configuration saved — checking readiness';
    }
  });

  async function retrySignIn() {
    if (!appliedToken) return;
    loginAfterSetup = await session.login(appliedToken);
  }
  const restartReasons = $derived.by(() => {
    if (result?.restart_required?.length) return result.restart_required;
    return restartPendingReasons(readiness);
  });
  const restartPending = $derived(
    !!readiness?.restart_pending || (result?.restart_required?.length ?? 0) > 0,
  );
  const configuredModeText = $derived(
    readiness
      ? modeLabel(readiness.mode_configured ?? readiness.configured_mode, readiness.dry_run_configured)
      : '',
  );
  const effectiveModeText = $derived(
    readiness
      ? modeLabel(readiness.mode_effective ?? readiness.effective_mode, readiness.dry_run_effective)
      : '',
  );
  const modeComparison = $derived(
    readiness
      ? configuredEffectiveLabel(
          readiness.mode_configured ?? readiness.configured_mode,
          readiness.mode_effective ?? readiness.effective_mode,
          readiness.dry_run_configured,
          readiness.dry_run_effective,
        )
      : '',
  );

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (view === 'result' && result && !applying && !visibilityChecking) {
        void loadReadiness(true);
      }
    }, 4000);
    return () => window.clearInterval(timer);
  });

  async function load() {
    loading = true;
    loadError = null;
    try {
      const value = await apiFetch<SetupStatus>('/api/v1/setup');
      status = value;
      backend = initialBackend(value.current.backend, value.required);
      const chosen = recommendInterface(value.interfaces, value.current.interface, value.required);
      iface = chosen?.name ?? value.current.interface ?? '';
      promiscuous = value.required ? true : value.current.promiscuous;
      mode = value.current.mode === 'enforce' ? 'monitor' : value.current.mode || 'monitor';
      apiBind = value.current.api_bind || '127.0.0.1:8787';
      piholeUrl = value.current.pihole_url || '';
      wireguardEnabled = value.current.wireguard_enabled;
      piholeEnabled = value.current.pihole_enabled;
      token = generateManagementToken();
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Could not load setup state';
    } finally {
      loading = false;
    }
  }

  async function loadReadiness(silent = false) {
    if (!silent) readinessLoading = true;
    try {
      readiness = await apiFetch<Readiness>('/api/v1/readiness');
      readinessError = null;
    } catch (err) {
      readinessError = err instanceof Error ? err.message : 'Unable to load readiness status';
    } finally {
      readinessLoading = false;
    }
  }

  function next() {
    if (step < steps.length - 1 && canContinue) step += 1;
  }

  function back() {
    if (step > 0) step -= 1;
  }

  function regenerateToken() {
    token = generateManagementToken();
    tokenVisible = true;
    copied = false;
  }

  async function copyToken() {
    try {
      await navigator.clipboard.writeText(token);
      copied = true;
      window.setTimeout(() => (copied = false), 1500);
    } catch {
      copied = false;
    }
  }

  async function copyAppliedToken() {
    try {
      await navigator.clipboard.writeText(appliedToken);
      copied = true;
      window.setTimeout(() => (copied = false), 1500);
    } catch {
      copied = false;
    }
  }

  async function copyQuickSsh() {
    try {
      await navigator.clipboard.writeText(quickSshCommand);
      sshCopied = true;
      window.setTimeout(() => (sshCopied = false), 1500);
    } catch {
      sshCopied = false;
    }
  }

  async function copyAdvancedSsh() {
    try {
      await navigator.clipboard.writeText(advancedSshCommand);
      advancedSshCopied = true;
      window.setTimeout(() => (advancedSshCopied = false), 1500);
    } catch {
      advancedSshCopied = false;
    }
  }

  async function copyResultSsh() {
    try {
      await navigator.clipboard.writeText(resultSshCommand);
      resultSshCopied = true;
      window.setTimeout(() => (resultSshCopied = false), 1500);
    } catch {
      resultSshCopied = false;
    }
  }

  async function applyQuickMonitor() {
    if (!status || applying || !status.config_writable || !status.allowed) return;
    const chosenIface = recommended?.name ?? iface.trim();
    if (!chosenIface) {
      applyError = 'No capture interface is available. Choose one in Advanced setup.';
      return;
    }
    applying = true;
    applyError = null;
    try {
      const quickToken = token.trim();
      const payload = {
        interface: chosenIface,
        backend: quickBackend === 'none' ? 'auto' : quickBackend,
        promiscuous: true,
        mode: 'monitor',
        dry_run: false,
        api_bind: quickBind,
        api_token: quickToken,
        wireguard: { enabled: false },
        pihole: { enabled: false },
      };
      const response = await apiFetch<SetupApplyResult>('/api/v1/setup/apply', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      appliedToken = quickToken;
      appliedTokenEnabled = true;
      appliedViaQuick = true;
      result = response;
      if (quickToken) loginAfterSetup = await session.login(quickToken);
      view = 'result';
      visibilityResult = null;
      visibilityError = null;
      await loadReadiness();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      applyError = err instanceof Error ? err.message : 'Quick Monitor could not be applied';
    } finally {
      applying = false;
    }
  }

  async function apply() {
    if (!status || applying || !status.config_writable) return;
    applying = true;
    applyError = null;
    try {
      const payload = {
        interface: iface.trim(),
        backend,
        promiscuous,
        mode,
        dry_run: mode === 'enforce' ? dryRun : false,
        api_bind: apiBind.trim(),
        api_token: tokenEnabled ? token.trim() : '',
        wireguard: {
          enabled: wireguardEnabled,
          endpoint_host: wireguardEndpoint.trim(),
          nat: wireguardNat,
        },
        pihole: {
          enabled: piholeEnabled,
          url: piholeUrl.trim(),
          password: piholePassword,
        },
      };
      const response = await apiFetch<SetupApplyResult>('/api/v1/setup/apply', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      appliedToken = tokenEnabled ? token.trim() : '';
      appliedTokenEnabled = tokenEnabled;
      appliedViaQuick = false;
      result = response;
      if (tokenEnabled && token.trim()) {
        loginAfterSetup = await session.login(token.trim());
      }
      view = 'result';
      visibilityResult = null;
      visibilityError = null;
      await loadReadiness();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      applyError = err instanceof Error ? err.message : 'Setup could not be applied';
    } finally {
      applying = false;
    }
  }

  async function runVisibilityCheck() {
    if (visibilityChecking) return;
    visibilityChecking = true;
    visibilityError = null;
    visibilityResult = null;
    try {
      visibilityResult = await apiFetch<ReadinessTestResult>('/api/v1/readiness/test', {
        method: 'POST',
      });
    } catch (err) {
      visibilityError = err instanceof Error ? err.message : 'Visibility check could not run';
    } finally {
      visibilityChecking = false;
    }
    await loadReadiness(true);
  }

  function openDashboard() {
    session.setupRequired = false;
    router.navigate('overview');
  }

  const modeSummary = $derived(
    mode === 'enforce'
      ? `Inline enforcement${dryRun ? ' (dry run)' : ''}`
      : 'Passive monitor',
  );
</script>

<div class="setup-shell">
  <aside class="setup-brand">
    <div class="brand" style="padding: 0">
      <div class="brand-mark">
        <svg width="24" height="24" viewBox="0 0 64 64" aria-hidden="true">
          <path d="M14 42 L29 18 L39 34 L50 20" fill="none" stroke="var(--accent)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />
          <circle cx="39" cy="34" r="5" fill="var(--warn)" />
        </svg>
      </div>
      <div>
        <div class="brand-name">AXION</div>
        <div class="brand-sub">First boot setup</div>
      </div>
    </div>

    <div class="setup-hero">
      <span class="badge accent"><Sparkles size={12} /> One-time setup</span>
      <h1>Bring your sensor online without touching a config file.</h1>
      <p>Quick Monitor picks a safe private default. Advanced exposes every interface, backend, access and optional-service setting.</p>
    </div>

    <ol class="setup-steps" aria-label="Advanced setup progress">
      {#each steps as entry, index (entry.id)}
        <li class:active={view === 'advanced' && index === step} class:done={view === 'result' || (view === 'advanced' && index < step)}>
          <span class="step-dot">
            {#if view === 'result' || (view === 'advanced' && index < step)}<Check size={13} />{:else}{index + 1}{/if}
          </span>
          <span>
            <strong>{entry.label}</strong>
            <small>{entry.title}</small>
          </span>
        </li>
      {/each}
    </ol>

    <div class="setup-brand-foot">
      <Router size={14} />
      <span>Setup mutations are accepted only from loopback until a management token exists.</span>
    </div>
  </aside>

  <main class="setup-main">
    {#if loading}
      <div class="setup-card panel">
        <div class="row muted"><span class="spinner"></span> Reading first-boot state…</div>
      </div>
    {:else if loadError}
      <div class="setup-card panel">
        <div class="notice danger" role="alert">{loadError}</div>
        <button class="btn outline" type="button" onclick={() => void load()}>
          <RefreshCw size={14} /> Retry
        </button>
      </div>
    {:else if view === 'result' && result && status}
      <div class="setup-card panel status-card">
        <header class="status-head">
          <div class="success-mark"><CheckCircle2 size={32} /></div>
          <div>
            <span class="eyebrow">Setup applied</span>
            <h2>{readyHeading}</h2>
            <p class="muted">
              This status card is driven by <span class="code-inline">GET /api/v1/readiness</span>. A running API or saved config alone does not prove packets are reaching the engine.
            </p>
          </div>
        </header>

        {#if restartPending}
          <div class="notice warn" role="status">
            <TriangleAlert size={15} />
            <div class="grow">
              <strong>Restart pending.</strong> {restartReasons.length ? restartReasons.join('; ') : 'Configured mode differs from the effective mode.'}
              Restart Axion to apply the configured mode/access changes.
            </div>
          </div>
        {/if}
        {#if bindChanged}
          <div class="notice warn">
            The console bind address was saved, but the running listener keeps the old address until Axion restarts.
          </div>
        {/if}
        {#if tokenEnabled && loginAfterSetup === false}
          <div class="notice warn">
            Setup is complete, but the console could not sign you in automatically. Use the management token you saved.
            <button class="btn small" type="button" onclick={() => void retrySignIn()} disabled={!appliedToken}>Sign in with this token</button>
          </div>
        {:else if appliedTokenEnabled && loginAfterSetup}
          <div class="notice info">
            Signed in with the management token. Store it safely — it is shown here for copying and stored in the config file, not hashed.
          </div>
        {:else if !appliedTokenEnabled}
          <div class="notice info">
            The console stays read-only until you configure a management token in System → Configuration.
          </div>
        {/if}

        {#if readinessError}
          <div class="notice warn">
            <TriangleAlert size={15} />
            <div class="grow">Readiness unavailable: {readinessError} <button class="btn small" type="button" onclick={() => void loadReadiness()}>Retry</button></div>
          </div>
        {/if}

        <div class="status-state-row">
          <div>
            <div class="kpi-label">Readiness state</div>
            {#if stateMeta}
              <div class="row wrap mt-8">
                <span class="badge {stateMeta.tone}">{stateMeta.label}</span>
                <span class="small muted">{stateMeta.description}</span>
              </div>
            {:else}
              <div class="row muted mt-8"><span class="spinner"></span> Loading readiness…</div>
            {/if}
          </div>
          <div class="row wrap">
            <button class="btn" type="button" onclick={() => void loadReadiness()} disabled={readinessLoading}>
              {#if readinessLoading}<span class="spinner"></span>{:else}<RefreshCw size={14} />{/if} Refresh status
            </button>
            <button class="btn primary" type="button" onclick={openDashboard}>
              Open dashboard <ArrowRight size={14} />
            </button>
          </div>
        </div>

        {#if readiness}
          <div class="status-grid">
            <div>
              <span class="muted small">Version</span>
              <strong class="mono">Axion {readiness.version || status.version}</strong>
            </div>
            <div>
              <span class="muted small">Configured mode</span>
              <strong>{configuredModeText}{restartPending ? ' · restart pending' : ''}</strong>
            </div>
            <div>
              <span class="muted small">Effective mode</span>
              <strong>{effectiveModeText}</strong>
            </div>
            <div>
              <span class="muted small">Interface / backend</span>
              <strong class="mono wrap-any">{readiness.interface} · {readiness.backend}</strong>
            </div>
            <div>
              <span class="muted small">Capture source</span>
              <strong class="mono wrap-any">{readiness.capture_source || 'none'}</strong>
            </div>
            <div>
              <span class="muted small">Last packet</span>
              <strong>{formatLastPacket(readiness)}</strong>
            </div>
            <div>
              <span class="muted small">Observed scope</span>
              <strong class="small">
                {formatScopeDirections(readiness.observed_scope)} ·
                {readiness.observed_scope.promiscuous ? ' promiscuous' : ' host-addressed'} ·
                gateway {readiness.observed_scope.gateway ? 'forwarding' : 'not forwarding'}
              </strong>
            </div>
            <div>
              <span class="muted small">Console URL</span>
              <strong class="mono wrap-any">{readiness.console_url || resultConsoleUrl}</strong>
            </div>
          </div>

          <div class="card next-action">
            <div class="kpi-label">Next action</div>
            <p class="mt-8">{readiness.next_action}</p>
          </div>

          {#if !readiness.observed_scope.gateway && readiness.state !== 'api_only'}
            <div class="notice warn">
              <TriangleAlert size={15} />
              <span>This host is not forwarding IPv4 packets (net.ipv4.ip_forward=0). Traffic between other hosts that never traverses this host cannot be observed; a remote VPS only sees traffic that passes through it.</span>
            </div>
          {/if}
          {#if readiness.warnings.length > 0}
            <div class="stack tight">
              {#each readiness.warnings as warning}
                <div class="notice warn"><TriangleAlert size={14} /><span>{warning}</span></div>
              {/each}
            </div>
          {/if}

          <div class="scope-grid">
            <div class="card">
              <div class="kpi-label">Observed scope &amp; limits</div>
              <dl class="kv mt-8">
                <dt>Interface</dt><dd class="mono">{readiness.observed_scope.interface}</dd>
                <dt>Directions</dt><dd>{formatScopeDirections(readiness.observed_scope)}</dd>
                <dt>Outgoing</dt><dd>{readiness.observed_scope.include_outgoing ? 'included' : 'not included'}</dd>
                <dt>Promiscuous</dt><dd>{readiness.observed_scope.promiscuous ? 'on' : 'off'}</dd>
                <dt>Gateway</dt><dd>{readiness.observed_scope.gateway ? 'IPv4 forwarding enabled' : 'IPv4 forwarding disabled'}</dd>
                <dt>WireGuard tunnel</dt><dd class="mono">{readiness.observed_scope.wireguard_tunnel ?? 'none'}</dd>
                <dt>Packets / bytes</dt><dd class="mono">{readiness.packets_total.toLocaleString()} / {readiness.bytes_total.toLocaleString()}</dd>
                <dt>Loss counters</dt><dd class="mono">cap {readiness.capture_drops} · queue {readiness.queue_drops} · err {readiness.enforcement_errors} · budget {readiness.budget_exhaustions}</dd>
              </dl>
            </div>
            <div class="card">
              <div class="kpi-label">Run visibility check</div>
              <p class="small muted mt-8">
                Sends a harmless UDP probe on the selected path and reports whether packets reach the engine. Works without a token on loopback.
              </p>
              <div class="row wrap mt-12">
                <button class="btn primary small" type="button" onclick={() => void runVisibilityCheck()} disabled={visibilityChecking || !readiness.traffic_check_available}>
                  {#if visibilityChecking}<span class="spinner"></span>{:else}<ShieldCheck size={14} />{/if}
                  {visibilityChecking ? 'Checking…' : 'Run visibility check'}
                </button>
                {#if !readiness.traffic_check_available}
                  <span class="small muted">No active capture/inline path to test yet.</span>
                {/if}
              </div>
              {#if visibilityError}
                <div class="notice danger small mt-12"><TriangleAlert size={14} /><span>{visibilityError}</span></div>
              {/if}
              {#if visibilityView}
                <div class="notice {visibilityView.tone} small mt-12" role="status">
                  <div>
                    <strong>{visibilityView.title}</strong>
                    <div class="mt-4">{visibilityView.detail}</div>
                    {#if visibilityResult?.packets_delta !== undefined || visibilityResult?.bytes_delta !== undefined || visibilityResult?.datagrams_sent !== undefined}
                      <div class="mono small mt-4">
                        traversed={String(visibilityResult?.traversed ?? false)} · packets_delta={visibilityResult?.packets_delta ?? '—'} · bytes_delta={visibilityResult?.bytes_delta ?? '—'} · datagrams_sent={visibilityResult?.datagrams_sent ?? '—'}
                      </div>
                    {/if}
                    {#if visibilityView.recovery.length > 0}
                      <ul class="stack tight small mt-8">
                        {#each visibilityView.recovery as tip}<li>› {tip}</li>{/each}
                      </ul>
                    {/if}
                  </div>
                </div>
              {/if}
              <details class="mt-12">
                <summary class="small muted" style="cursor: pointer">Readiness checks ({readiness.checks.length})</summary>
                <div class="stack tight mt-8">
                  {#each readiness.checks as check (check.id)}
                    <div class="row top" style="gap: 6px">
                      <span class="badge {check.status === 'pass' ? 'ok' : check.status === 'warn' ? 'warn' : check.status === 'fail' ? 'danger' : ''}">{check.status}</span>
                      <div class="grow small"><span class="mono">{check.id}</span> — {check.detail}</div>
                    </div>
                  {/each}
                </div>
              </details>
            </div>
          </div>

          <div class="section-title">Explicit readiness states</div>
          <div class="state-guide">
            {#each READINESS_STATE_GUIDE as entry (entry.state)}
              <div class="state-guide-item {readiness.state === entry.state ? 'current' : ''}">
                <div class="row wrap"><span class="badge {entry.tone}">{entry.label}</span>{#if readiness.state === entry.state}<span class="small muted">current</span>{/if}</div>
                <div class="small muted mt-4">{entry.description}</div>
              </div>
            {/each}
          </div>
          <div class="small muted">Mode: {modeComparison}.</div>

          <div class="access-grid mt-12">
            <div class="card">
              <div class="kpi-label"><Router size={13} /> Console access</div>
              <p class="small mt-8">Open <a href={resultConsoleUrl} class="mono">{resultConsoleUrl}</a> on the Axion host. From your workstation, forward the loopback port:</p>
              <div class="ssh-box">
                <code class="mono">{resultSshCommand}</code>
                <button class="btn ghost icon small" type="button" aria-label="Copy SSH forwarding command" title="Copy SSH forwarding command" onclick={() => void copyResultSsh()}>
                  {#if resultSshCopied}<Check size={14} />{:else}<Copy size={14} />{/if}
                </button>
              </div>
              <p class="hint mt-8">Replace <span class="code-inline">HOST</span> with your server alias/address. If local port 8787 is busy, change only the first port, e.g. <span class="code-inline">127.0.0.1:8788:127.0.0.1:8787</span>.</p>
            </div>
            {#if appliedToken}
              <div class="card">
                <div class="kpi-label"><KeyRound size={13} /> Management token</div>
                <p class="small muted mt-8">Shown here so you can copy it. It is stored in the config file readable by root/the Axion service — not hashed.</p>
                <div class="token-row mt-8">
                  <input class="input mono" readonly type={tokenVisible ? 'text' : 'password'} value={appliedToken} aria-label="Applied management token" />
                  <button class="btn ghost icon" type="button" aria-label={tokenVisible ? 'Hide token' : 'Show token'} title={tokenVisible ? 'Hide token' : 'Show token'} onclick={() => (tokenVisible = !tokenVisible)}>
                    {#if tokenVisible}<EyeOff size={15} />{:else}<Eye size={15} />{/if}
                  </button>
                  <button class="btn ghost icon" type="button" aria-label="Copy management token" title="Copy management token" onclick={() => void copyAppliedToken()}>
                    {#if copied}<Check size={15} />{:else}<Copy size={15} />{/if}
                  </button>
                </div>
              </div>
            {/if}
          </div>
        {:else if readinessLoading}
          <div class="row muted mt-16"><span class="spinner"></span> Loading readiness…</div>
        {/if}

        <div class="row wrap between mt-16">
          <span class="small muted">Applied via {appliedViaQuick ? 'Quick Monitor' : 'Advanced setup'} · {result.capture.running ? `capture: ${result.capture.source}` : 'capture not running'} · {result.enforcement.running ? 'NFQUEUE attached' : 'blocking off'}</span>
          <button class="btn primary" type="button" onclick={openDashboard}>
            Open dashboard <ArrowRight size={14} />
          </button>
        </div>
      </div>
    {:else if view === 'cancelled'}
      <div class="setup-card panel">
        <header class="setup-card-head">
          <span class="eyebrow">Nothing changed</span>
          <h2>Setup cancelled</h2>
          <p class="muted">No configuration was written and no capture or enforcement was started. You can return to Quick Monitor or open Advanced setup when ready.</p>
        </header>
        <div class="row wrap">
          <button class="btn primary" type="button" onclick={() => (view = 'quick')}>Back to Quick Monitor</button>
          <button class="btn outline" type="button" onclick={() => { step = 0; view = 'advanced'; }}>Advanced setup</button>
        </div>
      </div>
    {:else if status && view === 'quick'}
      <div class="setup-card panel">
        <header class="setup-card-head">
          <span class="eyebrow">Recommended</span>
          <h2>Quick Monitor</h2>
          <p class="muted">One private passive sensor on this host. Nothing is saved or started until you confirm.</p>
        </header>

        {#if !status.allowed}
          <div class="notice warn">
            Setup must be finished from this host. Open <span class="code-inline">http://127.0.0.1:8787</span>
            on the Axion machine, or tunnel the port over SSH with the command below.
          </div>
        {/if}
        {#if !status.config_writable}
          <div class="notice danger">
            The configuration file is not writable by the Axion service. Fix <span class="code-inline">/etc/axion</span>
            permissions or the systemd <span class="code-inline">ReadWritePaths</span> setting before continuing.
          </div>
        {/if}
        {#if applyError}
          <div class="notice danger" role="alert"><TriangleAlert size={15} /><span>{applyError}</span></div>
        {/if}

        <div class="quick-grid">
          <article class="quick-feature">
            <div class="row between wrap">
              <span class="kpi-label"><Network size={13} /> Capture interface</span>
              {#if recommended}<span class="badge accent">recommended</span>{/if}
            </div>
            {#if recommended}
              <strong class="quick-value mono">{interfaceLabel(recommended.name, recommended.operstate, [...recommended.ipv4, ...recommended.ipv6])}</strong>
              <p class="small muted">{recommendedReason}</p>
              <div class="small muted">Backend: {backendLabel(quickBackend)} · promiscuous mode on</div>
            {:else}
              <strong class="quick-value">No usable interface found</strong>
              <p class="small muted">{recommendedReason}</p>
              <div class="small muted">Use Advanced setup to review interfaces or choose API-only explicitly.</div>
            {/if}
          </article>

          <article class="quick-feature">
            <span class="kpi-label"><Router size={13} /> Dashboard access</span>
            <strong class="quick-value mono">http://{quickBind}/</strong>
            <p class="small muted">Private on loopback with a generated management token. From another machine, forward the port over SSH:</p>
            <div class="ssh-box">
              <code class="mono">{quickSshCommand}</code>
              <button class="btn ghost icon small" type="button" aria-label="Copy SSH forwarding command" title="Copy SSH forwarding command" onclick={() => void copyQuickSsh()}>
                {#if sshCopied}<Check size={14} />{:else}<Copy size={14} />{/if}
              </button>
            </div>
            <p class="hint mt-8">Replace <span class="code-inline">HOST</span> with your server alias/address. If local port 8787 is busy, change only the first port, e.g. <span class="code-inline">127.0.0.1:8788:127.0.0.1:8787</span>. Do not expose the dashboard publicly.</p>
          </article>

          <article class="quick-feature">
            <span class="kpi-label"><CheckCircle2 size={13} /> Disk footprint</span>
            <strong class="quick-value">Binary + small state dir</strong>
            <p class="small muted">Axion installs its binary plus a small state/config directory for logs, audit records and bounded backups. Packet payloads are not persisted by default.</p>
          </article>

          <article class="quick-feature">
            <span class="kpi-label"><Lock size={13} /> Blocking</span>
            <strong class="quick-value">Off — passive monitor</strong>
            <p class="small muted">Quick Monitor only observes and classifies; it never drops packets. WireGuard ingress and Pi-hole are off. You can preview and enable policy later.</p>
          </article>
        </div>

        <div class="quick-actions">
          <button
            class="btn primary"
            type="button"
            onclick={() => void applyQuickMonitor()}
            disabled={applying || !status.config_writable || !status.allowed || !recommended}
          >
            {#if applying}<span class="spinner"></span>{:else}<ShieldCheck size={15} />{/if}
            {applying ? 'Applying Quick Monitor…' : 'Apply Quick Monitor'}
          </button>
          <button class="btn outline" type="button" onclick={() => { step = 0; view = 'advanced'; }} disabled={applying}>
            Advanced setup
          </button>
          <button class="btn ghost" type="button" onclick={() => (view = 'cancelled')} disabled={applying}>
            Cancel
          </button>
        </div>
        <p class="hint mt-12">
          Confirming writes the config with a generated management token, starts passive capture on the recommended interface and opens the readiness status card. The token is shown after setup so you can copy it; it is stored in the config file readable by root/the service, not hashed.
        </p>
      </div>
    {:else if status}
      <div class="setup-card panel">
        <header class="setup-card-head">
          <div class="row wrap between">
            <span class="eyebrow">Advanced · Step {step + 1} of {steps.length}</span>
            <button class="btn ghost small" type="button" onclick={() => (view = 'quick')} disabled={applying}>
              <ArrowLeft size={13} /> Quick Monitor
            </button>
          </div>
          <h2>{steps[step].title}</h2>
          <p class="muted">{steps[step].blurb}</p>
        </header>

        {#if !status.allowed}
          <div class="notice warn">
            Setup must be finished from this host. Open <span class="code-inline">http://127.0.0.1:8787</span>
            on the Axion machine, or tunnel the port over SSH. Use <span class="code-inline">{advancedSshCommand}</span> (change the first port if 8787 is busy).
          </div>
        {/if}
        {#if !status.config_writable}
          <div class="notice danger">
            The configuration file is not writable by the Axion service. Fix <span class="code-inline">/etc/axion</span>
            permissions or the systemd <span class="code-inline">ReadWritePaths</span> setting before continuing.
          </div>
        {/if}

        <div class="setup-body">
          {#if step === 0}
            <div class="welcome-grid">
              <article class="welcome-card">
                <span class="welcome-icon"><Network size={18} /></span>
                <h3>Pick your traffic source</h3>
                <p>AF_PACKET, libpcap or a WireGuard tunnel. Axion shows the interfaces it can see.</p>
              </article>
              <article class="welcome-card">
                <span class="welcome-icon"><KeyRound size={18} /></span>
                <h3>Secure the console</h3>
                <p>Generate a management token now, or stay read-only on loopback.</p>
              </article>
              <article class="welcome-card">
                <span class="welcome-icon"><Sparkles size={18} /></span>
                <h3>Start inspecting</h3>
                <p>No config editing or service restart needed for the data path.</p>
              </article>
            </div>
            <div class="setup-facts">
              <div><span class="muted small">Version</span><strong>Axion {status.version}</strong></div>
              <div><span class="muted small">Config</span><strong class="mono">{status.config_path}</strong></div>
              <div><span class="muted small">Interfaces</span><strong>{status.interfaces.length} discovered</strong></div>
              <div><span class="muted small">State</span><strong>{status.state_dir_available ? 'Writable' : 'Unavailable'}</strong></div>
            </div>
          {:else if step === 1}
            <div class="field">
              <label for="setup-interface">Capture interface</label>
              <select id="setup-interface" class="input" bind:value={iface}>
                {#each status.interfaces as entry (entry.name)}
                  <option value={entry.name}>{interfaceLabel(entry.name, entry.operstate, [...entry.ipv4, ...entry.ipv6])}</option>
                {/each}
              </select>
              {#if selectedInterface}
                <span class="hint">
                  MTU {selectedInterface.mtu} · MAC {selectedInterface.mac || 'n/a'}
                  {#if selectedInterface.is_loopback}· loopback interface{/if}
                  <br />{interfaceRecommendationReason(selectedInterface, status.interfaces)}
                </span>
              {/if}
            </div>
            <div class="field">
              <label for="setup-backend">Capture backend</label>
              <select id="setup-backend" class="input" bind:value={backend}>
                <option value="auto">Auto (AF_PACKET, then libpcap)</option>
                <option value="af_packet">AF_PACKET (native)</option>
                <option value="libpcap">libpcap</option>
                <option value="none">No capture (API only — explicit choice)</option>
              </select>
              <span class="hint">
                {backendLabel(backend)}.
                {#if !status.capabilities.cap_net_raw}This process lacks CAP_NET_RAW, so live capture will fail until the service runs with it.{/if}
              </span>
            </div>
            {#if backend === 'none'}
              <div class="notice warn" role="status">
                <TriangleAlert size={15} />
                <span><strong>API-only selected explicitly.</strong> The console and API will run, but no traffic is inspected and no blocking applies. Choose Auto or another capture backend to observe traffic.</span>
              </div>
            {/if}
            <label class="checkbox">
              <input type="checkbox" bind:checked={promiscuous} />
              Promiscuous mode (see traffic not addressed to this host)
            </label>
          {:else if step === 2}
            <div class="choice-grid">
              <button class="choice {mode === 'monitor' ? 'selected' : ''}" type="button" aria-pressed={mode === 'monitor'} onclick={() => (mode = 'monitor')}>
                <span class="choice-icon"><ShieldCheck size={18} /></span>
                <strong>Passive monitor</strong>
                <span class="muted small">Observe and classify traffic. Never blocks packets.</span>
              </button>
              <button
                class="choice {mode === 'enforce' ? 'selected' : ''}"
                type="button"
                aria-pressed={mode === 'enforce'}
                disabled={!!enforceBlocked}
                onclick={() => (mode = 'enforce')}
              >
                <span class="choice-icon"><Lock size={18} /></span>
                <strong>Inline enforcement</strong>
                <span class="muted small">{enforceBlocked ?? 'Bind NFQUEUE and apply policy verdicts. Requires queue rules.'}</span>
              </button>
            </div>
            {#if mode === 'enforce'}
              <div class="notice warn">
                Install NFQUEUE rules first (<span class="code-inline">sudo scripts/install-nfqueue.sh fail-open 0</span>).
                Axion never edits your firewall rules.
              </div>
              <label class="checkbox">
                <input type="checkbox" bind:checked={dryRun} />
                Dry run first (evaluate policy, accept every packet)
              </label>
            {/if}

            <div class="panel inset">
              <div class="panel-head">
                <h3><KeyRound size={15} /> Console security</h3>
                <span class="badge {status.current.token_configured ? 'accent' : 'warn'}">{status.current.token_configured ? 'Token configured' : 'Read-only now'}</span>
              </div>
              <div class="panel-body stack">
                <label class="checkbox">
                  <input type="checkbox" bind:checked={tokenEnabled} />
                  Protect the console with a management token
                </label>
                {#if tokenEnabled}
                  <div class="field">
                    <label for="setup-token">Management token</label>
                    <div class="token-row">
                      <input
                        id="setup-token"
                        class="input mono"
                        type={tokenVisible ? 'text' : 'password'}
                        bind:value={token}
                        autocomplete="off"
                        spellcheck="false"
                      />
                      <button class="btn ghost icon" type="button" title={tokenVisible ? 'Hide token' : 'Show token'} aria-label={tokenVisible ? 'Hide token' : 'Show token'} onclick={() => (tokenVisible = !tokenVisible)}>
                        {#if tokenVisible}<EyeOff size={15} />{:else}<Eye size={15} />{/if}
                      </button>
                      <button class="btn ghost icon" type="button" title="Copy token" aria-label="Copy token" onclick={() => void copyToken()}>
                        {#if copied}<Check size={15} />{:else}<Copy size={15} />{/if}
                      </button>
                      <button class="btn ghost icon" type="button" title="Generate a new token" aria-label="Generate a new token" onclick={regenerateToken}>
                        <RefreshCw size={15} />
                      </button>
                    </div>
                    {#if tokenInvalid}
                      <span class="hint danger-text">Use at least 12 characters.</span>
                    {:else}
                      <span class="hint">Copy this now. The token is stored in the config file readable by root/the Axion service — it is not hashed. You can rotate it later in System.</span>
                    {/if}
                  </div>
                {:else}
                  <div class="notice info">
                    Without a token the console is read-only: you can inspect traffic, but not edit policy or control capture.
                  </div>
                {/if}
                <div class="field">
                  <label for="setup-bind">Console bind address</label>
                  <input id="setup-bind" class="input mono" bind:value={apiBind} spellcheck="false" />
                  <span class="hint">
                    Keep <span class="code-inline">127.0.0.1:8787</span> for local-only access; a non-loopback bind requires a token.
                    {#if bindChanged}Changing it takes effect after an Axion restart.{/if}
                  </span>
                </div>
                <div class="field">
                  <span class="label">SSH forwarding command</span>
                  <div class="ssh-box">
                    <code class="mono">{advancedSshCommand}</code>
                    <button class="btn ghost icon small" type="button" aria-label="Copy SSH forwarding command" title="Copy SSH forwarding command" onclick={() => void copyAdvancedSsh()}>
                      {#if advancedSshCopied}<Check size={14} />{:else}<Copy size={14} />{/if}
                    </button>
                  </div>
                  <span class="hint">Replace <span class="code-inline">HOST</span> with your server alias/address. If local port 8787 is busy, change only the first port.</span>
                </div>
              </div>
            </div>
          {:else if step === 3}
            <div class="extras">
              <section class="extra-card" class:on={wireguardEnabled}>
                <div class="extra-head">
                  <span class="welcome-icon"><Waypoints size={18} /></span>
                  <div>
                    <h3>WireGuard ingress</h3>
                    <p class="muted small">Generate client configs and inspect decrypted tunnel traffic.</p>
                  </div>
                  <label class="switch">
                    <input type="checkbox" bind:checked={wireguardEnabled} aria-label="Enable WireGuard ingress" />
                    <span></span>
                  </label>
                </div>
                {#if wireguardEnabled}
                  <div class="field">
                    <label for="setup-wg-endpoint">Public endpoint host</label>
                    <input id="setup-wg-endpoint" class="input mono" bind:value={wireguardEndpoint} placeholder="vpn.example.com" spellcheck="false" />
                    <span class="hint">The address clients dial. Leave empty only if the console is opened from a routable hostname.</span>
                  </div>
                  <label class="checkbox">
                    <input type="checkbox" bind:checked={wireguardNat} />
                    NAT tunnel clients to the Internet (nftables + IPv4 forwarding)
                  </label>
                  {#if !status.capabilities.cap_net_admin}
                    <div class="notice warn">WireGuard needs CAP_NET_ADMIN and the kernel wireguard module.</div>
                  {/if}
                {/if}
              </section>

              <section class="extra-card" class:on={piholeEnabled}>
                <div class="extra-head">
                  <span class="welcome-icon"><Plug size={18} /></span>
                  <div>
                    <h3>Pi-hole DNS visibility</h3>
                    <p class="muted small">Optional read-only DNS analytics and DNS-to-flow correlation.</p>
                  </div>
                  <label class="switch">
                    <input type="checkbox" bind:checked={piholeEnabled} aria-label="Enable Pi-hole DNS visibility" />
                    <span></span>
                  </label>
                </div>
                {#if piholeEnabled}
                  <div class="field">
                    <label for="setup-pihole-url">Pi-hole URL</label>
                    <input id="setup-pihole-url" class="input mono" bind:value={piholeUrl} placeholder="https://pihole.example.local" spellcheck="false" />
                  </div>
                  <div class="field">
                    <label for="setup-pihole-password">Password / application password</label>
                    <input id="setup-pihole-password" class="input" type="password" bind:value={piholePassword} autocomplete="off" placeholder="optional for passwordless Pi-hole" />
                    <span class="hint">Stored in the config file; prefer AXION_PIHOLE_PASSWORD later if you rotate it.</span>
                  </div>
                {/if}
              </section>
            </div>
            <p class="muted small">Both are optional and can be enabled later from their console pages.</p>
          {:else if step === 4}
            <div class="review-list">
              <div><span class="muted">Traffic source</span><strong>{iface} · {backendLabel(backend)}{promiscuous ? ' · promiscuous' : ''}</strong></div>
              <div><span class="muted">Mode</span><strong>{modeSummary}</strong></div>
              <div><span class="muted">Console</span><strong>{apiBind}{tokenEnabled ? ' · token protected' : ' · read-only'}</strong></div>
              <div><span class="muted">WireGuard</span><strong>{wireguardEnabled ? `Enabled${wireguardNat ? ' · NAT' : ''}` : 'Disabled'}</strong></div>
              <div><span class="muted">Pi-hole</span><strong>{piholeEnabled ? piholeUrl || 'Enabled' : 'Disabled'}</strong></div>
            </div>
            {#if bindChanged}
              <div class="notice warn">The console bind address changes after the next Axion restart.</div>
            {/if}
            {#if backend === 'none' && !wireguardEnabled}
              <div class="notice warn">API-only is explicitly selected: the console and API will start, but no traffic will be inspected and no packets can be blocked.</div>
            {/if}
            {#if applyError}
              <div class="notice danger" role="alert">{applyError}</div>
            {/if}
          {/if}
        </div>

        <footer class="setup-actions">
          {#if step > 0}
            <button class="btn outline" type="button" onclick={back} disabled={applying}>
              <ArrowLeft size={14} /> Back
            </button>
          {:else}
            <span></span>
          {/if}
          {#if step < steps.length - 1}
            <button class="btn primary" type="button" onclick={next} disabled={!canContinue}>
              Continue <ArrowRight size={14} />
            </button>
          {:else}
            <button class="btn primary" type="button" onclick={() => void apply()} disabled={applying || !status.config_writable || !status.allowed}>
              {#if applying}<span class="spinner"></span>{/if}
              {applying ? 'Applying…' : 'Apply and start'}
              {#if !applying}<ArrowRight size={14} />{/if}
            </button>
          {/if}
        </footer>
      </div>
    {/if}
  </main>
</div>

<style>
  .setup-shell {
    min-height: 100vh;
    display: grid;
    grid-template-columns: minmax(280px, 380px) minmax(0, 1fr);
    background:
      radial-gradient(1200px 600px at 0% 0%, color-mix(in srgb, var(--accent) 12%, transparent), transparent 60%),
      var(--bg);
  }
  .setup-brand {
    display: flex;
    flex-direction: column;
    gap: 28px;
    padding: 38px 32px;
    border-right: 1px solid var(--line);
    background: color-mix(in srgb, var(--panel) 70%, transparent);
  }
  .setup-hero h1 {
    margin: 14px 0 10px;
    font-size: clamp(24px, 3vw, 34px);
    line-height: 1.12;
    letter-spacing: -0.02em;
  }
  .setup-hero p {
    color: var(--muted);
    font-size: 14px;
    line-height: 1.6;
    margin: 0;
  }
  .setup-steps {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .setup-steps li {
    display: flex;
    gap: 10px;
    align-items: flex-start;
    padding: 9px 10px;
    border-radius: 10px;
    color: var(--muted);
    transition: background 140ms ease, color 140ms ease;
  }
  .setup-steps li.active {
    background: color-mix(in srgb, var(--accent) 10%, transparent);
    color: var(--text);
  }
  .setup-steps li.done { color: var(--text); }
  .setup-steps strong { display: block; font-size: 13px; }
  .setup-steps small { display: block; font-size: 11px; color: var(--muted); margin-top: 2px; }
  .step-dot {
    width: 22px;
    height: 22px;
    flex: 0 0 22px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    font-size: 11px;
    border: 1px solid var(--line);
    background: var(--panel);
    color: var(--muted);
  }
  .active .step-dot { border-color: var(--accent); color: var(--accent); }
  .done .step-dot { background: var(--accent); border-color: var(--accent); color: var(--bg); }
  .setup-brand-foot {
    margin-top: auto;
    display: flex;
    gap: 8px;
    align-items: flex-start;
    color: var(--muted);
    font-size: 11px;
    line-height: 1.5;
  }
  .setup-main {
    padding: 38px clamp(18px, 5vw, 64px);
    display: flex;
    align-items: flex-start;
    justify-content: center;
  }
  .setup-card {
    width: min(900px, 100%);
    padding: 30px;
  }
  .setup-card-head h2 { margin: 4px 0 8px; font-size: 26px; letter-spacing: -0.02em; }
  .setup-card-head p { margin: 0 0 22px; }
  .eyebrow {
    text-transform: uppercase;
    letter-spacing: 0.12em;
    font-size: 10px;
    color: var(--accent);
    font-weight: 600;
  }
  .setup-body { min-height: 280px; }
  .quick-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 18px;
  }
  .quick-feature {
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 15px;
    background: color-mix(in srgb, var(--panel) 82%, transparent);
    display: flex;
    flex-direction: column;
    gap: 7px;
    min-width: 0;
  }
  .quick-value {
    font-size: 15px;
    overflow-wrap: anywhere;
  }
  .quick-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }
  .ssh-box {
    display: flex;
    align-items: center;
    gap: 6px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: var(--bg-2);
    padding: 6px 6px 6px 10px;
    min-width: 0;
  }
  .ssh-box code {
    flex: 1;
    min-width: 0;
    font-size: 12px;
    overflow-wrap: anywhere;
    word-break: break-word;
    user-select: all;
  }
  .welcome-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 22px;
  }
  .welcome-card {
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px;
    background: color-mix(in srgb, var(--panel) 80%, transparent);
  }
  .welcome-card h3 { margin: 10px 0 6px; font-size: 14px; }
  .welcome-card p { margin: 0; color: var(--muted); font-size: 12px; line-height: 1.5; }
  .welcome-icon {
    width: 34px;
    height: 34px;
    border-radius: 9px;
    display: grid;
    place-items: center;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    border: 1px solid color-mix(in srgb, var(--accent) 25%, var(--line));
  }
  .setup-facts {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    border-top: 1px solid var(--line);
    padding-top: 18px;
  }
  .setup-facts div { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
  .setup-facts strong { font-size: 13px; overflow-wrap: anywhere; }
  .choice-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px; }
  .choice {
    text-align: left;
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 16px;
    border-radius: 12px;
    border: 1px solid var(--line);
    background: var(--panel);
    color: var(--text);
    cursor: pointer;
    transition: border-color 140ms ease, transform 140ms ease;
  }
  .choice:hover:not(:disabled) { border-color: color-mix(in srgb, var(--accent) 50%, var(--line)); transform: translateY(-1px); }
  .choice.selected { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent) inset; }
  .choice:disabled { opacity: 0.55; cursor: not-allowed; }
  .choice-icon { color: var(--accent); }
  .panel.inset { background: color-mix(in srgb, var(--panel) 60%, transparent); }
  .token-row { display: flex; gap: 6px; align-items: center; }
  .token-row .input { flex: 1; min-width: 0; }
  .danger-text { color: var(--danger, #e5484d); }
  .extras { display: flex; flex-direction: column; gap: 14px; }
  .extra-card {
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 16px;
    background: var(--panel);
  }
  .extra-card.on { border-color: color-mix(in srgb, var(--accent) 55%, var(--line)); }
  .extra-head { display: flex; gap: 12px; align-items: flex-start; margin-bottom: 10px; }
  .extra-head h3 { margin: 0 0 3px; font-size: 15px; }
  .extra-head > div { flex: 1; }
  .switch { position: relative; width: 44px; height: 26px; flex: 0 0 44px; }
  .switch input { position: absolute; inset: 0; width: 100%; height: 100%; margin: 0; opacity: 0; cursor: pointer; }
  .switch span {
    position: absolute;
    inset: 0;
    border-radius: 999px;
    background: var(--line);
    cursor: pointer;
    transition: background 140ms ease;
    pointer-events: none;
  }
  .switch span::after {
    content: '';
    position: absolute;
    width: 18px;
    height: 18px;
    border-radius: 50%;
    background: var(--panel);
    top: 4px;
    left: 4px;
    transition: transform 140ms ease;
  }
  .switch input:checked + span { background: var(--accent); }
  .switch input:checked + span::after { transform: translateX(18px); }
  .switch input:focus-visible + span { outline: 2px solid var(--accent); outline-offset: 2px; }
  .review-list {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--line);
    border-radius: 12px;
    overflow: hidden;
    margin-bottom: 16px;
  }
  .review-list > div {
    display: flex;
    justify-content: space-between;
    gap: 16px;
    padding: 12px 14px;
    border-bottom: 1px solid var(--line);
    font-size: 13px;
  }
  .review-list > div:last-child { border-bottom: 0; }
  .review-list strong { text-align: right; overflow-wrap: anywhere; }
  .setup-actions {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    border-top: 1px solid var(--line);
    padding-top: 20px;
    margin-top: 24px;
  }
  .status-card { width: min(960px, 100%); }
  .status-head {
    display: flex;
    gap: 16px;
    align-items: flex-start;
    margin-bottom: 18px;
  }
  .status-head h2 { margin: 4px 0 8px; font-size: 27px; letter-spacing: -0.02em; }
  .status-head p { margin: 0; max-width: 700px; }
  .success-mark {
    width: 64px;
    height: 64px;
    flex: 0 0 64px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, var(--line));
  }
  .status-card .notice { margin-bottom: 10px; }
  .status-state-row {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
    padding: 14px;
    border: 1px solid var(--line);
    border-radius: 12px;
    background: var(--bg-2);
    margin-bottom: 14px;
  }
  .status-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 14px;
  }
  .status-grid > div {
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .status-grid strong { font-size: 13px; overflow-wrap: anywhere; }
  .next-action p { margin: 6px 0 0; }
  .scope-grid, .access-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    margin-top: 12px;
  }
  .state-guide {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 8px;
    margin-bottom: 10px;
  }
  .state-guide-item {
    border: 1px solid var(--line);
    border-radius: 9px;
    padding: 9px;
    background: var(--panel);
    min-width: 0;
  }
  .state-guide-item.current {
    border-color: var(--accent);
    background: var(--accent-soft);
  }
  .mt-4 { margin-top: 4px; }
  @media (max-width: 1050px) {
    .status-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .state-guide { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 900px) {
    .setup-shell { grid-template-columns: 1fr; }
    .setup-brand { border-right: 0; border-bottom: 1px solid var(--line); padding: 24px 20px; }
    .setup-steps { display: none; }
    .setup-brand-foot { display: none; }
    .setup-main { padding: 20px 14px 40px; }
    .setup-card { padding: 20px; }
    .welcome-grid, .choice-grid, .quick-grid, .scope-grid, .access-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 720px) {
    .status-head { flex-direction: column; }
    .status-grid { grid-template-columns: 1fr; }
    .state-guide { grid-template-columns: 1fr; }
    .quick-actions .btn { width: 100%; }
    .setup-actions { flex-wrap: wrap; }
    .setup-actions .btn { flex: 1 1 auto; }
    .review-list > div { flex-direction: column; gap: 4px; }
    .review-list strong { text-align: left; }
  }
</style>
