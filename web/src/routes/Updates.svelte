<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CheckCircle2,
    Clock,
    Download,
    RefreshCw,
    RotateCcw,
    Shield,
    TriangleAlert,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { toasts } from '../lib/toasts.svelte';
  import Modal from '../lib/Modal.svelte';
  import { formatDateTime, formatTime } from '../lib/format';
  import {
    UPDATE_STEP_LABELS,
    helperWaitingTooLong,
    installDisabledReason,
    isSuccessfulUpdate,
    manualCommand,
    operationIsActive,
    phaseMeta,
    releaseNeedsEnforcementAck,
    shouldShowOperation,
    stepStates,
    type UpdateOperation,
    type UpdateStatus,
  } from '../lib/updates';

  let data = $state<UpdateStatus | null>(null);
  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let actionError = $state<string | null>(null);
  let checking = $state(false);
  let confirmOpen = $state(false);
  let enforcementAck = $state(false);
  let applying = $state(false);
  let applyError = $state<string | null>(null);
  let acceptedOp = $state<string | null>(null);
  let dismissedOperation = $state<string | null>(
    typeof window !== 'undefined' ? window.sessionStorage.getItem('axion.update.dismissed') : null,
  );
  let restarting = $state(false);
  let consecutiveFailures = $state(0);
  let pollFailures = 0;
  let nowTick = $state(Date.now());
  let disposed = false;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let clockTimer: ReturnType<typeof setInterval> | null = null;

  const operation = $derived(data?.updater.operation ?? null);
  const operationActive = $derived(operationIsActive(operation) || !!acceptedOp);
  const waitingTooLong = $derived(helperWaitingTooLong(operation, nowTick));
  const disabledReason = $derived(data ? installDisabledReason(data) : 'Loading update status.');
  const enforcementWarning = $derived(data ? releaseNeedsEnforcementAck(data) : false);
  const canConfirm = $derived(!applying && (!enforcementWarning || enforcementAck));
  const latest = $derived(data?.check.latest ?? null);
  const lastCheckedText = $derived.by(() => {
    const ms = data?.check.last_checked_ms;
    if (!ms) return 'never checked';
    return `${formatDateTime(ms)} (${formatTime(ms)})`;
  });
  const rateLimitedText = $derived.by(() => {
    const until = data?.check.rate_limited_until_ms;
    return until && until > nowTick ? formatDateTime(until) : null;
  });
  const showSuccess = $derived(
    !!data &&
      !!operation &&
      (isSuccessfulUpdate(data) || operation.phase === 'succeeded') &&
      dismissedOperation !== operation.operation_id,
  );
  const showOperationPanel = $derived(
    !!data &&
      (restarting ||
        showSuccess ||
        (operation && operation.operation_id !== dismissedOperation && shouldShowOperation(data)) ||
        (!!acceptedOp && operationActive)),
  );
  const steps = $derived(stepStates(operation?.phase));
  const phase = $derived(phaseMeta(restarting ? 'restarting' : operation?.phase));

  function clearTimers() {
    if (pollTimer) clearTimeout(pollTimer);
    if (clockTimer) clearInterval(clockTimer);
    pollTimer = null;
    clockTimer = null;
  }

  async function loadInitial() {
    loading = true;
    try {
      const next = await apiFetch<UpdateStatus>('/api/v1/updates');
      data = next;
      loadError = null;
      if (operationIsActive(next.updater.operation)) {
        acceptedOp = next.updater.operation?.operation_id ?? null;
        schedulePoll(800);
      }
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Unable to load update status';
    } finally {
      loading = false;
    }
  }

  async function refresh(quiet = false) {
    try {
      const next = await apiFetch<UpdateStatus>('/api/v1/updates');
      data = next;
      loadError = null;
      return next;
    } catch (err) {
      if (!quiet) {
        loadError = err instanceof Error ? err.message : 'Unable to load update status';
      }
      throw err;
    }
  }

  function schedulePoll(delay: number) {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(() => void poll(), delay);
  }

  async function poll() {
    if (disposed) return;
    try {
      const next = await refresh(true);
      pollFailures = 0;
      consecutiveFailures = 0;
      restarting = false;
      const op = next.updater.operation;
      if (operationIsActive(op)) {
        schedulePoll(1200);
        return;
      }
      if (acceptedOp && (!op || op.terminal || !op.active)) {
        const matched = !!op && op.operation_id === acceptedOp;
        acceptedOp = null;
        if (op && matched) {
          if (op.phase === 'succeeded') {
            toasts.ok(`Axion updated to v${op.target_version}`);
          } else if (op.phase === 'rolled_back') {
            toasts.error('Update failed verification; the previous installation was restored.');
          } else if (op.terminal) {
            toasts.error(op.error ?? 'The update did not complete.');
          }
        } else if (!op || op.terminal) {
          toasts.error(
            op?.error ??
              'The updater helper rejected or did not complete the update. Check journalctl -u axion-updater.',
          );
        }
      }
    } catch {
      pollFailures += 1;
      consecutiveFailures = pollFailures;
      // While an accepted operation is in flight the API is expected to drop
      // during restart. Keep polling with a bounded, gentle backoff.
      if (acceptedOp || (data?.updater.operation && !data.updater.operation.terminal)) {
        restarting = true;
        schedulePoll(Math.min(1000 + pollFailures * 500, 5000));
      } else {
        loadError = 'The Axion API is not reachable.';
      }
    }
  }

  onMount(() => {
    disposed = false;
    clockTimer = setInterval(() => (nowTick = Date.now()), 1000);
    void loadInitial();
    return () => {
      disposed = true;
      clearTimers();
    };
  });

  async function checkNow() {
    if (!data || checking || operationActive) return;
    checking = true;
    actionError = null;
    try {
      data = await apiFetch<UpdateStatus>('/api/v1/updates/check', { method: 'POST' });
      if (data.check.update_available && data.check.latest) {
        toasts.ok(`Axion v${data.check.latest.version} is available`);
      } else {
        toasts.ok('Axion is up to date');
      }
    } catch (err) {
      actionError = err instanceof Error ? err.message : 'Update check failed';
      try {
        data = await apiFetch<UpdateStatus>('/api/v1/updates');
      } catch {
        // Keep the previous status and show the action error.
      }
    } finally {
      checking = false;
    }
  }

  function openConfirm() {
    if (!data || disabledReason) return;
    enforcementAck = false;
    applyError = null;
    confirmOpen = true;
  }

  async function applyUpdate() {
    if (!data || !latest || !canConfirm) return;
    applying = true;
    applyError = null;
    try {
      const response = await apiFetch<{
        accepted: boolean;
        operation_id: string;
        version: string;
        status: UpdateStatus;
      }>('/api/v1/updates/apply', {
        method: 'POST',
        body: JSON.stringify({ version: latest.version, confirm_restart: true }),
      });
      confirmOpen = false;
      data = response.status;
      acceptedOp = response.operation_id;
      restarting = false;
      pollFailures = 0;
      nowTick = Date.now();
      schedulePoll(400);
      toasts.ok(`Update to v${response.version} queued`);
    } catch (err) {
      applyError = err instanceof Error ? err.message : 'Could not queue the update';
    } finally {
      applying = false;
    }
  }

  function reloadConsole() {
    window.location.reload();
  }

  function dismissOperation() {
    if (operation) {
      dismissedOperation = operation.operation_id;
      try {
        window.sessionStorage.setItem('axion.update.dismissed', operation.operation_id);
      } catch {
        // sessionStorage can be unavailable in private browsing modes.
      }
    }
    acceptedOp = null;
    void refresh(true).catch(() => undefined);
  }
</script>

<div class="page-header">
  <div>
    <h2>Updates</h2>
    <p>
      Check GitHub Releases for a newer signed Axion version and install it without leaving the console.
      Update checks never install anything automatically.
    </p>
  </div>
  <div class="page-actions">
    <button
      class="btn"
      type="button"
      onclick={() => void refresh().catch(() => undefined)}
      disabled={loading || operationActive}
    >
      <RefreshCw size={14} /> Refresh
    </button>
  </div>
</div>

{#if loading && !data}
  <section class="panel mt-16">
    <div class="panel-body row gap-8">
      <span class="spinner"></span><span class="muted">Loading update status…</span>
    </div>
  </section>
{:else if loadError && !data}
  <div class="notice danger mt-16" role="alert">
    <TriangleAlert size={15} />
    <div class="grow">
      <strong>Update status unavailable.</strong> {loadError}
    </div>
    <button class="btn small" type="button" onclick={() => void loadInitial()}>Retry</button>
  </div>
{:else if data}
  <div class="stack mt-16">
    {#if !data.supported}
      <div class="notice info" role="status">
        <Shield size={15} />
        <div class="grow">
          <strong>Updates are disabled in this runtime.</strong>
          Demo and inspect workbenches never make outbound calls or modify the host installation.
        </div>
      </div>
    {:else if !data.permissions.can_manage}
      <div class="notice info" role="status">
        <TriangleAlert size={15} />
        <span>
          You can review update status in this read-only session. Unlock management to check for updates or install one.
        </span>
      </div>
    {/if}

    {#if loadError}
      <div class="notice warn" role="status"><TriangleAlert size={15} /><span>{loadError}</span></div>
    {/if}
    {#if actionError}
      <div class="notice danger" role="alert"><TriangleAlert size={15} /><span>{actionError}</span></div>
    {/if}

    {#if showOperationPanel && operation}
      <section class="panel update-operation" aria-live="polite" aria-busy={restarting || operationActive}>
        <div class="panel-head">
          <div>
            <h3>{restarting ? 'Restarting Axion…' : showSuccess ? 'Update installed' : operation.phase === 'failed' || operation.phase === 'rolled_back' || operation.phase === 'interrupted' ? 'Update did not complete' : `Updating to v${operation.target_version}`}</h3>
            <div class="sub">
              {#if restarting}
                The console lost its connection while the service restarts. Reconnecting automatically — keep this page open.
              {:else if showSuccess}
                Axion v{operation.target_version} is installed and the service passed its health checks. Reload the console to use the new interface.
              {:else}
                {phase.description}
              {/if}
            </div>
          </div>
          <span class="badge {restarting ? 'warn' : showSuccess ? 'ok' : operation.terminal ? 'danger' : 'info'}">
            {restarting ? 'restarting' : phase.label}
          </span>
        </div>
        <div class="panel-body stack">
          {#if !operation.terminal && !restarting}
            <ol class="update-steps" aria-label="Update progress">
              {#each UPDATE_STEP_LABELS as label, index}
                <li class="update-step {steps[index]}">
                  <span class="step-dot" aria-hidden="true">
                    {#if steps[index] === 'done'}✓{:else if steps[index] === 'current'}<span class="spinner"></span>{:else}{index + 1}{/if}
                  </span>
                  <span>{label}</span>
                </li>
              {/each}
            </ol>
          {/if}
          {#if restarting}
            <div class="row gap-8 muted"><span class="spinner"></span><span>Waiting for the restarted API to answer ({consecutiveFailures} reconnect attempt{consecutiveFailures === 1 ? '' : 's'})…</span></div>
          {/if}
          {#if operation.message && !restarting}
            <p class="small muted">{operation.message}</p>
          {/if}
          {#if operation.error && !restarting && operation.terminal}
            <div class="notice {operation.phase === 'rolled_back' ? 'warn' : 'danger'}" role="alert">
              <TriangleAlert size={15} />
              <div class="grow">
                <strong>
                  {#if operation.phase === 'rolled_back'}
                    The new version failed verification; the previous installation was restored.
                  {:else}
                    The update failed.
                  {/if}
                </strong>
                <div class="small mt-8 wrap-any">{operation.error}</div>
                <div class="small muted mt-8">
                  Inspect the helper log on the host: <span class="mono">journalctl -u axion-updater -n 100 --no-pager</span>
                </div>
              </div>
            </div>
          {/if}
          {#if waitingTooLong && !restarting}
            <div class="notice warn" role="status">
              <Clock size={15} />
              <div class="grow">
                <strong>The updater helper has not picked up this request yet.</strong>
                It may be stopped or disabled on the host. Check
                <span class="mono">systemctl status axion-updater.path</span>; the queued request expires after 10 minutes.
              </div>
            </div>
          {/if}
          {#if showSuccess && !restarting}
            <div class="row wrap">
              <button class="btn primary" type="button" onclick={reloadConsole}><RotateCcw size={14} /> Reload console</button>
              <button class="btn" type="button" onclick={dismissOperation}>Dismiss</button>
            </div>
          {/if}
          {#if operation.terminal && !showSuccess && !restarting}
            <div class="row wrap">
              <button class="btn" type="button" onclick={() => { acceptedOp = null; void checkNow(); }} disabled={checking || !data.permissions.can_check}>
                <RefreshCw size={14} /> Check again
              </button>
            </div>
          {/if}
        </div>
      </section>
    {/if}

    <div class="update-grid">
      <section class="panel">
        <div class="panel-head">
          <div>
            <h3>Release status</h3>
            <div class="sub">
              Running <span class="mono">Axion {data.current.version}</span> on <span class="mono">{data.current.target}</span>
              {#if data.current.debug} · debug build{/if}
            </div>
          </div>
          <div class="row wrap">
            {#if data.check.update_available && latest}
              <span class="badge {latest.installable ? 'warn' : 'info'}">v{latest.version} available</span>
            {:else if data.check.last_checked_ms}
              <span class="badge ok">Up to date</span>
            {:else}
              <span class="badge">Not checked</span>
            {/if}
          </div>
        </div>
        <div class="panel-body stack">
          <div class="release-row">
            <div>
              <div class="label">Last successful check</div>
              <div class="value small">{lastCheckedText}</div>
            </div>
            <div>
              <div class="label">Automatic checks</div>
              <div class="value small">
                {#if data.settings.auto_check}
                  Every {data.settings.check_interval_hours} hour{data.settings.check_interval_hours === 1 ? '' : 's'} (opt-in)
                {:else}
                  Off — manual checks only
                {/if}
              </div>
            </div>
          </div>

          {#if data.check.error}
            <div class="notice {rateLimitedText ? 'warn' : 'danger'}" role="status">
              <TriangleAlert size={15} />
              <div class="grow">
                <strong>Update check failed.</strong> {data.check.error}
                {#if rateLimitedText}<div class="small mt-8">Try again after {rateLimitedText}.</div>{/if}
              </div>
            </div>
          {/if}

          {#if !data.check.last_checked_ms && !data.check.error && !data.check.checking}
            <div class="notice info small">
              <Download size={14} />
              <span>
                No release check has run yet. Checking contacts <span class="mono">api.github.com</span> once and sends only Axion's version in the User-Agent.
              </span>
            </div>
          {/if}

          {#if latest}
            <div class="release-card {data.check.update_available ? 'available' : ''}">
              <div class="release-head">
                <div>
                  <div class="label">{data.check.update_available ? 'Available release' : 'Latest stable release'}</div>
                  <div class="release-version mono">v{latest.version}</div>
                </div>
                <div class="right small muted">
                  {#if latest.published_at}
                    Published {formatDateTime(Date.parse(latest.published_at))}
                  {/if}
                  <div><a href={latest.release_url} target="_blank" rel="noreferrer">Release notes on GitHub ↗</a></div>
                </div>
              </div>
              {#if latest.notes}
                <div class="release-notes" role="region" aria-label="Release notes for v{latest.version}">{latest.notes}</div>
                {#if latest.notes_truncated}<div class="small muted">Release notes were truncated. Open the release page for the full text.</div>{/if}
              {:else}
                <p class="small muted">This release has no release notes in its GitHub metadata.</p>
              {/if}
              {#if data.check.update_available && !latest.installable}
                <div class="notice info small">
                  <TriangleAlert size={14} />
                  <span>{latest.reason ?? 'This release cannot be installed automatically.'}</span>
                </div>
              {/if}
            </div>
          {:else if !data.check.checking && !data.check.error}
            <p class="small muted">No release metadata is available yet.</p>
          {/if}

          <div class="row wrap">
            <button
              class="btn {data.check.update_available && latest?.installable ? '' : 'primary'}"
              type="button"
              onclick={() => void checkNow()}
              disabled={checking || data.check.checking || !data.permissions.can_check || operationActive}
            >
              {#if checking || data.check.checking}<span class="spinner"></span>{:else}<RefreshCw size={14} />{/if}
              {checking || data.check.checking ? 'Checking…' : 'Check for updates'}
            </button>
            {#if data.check.update_available && latest && latest.installable}
              <button
                class="btn primary"
                type="button"
                onclick={openConfirm}
                disabled={!!disabledReason || operationActive || !data.permissions.can_manage}
              >
                <Download size={14} /> Install v{latest.version}
              </button>
            {/if}
          </div>
          {#if data.check.update_available && latest && latest.installable && disabledReason}
            <p class="small muted">{disabledReason}</p>
          {/if}

          {#if data.check.update_available && latest && !data.updater.available}
            <div class="notice info small">
              <Shield size={14} />
              <div class="grow">
                <strong>Manual installation required.</strong> {data.updater.reason}
                <div class="mt-8">
                  On the host, run:
                  <pre class="command-block">{manualCommand(latest.version)}</pre>
                </div>
              </div>
            </div>
          {/if}
        </div>
      </section>

      <div class="stack">
        <section class="panel">
          <div class="panel-head"><h3>This installation</h3></div>
          <div class="panel-body">
            <dl class="kv">
              <dt>Current version</dt><dd class="mono">{data.current.version}</dd>
              <dt>Build commit</dt><dd class="mono">{data.current.commit}</dd>
              <dt>Platform</dt><dd class="mono">{data.current.target}</dd>
              <dt>Mode</dt><dd>{data.enforcement ? `${data.enforcement.configured_mode} (effective ${data.enforcement.effective_mode})` : '—'}</dd>
              <dt>Updater helper</dt>
              <dd>
                {#if data.updater.available}
                  <span class="badge ok">available</span>{#if data.updater.marker_version}<span class="muted small"> installed by v{data.updater.marker_version}</span>{/if}
                {:else}
                  <span class="badge">unavailable</span>
                {/if}
              </dd>
            </dl>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h3>How updates are applied</h3></div>
          <div class="panel-body stack tight small muted">
            <div class="row start gap-8"><Shield size={14} /><span>The console only queues a version request. A root-owned oneshot helper re-validates it and runs the release installer with fixed arguments.</span></div>
            <div class="row start gap-8"><CheckCircle2 size={14} /><span>The installer requires the Ed25519-signed manifest and matching SHA-256 before extracting or replacing anything.</span></div>
            <div class="row start gap-8"><RotateCcw size={14} /><span>The current binary, unit and state are backed up first. A failed health check restores the previous installation automatically.</span></div>
            <div class="row start gap-8"><Clock size={14} /><span>Configuration and runtime state are preserved. Restarting briefly interrupts capture and enforcement; the configured mode is restored on start.</span></div>
            <p class="mt-8">
              Periodic checks are off by default. Opt in with <span class="mono">[updates] auto_check = true</span> in the configuration; applying an update is always manual.
            </p>
          </div>
        </section>
      </div>
    </div>
  </div>
{/if}

{#if confirmOpen && data && latest}
  <Modal title={`Install Axion v${latest.version}?`} onclose={() => { if (!applying) confirmOpen = false; }}>
    <div class="stack">
      <p>
        Axion will download release <span class="mono">v{latest.version}</span> from GitHub, verify its signed manifest and checksums, back up the current installation, install it and restart the service.
      </p>
      {#if enforcementWarning}
        <div class="notice danger" role="alert">
          <TriangleAlert size={15} />
          <div class="grow">
            <strong>Enforcement is configured{data.enforcement?.enforcing ? ' and active' : ''}.</strong>
            The restart briefly interrupts packet capture and NFQUEUE verdicts. The configured enforcement mode is restored when the new version starts. Confirm during a maintenance window and keep your emergency disarm path available.
          </div>
        </div>
        <label class="ack-row">
          <input type="checkbox" bind:checked={enforcementAck} />
          <span>I understand that updating restarts Axion, briefly interrupts capture and enforcement, and restores the configured enforcement mode.</span>
        </label>
      {:else}
        <div class="notice warn small">
          <TriangleAlert size={14} />
          <span>Applying the update restarts Axion, so capture and the console connection will drop briefly. The previous version is restored automatically if the new version fails health checks.</span>
        </div>
      {/if}
      {#if applyError}
        <div class="notice danger" role="alert"><TriangleAlert size={15} /><span>{applyError}</span></div>
      {/if}
      <p class="small muted">
        Configuration and runtime state are preserved. The service may briefly report as unavailable while it restarts; this page will reconnect automatically.
      </p>
      <div class="row between">
        <button class="btn" type="button" onclick={() => (confirmOpen = false)} disabled={applying}>Cancel</button>
        <button class="btn {enforcementWarning ? 'danger' : 'primary'}" type="button" onclick={() => void applyUpdate()} disabled={!canConfirm}>
          {#if applying}<span class="spinner"></span>{:else}<Download size={14} />{/if}
          Install and restart
        </button>
      </div>
    </div>
  </Modal>
{/if}

<style>
  .update-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.55fr) minmax(280px, 0.9fr);
    gap: 14px;
    align-items: start;
  }
  @media (max-width: 980px) {
    .update-grid { grid-template-columns: minmax(0, 1fr); }
  }
  .release-row {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }
  @media (max-width: 620px) {
    .release-row { grid-template-columns: minmax(0, 1fr); }
  }
  .label {
    color: var(--muted);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 3px;
  }
  .release-card {
    border: 1px solid var(--line);
    background: var(--panel-2);
    border-radius: var(--radius-sm);
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .release-card.available { border-color: var(--line-strong); }
  .release-head {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .release-version {
    font-size: 24px;
    font-weight: 600;
    color: var(--text);
  }
  .release-notes {
    margin: 0;
    padding: 10px 12px;
    max-height: 220px;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: var(--bg-2);
    border: 1px solid var(--line);
    border-radius: 6px;
    font-family: var(--font-sans);
    font-size: 12.5px;
    line-height: 1.5;
    color: var(--text-2);
  }
  .command-block {
    margin: 6px 0 0;
    padding: 8px 10px;
    background: var(--bg-2);
    border: 1px solid var(--line);
    border-radius: 6px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: var(--text-2);
    font-family: var(--font-mono);
    font-size: 12px;
  }
  .update-steps {
    list-style: none;
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 8px;
  }
  @media (max-width: 760px) {
    .update-steps { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  }
  .update-step {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    color: var(--muted);
    min-width: 0;
  }
  .step-dot {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    border-radius: 999px;
    border: 1px solid var(--line-strong);
    background: var(--panel-2);
    font-size: 11px;
    flex: 0 0 auto;
  }
  .update-step.done { color: var(--text-2); }
  .update-step.done .step-dot { color: var(--ok); border-color: var(--ok); }
  .update-step.current { color: var(--text); font-weight: 500; }
  .update-step.current .step-dot { border-color: var(--accent); background: var(--accent-soft); }
  .ack-row {
    display: flex;
    gap: 9px;
    align-items: flex-start;
    padding: 10px 12px;
    border: 1px solid var(--line-strong);
    border-radius: var(--radius-sm);
    background: var(--panel-2);
    font-size: 13px;
    cursor: pointer;
  }
  .ack-row input { margin-top: 3px; }
</style>
