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
    Waypoints,
  } from '@lucide/svelte';
  import { apiFetch, session } from '../lib/session.svelte';
  import { router } from '../lib/router.svelte';
  import {
    backendLabel,
    enforcementBlockedReason,
    generateManagementToken,
    interfaceLabel,
  } from '../lib/setup';
  import type { SetupApplyResult, SetupStatus } from '../lib/types';

  const steps = [
    { id: 'welcome', label: 'Welcome', title: 'Your sensor, configured in the browser', blurb: 'The installer only put the binary and service in place. Everything else happens here.' },
    { id: 'traffic', label: 'Traffic', title: 'Choose what Axion should watch', blurb: 'Pick the interface and capture backend. You can change this later in Capture & Enforcement.' },
    { id: 'access', label: 'Access & mode', title: 'Decide how Axion runs and who can manage it', blurb: 'Monitor is safe by default. Secure the console before exposing it beyond loopback.' },
    { id: 'extras', label: 'Optional', title: 'Optional services', blurb: 'WireGuard can bring remote client traffic into the DPI pipeline. Pi-hole adds DNS visibility.' },
    { id: 'review', label: 'Finish', title: 'Review and start', blurb: 'Axion will write the configuration, start the data path and open the console.' },
  ] as const;

  let status = $state<SetupStatus | null>(null);
  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let step = $state(0);

  let iface = $state('lo');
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

  const selectedInterface = $derived(
    status?.interfaces.find((entry) => entry.name === iface) ?? null,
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

  onMount(() => {
    void load();
  });

  async function load() {
    loading = true;
    loadError = null;
    try {
      const value = await apiFetch<SetupStatus>('/api/v1/setup');
      status = value;
      iface = value.current.interface;
      if (!value.interfaces.some((entry) => entry.name === iface)) {
        iface =
          value.interfaces.find((entry) => !entry.is_loopback && entry.operstate === 'up')?.name ??
          value.interfaces[0]?.name ??
          'lo';
      }
      backend = value.current.backend;
      promiscuous = value.current.promiscuous;
      mode = value.current.mode === 'enforce' ? 'monitor' : value.current.mode;
      apiBind = value.current.api_bind;
      piholeUrl = value.current.pihole_url || '';
      token = generateManagementToken();
    } catch (err) {
      loadError = err instanceof Error ? err.message : 'Could not load setup state';
    } finally {
      loading = false;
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
      result = await apiFetch<SetupApplyResult>('/api/v1/setup/apply', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      if (tokenEnabled && token.trim()) {
        loginAfterSetup = await session.login(token.trim());
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch (err) {
      applyError = err instanceof Error ? err.message : 'Setup could not be applied';
    } finally {
      applying = false;
    }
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
      <p>Pick an interface, secure the console and optionally turn on WireGuard or Pi-hole. Axion writes the configuration for you.</p>
    </div>

    <ol class="setup-steps" aria-label="Setup progress">
      {#each steps as entry, index (entry.id)}
        <li class:active={index === step} class:done={index < step || !!result}>
          <span class="step-dot">
            {#if index < step || result}<Check size={13} />{:else}{index + 1}{/if}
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
    {:else if result}
      <div class="setup-card panel success-card">
        <div class="success-mark"><CheckCircle2 size={34} /></div>
        <h2>Axion is ready.</h2>
        <p class="muted">Your configuration is saved and the selected data path has been started.</p>
        <div class="success-grid">
          <div>
            <span class="muted small">Capture</span>
            <strong>{result.capture.running ? result.capture.source : 'Not running'}</strong>
          </div>
          <div>
            <span class="muted small">Enforcement</span>
            <strong>{result.enforcement.running ? 'NFQUEUE attached' : 'Monitor only'}</strong>
          </div>
          <div>
            <span class="muted small">WireGuard</span>
            <strong>{result.wireguard.running ? result.wireguard.active_interface ?? result.wireguard.interface : 'Not running'}</strong>
          </div>
          <div>
            <span class="muted small">Console</span>
            <strong>{tokenEnabled ? 'Token protected' : 'Read-only'}</strong>
          </div>
        </div>
        {#if bindChanged}
          <div class="notice warn">
            The console bind address was saved, but the running listener keeps the old address until Axion restarts.
          </div>
        {/if}
        {#if tokenEnabled && loginAfterSetup === false}
          <div class="notice warn">
            Setup is complete, but the console could not sign you in automatically. Use the management token you saved.
          </div>
        {:else if tokenEnabled}
          <div class="notice info">
            The management token is active. Store it safely — it is not shown again.
          </div>
        {:else}
          <div class="notice info">
            The console stays read-only until you configure a management token in System → Configuration.
          </div>
        {/if}
        <div class="row between wrap">
          <span></span>
          <button class="btn primary" type="button" onclick={openDashboard}>
            Open dashboard <ArrowRight size={14} />
          </button>
        </div>
      </div>
    {:else if status}
      <div class="setup-card panel">
        <header class="setup-card-head">
          <span class="eyebrow">Step {step + 1} of {steps.length}</span>
          <h2>{steps[step].title}</h2>
          <p class="muted">{steps[step].blurb}</p>
        </header>

        {#if !status.allowed}
          <div class="notice warn">
            Setup must be finished from this host. Open <span class="code-inline">http://127.0.0.1:8787</span>
            on the Axion machine, or tunnel the port over SSH.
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
                </span>
              {/if}
            </div>
            <div class="field">
              <label for="setup-backend">Capture backend</label>
              <select id="setup-backend" class="input" bind:value={backend}>
                <option value="auto">Auto (AF_PACKET, then libpcap)</option>
                <option value="af_packet">AF_PACKET (native)</option>
                <option value="libpcap">libpcap</option>
                <option value="none">No capture (API only)</option>
              </select>
              <span class="hint">
                {backendLabel(backend)}.
                {#if !status.capabilities.cap_net_raw}This process lacks CAP_NET_RAW, so live capture will fail until the service runs with it.{/if}
              </span>
            </div>
            <label class="checkbox">
              <input type="checkbox" bind:checked={promiscuous} />
              Promiscuous mode (see traffic not addressed to this host)
            </label>
          {:else if step === 2}
            <div class="choice-grid">
              <button class="choice {mode === 'monitor' ? 'selected' : ''}" type="button" onclick={() => (mode = 'monitor')}>
                <span class="choice-icon"><ShieldCheck size={18} /></span>
                <strong>Passive monitor</strong>
                <span class="muted small">Observe and classify traffic. Never blocks packets.</span>
              </button>
              <button
                class="choice {mode === 'enforce' ? 'selected' : ''}"
                type="button"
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
                      <span class="hint">Copy this now. It is only shown in this wizard and is stored as a hash-equivalent secret in your config.</span>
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
                    <input type="checkbox" bind:checked={wireguardEnabled} />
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
                    <input type="checkbox" bind:checked={piholeEnabled} />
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
              <div class="notice info">No capture backend selected: the console and API will start, but no traffic will be inspected.</div>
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
    width: min(820px, 100%);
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
  .switch { position: relative; width: 38px; height: 22px; flex: 0 0 38px; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .switch span {
    position: absolute;
    inset: 0;
    border-radius: 999px;
    background: var(--line);
    cursor: pointer;
    transition: background 140ms ease;
  }
  .switch span::after {
    content: '';
    position: absolute;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--panel);
    top: 3px;
    left: 3px;
    transition: transform 140ms ease;
  }
  .switch input:checked + span { background: var(--accent); }
  .switch input:checked + span::after { transform: translateX(16px); }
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
  .success-card { text-align: center; }
  .success-mark {
    width: 68px;
    height: 68px;
    margin: 4px auto 14px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, var(--line));
  }
  .success-card h2 { margin: 0 0 8px; font-size: 30px; letter-spacing: -0.02em; }
  .success-card > p { margin: 0 auto 22px; max-width: 560px; }
  .success-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    text-align: left;
    margin-bottom: 18px;
  }
  .success-grid > div {
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .success-grid strong { font-size: 13px; overflow-wrap: anywhere; }
  .success-card .notice { text-align: left; }
  .success-card .row { margin-top: 18px; }
  @media (max-width: 900px) {
    .setup-shell { grid-template-columns: 1fr; }
    .setup-brand { border-right: 0; border-bottom: 1px solid var(--line); padding: 24px 20px; }
    .setup-steps { display: none; }
    .setup-brand-foot { display: none; }
    .setup-main { padding: 20px 14px 40px; }
    .setup-card { padding: 20px; }
    .welcome-grid, .choice-grid, .success-grid { grid-template-columns: 1fr; }
  }
</style>
