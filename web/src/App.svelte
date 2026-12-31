<script lang="ts">
  import { onMount, tick } from 'svelte';
  import {
    Activity,
    Clock,
    Command,
    Cpu,
    Lock,
    LogOut,
    MemoryStick,
    Menu,
    Moon,
    Pause,
    Play,
    SlidersHorizontal,
    Sun,
    Wifi,
    WifiOff,
  } from '@lucide/svelte';
  import { navGroups, pageMeta } from './lib/navigation';
  import { router } from './lib/router.svelte';
  import { session, theme } from './lib/session.svelte';
  import { status } from './lib/status.svelte';
  import { formatBytes, formatDuration, formatNumber, formatTime, timeAgo } from './lib/format';
  import { displayModes, type DisplayMode } from './lib/display';
  import { display } from './lib/display.svelte';
  import Login from './lib/Login.svelte';
  import ToastHost from './lib/ToastHost.svelte';
  import CommandPalette from './lib/CommandPalette.svelte';
  import Overview from './routes/Overview.svelte';
  import Flows from './routes/Flows.svelte';
  import Detections from './routes/Detections.svelte';
  import DetectionAccuracy from './routes/DetectionAccuracy.svelte';
  import Visibility from './routes/Visibility.svelte';
  import Policies from './routes/Policies.svelte';
  import Capture from './routes/Capture.svelte';
  import PcapLab from './routes/PcapLab.svelte';
  import System from './routes/System.svelte';
  import Reference from './routes/Reference.svelte';
  import Setup from './routes/Setup.svelte';

  const routes: Record<string, any> = {
    overview: Overview,
    flows: Flows,
    detections: Detections,
    accuracy: DetectionAccuracy,
    visibility: Visibility,
    policies: Policies,
    capture: Capture,
    pcap: PcapLab,
    system: System,
    reference: Reference,
  };

  let paletteOpen = $state(false);
  let sidebarOpen = $state(false);
  let sidebarEl: HTMLElement | undefined = $state();
  let menuButton: HTMLButtonElement | undefined = $state();

  async function openSidebar() {
    sidebarOpen = true;
    await tick();
    sidebarEl?.querySelector<HTMLElement>('a, button')?.focus();
  }

  function closeSidebar(restoreFocus = false) {
    sidebarOpen = false;
    if (restoreFocus) menuButton?.focus();
  }

  onMount(() => {
    theme.init();
    display.init();
    void session.init().then(() => {
      if (!session.setupRequired && (session.authenticated || !session.authRequired)) status.connect();
    });
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && sidebarOpen) {
        event.preventDefault();
        closeSidebar(true);
      } else if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        paletteOpen = !paletteOpen;
      } else if (
        event.key === '?' &&
        !(event.target instanceof HTMLInputElement) &&
        !(event.target instanceof HTMLTextAreaElement) &&
        !(event.target instanceof HTMLSelectElement) &&
        !(event.target instanceof HTMLElement && event.target.isContentEditable)
      ) {
        router.navigate('reference');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      status.stop();
    };
  });

  $effect(() => {
    if (session.ready && !session.setupRequired && (session.authenticated || !session.authRequired)) {
      status.start();
      if (!status.connected) status.connect();
    }
  });

  const path = $derived(router.route.path);
  const Current = $derived(routes[path] ?? Overview);
  const meta = $derived(pageMeta[path] ?? pageMeta.overview);
  const statusData = $derived(status.data);
  const liveText = $derived.by(() => {
    if (status.paused) return 'Live updates paused';
    if (status.connected) return `Live · ${timeAgo(status.lastUpdate)}`;
    if (status.lastUpdate) return `Polling · ${timeAgo(status.lastUpdate)}`;
    return 'Reconnecting…';
  });

  const telemetry = $derived(statusData?.metrics ?? null);
  const trafficState = $derived.by(() => {
    if (!statusData) return { label: 'Connecting', cls: '' };
    if (statusData.capture?.last_error) return { label: 'Capture error', cls: 'danger' };
    if (!statusData.capture?.running) return { label: 'Capture stopped', cls: 'warn' };
    if ((telemetry?.packets_total ?? 0) === 0) return { label: 'Waiting for traffic', cls: 'warn' };
    const loss =
      (telemetry?.capture_drops ?? 0) +
      (telemetry?.budget_exhaustions ?? 0) +
      (telemetry?.parser_truncations ?? 0) +
      (telemetry?.reassembly_truncations ?? 0);
    if (loss > 0) return { label: 'Degraded', cls: 'warn' };
    return { label: 'Monitoring', cls: 'ok' };
  });
  const trafficTitle = $derived.by(() => {
    if (status.paused) return 'Live updates paused';
    if (!statusData) return 'Waiting for sensor status';
    const source = statusData.capture?.source || statusData.capture_source || statusData.backend;
    if (telemetry?.last_packet_ms) {
      return `Last packet ${formatTime(telemetry.last_packet_ms)} on ${source || 'unknown source'}.`;
    }
    return 'No packet has reached the engine yet.';
  });

  async function signOut() {
    await session.logout();
    status.stop();
    window.location.reload();
  }
</script>

{#if !session.ready}
  <div class="login-wrap">
    <div class="row muted"><span class="spinner"></span> Connecting to Axion…</div>
  </div>
{:else if session.authRequired && !session.authenticated}
  <Login />
{:else if session.setupRequired}
  <Setup />
{:else}
  <div class="app-shell">
    <button type="button" class="sidebar-scrim {sidebarOpen ? 'open' : ''}" aria-label="Close navigation" onclick={() => closeSidebar(true)}></button>
    <aside id="primary-sidebar" bind:this={sidebarEl} class="sidebar {sidebarOpen ? 'open' : ''}" aria-label="Primary navigation">
      <a class="brand" href="#/overview" onclick={() => closeSidebar(false)}>
        <span class="brand-mark">
          <svg width="22" height="22" viewBox="0 0 64 64" aria-hidden="true">
            <path d="M14 42 L29 18 L39 34 L50 20" fill="none" stroke="var(--accent)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />
            <circle cx="39" cy="34" r="5" fill="var(--warn)" />
          </svg>
        </span>
        <span>
          <span class="brand-name">AXION</span>
          <span class="brand-sub" style="display: block">Detection-only network DPI</span>
        </span>
      </a>

      <nav class="stack" style="gap: 8px">
        {#each navGroups as group (group.label)}
          <div class="nav-group">
            <div class="nav-label">{group.label}</div>
            {#each group.items as item (item.id)}
              {@const Icon = item.icon}
              <a
                class="nav-item {path === item.id ? 'active' : ''}"
                href={`#/${item.id}`}
                aria-current={path === item.id ? 'page' : undefined}
                onclick={() => closeSidebar(false)}
                title={item.description}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </a>
            {/each}
          </div>
        {/each}
      </nav>

      <div class="sidebar-footer">
        <div class="row between">
          <span>Axion {session.version ? `v${session.version}` : ''}</span>
          <a href="https://github.com/braydos-h/Axion" target="_blank" rel="noreferrer">Docs ↗</a>
        </div>
        <span>Passive metadata-only inspection. Encrypted payloads stay opaque.</span>
      </div>
    </aside>

    <div class="main-column">
      <header class="topbar">
        <button bind:this={menuButton} class="btn ghost icon mobile-menu" type="button" aria-label="Open navigation" aria-controls="primary-sidebar" aria-expanded={sidebarOpen} onclick={() => void openSidebar()}>
          <Menu size={18} />
        </button>
        <div class="topbar-title">
          <h1>{meta.title}</h1>
        </div>
        <div class="topbar-spacer"></div>
        <div class="topbar-actions">
          <span class="status-line hide-sm" title={status.paused ? 'Live updates are paused' : 'Server-sent status stream'}>
            {#if status.paused}
              <span class="dot warn"></span> {liveText}
            {:else if status.connected}
              <Wifi size={14} /> {liveText}
            {:else}
              <WifiOff size={14} /> {liveText}
            {/if}
          </span>
          <button
            class="btn ghost icon"
            type="button"
            title={status.paused ? 'Resume live updates' : 'Pause live updates'}
            aria-label={status.paused ? 'Resume live updates' : 'Pause live updates'}
            onclick={() => status.togglePause()}
          >
            {#if status.paused}<Play size={16} />{:else}<Pause size={16} />{/if}
          </button>
          <button class="btn ghost hide-sm" type="button" onclick={() => (paletteOpen = true)} title="Command palette">
            <Command size={15} /> <span class="muted">Jump…</span>
            <span class="code-inline">⌘K</span>
          </button>
          <span class="badge accent">Detection only</span>
          {#if session.readOnly}
            <span class="badge warn" title="No management token is configured; mutations are disabled">
              <Lock size={11} /> Read-only
            </span>
          {/if}
          <details class="display-settings">
            <summary class="btn ghost" aria-label="Display settings" title="Display settings">
              <SlidersHorizontal size={16} /> <span class="hide-sm">Display</span>
            </summary>
            <div class="card stack tight">
              <label for="display-mode" class="small strong">Display mode</label>
              <select id="display-mode" class="select" value={display.mode} onchange={(event) => display.setMode(event.currentTarget.value as DisplayMode)}>
                {#each displayModes as mode}
                  <option value={mode}>{mode[0].toUpperCase() + mode.slice(1)}</option>
                {/each}
              </select>
              <button class="btn small" type="button" onclick={() => display.reset()}>Reset layout defaults</button>
            </div>
          </details>
          <button
            class="btn ghost icon"
            type="button"
            title={`Switch to ${theme.current === 'dark' ? 'light' : 'dark'} theme`}
            aria-label="Toggle color theme"
            onclick={() => theme.toggle()}
          >
            {#if theme.current === 'dark'}<Sun size={16} />{:else}<Moon size={16} />{/if}
          </button>
          {#if session.authenticated}
            <button class="btn ghost icon" type="button" title="Sign out" aria-label="Sign out" onclick={signOut}>
              <LogOut size={16} />
            </button>
          {/if}
        </div>
      </header>

      {#if statusData}
        <div class="status-banner" aria-label="Sensor status">
          <div class="banner-traffic" title={trafficTitle}>
            <span class="kpi-label"><Activity size={13} /> Am I seeing traffic?</span>
            <span class="badge {trafficState.cls}">{trafficState.label}</span>
            <strong class="mono banner-packets">{formatNumber(telemetry?.packets_total ?? 0)} packets</strong>
          </div>
          <div class="banner-metrics">
            <span class="status-line"><Cpu size={13} /> CPU {Number(telemetry?.cpu_percent ?? 0).toFixed(1)}%</span>
            <span class="status-line"><MemoryStick size={13} /> RSS {formatBytes(telemetry?.memory_bytes)}</span>
            <span class="status-line"><Clock size={13} /> Uptime {formatDuration(statusData.uptime_seconds)}</span>
            <span class="status-line"><Wifi size={13} /> {statusData.capture_workers} workers · {statusData.capture_source || '—'}</span>
            <span class="status-line">Monitor threshold {statusData.monitor_confidence.toFixed(2)}</span>
          </div>
        </div>
      {/if}

      <main class="page" class:compact-display={display.mode === 'compact'} id="main-content">
        {#if session.readOnly}
          <div class="notice warn" style="margin-bottom: 16px">
            <Lock size={15} />
            <div>
              <strong>Read-only console.</strong>
              No <span class="code-inline">api.token</span> is configured, so management mutations are rejected by
              the server. Add a token to the configuration and restart Axion to unlock policies, capture controls and
              configuration editing.
            </div>
          </div>
        {/if}
        {#key path}
          <Current />
        {/key}
      </main>
    </div>
  </div>
{/if}

<CommandPalette bind:open={paletteOpen} />
<ToastHost />
