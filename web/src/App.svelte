<script lang="ts">
  import { onMount, tick } from 'svelte';
  import {
    Command,
    Lock,
    LogOut,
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
  import { timeAgo } from './lib/format';
  import { displayModes, type DisplayMode } from './lib/display';
  import { display } from './lib/display.svelte';
  import Login from './lib/Login.svelte';
  import ToastHost from './lib/ToastHost.svelte';
  import CommandPalette from './lib/CommandPalette.svelte';
  import Overview from './routes/Overview.svelte';
  import Flows from './routes/Flows.svelte';
  import Detections from './routes/Detections.svelte';
  import Policies from './routes/Policies.svelte';
  import Capture from './routes/Capture.svelte';
  import Integrations from './routes/Integrations.svelte';
  import WireGuard from './routes/WireGuard.svelte';
  import PcapLab from './routes/PcapLab.svelte';
  import Alerts from './routes/Alerts.svelte';
  import System from './routes/System.svelte';
  import Updates from './routes/Updates.svelte';
  import DemoLab from './routes/DemoLab.svelte';
  import Reference from './routes/Reference.svelte';
  import Setup from './routes/Setup.svelte';
  import Gateway from './routes/Gateway.svelte';
  import History from './routes/History.svelte';
  import Devices from './routes/Devices.svelte';

  const routes: Record<string, any> = {
    overview: Overview,
    flows: Flows,
    detections: Detections,
    devices: Devices,
    history: History,
    gateway: Gateway,
    policies: Policies,
    capture: Capture,
    integrations: Integrations,
    wireguard: WireGuard,
    pcap: PcapLab,
    alerts: Alerts,
    system: System,
    updates: Updates,
    demos: DemoLab,
    reference: Reference,
  };

  let paletteOpen = $state(false);
  let sidebarOpen = $state(false);
  let sidebarEl: HTMLElement | undefined = $state();
  let menuButton: HTMLButtonElement | undefined = $state();
  let nowTick = $state(Date.now());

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
    const tick = window.setInterval(() => (nowTick = Date.now()), 5000);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.clearInterval(tick);
      status.stop();
    };
  });

  $effect(() => {
    if (session.ready && !session.setupRequired && (session.authenticated || !session.authRequired)) {
      status.start();
      if (!status.connected) status.connect();
    }
  });

  $effect(() => {
    if (session.ready && session.demoOnly) {
      const path = router.route.path;
      if (path !== 'demos' && path !== 'reference') {
        router.navigate('demos', undefined, true);
      }
    }
  });

  const path = $derived(router.route.path);
  const Current = $derived(routes[path] ?? Overview);
  const meta = $derived(pageMeta[path] ?? pageMeta.overview);
  const statusData = $derived(status.data);
  const visibleGroups = $derived(
    navGroups
      .map((group) => ({
        ...group,
        items: group.items.filter((item) => {
          if (session.demoOnly) return item.id === 'demos' || item.id === 'reference';
          if (!session.demoEnabled && item.id === 'demos') return false;
          return true;
        }),
      }))
      .filter((group) => group.items.length > 0),
  );

  const modeBadge = $derived.by(() => {
    if (session.demoOnly) return { text: 'Demo', cls: 'demo' };
    if (!statusData) return { text: 'Connecting', cls: '' };
    if (statusData.enforcement_active) return { text: 'Enforce · active', cls: 'danger' };
    if (statusData.mode === 'enforce' && statusData.dry_run) return { text: 'Enforce · dry run', cls: 'warn' };
    if (statusData.mode === 'enforce') return { text: 'Enforce · not active', cls: 'warn' };
    return { text: 'Monitor', cls: 'accent' };
  });

  const liveText = $derived.by(() => {
    if (status.paused) return 'Live updates paused';
    if (status.connected) return `Live · ${timeAgo(status.lastUpdate)}`;
    if (status.lastUpdate) return `Polling · ${timeAgo(status.lastUpdate)}`;
    return 'Reconnecting…';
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
          <span class="brand-sub" style="display: block">Network evidence console</span>
        </span>
      </a>

      {#if session.demoOnly}
        <div class="notice warn small">
          <strong>Demo-only server.</strong> Only isolated fixture replay is available here.
        </div>
      {/if}

      <nav class="stack" style="gap: 8px">
        {#each visibleGroups as group (group.label)}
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
        <span>Metadata-only live inspection. Encrypted payloads stay opaque.</span>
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
          <span class="badge {modeBadge.cls}">{modeBadge.text}</span>
          {#if session.readOnly && !session.demoOnly}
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

      <main class="page" class:compact-display={display.mode === 'compact'} id="main-content">
        {#if session.readOnly && !session.demoOnly}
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
  <CommandPalette bind:open={paletteOpen} />
  <ToastHost />
{/if}
