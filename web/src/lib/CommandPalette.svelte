<script lang="ts">
  import { tick } from 'svelte';
  import { Command, Moon, Pause, Play, RefreshCw, Search, Sun } from '@lucide/svelte';
  import { navGroups } from './navigation';
  import { router } from './router.svelte';
  import { session, theme } from './session.svelte';
  import { status } from './status.svelte';

  let { open = $bindable(false) }: { open?: boolean } = $props();
  let query = $state('');
  let selected = $state(0);
  let input: HTMLInputElement | undefined = $state();
  let paletteEl: HTMLDivElement | undefined = $state();
  let previousFocus: HTMLElement | null = null;

  interface Action {
    id: string;
    label: string;
    hint: string;
    icon: any;
    run: () => void;
  }

  const actions = $derived.by<Action[]>(() => {
    const nav = navGroups
      .flatMap((group) => group.items.map((item) => ({
        id: `nav-${item.id}`,
        label: `Go to ${item.label}`,
        hint: group.label,
        icon: item.icon,
        run: () => router.navigate(item.id),
      })))
      .filter((item) => {
        if (session.demoOnly) return item.id === 'nav-demos' || item.id === 'nav-reference';
        if (!session.demoEnabled && item.id === 'nav-demos') return false;
        return true;
      });
    const extra: Action[] = [
      {
        id: 'theme',
        label: `Switch to ${theme.current === 'dark' ? 'light' : 'dark'} theme`,
        hint: 'Appearance',
        icon: theme.current === 'dark' ? Sun : Moon,
        run: () => theme.toggle(),
      },
      {
        id: 'pause',
        label: status.paused ? 'Resume live updates' : 'Pause live updates',
        hint: 'Live data',
        icon: status.paused ? Play : Pause,
        run: () => status.togglePause(),
      },
      {
        id: 'refresh',
        label: 'Refresh status now',
        hint: 'Live data',
        icon: RefreshCw,
        run: () => void status.refresh(),
      },
    ];
    if (session.authenticated) {
      extra.push({
        id: 'logout',
        label: 'Sign out of this session',
        hint: 'Account',
        icon: RefreshCw,
        run: () => {
          status.stop();
          void session.logout().then(() => window.location.reload());
        },
      });
    }
    const needle = query.trim().toLowerCase();
    return [...nav, ...extra].filter(
      (action) => !needle || action.label.toLowerCase().includes(needle) || action.hint.toLowerCase().includes(needle),
    );
  });

  $effect(() => {
    if (open) {
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      query = '';
      selected = 0;
      tick().then(() => input?.focus());
    } else if (previousFocus) {
      const target = previousFocus;
      previousFocus = null;
      if (target.isConnected) target.focus();
    }
  });

  function close() {
    open = false;
  }

  function execute(action: Action | undefined) {
    if (!action) return;
    action.run();
    close();
  }

  function focusables(): HTMLElement[] {
    if (!paletteEl) return [];
    return Array.from(
      paletteEl.querySelectorAll<HTMLElement>('input:not([disabled]), button:not([disabled])'),
    ).filter((element) => element.offsetParent !== null);
  }

  function onKey(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      close();
      return;
    }
    if (event.key === 'Tab') {
      const items = focusables();
      if (items.length === 0) return;
      const index = items.indexOf(document.activeElement as HTMLElement);
      if (index === -1) {
        event.preventDefault();
        items[0].focus();
      } else {
        const next = event.shiftKey
          ? (index - 1 + items.length) % items.length
          : (index + 1) % items.length;
        event.preventDefault();
        items[next].focus();
      }
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      selected = Math.min(actions.length - 1, selected + 1);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      selected = Math.max(0, selected - 1);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      execute(actions[selected]);
    }
  }
</script>

{#if open}
  <div
    class="overlay"
    role="presentation"
    onclick={(event) => {
      if (event.target === event.currentTarget) close();
    }}
  >
    <div class="palette" role="dialog" aria-modal="true" aria-label="Command palette" tabindex="-1" bind:this={paletteEl} onkeydown={onKey}>
      <div class="row" style="padding: 0 12px; gap: 8px">
        <Search size={16} class="muted" />
        <input
          bind:this={input}
          bind:value={query}
          placeholder="Jump to a screen or run an action…"
          aria-label="Command palette search"
          role="combobox"
          aria-expanded="true"
          aria-controls="command-palette-list"
          aria-activedescendant={actions[selected] ? `palette-${actions[selected].id}` : undefined}
          oninput={() => (selected = 0)}
        />
        <span class="badge plain hide-sm"><Command size={11} /> K</span>
      </div>
      <div id="command-palette-list" class="palette-list" role="listbox" aria-label="Commands">
        {#if actions.length === 0}
          <div class="empty-state" style="padding: 24px">
            <p>No matching commands.</p>
          </div>
        {/if}
        {#each actions as action, index (action.id)}
          {@const Icon = action.icon}
          <button
            id={`palette-${action.id}`}
            class="palette-item {index === selected ? 'active' : ''}"
            role="option"
            aria-selected={index === selected}
            type="button"
            onmouseenter={() => (selected = index)}
            onclick={() => execute(action)}
          >
            <Icon size={15} />
            <span>{action.label}</span>
            <span class="shortcut">{action.hint}</span>
          </button>
        {/each}
      </div>
    </div>
  </div>
{/if}
