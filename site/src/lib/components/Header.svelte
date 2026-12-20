<script lang="ts">
  import { page } from '$app/state';
  import { ArrowUpRight, Download, Menu, X } from '@lucide/svelte';
  import Logo from './Logo.svelte';
  import { downloadNav, githubNav, href, primaryNav, sectionForPath } from '#lib/config/site';

  let open = $state(false);
  let menuButton: HTMLButtonElement | undefined = $state();
  const currentSection = $derived(sectionForPath(page.url.pathname));

  function closeMenu() {
    open = false;
  }

  function onWindowKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && open) {
      open = false;
      menuButton?.focus();
    }
  }

  $effect(() => {
    // Close the mobile disclosure whenever the route changes.
    void page.url.pathname;
    open = false;
  });
</script>

<svelte:window onkeydown={onWindowKeydown} />

<header class="site-header">
  <div class="container header-inner">
    <a class="brand" href={href('/')} aria-label="Axion home" onclick={closeMenu}>
      <Logo size={30} />
    </a>

    <nav class="desktop-nav" aria-label="Primary">
      {#each primaryNav as item (item.section)}
        <a
          class="nav-link"
          href={href(item.path)}
          aria-current={currentSection === item.section ? 'page' : undefined}
        >
          {item.label}
        </a>
      {/each}
    </nav>

    <div class="header-actions">
      <a
        class="github-link"
        href={githubNav.path}
        target="_blank"
        rel="noopener noreferrer"
      >
        {githubNav.label}
        <ArrowUpRight size={14} strokeWidth={1.75} aria-hidden="true" />
      </a>
      <a
        class="btn btn-header download-button"
        href={href(downloadNav.path)}
        aria-current={currentSection === 'download' ? 'page' : undefined}
        onclick={closeMenu}
      >
        <Download size={17} strokeWidth={1.75} aria-hidden="true" />
        <span>Download</span>
      </a>
      <button
        type="button"
        class="menu-button"
        bind:this={menuButton}
        aria-label={open ? 'Close navigation menu' : 'Open navigation menu'}
        aria-expanded={open}
        aria-controls="mobile-nav"
        onclick={() => (open = !open)}
      >
        {#if open}
          <X size={23} strokeWidth={1.75} aria-hidden="true" />
        {:else}
          <Menu size={23} strokeWidth={1.75} aria-hidden="true" />
        {/if}
      </button>
    </div>
  </div>

  {#if open}
    <nav id="mobile-nav" class="mobile-nav" aria-label="Mobile navigation">
      <div class="container mobile-nav-inner">
        {#each primaryNav as item (item.section)}
          <a
            class="mobile-link"
            href={href(item.path)}
            aria-current={currentSection === item.section ? 'page' : undefined}
            onclick={closeMenu}
          >
            {item.label}
          </a>
        {/each}
        <a
          class="mobile-link"
          href={href('/releases/')}
          aria-current={currentSection === 'releases' ? 'page' : undefined}
          onclick={closeMenu}
        >
          Releases
        </a>
        <a
          class="mobile-link mobile-link--external"
          href={githubNav.path}
          target="_blank"
          rel="noopener noreferrer"
          onclick={closeMenu}
        >
          GitHub on the web
          <ArrowUpRight size={16} strokeWidth={1.75} aria-hidden="true" />
        </a>
      </div>
    </nav>
  {/if}
</header>

<style>
  .site-header {
    position: relative;
    z-index: 50;
    background: var(--strip);
    border-bottom: 1px solid var(--border);
  }

  .header-inner {
    display: flex;
    align-items: center;
    height: calc(var(--header-height) - 1px);
    gap: 24px;
  }

  .brand {
    display: inline-flex;
    align-items: center;
    flex: none;
    color: var(--text);
    text-decoration: none;
    border-radius: 6px;
    padding: 2px 0;
    margin-right: clamp(12px, 4.9vw, 70px);
  }

  .brand:hover {
    color: var(--text);
  }

  .desktop-nav {
    display: flex;
    align-items: stretch;
    align-self: stretch;
    gap: clamp(16px, 2.75vw, 40px);
  }

  .nav-link {
    position: relative;
    display: inline-flex;
    align-items: center;
    padding: 0 2px;
    color: var(--body);
    font-size: 15px;
    font-weight: 500;
    text-decoration: none;
    white-space: nowrap;
    transition: color var(--motion-quick) var(--easing);
  }

  .nav-link:hover {
    color: var(--text);
  }

  .nav-link[aria-current='page'] {
    color: var(--text);
  }

  .nav-link[aria-current='page']::after {
    content: '';
    position: absolute;
    left: -2px;
    right: -2px;
    bottom: 0;
    height: 2px;
    background: var(--accent);
    border-radius: 2px 2px 0 0;
  }

  .header-actions {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 26px;
  }

  .github-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--body);
    font-size: 15px;
    font-weight: 500;
    text-decoration: none;
    white-space: nowrap;
    transition: color var(--motion-quick) var(--easing);
  }

  .github-link:hover {
    color: var(--accent-hover);
  }

  .download-button[aria-current='page'] {
    border-color: var(--accent);
    color: var(--accent-hover);
  }

  .menu-button {
    display: none;
    align-items: center;
    justify-content: center;
    width: 44px;
    height: 44px;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--text);
    transition:
      background-color var(--motion-quick) var(--easing),
      border-color var(--motion-quick) var(--easing);
  }

  .menu-button:hover {
    background: var(--raised);
    border-color: var(--border);
  }

  .mobile-nav {
    position: absolute;
    top: 100%;
    left: 0;
    right: 0;
    background: var(--strip);
    border-bottom: 1px solid var(--border);
    box-shadow: 0 18px 40px rgba(0, 0, 0, 0.42);
  }

  .mobile-nav-inner {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding-block: 10px 16px;
  }

  .mobile-link {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 48px;
    padding: 0 12px;
    border-radius: 7px;
    color: var(--body);
    font-size: 16px;
    font-weight: 500;
    text-decoration: none;
  }

  .mobile-link:hover {
    background: var(--raised);
    color: var(--text);
  }

  .mobile-link[aria-current='page'] {
    background: var(--selected);
    color: var(--text);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .mobile-link--external {
    margin-top: 6px;
    border-top: 1px solid var(--border);
    border-radius: 0 0 7px 7px;
    padding-top: 8px;
    min-height: 52px;
  }

  @media (max-width: 900px) {
    .desktop-nav,
    .github-link {
      display: none;
    }

    .menu-button {
      display: inline-flex;
    }

    .header-actions {
      gap: 10px;
    }
  }

  @media (max-width: 760px) {
    .header-inner {
      gap: 10px;
    }

    .brand {
      margin-right: auto;
    }

    .download-button {
      min-height: 38px;
      padding: 0 12px;
      font-size: 14px;
      gap: 6px;
    }
  }

  @media (max-width: 360px) {
    .header-inner {
      gap: 6px;
    }

    .header-actions {
      gap: 4px;
    }

    .download-button {
      padding: 0 9px;
      gap: 5px;
    }

    .menu-button {
      width: 40px;
    }
  }
</style>
