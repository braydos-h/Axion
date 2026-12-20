<script lang="ts">
  import { tick } from 'svelte';
  import { ArrowLeft, ArrowRight, Maximize2, Minus, Plus, X } from '@lucide/svelte';
  import { assetUrl, href } from '#lib/config/site';
  import type { ConsoleScreen } from '#lib/content/consoleScreens';
  import { announce } from '#lib/utils/announce';

  let { screens }: { screens: ConsoleScreen[] } = $props();

  let selectedIndex = $state(0);
  let tabEls = $state<Record<number, HTMLButtonElement | undefined>>({});
  let dialogEl: HTMLDialogElement | undefined = $state();
  let dialogOpen = $state(false);
  let dialogIndex = $state(0);
  let zoomIndex = $state(0);
  let enlargeTrigger: HTMLButtonElement | undefined = $state();

  const zoomFactors = [0, 1, 1.5, 2];
  const zoomLabels = ['Fit', '100%', '150%', '200%'];
  const total = $derived(screens.length);
  const selected = $derived(screens[selectedIndex] ?? screens[0]);
  const dialogScreen = $derived(screens[dialogIndex] ?? screens[0]);
  const desktopAspect = '1440 / 1000';
  const mobileAspect = $derived(`${selected.mobileWidth} / ${selected.mobileHeight}`);

  function select(index: number, shouldAnnounce = true): void {
    const bounded = ((index % total) + total) % total;
    if (bounded === selectedIndex && shouldAnnounce) return;
    selectedIndex = bounded;
    if (shouldAnnounce) {
      const screen = screens[bounded];
      announce(`Screen ${screen.index} of ${String(total).padStart(2, '0')}: ${screen.label}. ${screen.caption}`);
    }
  }

  function onTabKeydown(event: KeyboardEvent, index: number): void {
    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (index + 1) % total;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (index - 1 + total) % total;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = total - 1;
    else return;
    event.preventDefault();
    select(next);
    tabEls[next]?.focus();
  }

  async function openDialog(): Promise<void> {
    dialogIndex = selectedIndex;
    zoomIndex = 0;
    dialogOpen = true;
    await tick();
    if (dialogEl && !dialogEl.open) {
      dialogEl.showModal();
      announce(`Enlarged screenshot: ${dialogScreen.label}. ${dialogScreen.caption} Use zoom controls or arrow buttons to inspect; Escape closes.`);
    }
  }

  function closeDialog(): void {
    if (dialogEl?.open) dialogEl.close();
  }

  function handleDialogClose(): void {
    dialogOpen = false;
    zoomIndex = 0;
    selectedIndex = dialogIndex;
    queueMicrotask(() => enlargeTrigger?.focus());
  }

  function handleDialogClick(event: MouseEvent): void {
    if (event.target === dialogEl) closeDialog();
  }

  function handleDialogKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Tab' || !dialogEl) return;
    const focusables = Array.from(
      dialogEl.querySelectorAll<HTMLElement>(
        'button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
      )
    ).filter((element) => element.getClientRects().length > 0);
    if (focusables.length === 0) {
      event.preventDefault();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement as HTMLElement | null;
    const index = active ? focusables.indexOf(active) : -1;
    if (index === -1) {
      event.preventDefault();
      (event.shiftKey ? last : first).focus();
      return;
    }
    if (event.shiftKey && active === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
  }

  function stepDialog(direction: number): void {
    const next = ((dialogIndex + direction) % total + total) % total;
    dialogIndex = next;
    selectedIndex = next;
    zoomIndex = 0;
    const screen = screens[next];
    announce(`Screen ${screen.index} of ${String(total).padStart(2, '0')}: ${screen.label}. ${screen.caption}`);
  }

  function changeZoom(delta: number): void {
    const next = Math.min(zoomFactors.length - 1, Math.max(0, zoomIndex + delta));
    if (next === zoomIndex) return;
    zoomIndex = next;
    announce(`Zoom ${zoomLabels[zoomIndex]}.`);
  }

  function resetZoom(): void {
    if (zoomIndex === 0) return;
    zoomIndex = 0;
    announce('Zoom fit to window.');
  }

  const dialogImageWidth = $derived(
    zoomIndex === 0 ? '100%' : `${Math.round(1440 * zoomFactors[zoomIndex])}px`
  );
</script>

<div class="gallery">
  <div class="screen-tabs" role="tablist" aria-label="Console screens">
    {#each screens as screen, index (screen.id)}
      <button
        type="button"
        role="tab"
        id={`screen-tab-${screen.id}`}
        class="screen-tab"
        class:active={index === selectedIndex}
        aria-selected={index === selectedIndex}
        aria-controls="console-screen-panel"
        tabindex={index === selectedIndex ? 0 : -1}
        bind:this={tabEls[index]}
        onclick={() => select(index)}
        onkeydown={(event) => onTabKeydown(event, index)}
      >
        <span class="screen-tab-num mono">{screen.index}</span>
        <span>{screen.label}</span>
      </button>
    {/each}
  </div>

  <div
    id="console-screen-panel"
    class="screen-stage"
    role="tabpanel"
    aria-labelledby={`screen-tab-${selected.id}`}
    tabindex="0"
  >
    <figure class="screen-figure">
      <div class="figure-media" style:--ar-desktop={desktopAspect} style:--ar-mobile={mobileAspect}>
        {#key selected.id}
          <picture>
            <source
              media="(max-width: 760px)"
              srcset={assetUrl(`console/mobile/${selected.mobileFile}`)}
              width={selected.mobileWidth}
              height={selected.mobileHeight}
            />
            <img
              src={assetUrl(`console/${selected.file}`)}
              width="1440"
              height="1000"
              loading="lazy"
              decoding="async"
              alt={selected.alt}
            />
          </picture>
        {/key}
      </div>

      <figcaption class="screen-caption">
        <div class="caption-main">
          <div class="caption-index mono">{selected.index} / {String(total).padStart(2, '0')}</div>
          <h3>{selected.label}</h3>
          <p class="caption-text">{selected.caption}</p>
          {#if selected.note}
            <p class="caption-note">{selected.note}</p>
          {/if}
          <a class="link-arrow caption-guide" href={href(selected.guideHref)}>
            {selected.guideLabel} in the console guide
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>

        <div class="caption-actions">
          <div class="screen-step-buttons">
            <button
              type="button"
              class="icon-btn"
              aria-label="Previous screen"
              onclick={() => select(selectedIndex - 1)}
            >
              <ArrowLeft size={17} strokeWidth={1.9} aria-hidden="true" />
            </button>
            <button
              type="button"
              class="icon-btn"
              aria-label="Next screen"
              onclick={() => select(selectedIndex + 1)}
            >
              <ArrowRight size={17} strokeWidth={1.9} aria-hidden="true" />
            </button>
          </div>
          <button type="button" class="btn btn-secondary enlarge-btn" bind:this={enlargeTrigger} onclick={openDialog}>
            <Maximize2 size={16} strokeWidth={1.8} aria-hidden="true" />
            Enlarge screenshot
          </button>
        </div>
      </figcaption>
    </figure>
  </div>
</div>

<dialog
  bind:this={dialogEl}
  class="shot-dialog"
  aria-labelledby="shot-dialog-title"
  onclose={handleDialogClose}
  onclick={handleDialogClick}
  onkeydown={handleDialogKeydown}
>
  {#if dialogOpen}
    <div class="dialog-shell">
      <div class="dialog-head">
        <div class="dialog-title-wrap">
          <span class="dialog-index mono">{dialogScreen.index} / {String(total).padStart(2, '0')}</span>
          <h2 id="shot-dialog-title">{dialogScreen.label} screenshot</h2>
        </div>
        <div class="dialog-tools">
          <div class="zoom-group" role="group" aria-label="Zoom controls">
            <button
              type="button"
              class="icon-btn"
              aria-label="Zoom out"
              disabled={zoomIndex === 0}
              onclick={() => changeZoom(-1)}
            >
              <Minus size={16} strokeWidth={2} aria-hidden="true" />
            </button>
            <span class="zoom-label mono" aria-live="polite">{zoomLabels[zoomIndex]}</span>
            <button
              type="button"
              class="icon-btn"
              aria-label="Zoom in"
              disabled={zoomIndex === zoomFactors.length - 1}
              onclick={() => changeZoom(1)}
            >
              <Plus size={16} strokeWidth={2} aria-hidden="true" />
            </button>
            <button type="button" class="btn btn-ghost btn-sm zoom-fit" onclick={resetZoom} disabled={zoomIndex === 0}>
              Fit
            </button>
          </div>
          <button type="button" class="icon-btn dialog-close" aria-label="Close enlarged screenshot" onclick={closeDialog}>
            <X size={19} strokeWidth={1.9} aria-hidden="true" />
          </button>
        </div>
      </div>

      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="dialog-viewport" role="region" class:is-zoomed={zoomIndex > 0} tabindex="0" aria-label={`Full-size ${dialogScreen.label} screenshot, ${zoomLabels[zoomIndex]}`}>
        <img
          src={assetUrl(`console/${dialogScreen.file}`)}
          width="1440"
          height="1000"
          loading="lazy"
          decoding="async"
          alt={dialogScreen.alt}
          style:width={dialogImageWidth}
        />
      </div>

      <div class="dialog-foot">
        <div class="dialog-caption">
          <p>{dialogScreen.caption}</p>
          {#if dialogScreen.note}
            <p class="caption-note">{dialogScreen.note}</p>
          {/if}
        </div>
        <div class="dialog-nav">
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => stepDialog(-1)}>
            <ArrowLeft size={14} strokeWidth={1.9} aria-hidden="true" />
            Previous screenshot
          </button>
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => stepDialog(1)}>
            Next screenshot
            <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
          </button>
          <a class="link-arrow dialog-guide" href={href(dialogScreen.guideHref)}>
            {dialogScreen.guideLabel}
            <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>
      </div>
    </div>
  {/if}
</dialog>

<style>
  .gallery {
    min-width: 0;
  }

  .screen-tabs {
    display: flex;
    align-items: center;
    gap: 4px 6px;
    flex-wrap: wrap;
    margin-bottom: 14px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }

  .screen-tab {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-height: 42px;
    padding: 7px 12px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: transparent;
    color: var(--body);
    font-family: var(--sans);
    font-size: 14px;
    font-weight: 500;
    line-height: 1.25;
    transition:
      background-color var(--motion-quick) var(--easing),
      border-color var(--motion-quick) var(--easing),
      color var(--motion-quick) var(--easing);
  }

  .screen-tab:hover {
    background: var(--raised);
    color: var(--text);
  }

  .screen-tab.active {
    background: var(--selected);
    border-color: rgba(110, 168, 255, 0.45);
    color: var(--text);
  }

  .screen-tab-num {
    color: var(--secondary);
    font-size: 11px;
    font-weight: 500;
  }

  .screen-tab.active .screen-tab-num {
    color: var(--accent-hover);
  }

  .screen-stage:focus-visible {
    outline-offset: 4px;
    border-radius: 10px;
  }

  .screen-figure {
    margin: 0;
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
    box-shadow: var(--shadow-panel);
    overflow: hidden;
  }

  .figure-media {
    background: var(--strip);
    border-bottom: 1px solid var(--border);
    overflow: hidden;
  }

  .figure-media picture {
    display: block;
  }

  .figure-media img {
    display: block;
    width: 100%;
    height: auto;
    aspect-ratio: var(--ar-desktop);
    object-fit: cover;
    background: var(--strip);
  }

  .screen-caption {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px 24px;
    flex-wrap: wrap;
    padding: 18px 20px 18px;
  }

  .caption-main {
    min-width: 0;
    flex: 1 1 380px;
  }

  .caption-index {
    color: var(--secondary);
    font-size: 11px;
    letter-spacing: 0.08em;
  }

  .caption-main h3 {
    margin-top: 5px;
    font-size: 18px;
    letter-spacing: -0.015em;
  }

  .caption-text {
    margin-top: 6px;
    color: var(--body);
    font-size: 14.5px;
    line-height: 1.58;
  }

  .caption-note {
    margin-top: 9px;
    padding: 9px 11px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--strip);
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .caption-guide {
    margin-top: 11px;
    font-size: 13.5px;
  }

  .caption-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .screen-step-buttons {
    display: inline-flex;
    gap: 6px;
  }

  .icon-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 42px;
    height: 42px;
    padding: 0;
    border: 1px solid var(--border);
    border-radius: 7px;
    background: var(--panel);
    color: var(--body);
    transition:
      border-color var(--motion-quick) var(--easing),
      background-color var(--motion-quick) var(--easing),
      color var(--motion-quick) var(--easing);
  }

  .icon-btn:hover:not(:disabled) {
    border-color: var(--edge);
    background: var(--raised);
    color: var(--text);
  }

  .icon-btn:disabled {
    opacity: 0.4;
  }

  .enlarge-btn {
    min-height: 42px;
    padding: 0 14px;
    font-size: 14px;
  }

  /* Dialog */
  .shot-dialog {
    width: min(1220px, calc(100vw - 32px));
    max-width: none;
    max-height: calc(100vh - 32px);
    margin: auto;
    padding: 0;
    border: 1px solid var(--edge);
    border-radius: 14px;
    background: var(--panel);
    color: var(--body);
    box-shadow: 0 26px 80px rgba(0, 0, 0, 0.62);
    overflow: hidden;
  }

  .shot-dialog::backdrop {
    background: rgba(3, 6, 11, 0.78);
  }

  .dialog-shell {
    display: flex;
    flex-direction: column;
    max-height: calc(100vh - 34px);
  }

  .dialog-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--strip);
  }

  .dialog-title-wrap {
    display: flex;
    align-items: baseline;
    gap: 10px;
    min-width: 0;
  }

  .dialog-index {
    color: var(--secondary);
    font-size: 11px;
    white-space: nowrap;
  }

  .dialog-title-wrap h2 {
    font-size: 16px;
    letter-spacing: -0.01em;
  }

  .dialog-tools {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .zoom-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .zoom-label {
    min-width: 48px;
    text-align: center;
    color: var(--text);
    font-size: 12px;
  }

  .zoom-fit {
    min-height: 38px;
  }

  .dialog-close {
    width: 42px;
    height: 42px;
  }

  .dialog-viewport {
    flex: 1;
    min-height: 0;
    max-height: 68vh;
    overflow: auto;
    background: var(--bg);
    padding: 14px;
  }

  .dialog-viewport:focus-visible {
    outline-offset: -3px;
  }

  .dialog-viewport img {
    display: block;
    height: auto;
    max-width: 100%;
    margin: 0 auto;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--strip);
  }

  .dialog-viewport.is-zoomed img {
    max-width: none;
    margin: 0;
  }

  .dialog-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px 20px;
    flex-wrap: wrap;
    padding: 12px 16px;
    border-top: 1px solid var(--border);
    background: var(--strip);
  }

  .dialog-caption {
    flex: 1 1 300px;
    min-width: 0;
  }

  .dialog-caption p {
    color: var(--body);
    font-size: 13px;
    line-height: 1.55;
  }

  .dialog-caption .caption-note {
    margin-top: 6px;
    padding: 0;
    border: 0;
    background: transparent;
    font-size: 12px;
  }

  .dialog-nav {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .dialog-guide {
    font-size: 13px;
    margin-left: 4px;
  }

  @media (max-width: 760px) {
    .screen-tabs {
      gap: 6px;
      flex-wrap: wrap;
      padding-bottom: 10px;
    }

    .screen-tab {
      flex: 0 1 auto;
      min-height: 44px;
      padding-inline: 10px;
      font-size: 13.5px;
    }

    .figure-media img {
      aspect-ratio: var(--ar-mobile);
    }

    .screen-figure {
      border-radius: 12px;
      box-shadow: none;
    }

    .screen-caption {
      padding: 14px 14px 16px;
      align-items: stretch;
    }

    .caption-actions {
      width: 100%;
      justify-content: space-between;
    }

    .enlarge-btn {
      flex: 1;
    }

    .shot-dialog {
      width: calc(100vw - 16px);
      max-height: calc(100vh - 16px);
      border-radius: 10px;
    }

    .dialog-shell {
      max-height: calc(100vh - 18px);
    }

    .dialog-viewport {
      max-height: 58vh;
      padding: 8px;
    }

    .dialog-foot {
      padding: 10px 12px;
    }
  }

  @media (max-width: 420px) {
    .dialog-head {
      padding: 10px 12px;
    }

    .zoom-label {
      min-width: 40px;
    }

    .zoom-fit {
      display: none;
    }
  }
</style>
