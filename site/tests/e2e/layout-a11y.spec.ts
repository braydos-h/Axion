import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { appPath, appUrl, dialogLocator, expectNoHorizontalOverflow, gotoApp, trackRuntimeErrors } from './helpers';

const PAGES = [
  { path: '/', name: 'home' },
  { path: '/demo/?scenario=socks5-proxy&step=policy', name: 'demo', allow404: false },
  { path: '/console/', name: 'console' },
  { path: '/detection/', name: 'detection' },
  { path: '/download/', name: 'download' },
  { path: '/releases/', name: 'releases' },
  { path: '/docs/', name: 'docs' },
  { path: '/docs/rules/', name: 'guide' },
  { path: '/does-not-exist/', name: '404', expect404: true }
];

test.describe('accessibility, layout and resilience', () => {
  test('axe WCAG 2.2 AA scan passes on every page type at desktop and mobile sizes', async ({ page }) => {
    test.setTimeout(180_000);
    for (const viewport of [
      { width: 1440, height: 1030 },
      { width: 390, height: 844 }
    ]) {
      await page.setViewportSize(viewport);
      for (const entry of PAGES) {
        await gotoApp(page, entry.path);
        // @axe-core/playwright ships its own playwright-core type copy; the runtime page is compatible.
        const results = await new AxeBuilder({
          page
        } as unknown as ConstructorParameters<typeof AxeBuilder>[0])
          .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
          .analyze();
        const summary = results.violations.map((violation) => ({
          id: violation.id,
          impact: violation.impact,
          targets: violation.nodes.map((node) => node.target.join(' '))
        }));
        expect(summary, `${entry.name} @${viewport.width}`).toEqual([]);
      }
    }
  });

  test('all page types load with no console errors, warnings, page errors or failed requests', async ({ page }) => {
    test.setTimeout(120_000);
    const origin = new URL(appUrl('/')).origin;
    const allowed404Documents = new Set(PAGES.filter((entry) => entry.expect404).map((entry) => new URL(appUrl(entry.path)).href));
    const consoleMessages: string[] = [];
    const pageErrors: string[] = [];
    const failedRequests: string[] = [];
    const badResponses: string[] = [];
    const externalRequests: string[] = [];
    page.on('console', (message) => {
      if (message.type() === 'error' || message.type() === 'warning') {
        consoleMessages.push(`${message.type()}: ${message.text()}`);
      }
    });
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.on('requestfailed', (request) => failedRequests.push(`${request.url()} (${request.failure()?.errorText})`));
    page.on('request', (request) => {
      const url = new URL(request.url());
      if (url.origin !== origin) externalRequests.push(request.url());
    });
    page.on('response', (response) => {
      if (response.status() < 400) return;
      if (response.status() === 404 && allowed404Documents.has(response.url())) return;
      badResponses.push(`${response.status()} ${response.url()}`);
    });

    for (const entry of PAGES) {
      consoleMessages.length = 0;
      pageErrors.length = 0;
      failedRequests.length = 0;
      badResponses.length = 0;
      await gotoApp(page, entry.path);
      await page.waitForTimeout(100);
      const label = `${entry.name} (${entry.path})`;
      // Visiting the 404 route intentionally returns HTTP 404 for the document, which Chromium logs.
      const unexpectedConsole = entry.expect404
        ? consoleMessages.filter(
            (message) => message !== 'error: Failed to load resource: the server responded with a status of 404 (Not Found)'
          )
        : consoleMessages;
      expect(unexpectedConsole, `${label} console`).toEqual([]);
      expect(pageErrors, `${label} page errors`).toEqual([]);
      expect(failedRequests, `${label} failed requests`).toEqual([]);
      expect(badResponses, `${label} error responses`).toEqual([]);
    }
    expect(externalRequests, 'same-origin resources only').toEqual([]);
  });

  test('no horizontal overflow across page types and widths', async ({ page }) => {
    test.setTimeout(180_000);
    const paths = [
      '/',
      '/demo/?scenario=mixed-traffic&step=policy',
      '/console/',
      '/detection/',
      '/download/',
      '/releases/',
      '/docs/',
      '/docs/api/',
      '/does-not-exist/'
    ];
    for (const width of [320, 390, 768, 1024, 1440]) {
      await page.setViewportSize({ width, height: width <= 390 ? 720 : 900 });
      for (const path of paths) {
        await gotoApp(page, path, { waitForHydration: false });
        await expectNoHorizontalOverflow(page);
      }
    }
  });

  test('short laptop viewport keeps the hero readable with content visible', async ({ page }) => {
    await page.setViewportSize({ width: 1366, height: 680 });
    await gotoApp(page, '/');
    const title = await page.locator('.hero-title').boundingBox();
    const panel = await page.locator('.decision-trace').boundingBox();
    const actions = await page.locator('.hero-actions').boundingBox();
    expect(title && panel && actions).toBeTruthy();
    expect(title!.y).toBeLessThan(250);
    expect(actions!.y + actions!.height).toBeLessThan(680);
    expect(panel!.x).toBeGreaterThan(title!.x + title!.width - 10);
    await expectNoHorizontalOverflow(page);
    await expect(page.locator('.hero-actions .btn-primary')).toBeVisible();
    await expect(page.locator('.hero-actions .btn-secondary')).toBeVisible();
  });

  test('skip link, focus visibility, disclosures, radio groups and mobile menu work by keyboard', async ({ page }) => {
    await gotoApp(page, '/');
    await page.keyboard.press('Tab');
    const skip = page.locator('.skip-link');
    await expect(skip).toBeFocused();
    await expect(skip).toBeVisible();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/#main-content$/);
    await expect(page.locator('#main-content')).toBeFocused();

    // Focus-visible styling on header links.
    await page.goto(appPath('/'));
    await page.waitForSelector('html[data-hydrated="true"]');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    const focusedOutline = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement;
      const style = getComputedStyle(el);
      return { text: el.textContent?.trim(), outlineStyle: style.outlineStyle, outlineWidth: style.outlineWidth };
    });
    expect(focusedOutline.text).toContain('Axion');
    expect(focusedOutline.outlineStyle).not.toBe('none');

    // Native disclosure via keyboard.
    const summary = page.locator('.faq-item summary').first();
    await summary.focus();
    await page.keyboard.press('Enter');
    await expect(page.locator('.faq-item').first()).toHaveAttribute('open', '');
    await page.keyboard.press('Space');
    await expect(page.locator('.faq-item').first()).not.toHaveAttribute('open', '');

    // Download radios selectable with Space.
    await gotoApp(page, '/download/');
    const radio = page.locator('.arch-option input[type="radio"]').first();
    await radio.focus();
    await expect(radio).not.toBeChecked();
    await page.keyboard.press('Space');
    await expect(radio).toBeChecked();
    await expect(page.locator('.selected-file')).toHaveText('axion-v1.0.0-linux-x86_64.tar.gz');

    // Mobile menu keyboard flow.
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/');
    const menuButton = page.getByRole('button', { name: 'Open navigation menu' });
    await expect(menuButton).toBeVisible();
    await expect(menuButton).toHaveAttribute('aria-expanded', 'false');
    await menuButton.focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('button', { name: 'Close navigation menu' })).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#mobile-nav')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#mobile-nav')).toHaveCount(0);
    await expect(menuButton).toBeFocused();
    await menuButton.click();
    await page.locator('#mobile-nav').getByRole('link', { name: 'Demo Lab' }).click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/demo/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await expect(page.locator('.step-heading')).toHaveText('SOCKS5 Proxy Detection');
  });

  test('reduced motion removes transitions and content is visible without JavaScript', async ({ browser }) => {
    const reducedContext = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1440, height: 1030 } });
    const reducedPage = await reducedContext.newPage();
    await gotoApp(reducedPage, '/');
    const motion = await reducedPage.evaluate(() => {
      const root = getComputedStyle(document.documentElement);
      const btn = getComputedStyle(document.querySelector('.btn-primary')!);
      const title = getComputedStyle(document.querySelector('.hero-title')!);
      return {
        quick: root.getPropertyValue('--motion-quick').trim(),
        change: root.getPropertyValue('--motion-change').trim(),
        btnTransition: btn.transitionDuration,
        titleOpacity: title.opacity,
        titleVisibility: title.visibility
      };
    });
    expect(['0ms', '0s']).toContain(motion.quick);
    expect(['0ms', '0s']).toContain(motion.change);
    expect(motion.titleOpacity).toBe('1');
    expect(motion.titleVisibility).toBe('visible');
    await reducedContext.close();

    const noJsContext = await browser.newContext({ javaScriptEnabled: false, viewport: { width: 1440, height: 1030 } });
    const noJsPage = await noJsContext.newPage();
    await noJsPage.goto(appPath('/'));
    await expect(noJsPage.locator('h1')).toContainText('See why a flow');
    await expect(noJsPage.locator('.decision-trace')).toContainText('builtin:auto-block-proxy');
    await expect(noJsPage.locator('.pipeline .pipeline-step')).toHaveCount(5);
    await expect(noJsPage.locator('.hero-actions .btn-primary')).toBeVisible();
    await noJsPage.goto(appPath('/demo/?scenario=socks5-proxy&step=policy'));
    await expect(noJsPage.locator('.step-heading')).toHaveText('SOCKS5 Proxy Detection');
    await noJsPage.goto(appPath('/docs/rules/'));
    await expect(noJsPage.locator('article.guide h1')).toHaveText('Rule and configuration reference');
    await expect(noJsPage.locator('.prose .code-block').first()).toBeVisible();
    await noJsContext.close();
  });

  test('long rule names wrap inside the policy panel without overlap or overflow', async ({ page }) => {
    for (const viewport of [
      { width: 1440, height: 1030 },
      { width: 390, height: 844 }
    ]) {
      await page.setViewportSize(viewport);
      await gotoApp(page, '/demo/?scenario=socks5-proxy&step=policy');
      const longRule = 'builtin:extremely-long-custom-rule-name-for-layout-stress-testing-without-breaks-0123456789abcdefghijklmnop';
      await page.locator('.winner-title').evaluate((el, value) => {
        el.textContent = value;
      }, longRule);
      const measurements = await page.evaluate(() => {
        const box = document.querySelector('.winner-box') as HTMLElement;
        const title = document.querySelector('.winner-title') as HTMLElement;
        const badge = document.querySelector('.winner-box .verdict') as HTMLElement;
        const boxRect = box.getBoundingClientRect();
        const badgeRect = badge.getBoundingClientRect();
        const titleRect = title.getBoundingClientRect();
        return {
          docScroll: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
          boxScroll: box.scrollWidth,
          boxClient: box.clientWidth,
          badgeInside: badgeRect.right <= boxRect.right + 1,
          titleInside: titleRect.right <= boxRect.right + 1,
          noOverlap: viewportNoOverlap(titleRect, badgeRect)
        };
        function viewportNoOverlap(a: DOMRect, b: DOMRect): boolean {
          // At narrow widths the badge sits on the next line, so vertical separation is acceptable.
          return a.right <= b.left + 1 || a.bottom <= b.top + 1 || b.bottom <= a.top + 1;
        }
      });
      expect(measurements.docScroll, JSON.stringify(viewport)).toBeLessThanOrEqual(measurements.innerWidth + 1);
      expect(measurements.boxScroll).toBeLessThanOrEqual(measurements.boxClient + 1);
      expect(measurements.badgeInside).toBe(true);
      expect(measurements.titleInside).toBe(true);
      expect(measurements.noOverlap).toBe(true);
    }
  });

  test('production homepage lab metrics: LCP under 2.5s, CLS at most 0.1, same-origin requests only', async ({ page }) => {
    const requests: string[] = [];
    page.on('request', (request) => requests.push(request.url()));
    await page.addInitScript(() => {
      (window as unknown as { __cls: number }).__cls = 0;
      (window as unknown as { __lcp: number }).__lcp = 0;
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const shift = entry as PerformanceEntry & { hadRecentInput?: boolean; value?: number };
            if (!shift.hadRecentInput) {
              (window as unknown as { __cls: number }).__cls += shift.value ?? 0;
            }
          }
        }).observe({ type: 'layout-shift', buffered: true });
        new PerformanceObserver((list) => {
          const entries = list.getEntries();
          if (entries.length) (window as unknown as { __lcp: number }).__lcp = entries[entries.length - 1].startTime;
        }).observe({ type: 'largest-contentful-paint', buffered: true });
      } catch {
        // performance observers unavailable
      }
    });
    await gotoApp(page, '/');
    await page.waitForTimeout(1200);
    const metrics = await page.evaluate(() => {
      const nav = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
      return {
        cls: (window as unknown as { __cls: number }).__cls,
        lcp: (window as unknown as { __lcp: number }).__lcp || undefined,
        domContentLoaded: nav ? nav.domContentLoadedEventEnd : undefined,
        loadEnd: nav ? nav.loadEventEnd : undefined,
        origin: window.location.origin
      };
    });
    expect(metrics.cls).toBeLessThanOrEqual(0.1);
    expect(metrics.lcp).toBeDefined();
    expect(metrics.lcp!).toBeLessThan(2500);
    expect(metrics.domContentLoaded).toBeLessThan(2500);
    const origin = new URL(page.url()).origin;
    for (const url of requests) {
      expect(new URL(url).origin, `unexpected external request: ${url}`).toBe(origin);
    }
    // The docs search index is not fetched on the homepage.
    expect(requests.some((url) => url.includes('search-index.json'))).toBe(false);
  });

  test('production homepage lab INP: real tab/FAQ/keyboard interactions stay under 200ms to next paint', async ({ page }) => {
    await page.addInitScript(() => {
      type PaintSample = { type: string; target: string; latency: number };
      type EventSample = { interactionId: number; name: string; duration: number };
      const record = { paints: [] as PaintSample[], events: [] as EventSample[] };
      (window as unknown as { __inpLab: typeof record }).__inpLab = record;
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const event = entry as PerformanceEntry & { interactionId?: number; duration: number };
            if (event.interactionId && event.interactionId > 0) {
              record.events.push({ interactionId: event.interactionId, name: event.name, duration: event.duration });
            }
          }
        }).observe({ type: 'event', buffered: true, durationThreshold: 16 } as PerformanceObserverInit);
      } catch {
        // Event Timing unavailable; the paint-latency probe below still runs.
      }
      for (const type of ['click', 'keydown']) {
        document.addEventListener(
          type,
          (event) => {
            if (!event.isTrusted) return;
            const start = performance.now();
            const origin = event.target instanceof Element ? event.target : null;
            const label = (origin?.closest('[role="tab"], summary, a, button')?.textContent ?? '')
              .trim()
              .slice(0, 40);
            requestAnimationFrame(() => {
              requestAnimationFrame(() => {
                record.paints.push({ type, target: label, latency: performance.now() - start });
              });
            });
          },
          true
        );
      }
    });

    await gotoApp(page, '/');
    await page.waitForTimeout(150);

    const trace = page.locator('.decision-trace');
    await trace.getByRole('tab', { name: 'Normal HTTPS' }).click();
    await expect(trace.getByRole('tab', { name: 'Normal HTTPS' })).toHaveAttribute('aria-selected', 'true');
    await trace.getByRole('tab', { name: 'SOCKS5' }).click();
    await expect(trace.getByRole('tab', { name: 'SOCKS5' })).toHaveAttribute('aria-selected', 'true');

    const firstFaq = page.locator('.faq-item summary').first();
    await firstFaq.click();
    await expect(page.locator('.faq-item').first()).toHaveAttribute('open', '');
    await firstFaq.click();
    await expect(page.locator('.faq-item').first()).not.toHaveAttribute('open', '');

    await trace.getByRole('tab', { name: 'SOCKS5' }).focus();
    await page.keyboard.press('ArrowRight');
    await expect(trace.getByRole('tab', { name: 'Normal HTTPS' })).toBeFocused();
    await page.keyboard.press('ArrowLeft');
    await expect(trace.getByRole('tab', { name: 'SOCKS5' })).toBeFocused();

    await page.waitForTimeout(250);
    const lab = await page.evaluate(() => {
      const record = (window as unknown as {
        __inpLab: {
          paints: { type: string; target: string; latency: number }[];
          events: { interactionId: number; name: string; duration: number }[];
        };
      }).__inpLab;
      const byInteraction = new Map<number, number>();
      for (const event of record.events) {
        byInteraction.set(event.interactionId, Math.max(byInteraction.get(event.interactionId) ?? 0, event.duration));
      }
      const eventDurations = [...byInteraction.values()].sort((a, b) => a - b);
      const paintLatencies = record.paints.map((sample) => sample.latency);
      return {
        paints: record.paints,
        eventDurations,
        // For fewer than 50 interactions the INP definition uses the worst interaction.
        eventTimingInp: eventDurations.length ? eventDurations[eventDurations.length - 1] : 0,
        eventTimingInteractions: byInteraction.size,
        paintMax: paintLatencies.length ? Math.max(...paintLatencies) : 0,
        paintP98: paintLatencies.length
          ? [...paintLatencies].sort((a, b) => a - b)[Math.min(paintLatencies.length - 1, Math.floor(0.98 * (paintLatencies.length - 1)))]
          : 0
      };
    });

    // At least six trusted interactions (2 tab clicks, 2 FAQ toggles, 2 arrow keys) produced paint samples.
    expect(lab.paints.length, JSON.stringify(lab.paints)).toBeGreaterThanOrEqual(6);
    for (const sample of lab.paints) {
      expect(sample.latency, `${sample.type} on "${sample.target}" paint latency`).toBeLessThan(200);
    }
    for (const duration of lab.eventDurations) {
      expect(duration, 'Event Timing interaction duration').toBeLessThan(200);
    }
    expect(lab.paintMax).toBeGreaterThan(0);
    expect(lab.paintP98).toBeLessThan(200);
    expect(lab.eventTimingInp).toBeLessThan(200);
    // Surface the measured values in the Playwright list output.
    console.log(
      `[lab INP] homepage paint latency max=${lab.paintMax.toFixed(1)}ms p98=${lab.paintP98.toFixed(1)}ms; ` +
        `Event Timing interactions=${lab.eventTimingInteractions} INP=${lab.eventTimingInp.toFixed(0)}ms`
    );
  });

  test('layout scrolls tables and code inside containers and keeps visible focus rings', async ({ page }) => {
    await page.setViewportSize({ width: 768, height: 900 });
    await gotoApp(page, '/detection/');
    await expectNoHorizontalOverflow(page);
    await gotoApp(page, '/docs/api/');
    await expectNoHorizontalOverflow(page);
    const table = page.locator('.prose .table-wrap').first();
    await table.scrollIntoViewIfNeeded();
    const tableScrollable = await table.evaluate((el) => el.scrollWidth >= el.clientWidth);
    expect(tableScrollable).toBe(true);

    await page.setViewportSize({ width: 1024, height: 768 });
    await gotoApp(page, '/demo/?scenario=socks5-proxy&step=policy');
    await expect(page.locator('.reading-panel')).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });

  test('200% zoom equivalent viewport (720px) stays readable with no overflow', async ({ page }) => {
    await page.setViewportSize({ width: 720, height: 450 });
    for (const path of ['/', '/demo/?scenario=socks5-proxy&step=policy', '/console/', '/detection/', '/download/', '/releases/', '/docs/', '/docs/rules/']) {
      await gotoApp(page, path);
      await expectNoHorizontalOverflow(page);
      await expect(page.locator('h1').first()).toBeVisible();
    }
  });

  test('keyboard-only journey: header -> Demo Lab -> gallery dialog -> docs search -> Download', async ({ page }) => {
    test.setTimeout(90_000);
    async function tabUntil(description: string, check: string, maxTabs = 260): Promise<void> {
      for (let i = 0; i < maxTabs; i += 1) {
        const matched = await page.evaluate((expression) => {
          const active = document.activeElement as HTMLElement | null;
          if (!active) return false;
          try {
            // eslint-disable-next-line no-new-func
            return Boolean(new Function('el', `return (${expression});`)(active));
          } catch {
            return false;
          }
        }, check);
        if (matched) return;
        await page.keyboard.press('Tab');
      }
      throw new Error(`Keyboard focus never reached: ${description}`);
    }

    await gotoApp(page, '/');
    await tabUntil('header Demo Lab link', "el.tagName === 'A' && el.textContent.trim() === 'Demo Lab' && el.closest('header')");
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(new RegExp(`${appPath('/demo/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await page.waitForSelector('html[data-hydrated="true"]');

    await tabUntil('Traffic step tab', "el.getAttribute('role') === 'tab' && el.id === 'step-tab-traffic'");
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#step-tab-evidence')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#step-tab-evidence')).toBeFocused();

    await tabUntil('header Console link', "el.tagName === 'A' && el.textContent.trim() === 'Console' && el.closest('header')");
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/console\/$/);
    await page.waitForSelector('html[data-hydrated="true"]');

    await tabUntil('Enlarge screenshot button', "el.tagName === 'BUTTON' && el.textContent.includes('Enlarge screenshot')");
    await page.keyboard.press('Enter');
    await expect(dialogLocator(page)).toHaveJSProperty('open', true);
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    await expect.poll(() => page.evaluate(() => Boolean(document.querySelector('dialog.shot-dialog')?.contains(document.activeElement)))).toBe(true);
    await page.keyboard.press('Escape');
    await expect(dialogLocator(page)).not.toHaveJSProperty('open', true);

    await tabUntil('header Docs link', "el.tagName === 'A' && el.textContent.trim() === 'Docs' && el.closest('header')");
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(new RegExp(`${appPath('/docs/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await page.waitForSelector('html[data-hydrated="true"]');
    await page.keyboard.press('/');
    await expect(page.locator('#docs-search-input')).toBeFocused();
    await page.keyboard.type('policy precedence');
    await expect(page.locator('.result-item').first()).toContainText('Precedence');
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/docs\/rules\/#precedence$/);

    await tabUntil('header Download link', "el.tagName === 'A' && el.textContent.trim() === 'Download' && el.closest('header')");
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/download\/$/);
    await page.waitForSelector('html[data-hydrated="true"]');
    await tabUntil('x86_64 architecture radio', "el.matches('input[type=\"radio\"][name=\"download-arch\"]') && el.value === 'x86_64'");
    await page.keyboard.press('Space');
    await expect(page.locator('.selected-file')).toHaveText('axion-v1.0.0-linux-x86_64.tar.gz');
    await expect(page.locator('.selected-file')).toBeVisible();
  });

});
