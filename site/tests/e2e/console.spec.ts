import { expect, test } from '@playwright/test';
import { appPath, dialogLocator, expectNoHorizontalOverflow, gotoApp, trackRuntimeErrors } from './helpers';

const SCREENS = [
  {
    tab: '01 Overview',
    label: 'Overview',
    file: 'console-overview.png',
    caption: 'Check sensor state, traffic volume and active flows before investigating a change.',
    guide: '/docs/console/#overview'
  },
  {
    tab: '02 Decision Trace',
    label: 'Decision Trace',
    file: 'console-decision-trace.png',
    caption: 'Find the matched rule, supporting evidence and enforcement state for one flow.',
    guide: '/docs/console/#flows-and-decision-trace',
    note: 'block-plaintext-proxies'
  },
  {
    tab: '03 Detections',
    label: 'Detections',
    file: 'console-detections.png',
    caption: 'Filter detections and trace an event back to its flow.',
    guide: '/docs/console/#detections'
  },
  {
    tab: '04 Policies',
    label: 'Policies',
    file: 'console-policies.png',
    caption: 'Lint a draft, simulate its impact, review a diff and apply with a backup.',
    guide: '/docs/console/#policies'
  },
  {
    tab: '05 Demo Lab',
    label: 'Demo Lab',
    file: 'console-demo-lab.png',
    caption: 'Run embedded sample traffic inside the real local demo environment.',
    guide: '/docs/console/#demo-lab'
  }
];

test.describe('operator console tour', () => {
  test('loads all five real screenshots with captions, guide links and note', async ({ page }) => {
    const errors = trackRuntimeErrors(page);
    await gotoApp(page, '/console/');
    await expect(page.locator('h1')).toHaveText('Inside the operator console');
    const tabs = page.getByRole('tab');
    await expect(tabs).toHaveCount(5);

    for (const [index, screen] of SCREENS.entries()) {
      await page.getByRole('tab', { name: screen.tab }).click();
      await expect(page.locator('#console-screen-panel')).toHaveAttribute(
        'aria-labelledby',
        `screen-tab-${screen.label.toLowerCase().replace(/\s+/g, '-')}`
      );
      await expect(page.locator('.caption-main h3')).toHaveText(screen.label);
      await expect(page.locator('.caption-text')).toHaveText(screen.caption);
      await expect(page.locator('.caption-guide')).toHaveAttribute('href', appPath(screen.guide));
      const activeTab = page.getByRole('tab', { name: screen.tab });
      await expect(activeTab).toHaveAttribute('aria-selected', 'true');
      await expect(activeTab).toHaveAttribute('tabindex', '0');

      const img = page.locator('.figure-media img');
      await expect(img).toHaveAttribute('src', appPath(`/console/${screen.file}`));
      const alt = await img.getAttribute('alt');
      expect(alt && alt.length).toBeGreaterThan(40);
      await expect(img).toHaveAttribute('loading', 'lazy');
      await expect(img).toHaveAttribute('width', '1440');
      await expect(img).toHaveAttribute('height', '1000');
      await img.scrollIntoViewIfNeeded();
      await expect
        .poll(() => img.evaluate((element: HTMLImageElement) => element.complete && element.naturalWidth))
        .toBe(1440);

      if (screen.note) {
        await expect(page.locator('.caption-note')).toContainText(screen.note);
        await expect(page.locator('.caption-note')).toContainText('builtin:auto-block-proxy');
      } else {
        await expect(page.locator('.caption-note')).toHaveCount(0);
      }
      // Never overlay fake controls over the inert screenshot.
      await expect(page.locator('.figure-media button, .figure-media a')).toHaveCount(0);
      if (index === 0) {
        await expect(page.locator('.screen-step-buttons')).toBeVisible();
      }
    }

    // Previous / next buttons wrap and update state.
    await page.getByRole('button', { name: 'Previous screen' }).click();
    await expect(page.locator('.caption-main h3')).toHaveText('Policies');
    await page.getByRole('button', { name: 'Next screen' }).click();
    await expect(page.locator('.caption-main h3')).toHaveText('Demo Lab');
    await page.getByRole('button', { name: 'Next screen' }).click();
    await expect(page.locator('.caption-main h3')).toHaveText('Overview');

    // Keyboard arrow navigation in the tablist.
    await page.getByRole('tab', { name: '01 Overview' }).focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('.caption-main h3')).toHaveText('Decision Trace');
    await expect(page.getByRole('tab', { name: '02 Decision Trace' })).toBeFocused();
    await page.keyboard.press('End');
    await expect(page.locator('.caption-main h3')).toHaveText('Demo Lab');
    await page.keyboard.press('Home');
    await expect(page.locator('.caption-main h3')).toHaveText('Overview');

    // Supporting text is complete and links to the guides.
    const body = await page.locator('.supporting-section').innerText();
    for (const phrase of [
      'PCAP Lab',
      'Alerts',
      'audit',
      'diagnostics',
      'backups',
      'Read-only by default',
      'Pi-hole',
      'three answer cards',
      'Am I seeing traffic?',
      'What was detected?',
      'What would happen if I enabled blocking?',
      'small-VPS profile',
      'proc/meminfo',
      'expires_ms',
      'rule expired',
      'two-VPS lab summary schema',
      'Handshake stage timeline',
      'arm-enforcement'
    ]) {
      expect(body.toLowerCase()).toContain(phrase.toLowerCase());
    }
    await expect(page.locator('.support-links a[href="' + appPath('/docs/console/') + '"]').first()).toBeVisible();
    await expect(page.locator('.support-links a[href="' + appPath('/docs/integrations/') + '"]').first()).toBeVisible();
    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });

  test('opens an accessible zoomable dialog, traps focus, and returns focus on Escape', async ({ page }) => {
    await gotoApp(page, '/console/');
    await page.getByRole('tab', { name: '04 Policies' }).click();
    const trigger = page.getByRole('button', { name: 'Enlarge screenshot' });
    await trigger.focus();
    await trigger.click();

    const dialog = dialogLocator(page);
    await expect(dialog).toHaveJSProperty('open', true);
    await expect(page.locator('#shot-dialog-title')).toHaveText('Policies screenshot');
    const dialogImg = page.locator('.dialog-viewport img');
    await expect
      .poll(() => dialogImg.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth))
      .toBe(1440);
    await expect(page.locator('.dialog-foot .dialog-caption')).toContainText(
      'Lint a draft, simulate its impact, review a diff and apply with a backup.'
    );
    await expect(page.locator('.dialog-guide')).toHaveAttribute('href', appPath('/docs/console/#policies'));

    // Focus is contained inside the modal dialog.
    for (let i = 0; i < 15; i += 1) {
      await page.keyboard.press('Tab');
      const inDialog = await page.evaluate(() => {
        const dialogEl = document.querySelector('dialog.shot-dialog');
        return Boolean(dialogEl && document.activeElement && dialogEl.contains(document.activeElement));
      });
      expect(inDialog).toBe(true);
    }

    // Zoom controls update size and labels.
    const zoomLabel = page.locator('.zoom-label');
    await expect(zoomLabel).toHaveText('Fit');
    await page.getByRole('button', { name: 'Zoom in' }).click();
    await expect(zoomLabel).toHaveText('100%');
    expect(await dialogImg.evaluate((img) => img.getBoundingClientRect().width)).toBe(1440);
    await page.getByRole('button', { name: 'Zoom in' }).click();
    await expect(zoomLabel).toHaveText('150%');
    expect(await dialogImg.evaluate((img) => img.getBoundingClientRect().width)).toBe(2160);
    await page.getByRole('button', { name: 'Zoom in' }).click();
    await expect(zoomLabel).toHaveText('200%');
    await expect(page.getByRole('button', { name: 'Zoom in' })).toBeDisabled();
    await page.getByRole('button', { name: 'Zoom out' }).click();
    await expect(zoomLabel).toHaveText('150%');
    await page.getByRole('button', { name: 'Fit', exact: true }).click();
    await expect(zoomLabel).toHaveText('Fit');
    expect(await dialogImg.evaluate((img) => img.getBoundingClientRect().width)).toBeLessThan(1200);

    // Next screen inside the dialog keeps the dialog open and syncs the main selection.
    await page.getByRole('button', { name: 'Next screenshot' }).click();
    await expect(page.locator('#shot-dialog-title')).toHaveText('Demo Lab screenshot');
    await expect(dialogImg).toHaveAttribute('src', appPath('/console/console-demo-lab.png'));

    await page.keyboard.press('Escape');
    await expect(dialog).not.toHaveJSProperty('open', true);
    await expect(page.locator('.caption-main h3')).toHaveText('Demo Lab');
    await expect(trigger).toBeFocused();

    // Reopen and close via the explicit close button / backdrop click.
    await trigger.click();
    await expect(dialog).toHaveJSProperty('open', true);
    await page.getByRole('button', { name: 'Close enlarged screenshot' }).click();
    await expect(dialog).not.toHaveJSProperty('open', true);
    await expect(trigger).toBeFocused();

    await trigger.click();
    await expect(dialog).toHaveJSProperty('open', true);
    await page.mouse.click(8, 8);
    await expect(dialog).not.toHaveJSProperty('open', true);
    await expect(trigger).toBeFocused();
  });

  test('mobile uses the readable detail crop and the dialog opens the full original', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/console/');
    const img = page.locator('.figure-media img');
    await img.scrollIntoViewIfNeeded();
    await expect
      .poll(() => img.evaluate((element: HTMLImageElement) => element.complete && element.currentSrc))
      .toContain('/console/mobile/overview.png');
    expect(await img.evaluate((element: HTMLImageElement) => element.naturalWidth)).toBe(820);
    await expectNoHorizontalOverflow(page);

    await page.getByRole('button', { name: 'Enlarge screenshot' }).click();
    const dialogImg = page.locator('.dialog-viewport img');
    await expect
      .poll(() => dialogImg.evaluate((element: HTMLImageElement) => element.complete && element.naturalWidth))
      .toBe(1440);
    await expect(dialogImg).toHaveAttribute('src', appPath('/console/console-overview.png'));
    await expectNoHorizontalOverflow(page);
    await page.keyboard.press('Escape');
    await expect(dialogLocator(page)).not.toHaveJSProperty('open', true);
  });
});
