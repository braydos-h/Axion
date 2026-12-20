import { expect, test } from '@playwright/test';
import {
  appPath,
  expectNoHorizontalOverflow,
  failClipboard,
  gotoApp,
  readClipboard,
  trackRuntimeErrors,
  waitForFonts
} from './helpers';

test.describe('homepage', () => {
  test('prerenders the launch copy and metadata before hydration', async ({ request }) => {
    const response = await request.get(appPath('/'));
    expect(response.status()).toBe(200);
    const html = await response.text();
    expect(html).toContain('See why a flow');
    expect(html).toContain('was flagged.');
    expect(html).toContain('Deep packet inspection for Linux');
    expect(html).toContain('Decision Trace');
    expect(html).toContain('builtin:auto-block-proxy');
    expect(html).toContain('Explore the demo');
    expect(html).toContain('Download for Linux');
    expect(html).toContain('From packet to verdict');
    expect(html).toContain('Follow a decision back to the evidence.');
    expect(html).toContain('Same request, different policy');
    expect(html).toContain('Questions operators ask');
    expect(html).toContain('rel="canonical"');
    expect(html).toContain(`href="${appPath('/')}"`);
    expect(html).toContain(`content="${appPath('/og-card.png')}"`);
    expect(html).toContain(`href="${appPath('/favicon.svg')}"`);
    expect(html).toMatch(/<title>Axion — Deep packet inspection for Linux<\/title>/);
    expect(html).toMatch(/<meta name="description" content="[^"]+"/);
  });

  test('switches Decision Trace samples together and carries the selection into the demo', async ({ page }) => {
    const errors = trackRuntimeErrors(page);
    await gotoApp(page, '/');
    await waitForFonts(page);

    const panel = page.locator('.decision-trace');
    await expect(panel.locator('.trace-tab.active')).toHaveText('SOCKS5');
    await expect(panel.locator('.trace-row dd').nth(0)).toHaveText('SOCKS5 CONNECT');
    await expect(panel.locator('.trace-row dd').nth(1)).toHaveText('example.com:443');
    await expect(panel.locator('.confidence-value')).toHaveText('0.97');
    await expect(panel.locator('.label-long')).toHaveText('Default threshold 0.92');
    await expect(panel.locator('.trace-rule code')).toHaveText('builtin:auto-block-proxy');
    await expect(panel.locator('.verdict')).toHaveText('DROP');
    await expect(panel.locator('.simulated')).toBeVisible();
    await expect(panel.locator('.trace-explanation')).toHaveText(
      'Axion evaluated the rule in monitor mode. No packets were dropped.'
    );
    await expect(panel.locator('.trace-explanation')).toBeVisible();
    await expect(page.locator('.hero-actions .btn-primary')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=socks5-proxy&step=traffic')
    );
    await expect(panel.locator('.why-link')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=socks5-proxy&step=policy')
    );

    const railBefore = await panel.locator('.scale-rail').boundingBox();
    const pointBefore = await panel.locator('.scale-point').boundingBox();
    const thresholdBox = await panel.locator('.scale-threshold').boundingBox();
    expect(railBefore && pointBefore && thresholdBox).toBeTruthy();
    const scoreRatio = (pointBefore!.x + pointBefore!.width / 2 - railBefore!.x) / railBefore!.width;
    const thresholdRatio = (thresholdBox!.x + thresholdBox!.width / 2 - railBefore!.x) / railBefore!.width;
    expect(scoreRatio).toBeCloseTo(0.97, 2);
    expect(thresholdRatio).toBeCloseTo(0.92, 2);

    await panel.getByRole('tab', { name: 'Normal HTTPS' }).click();
    await expect(panel.locator('.trace-row dd').nth(0)).toHaveText('TLS 1.3 ClientHello');
    await expect(panel.locator('.trace-row dt').nth(1)).toHaveText('SNI');
    await expect(panel.locator('.trace-row dd').nth(1)).toHaveText('www.example.com');
    await expect(panel.locator('.confidence-value')).toHaveText('0.00');
    await expect(panel.locator('.trace-rule code')).toHaveText('Policy default');
    await expect(panel.locator('.verdict')).toHaveText('ALLOW');
    await expect(panel.locator('.simulated')).toHaveCount(0);
    await expect(panel.locator('.trace-explanation')).toHaveText(
      'The handshake reveals a hostname. This example contains no direct proxy evidence.'
    );
    await expect(page.locator('.hero-actions .btn-primary')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=normal-https&step=traffic')
    );
    await expect(panel.locator('.why-link')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=normal-https&step=policy')
    );
    await expect
      .poll(async () => {
        const pointZero = await panel.locator('.scale-point').boundingBox();
        if (!pointZero) return 1;
        return Math.abs((pointZero.x + pointZero.width / 2 - railBefore!.x) / railBefore!.width);
      })
      .toBeLessThan(0.005);

    // Keyboard arrows switch tabs and retain roving tabindex.
    await panel.getByRole('tab', { name: 'Normal HTTPS' }).focus();
    await page.keyboard.press('ArrowLeft');
    await expect(panel.locator('.trace-tab.active')).toHaveText('SOCKS5');
    await expect(panel.getByRole('tab', { name: 'SOCKS5' })).toBeFocused();
    await expect(panel.locator('.confidence-value')).toHaveText('0.97');
    await page.keyboard.press('End');
    await expect(panel.locator('.trace-tab.active')).toHaveText('Normal HTTPS');

    await panel.getByRole('tab', { name: 'Normal HTTPS' }).click();
    await page.getByRole('link', { name: /Explore the demo/ }).click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/demo/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\?scenario=normal-https&step=traffic$`));
    await expect(page.locator('.step-heading')).toHaveText('Normal HTTPS Traffic');
    await expect(page.locator('.step-tab[aria-selected="true"]')).toHaveAttribute('aria-label', '1 Traffic');
    expect(errors).toEqual([]);
  });

  test('"Why this verdict?" opens Policy and Network effect shows zero dropped packets', async ({ page }) => {
    await gotoApp(page, '/');
    await page.locator('.decision-trace .why-link').click();
    await expect(page).toHaveURL(/\/demo\/\?scenario=socks5-proxy&step=policy$/);
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await expect(page.locator('.winner-title')).toHaveText('builtin:auto-block-proxy');
    await expect(page.locator('.order-item.winner .verdict')).toHaveText('DROP');
    await expect(page.getByRole('tab', { name: '3 Policy' })).toHaveAttribute('aria-selected', 'true');
    await page.getByRole('button', { name: 'Network effect' }).click();
    await expect(page).toHaveURL(/\/demo\/\?scenario=socks5-proxy&step=effect$/);
    await expect(page.locator('.step-heading')).toHaveText('No packets were dropped.');
    await expect(page.locator('.effect-lead')).toContainText('monitor-only example did not discard any packet');
    await expect(page.locator('.foot-note')).toHaveText('Simulated only. No packets were dropped.');
  });

  test('same request, different policy comparison switches only policy fields', async ({ page }) => {
    await gotoApp(page, '/');
    const compare = page.locator('.http-compare');
    await compare.scrollIntoViewIfNeeded();
    await expect(compare.locator('.request-line').nth(0)).toContainText('GET / HTTP/1.1');
    await expect(compare.locator('.request-line').nth(1)).toContainText('Host: example.com');
    await expect(compare.locator('.endpoints')).toContainText('192.0.2.10:50001');
    await expect(compare.locator('.endpoints')).toContainText('198.51.100.30:80');
    await expect(compare.locator('.profile-option.selected')).toContainText('Inspection');
    await expect(compare.locator('.compare-row dd code')).toHaveText('demo-monitor-http');
    await expect(compare.locator('.compare-row .verdict')).toHaveText('MONITOR');
    await expect(compare.locator('.compare-row dd.effect')).toHaveText('No packets dropped');
    await expect(compare.locator('.compare-actions .link-arrow')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=dns-http&flow=http&step=policy&compare=1')
    );

    const requestBefore = await compare.locator('.request-card').innerText();
    await compare.locator('.profile-option').filter({ hasText: 'Enforcement example' }).click();
    await expect(compare.locator('.profile-option.selected')).toContainText('Enforcement example');
    await expect(compare.locator('.compare-row dd code')).toHaveText('log-http-requests');
    await expect(compare.locator('.compare-row .verdict')).toHaveText('LOG');
    await expect(compare.locator('.compare-row dd.effect')).toHaveText('No packets dropped');
    expect(await compare.locator('.request-card').innerText()).toBe(requestBefore);
    await expect(compare.locator('.compare-row.flash')).toHaveCount(3);
    await expect(compare.locator('.compare-row').last()).not.toHaveClass(/flash/);
    await expect(compare.locator('.compare-actions .link-arrow')).toHaveAttribute(
      'href',
      appPath('/demo/?scenario=dns-http&flow=http&step=policy&compare=1&profile=enforcement')
    );
    await expect(compare.locator('.context-note')).toContainText('There is no Apply action here');
    await expect(compare.getByRole('button', { name: /Apply/i })).toHaveCount(0);

    await compare.locator('.compare-actions .link-arrow').click();
    await expect(page).toHaveURL(/\/demo\/\?scenario=dns-http&flow=http&step=policy&compare=1&profile=enforcement$/);
    await expect(page.locator('.step-heading')).toHaveText('Same request, different policy');
    await expect(page.locator('.profile-option.selected')).toContainText('Enforcement example');
    await expect(page.locator('.compare-row dd code')).toHaveText('log-http-requests');
  });

  test('renders supporting sections with accurate links and copyable commands', async ({ page, context }) => {
    const errors = trackRuntimeErrors(page);
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoApp(page, '/');

    const pipeline = page.locator('.pipeline .pipeline-step');
    await expect(pipeline).toHaveCount(5);
    expect(await pipeline.locator('h3').allInnerTexts()).toEqual(['Capture', 'Reassemble', 'Inspect', 'Match', 'Decide']);
    expect(await pipeline.locator('p').allInnerTexts()).toEqual([
      'PCAP or live traffic',
      'Fragments and streams',
      'Protocol evidence',
      'Policy and confidence',
      'Record or enforce'
    ]);
    await expect(page.locator('.pipeline-section .link-arrow')).toHaveAttribute('href', appPath('/docs/architecture/'));

    const evidenceImg = page.locator('.evidence-shot img');
    await evidenceImg.scrollIntoViewIfNeeded();
    await expect.poll(() => evidenceImg.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth)).toBe(834);
    await expect(evidenceImg).toHaveAttribute('loading', 'lazy');
    await expect(evidenceImg).toHaveAttribute('alt', /Decision Trace/);
    await expect(page.locator('.evidence-figure figcaption')).toContainText('block-plaintext-proxies');
    await expect(page.locator('.evidence-copy')).toContainText('block-plaintext-proxies');
    await expect(page.locator('.evidence-copy')).toContainText('builtin:auto-block-proxy');
    await expect(page.locator('.evidence-copy .link-arrow')).toHaveAttribute('href', appPath('/console/'));

    const rows = page.locator('.run-table tbody tr');
    await expect(rows).toHaveCount(3);
    const tableText = await page.locator('.run-table').innerText();
    expect(tableText).toContain('Offline PCAP inspection');
    expect(tableText).toContain('Passive monitoring');
    expect(tableText).toContain('Inline NFQUEUE');
    expect(tableText).toContain('CAP_NET_RAW');
    expect(tableText).toContain('CAP_NET_ADMIN');
    expect(tableText).toContain('Yes — only when inline enforcement is active and dry run is off.');
    await expect(page.locator('.run-callout')).toContainText('Only configured inline enforcement with dry run off can discard traffic.');
    await expect(page.locator('.run-timing')).toContainText('Classification can occur after earlier packets have passed.');
    await expect(page.locator('.run-timing .link-arrow')).toHaveAttribute('href', appPath('/docs/deployment/'));

    await expect(page.locator('.local-demo .demo-label')).toHaveText(/for an extracted linux release archive/i);
    await expect(page.getByRole('link', { name: /Open live Demo Lab/ })).toHaveCount(0);
    await expect(page.locator('.demo-command code')).toHaveText('./axion demo');
    await page.locator('.local-demo .copy-trigger').click();
    await expect(page.locator('.local-demo .copy-trigger')).toContainText('Copied');
    expect(await readClipboard(page)).toBe('./axion demo');
    await expect(page.locator('.local-copy .link-arrow')).toHaveAttribute('href', appPath('/download/#run-locally'));
    await expect(page.locator('.local-contrib')).toHaveAttribute('href', 'https://github.com/braydos-h/Axion/blob/main/CONTRIBUTING.md');

    const faqItems = page.locator('.faq-item');
    await expect(faqItems).toHaveCount(6);
    const encryptedSummary = faqItems.filter({ hasText: 'Can Axion read encrypted traffic?' }).locator('summary');
    await encryptedSummary.click();
    const encryptedAnswer = faqItems.filter({ hasText: 'Can Axion read encrypted traffic?' }).locator('.faq-answer');
    await expect(encryptedAnswer).toBeVisible();
    await expect(encryptedAnswer).toContainText('No application payload inside TLS');
    await expect(encryptedAnswer).toContainText('ECH');
    await encryptedAnswer.locator('.link-arrow').click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/docs/detection/')}$`));

    // Footer repository links (case-sensitive paths).
    const footer = page.locator('.site-footer');
    await expect(footer.getByRole('link', { name: /Source on GitHub/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion'
    );
    await expect(footer.getByRole('link', { name: /Published releases/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/releases'
    );
    await expect(footer.getByRole('link', { name: /Report a bug or request a feature/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/issues/new/choose'
    );
    await expect(footer.getByRole('link', { name: /Report a vulnerability privately/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/blob/main/SECURITY.md'
    );
    await expect(footer.getByRole('link', { name: /License/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/blob/main/LICENSE'
    );
    await expect(footer.getByRole('link', { name: /Contributing guide/ })).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/blob/main/CONTRIBUTING.md'
    );
    await expect(footer.getByRole('link', { name: /Releases/ }).first()).toHaveAttribute('href', appPath('/releases/'));
    expect(await footer.locator('a[href*="mailto:"], a[href*="discord"], a[href*="twitter"]').count()).toBe(0);
    expect(errors).toEqual([]);
  });

  test('copy failure exposes selectable exact command text', async ({ page }) => {
    await gotoApp(page, '/');
    await failClipboard(page);
    await page.locator('.local-demo .copy-trigger').click();
    const fallback = page.locator('.local-demo .copy-fallback textarea');
    await expect(fallback).toBeVisible();
    await expect(fallback).toHaveValue('./axion demo');
    await expect(page.locator('.local-demo .copy-fallback')).toContainText('Copy failed');
    await expect(fallback).toBeFocused();
  });

  test('mobile hero keeps actions side by side, preserves 0.00, and avoids label overlap at 320px', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/');
    await waitForFonts(page);
    await expectNoHorizontalOverflow(page);
    const primary = await page.locator('.hero-actions .btn-primary').boundingBox();
    const secondary = await page.locator('.hero-actions .btn-secondary').boundingBox();
    expect(primary && secondary).toBeTruthy();
    expect(Math.abs(primary!.y - secondary!.y)).toBeLessThan(2);
    expect(primary!.x + primary!.width).toBeLessThanOrEqual(secondary!.x + 1);

    await page.locator('.decision-trace').getByRole('tab', { name: 'Normal HTTPS' }).click();
    await expect(page.locator('.confidence-value')).toHaveText('0.00');
    await expect(page.locator('.label-short')).toBeVisible();
    await page.locator('.decision-trace').getByRole('tab', { name: 'SOCKS5' }).click();
    await expect(page.locator('.trace-explanation')).toHaveText(
      'Axion evaluated the rule in monitor mode. No packets were dropped.'
    );
    await expect(page.locator('.trace-explanation')).toBeVisible();
    await page.locator('.decision-trace').getByRole('tab', { name: 'Normal HTTPS' }).click();

    await page.setViewportSize({ width: 320, height: 720 });
    await page.waitForTimeout(150);
    await expectNoHorizontalOverflow(page);
    const minLabel = await page.locator('.label-min').boundingBox();
    const thresholdLabel = await page.locator('.label-threshold').boundingBox();
    const maxLabel = await page.locator('.label-max').boundingBox();
    const rail = await page.locator('.scale-rail').boundingBox();
    expect(minLabel && thresholdLabel && maxLabel && rail).toBeTruthy();
    expect(minLabel!.x + minLabel!.width).toBeLessThanOrEqual(thresholdLabel!.x + 1);
    expect(thresholdLabel!.x + thresholdLabel!.width).toBeLessThanOrEqual(maxLabel!.x + 1);
    const point = await page.locator('.scale-point').boundingBox();
    expect(point!.x).toBeGreaterThanOrEqual(rail!.x - point!.width);
    expect(point!.x + point!.width).toBeLessThanOrEqual(rail!.x + rail!.width + point!.width);

    const actions = await page.locator('.hero-actions').evaluate((el) => getComputedStyle(el).flexDirection);
    expect(actions).toBe('column');
  });

  test('run modes become labelled records on mobile', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/');
    await expect(page.locator('.run-table-desktop')).toBeHidden();
    const cards = page.locator('.run-cards-mobile .run-card');
    await expect(cards).toHaveCount(3);
    await expect(cards.first()).toContainText('Offline PCAP inspection');
    await expect(cards.first()).toContainText('Input');
    await expect(cards.first()).toContainText('Can drop packets?');
    await expectNoHorizontalOverflow(page);
  });
});
