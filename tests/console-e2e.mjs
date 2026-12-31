#!/usr/bin/env node
/*
 * Browser E2E checks for the embedded Axion console.
 *
 * `scripts/console-e2e.sh` starts a real daemon for two phases:
 *   --phase setup    first boot wizard, token sign-in, recovery, empty states
 *   --phase inspect  real capture workbench: flows, decision trace, policy preview,
 *                    errors/recovery, keyboard access, contrast, mobile viewport
 *
 * Environment:
 *   AXION_E2E_URL       console base URL (required)
 *   AXION_E2E_TOKEN     management token used in the setup phase
 *   AXION_E2E_CHANNEL   optional Playwright browser channel (e.g. "chrome")
 *   AXION_E2E_BROWSER   optional path to a Chromium/Chrome executable
 */
import { createRequire } from 'node:module';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const require = createRequire(new URL('../web/package.json', import.meta.url));
const { chromium } = require('@playwright/test');

function arg(name, fallback = '') {
  const idx = process.argv.indexOf(name);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const phase = arg('--phase', 'all');
const baseUrl = (process.env.AXION_E2E_URL || '').replace(/\/$/, '');
const token = process.env.AXION_E2E_TOKEN || 'axion-e2e-token-0123456789';
if (!baseUrl) {
  console.error('AXION_E2E_URL is required');
  process.exit(2);
}

let passed = 0;
function ok(condition, message) {
  if (!condition) throw new Error(message);
  passed += 1;
  console.log(`  ok ${passed} - ${message}`);
}

function navLink(page, name) {
  return page
    .getByRole('complementary', { name: 'Primary navigation' })
    .getByRole('link', { name, exact: true });
}

async function waitText(page, text, timeout = 10_000) {
  const locator = page.getByText(text, { exact: false }).first();
  await locator.waitFor({ state: 'visible', timeout });
  return locator;
}

async function visible(locator, message, timeout = 5_000) {
  await locator.waitFor({ state: 'visible', timeout });
  ok(true, message);
}

async function contrastOf(page, selector) {
  return page.evaluate((sel) => {
    const node = document.querySelector(sel);
    if (!node) return null;
    function parse(color) {
      const m = color.match(/rgba?\(([^)]+)\)/);
      if (!m) return null;
      const parts = m[1].split(/[,\s/]+/).filter(Boolean).map(Number);
      return { r: parts[0], g: parts[1], b: parts[2], a: parts.length > 3 ? parts[3] : 1 };
    }
    function composite(fg, bg) {
      const a = fg.a;
      return {
        r: fg.r * a + bg.r * (1 - a),
        g: fg.g * a + bg.g * (1 - a),
        b: fg.b * a + bg.b * (1 - a),
        a: 1,
      };
    }
    function lum(c) {
      const f = (v) => {
        const x = v / 255;
        return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
      };
      return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
    }
    const style = getComputedStyle(node);
    const fg = parse(style.color);
    let bg = { r: 255, g: 255, b: 255, a: 1 };
    const layers = [];
    let cursor = node;
    while (cursor) {
      const bgc = parse(getComputedStyle(cursor).backgroundColor);
      if (bgc && bgc.a > 0) layers.push(bgc);
      if (bgc && bgc.a >= 0.999) break;
      cursor = cursor.parentElement;
    }
    if (cursor === null) {
      bg = { r: 8, g: 11, b: 17, a: 1 };
    }
    const base = parse(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
    let resolved = layers.length ? layers[layers.length - 1] : base;
    for (let i = layers.length - 2; i >= 0; i -= 1) resolved = composite(layers[i], resolved);
    if (resolved.a < 1) resolved = composite(resolved, base);
    const finalFg = composite(fg, resolved);
    const l1 = lum(finalFg);
    const l2 = lum(resolved);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    return { ratio, color: style.color, background: `rgb(${Math.round(resolved.r)}, ${Math.round(resolved.g)}, ${Math.round(resolved.b)})` };
  }, selector);
}

async function assertContrast(page, selectors, label) {
  for (const selector of selectors) {
    const result = await contrastOf(page, selector);
    ok(result !== null, `${label}: ${selector} exists for contrast check`);
    ok(
      result.ratio >= 4.5,
      `${label}: ${selector} contrast ${result.ratio.toFixed(2)} >= 4.5 (${result.color} on ${result.background})`,
    );
  }
}

async function noHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  ok(metrics.scroll <= metrics.client + 1, `${label}: no horizontal overflow (${metrics.scroll} <= ${metrics.client})`);
}

async function assertNoPageErrors(errors, label) {
  ok(errors.length === 0, `${label}: no uncaught browser errors${errors.length ? ` (${errors.join(' | ')})` : ''}`);
}

async function phaseSetup(browser) {
  console.log(`\n[setup phase] ${baseUrl}`);
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, colorScheme: 'dark' });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
  await waitText(page, 'First boot setup');
  await waitText(page, 'Quick Monitor');
  await waitText(page, 'Off — passive monitor');
  await visible(page.getByRole('button', { name: /Apply Quick Monitor/ }), 'quick monitor action is visible');
  ok(
    await page.getByRole('button', { name: /Apply Quick Monitor/ }).isDisabled() === false ||
      (await page.getByText(/No usable interface found/).count()) > 0,
    'quick monitor is either actionable or explains the missing interface',
  );

  await assertContrast(page, ['h1', '.setup-hero p'], 'setup dark');
  await page.keyboard.press('Tab');
  const focusStyle = await page.evaluate(() => {
    const el = document.activeElement;
    if (!el) return null;
    const style = getComputedStyle(el);
    return { tag: el.tagName, outlineStyle: style.outlineStyle, outlineWidth: style.outlineWidth, boxShadow: style.boxShadow };
  });
  ok(
    focusStyle && (focusStyle.outlineStyle !== 'none' || focusStyle.boxShadow !== 'none'),
    `keyboard focus ring is visible on first Tab (${focusStyle?.tag} ${focusStyle?.outlineStyle} ${focusStyle?.outlineWidth})`,
  );

  // First-boot wizard: choose API-only explicitly so the test never needs packet capture privileges.
  await page.getByRole('button', { name: 'Advanced setup' }).click();
  await waitText(page, 'Advanced · Step 1 of 5');
  await page.getByRole('button', { name: /Continue/ }).click();
  await waitText(page, 'Advanced · Step 2 of 5');
  await page.locator('#setup-backend').selectOption('none');
  await waitText(page, 'API-only selected explicitly.');
  await page.getByRole('button', { name: /Continue/ }).click();
  await waitText(page, 'Advanced · Step 3 of 5');

  // Validation error state, then recovery.
  await page.locator('#setup-token').fill('short');
  await waitText(page, 'Use at least 12 characters.');
  ok(await page.getByRole('button', { name: /Continue/ }).isDisabled(), 'short management token blocks Continue');
  await page.locator('#setup-token').fill(token);
  ok(await page.getByRole('button', { name: /Continue/ }).isEnabled(), 'valid management token allows Continue');
  await page.getByRole('button', { name: /Continue/ }).click();
  await waitText(page, 'Advanced · Step 4 of 5');
  await page.getByRole('button', { name: /Continue/ }).click();
  await waitText(page, 'Advanced · Step 5 of 5');
  await waitText(page, 'API-only is explicitly selected');
  await assertContrast(page, ['h2', '.notice.warn'], 'setup step 4 dark');
  await page.getByRole('button', { name: /Apply and start/ }).click();
  await waitText(page, 'Setup applied', 15_000);
  await waitText(page, 'Axion 2.4.3');
  await waitText(page, 'API only');
  const appliedToken = await page.locator('input[aria-label="Applied management token"]').inputValue();
  ok(appliedToken === token, 'setup result shows the applied management token only in the copy field');
  await visible(page.getByText('Signed in with the management token'), 'setup auto-signs in with the new token');
  await waitText(page, 'No capture backend is configured');

  await page.getByRole('button', { name: /Open dashboard/ }).first().click();
  await waitText(page, 'Overview');
  await waitText(page, 'Axion v2.4.3');
  await visible(page.getByText('Am I seeing traffic?').first(), 'overview exposes the traffic summary');
  await navLink(page, 'Flows').click();
  await waitText(page, 'No flows yet');
  await waitText(page, 'Flows appear here as packets are processed.');
  ok(true, 'empty state explains how flows appear');

  // Raw TOML apply must confirm and explicitly warn before arming enforcement.
  await navLink(page, 'System').click();
  await waitText(page, 'Configuration file');
  const toml = page.locator('textarea[aria-label="TOML configuration"]');
  const rawBefore = await toml.inputValue();
  await toml.fill(rawBefore.replace('mode = "monitor"', 'mode = "enforce"'));
  await page.getByRole('button', { name: /Apply configuration/ }).click();
  const applyDialog = page.getByRole('dialog', { name: 'Apply raw configuration?' });
  await applyDialog.waitFor({ state: 'visible' });
  await waitText(page, 'Inline enforcement is configured active');
  ok((await applyDialog.innerText()).includes('Confirm and arm enforcement'), 'raw config arming uses a danger confirm button');
  await applyDialog.getByRole('button', { name: 'Cancel' }).click();
  await applyDialog.waitFor({ state: 'hidden' });
  await visible(toml, 'cancelling raw config apply leaves the page intact');
  await navLink(page, 'Flows').click();
  await waitText(page, 'No flows yet');

  // Route failure and recovery on a live page.
  await page.route('**/api/v1/flows*', (route) =>
    route.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ error: 'simulated backend failure' }) }),
  );
  await page.getByRole('button', { name: /Refresh/ }).click();
  await waitText(page, 'simulated backend failure');
  await visible(page.getByRole('button', { name: 'Retry' }), 'failed request shows a Retry action');
  await page.unroute('**/api/v1/flows*');
  await page.getByRole('button', { name: 'Retry' }).click();
  await waitText(page, 'No flows yet');
  await page.getByText('simulated backend failure').waitFor({ state: 'hidden' });
  ok((await page.getByText('simulated backend failure').count()) === 0, 'Retry recovers from the failed request');

  // Command palette keyboard access.
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Command palette' });
  await palette.waitFor({ state: 'visible' });
  const paletteSearch = page.getByRole('combobox', { name: 'Command palette search' });
  ok(await paletteSearch.evaluate((el) => el === document.activeElement), 'Ctrl+K focuses the palette search');
  await page.keyboard.press('Tab');
  ok(await palette.evaluate((el) => el.contains(document.activeElement)), 'Tab stays trapped inside the command palette');
  await page.keyboard.press('Shift+Tab');
  ok(await paletteSearch.evaluate((el) => el === document.activeElement), 'Shift+Tab returns to the palette search');
  await page.keyboard.type('policies');
  await page.keyboard.press('Enter');
  await palette.waitFor({ state: 'hidden' });
  await waitText(page, 'Build rules, simulate');
  ok(page.url().includes('#/policies'), 'command palette keyboard navigation reaches Policies');

  // Run PCAP Lab against the real paired TLS capture to verify fingerprint drill-down.
  await navLink(page, 'PCAP Lab').click();
  await page.getByRole('heading', { name: 'Recent analyses' }).waitFor({ state: 'visible' });
  await page.locator('input[type="file"]').setInputFiles(path.join(repoRoot, 'tests', 'fixtures', 'benign_tls_pair.pcap'));
  const fingerprintSection = page.locator('details > summary').filter({ hasText: /TLS and QUIC fingerprints/ });
  await fingerprintSection.waitFor({ state: 'visible', timeout: 15_000 });
  await fingerprintSection.click();
  const fingerprints = fingerprintSection.locator('..');
  await fingerprints.getByText('JA3S', { exact: true }).waitFor({ state: 'visible' });
  ok((await fingerprints.innerText()).includes('JA4 (TLS)'), 'PCAP Lab renders JA3, JA3S and JA4 from the paired TLS capture');
  await page.getByRole('group', { name: 'PCAP Lab detail sections' }).getByRole('button', { name: 'Collapse all' }).click();
  await fingerprints.getByText('JA3S', { exact: true }).waitFor({ state: 'hidden' });
  await visible(page.getByText('Parse errors', { exact: true }), 'collapsing protocol details preserves capture integrity counters');
  await page.getByRole('tab', { name: 'Packet Explorer' }).click();
  const explorer = page.getByRole('region', { name: 'Offline Packet Explorer' });
  await visible(explorer, 'packet explorer opens for a real offline analysis');
  ok((await explorer.innerText()).includes('simulated'), 'packet explorer labels offline decisions as simulated');
  const firstPacket = explorer.getByRole('button', { name: 'Select packet 1' });
  await firstPacket.click();
  ok(await firstPacket.getAttribute('aria-pressed') === 'true', 'packet selection exposes the active packet');
  const next = explorer.getByRole('button', { name: 'Next', exact: true });
  if (await next.isEnabled()) {
    await next.click();
    ok(await explorer.getByRole('button', { name: 'Select packet 2' }).getAttribute('aria-pressed') === 'true', 'packet playback advances to the next observation');
  }
  await visible(explorer.getByText('Recorded policy explanation'), 'capture-time policy explanation is shown');
  await visible(explorer.getByText('TCP stream reassembly at this packet'), 'packet reassembly counters are shown');
  await visible(explorer.getByText('Observed flow timeline'), 'packet timeline is visible');
  await explorer.getByText('TCP', { exact: true }).click();
  const sourceField = explorer.getByRole('button', { name: /^Source port:/ });
  await sourceField.click();
  ok(await sourceField.getAttribute('aria-pressed') === 'true', 'decoded header field can be selected');
  await explorer.getByText('Redacted byte map', { exact: true }).click();
  const byte = explorer.getByRole('button', { name: /Byte offset 34, (redacted|projected)/ });
  ok(await byte.getAttribute('aria-pressed') === 'true', 'field selection highlights the corresponding redacted byte');
  await byte.focus();
  await page.keyboard.press('ArrowRight');
  ok(await explorer.getByRole('button', { name: /Byte offset 35, (redacted|projected)/ }).getAttribute('aria-pressed') === 'true', 'masked byte map supports keyboard navigation');
  ok((await explorer.getByLabel('Redacted packet byte offsets').innerText()).includes('••'), 'packet byte values remain redacted');
  await explorer.getByText('Redacted byte map', { exact: true }).click();
  const present = explorer.getByRole('button', { name: /Presentation/ });
  await present.click();
  ok(await present.getAttribute('aria-pressed') === 'true', 'presentation mode can be enabled');
  await present.click();
  if (process.env.AXION_E2E_SCREENSHOTS === '1') {
    for (const [width, height] of [[1920, 1080], [1366, 768]]) {
      await page.setViewportSize({ width, height });
      await explorer.scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(repoRoot, 'docs', 'assets', `packet-explorer-${width}x${height}.png`) });
      await noHorizontalOverflow(page, `packet explorer ${width}x${height}`);
    }
    await page.setViewportSize({ width: 1280, height: 900 });
  }

  await assertNoPageErrors(pageErrors, 'setup primary context');
  await context.close();

  // A fresh context has no session cookie: sign-in error and recovery.
  const loginContext = await browser.newContext({ viewport: { width: 1280, height: 900 }, colorScheme: 'dark' });
  const loginPage = await loginContext.newPage();
  const loginErrors = [];
  loginPage.on('pageerror', (err) => loginErrors.push(String(err)));
  await loginPage.goto(baseUrl, { waitUntil: 'domcontentloaded' });
  await waitText(loginPage, 'Unlock the console');
  await loginPage.locator('#login-token').fill('definitely-the-wrong-token');
  await loginPage.getByRole('button', { name: /Unlock console/ }).click();
  const alert = loginPage.getByRole('alert');
  await alert.waitFor({ state: 'visible' });
  ok((await alert.textContent()).trim().length > 0, 'wrong management token shows an error alert');
  await loginPage.locator('#login-token').fill(token);
  await loginPage.getByRole('button', { name: /Unlock console/ }).click();
  await waitText(loginPage, 'Overview', 15_000);
  await navLink(loginPage, 'Flows').waitFor({ state: 'visible', timeout: 5_000 });
  ok(true, 'correct token unlocks the console');
  await assertNoPageErrors(loginErrors, 'sign-in context');
  await loginContext.close();
}

async function phaseInspect(browser) {
  console.log(`\n[inspect phase] ${baseUrl}`);
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, colorScheme: 'dark' });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
  await waitText(page, 'Overview');
  await waitText(page, 'Axion v2.4.3');
  await waitText(page, 'Am I seeing traffic?');
  await waitText(page, 'What was detected?');
  await visible(page.locator('.status-banner').first(), 'top status banner shows live sensor metrics');
  ok((await page.getByText('Visibility check').count()) === 0, 'visibility check panel is hidden on overview');
  ok((await page.getByText('What would happen if I enabled blocking?').count()) === 0, 'blocking impact card is hidden on overview');
  ok((await page.getByText('Pi-hole DNS integration').count()) === 0, 'pi-hole panel is hidden on overview');

  // Contrast in dark mode on the real console shell, including muted/footer/badge text.
  await assertContrast(page, ['h2', '.nav-item.active', '.sidebar-footer', '.badge'], 'console dark');

  // Flows list from a real capture fixture.
  await navLink(page, 'Flows').click();
  await page.getByRole('main').getByRole('heading', { name: 'Flows', exact: true }).waitFor({ state: 'visible' });
  await assertContrast(page, ['.btn.primary'], 'flow filter dark');
  const firstRow = page.locator('[role="link"][aria-label^="Open flow"]').first();
  await firstRow.waitFor({ state: 'visible' });
  ok((await page.locator('[role="link"][aria-label^="Open flow"]').count()) >= 1, 'capture workbench lists observed flows');
  ok((await firstRow.innerText()).toLowerCase().includes('socks5'), 'flow row shows the decoded SOCKS5 protocol');

  // Display mode and column choices are local to this browser and survive reload.
  const displayMenu = page.locator('.display-settings > summary');
  await displayMenu.click();
  await page.getByLabel('Display mode').selectOption('compact');
  await displayMenu.click();
  const dnsColumn = page.getByRole('columnheader', { name: 'DNS correlation', exact: true });
  await dnsColumn.waitFor({ state: 'hidden' });
  await page.getByText('Flow table columns', { exact: true }).click();
  await page.getByRole('checkbox', { name: 'DNS correlation' }).check();
  await dnsColumn.waitFor({ state: 'visible' });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await dnsColumn.waitFor({ state: 'visible' });
  await visible(page.getByRole('columnheader', { name: 'Action', exact: true }), 'essential action and enforcement column stays visible in compact mode');
  await displayMenu.click();
  ok((await page.getByLabel('Display mode').inputValue()) === 'compact', 'compact mode and a custom DNS correlation column survive reload');
  await page.getByLabel('Display mode').selectOption('advanced');
  await page.getByRole('textbox', { name: 'IP or CIDR' }).waitFor({ state: 'visible' });
  await page.getByRole('button', { name: 'Reset layout defaults' }).click();
  await page.getByRole('textbox', { name: 'IP or CIDR' }).waitFor({ state: 'hidden' });
  await dnsColumn.waitFor({ state: 'hidden' });
  ok((await page.getByLabel('Display mode').inputValue()) === 'standard', 'reset restores the standard display mode, sections and columns');
  await displayMenu.click();

  // Error state and recovery.
  await page.route('**/api/v1/flows*', (route) =>
    route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'flow backend unavailable' }) }),
  );
  await page.getByRole('button', { name: /Refresh/ }).click();
  await waitText(page, 'flow backend unavailable');
  await page.unroute('**/api/v1/flows*');
  await page.getByRole('button', { name: 'Retry' }).click();
  await firstRow.waitFor({ state: 'visible' });
  await page.getByText('flow backend unavailable').waitFor({ state: 'hidden' });
  ok((await page.getByText('flow backend unavailable').count()) === 0, 'flow list recovers after Retry');

  // Empty search state and reset.
  await page.getByRole('textbox', { name: 'Search flows' }).fill('zzz-no-such-flow');
  await page.getByRole('button', { name: 'Apply' }).click();
  await waitText(page, 'No flows match these filters');
  await page.getByRole('button', { name: 'Reset' }).click();
  await firstRow.waitFor({ state: 'visible' });
  ok(true, 'empty search state explains filters and Reset restores flows');

  // Decision trace drawer: focus management, Escape recovery, allowed/blocked question.
  await firstRow.click();
  const drawer = page.getByRole('dialog', { name: /Flow #/ });
  await drawer.waitFor({ state: 'visible' });
  await waitText(page, /Detection findings|Structured findings/);
  await waitText(page, 'Handshake stage timeline');
  await waitText(page, 'Decision trace');
  await waitText(page, 'What this does not prove');
  const drawerText = await drawer.innerText();
  ok(/Why (allowed|blocked)\?/.test(drawerText), 'decision trace asks "Why allowed?" or "Why blocked?"');
  ok(drawerText.toLowerCase().includes('socks5'), 'decision trace shows the matched SOCKS5 finding');
  ok(drawerText.toLowerCase().includes('strongest evidence'), 'decision trace marks the strongest evidence');
  ok(await drawer.evaluate((el) => el.contains(document.activeElement)), 'opening the drawer moves focus into the dialog');
  await page.keyboard.press('Tab');
  ok(await drawer.evaluate((el) => el.contains(document.activeElement)), 'Tab focus stays trapped inside the drawer');
  const controls = drawer.getByRole('group', { name: 'Flow detail sections' });
  await controls.getByRole('button', { name: 'Collapse all' }).click();
  await drawer.getByText('Handshake stage timeline', { exact: true }).waitFor({ state: 'hidden' });
  await visible(drawer.getByText('What this does not prove', { exact: true }), 'collapsed sections preserve uncertainty guidance');
  await visible(drawer.getByText(/Monitor\/observation context|Dry-run: policy outcomes were evaluated/), 'collapsed sections preserve enforcement context');
  const decisionTrace = drawer.locator('details > summary').filter({ hasText: /Decision trace/ });
  await decisionTrace.focus();
  await page.keyboard.press('Enter');
  await drawer.getByText('Handshake stage timeline', { exact: true }).waitFor({ state: 'visible' });
  ok(await decisionTrace.evaluate((summary) => summary.parentElement.open), 'Enter opens the Decision Trace disclosure with native keyboard support');
  await controls.getByRole('button', { name: 'Expand all' }).click();
  await drawer.locator('.structured-evidence').waitFor({ state: 'visible' });
  ok(JSON.parse(await drawer.locator('.structured-evidence').innerText()).flow.id > 0, 'Expand all reveals the original structured flow evidence');
  const closeDrawer = drawer.getByRole('button', { name: 'Close panel' });
  await closeDrawer.focus();
  await page.keyboard.press('Shift+Tab');
  ok(await drawer.locator('details > summary').last().evaluate((el) => el === document.activeElement), 'the drawer focus trap includes the final disclosure control');
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'hidden' });
  ok(await firstRow.evaluate((el) => el === document.activeElement), 'closing the drawer returns focus to the flow row');

  // Policy preview: simulate a draft change, show collateral impact, apply nothing.
  await navLink(page, 'Policies').click();
  await waitText(page, 'Simulate before applying');
  await page.locator('#policy-default').selectOption('drop');
  await waitText(page, 'Unsaved changes');
  await page.locator('#sim-source').selectOption('fixture');
  await page.locator('#sim-sample').selectOption('benign-tls');
  await page.getByRole('button', { name: 'Run simulation' }).click();
  await waitText(page, 'nothing has been applied yet', 15_000);
  await waitText(page, 'Likely collateral damage');
  await visible(page.getByText(/Evaluated/).first(), 'policy preview reports evaluated flows');
  ok(await page.getByRole('button', { name: /Apply draft/ }).isDisabled(), 'read-only workbench cannot apply the draft');
  await page.getByRole('button', { name: /Reset/ }).first().click();
  await waitText(page, 'Matches active policy');
  ok(true, 'Reset restores the active policy after preview');

  // Detections page focuses on observed methods and their categories.
  await navLink(page, 'Detections').click();
  await page.getByRole('main').getByRole('heading', { name: 'Detections', exact: true }).waitFor({ state: 'visible' });
  const detectionRow = page.locator('[role="link"][aria-label^="Open detection"]').first();
  await detectionRow.waitFor({ state: 'visible' });
  const detectionText = (await detectionRow.innerText()).toLowerCase();
  ok(detectionText.includes('socks5') && detectionText.includes('proxy'), 'detection row shows each method with its category');
  ok((await page.getByText('Detection quality').count()) === 0, 'Detection quality panel is hidden from Detections');
  ok((await page.getByText('Local false-positive feedback').count()) === 0, 'Local feedback panel is hidden from Detections');
  await navLink(page, 'PCAP Lab').click();
  await waitText(page, 'Recent analyses');
  const pcapControls = page.getByRole('group', { name: 'PCAP Lab detail sections' });
  await pcapControls.getByRole('button', { name: 'Collapse all' }).click();
  await waitText(page, 'Unlock management to upload captures');
  await pcapControls.getByRole('button', { name: 'Expand all' }).click();
  await page.getByRole('button', { name: 'Analyze', exact: true }).first().waitFor({ state: 'visible' });
  ok(await page.getByRole('button', { name: 'Analyze', exact: true }).first().isDisabled(), 'PCAP Lab keeps read-only restrictions after expanding samples');

  // Keyboard shortcuts: palette + reference shortcut.
  await navLink(page, 'Overview').click();
  await waitText(page, 'Am I seeing traffic?');
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Command palette' });
  await palette.waitFor({ state: 'visible' });
  await page.keyboard.press('Escape');
  await palette.waitFor({ state: 'hidden' });
  ok(true, 'Escape closes the command palette');
  await page.locator('h2').first().click();
  await page.keyboard.press('?');
  await waitText(page, 'Reference');
  ok(page.url().includes('#/reference'), '? opens the Reference shortcut page');

  // Theme toggle and light-mode contrast.
  await navLink(page, 'Overview').click();
  await waitText(page, 'Am I seeing traffic?');
  await page.getByRole('button', { name: 'Toggle color theme' }).click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
  await page.waitForTimeout(300);
  await assertContrast(page, ['h2', '.nav-item.active', '.sidebar-footer', '.badge'], 'console light');
  await page.getByRole('button', { name: 'Toggle color theme' }).click();
  await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
  await page.waitForTimeout(300);

  // Narrow mobile viewport: navigation, data pages and drawer fit without horizontal scroll.
  await page.setViewportSize({ width: 390, height: 844 });
  await waitText(page, 'Am I seeing traffic?');
  await noHorizontalOverflow(page, 'mobile overview');
  const menu = page.getByRole('button', { name: 'Open navigation' });
  await visible(menu, 'mobile header exposes the navigation button');
  ok((await menu.getAttribute('aria-expanded')) === 'false', 'mobile menu reports collapsed state');
  await menu.click();
  const mobileNav = page.locator('#primary-sidebar');
  ok(await mobileNav.evaluate((el) => el.classList.contains('open')), 'mobile navigation opens');
  ok((await menu.getAttribute('aria-expanded')) === 'true', 'mobile menu reports expanded state');
  ok(await mobileNav.evaluate((el) => el.contains(document.activeElement)), 'opening mobile navigation moves focus inside it');
  await page.keyboard.press('Escape');
  ok(!(await mobileNav.evaluate((el) => el.classList.contains('open'))), 'Escape closes mobile navigation');
  ok(await menu.evaluate((el) => el === document.activeElement), 'Escape returns focus to the menu button');
  await menu.click();
  await mobileNav.waitFor({ state: 'visible' });
  await navLink(page, 'Flows').click();
  await page.getByRole('main').getByRole('heading', { name: 'Flows', exact: true }).waitFor({ state: 'visible' });
  await firstRow.waitFor({ state: 'visible' });
  ok(!(await mobileNav.evaluate((el) => el.classList.contains('open'))), 'choosing a page closes mobile navigation');
  await noHorizontalOverflow(page, 'mobile flows');
  await firstRow.click();
  const mobileDrawer = page.getByRole('dialog', { name: /Flow #/ });
  await mobileDrawer.waitFor({ state: 'visible' });
  const box = await mobileDrawer.boundingBox();
  ok(box && box.x >= -1 && box.width <= 391, `mobile flow drawer fits the viewport (x=${box?.x}, width=${box?.width})`);
  await page.keyboard.press('Escape');
  await mobileDrawer.waitFor({ state: 'hidden' });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: 'Flows', exact: true }).first().waitFor({ state: 'visible' });
  await firstRow.waitFor({ state: 'visible' });

  // Local synthetic evaluation import is independent of ignored lab report files.
  await page.setViewportSize({ width: 1366, height: 768 });
  await page.goto(`${baseUrl}/#/accuracy`, { waitUntil: 'domcontentloaded' });
  await page.locator('#accuracy-import').setInputFiles(path.join(repoRoot, 'tests', 'fixtures', 'accuracy-synthetic.json'));
  await page.getByText('Recognized', { exact: false }).first().waitFor({ state: 'visible' });
  ok((await page.locator('strong').allTextContents()).some(text => text.includes('1 / 1')), 'accuracy view scores the independently labelled synthetic flow');
  ok((await page.getByText('Offline replay overrides the default loopback bypass', { exact: false }).count()) > 0, 'accuracy view discloses the loopback replay override');
  ok((await page.getByText('Capture timestamps include userspace queueing', { exact: false }).count()) > 0, 'accuracy view explains capture latency limitations');
  for (const [width, height] of [[1366, 768], [1920, 1080]]) {
    await page.setViewportSize({ width, height });
    await noHorizontalOverflow(page, `accuracy ${width}x${height}`);
    if (process.env.AXION_E2E_SCREENSHOTS === '1') await page.screenshot({ path: path.join(repoRoot, 'docs', 'assets', `accuracy-synthetic-${width}x${height}.png`) });
  }
  await page.goto(`${baseUrl}/#/visibility`, { waitUntil: 'domcontentloaded' });
  await page.getByRole('heading', { name: 'Encrypted traffic visibility' }).waitFor({ state: 'visible' });
  await page.getByRole('button', { name: 'Plaintext layer observed' }).click();
  ok((await page.getByText('Plaintext layer observed · 1 matches').count()) > 0, 'visibility category selects matching flows');
  for (const [width, height] of [[1366, 768], [1920, 1080]]) {
    await page.setViewportSize({ width, height });
    await noHorizontalOverflow(page, `visibility ${width}x${height}`);
    if (process.env.AXION_E2E_SCREENSHOTS === '1') await page.screenshot({ path: path.join(repoRoot, 'docs', 'assets', `visibility-synthetic-${width}x${height}.png`) });
  }

  await assertNoPageErrors(pageErrors, 'inspect context');
  await context.close();
}

async function main() {
  const launchOptions = { headless: true };
  if (process.env.AXION_E2E_BROWSER) launchOptions.executablePath = process.env.AXION_E2E_BROWSER;
  else if (process.env.AXION_E2E_CHANNEL) launchOptions.channel = process.env.AXION_E2E_CHANNEL;
  const browser = await chromium.launch(launchOptions);
  try {
    if (phase === 'setup' || phase === 'all') await phaseSetup(browser);
    if (phase === 'inspect' || phase === 'all') await phaseInspect(browser);
  } finally {
    await browser.close();
  }
  console.log(`\nconsole E2E (${phase}) passed: ${passed} checks`);
}

main().catch((err) => {
  console.error(`\nconsole E2E failed after ${passed} checks: ${err && err.stack ? err.stack : err}`);
  process.exit(1);
});
