#!/usr/bin/env node
/**
 * Manual-style browser review against the built static site.
 *
 * Complements the Playwright assertion suite by printing explicit observations for:
 *  1. Brief section alignment of every non-mockup page at desktop and mobile sizes.
 *  2. Keyboard-only navigation, dialogs, search, radios, clipboard-failure fallback,
 *     reduced-motion and no-JavaScript rendering on the final build.
 *
 * Run with `npm run review:manual` after `npm run build`. Lab-only, no external network.
 */
import { chromium } from '@playwright/test';
import { startStaticServer } from './serve-build.mjs';

const server = await startStaticServer({ base: '' });
const browser = await chromium.launch({ headless: true });
const failures = [];
let passes = 0;

function check(name, condition, observed = '') {
  if (condition) passes += 1;
  else failures.push(name);
  console.log(`${condition ? 'PASS' : 'FAIL'} ${name}${observed ? ` — ${observed}` : ''}`);
}

async function openPage(path, viewport, options = {}) {
  const context = await browser.newContext({ viewport, ...options });
  const page = await context.newPage();
  const response = await page.goto(`${server.origin}${path}`, { waitUntil: 'networkidle' });
  if (!options.javaScriptEnabled) return { context, page, response };
  await page.waitForSelector('html[data-hydrated="true"]', { state: 'attached' });
  return { context, page, response };
}

function observeOverflow(page) {
  return page.evaluate(() => ({
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    width: window.innerWidth
  }));
}

console.log('=== Section A: page-by-page brief alignment (desktop 1440x1030, mobile 390x844) ===');

// Console: five real screenshots, captions, guide links, readable mobile crop, dialog.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/console/', viewport);
  const overflow = await observeOverflow(page);
  const tabs = await page.locator('.screen-tab').count();
  const first = await page.locator('.screen-caption').innerText();
  const guideHref = await page.locator('.screen-caption .caption-guide').getAttribute('href');
  const imgLoaded = await page.locator('.screen-figure img').evaluate((img) => img.complete && img.naturalWidth > 0);
  const selectedCrop = await page.locator('.screen-figure img').evaluate((img) => img.currentSrc);
  check(`console ${tag}: five screen tabs`, tabs === 5, `${tabs} tabs`);
  check(`console ${tag}: real screenshot loaded`, imgLoaded, selectedCrop);
  check(`console ${tag}: caption + guide link`, first.length > 20 && Boolean(guideHref?.includes('/docs/console/')), `${first.split('\n')[0]} -> ${guideHref}`);
  check(`console ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();
}

// Detection: desktop table, mobile labelled records, 21 rows, count and guide links.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/detection/', viewport);
  const overflow = await observeOverflow(page);
  const tableVisible = await page.locator('.matrix-table').isVisible();
  const cardsVisible = await page.locator('.matrix-cards').isVisible();
  const rows = await page.locator('.signal-row').count();
  const cards = await page.locator('.signal-card').count();
  const bodyText = await page.locator('body').innerText();
  const countLabel = /Showing\s+21\s+of\s+21\s+signals/.test(bodyText);
  const desktop = viewport.width > 760;
  check(`detection ${tag}: ${desktop ? 'table' : 'labelled records'} visible`, desktop ? tableVisible && !cardsVisible : cardsVisible && !tableVisible, `${desktop ? rows + ' rows' : cards + ' cards'}`);
  check(`detection ${tag}: 21 signals with guide links`, (desktop ? rows : cards) === 21 && countLabel && /docs\/detection/.test(await page.locator('body').innerHTML()), desktop ? `${rows} rows` : `${cards} cards`);
  check(`detection ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();
}

// Download: explicit architecture choice, uname -m, verified commands and source path.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/download/', viewport);
  const overflow = await observeOverflow(page);
  const text = await page.locator('body').innerText();
  const emptyBefore = await page.locator('.selection-empty').isVisible();
  const radios = await page.locator('input[name="download-arch"]').count();
  const checkedBefore = await page.locator('input[name="download-arch"]:checked').count();
  await page.locator('input[name="download-arch"][value="x86_64"]').check();
  const selectedFile = await page.locator('.selected-file').innerText();
  const commandText = await page.locator('body').innerText();
  check(`download ${tag}: explicit choice required`, radios === 2 && emptyBefore && checkedBefore === 0, `${radios} radios, none preselected`);
  check(`download ${tag}: uname guide, manifest and verification command`, /uname -m/.test(text) && /SHA256SUMS/.test(commandText) && selectedFile === 'axion-v2.4.0-linux-x86_64.tar.gz' && /sha256sum --check/.test(commandText) && /this command checks the selected archive against SHA256SUMS/i.test(commandText), selectedFile);
  check(`download ${tag}: published v2.4.0 signed installer and offline candidate are honest`, /Axion 2\.4\.0 one-file installer/.test(text) && /openssl pkeyutl -verify/.test(text) && /sudo bash \.\/install\.sh --offline --binary \.\/axion/.test(text) && /Quick Monitor/.test(text) && /\/etc\/axion\/axion\.token/.test(text), 'installer section');
  check(`download ${tag}: build-from-source and local demo notes`, /Rust 1\.95\+ and a C linker/.test(text) && /cargo build --release --locked/.test(text) && /http:\/\/127\.0\.0\.1:8787\//.test(text) && /does not include the repository/.test(text));
  check(`download ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();
}

// Releases: newest first, assets, development panel, snapshot label.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/releases/', viewport);
  const overflow = await observeOverflow(page);
  const text = await page.locator('body').innerText();
  const cards = await page.locator('.release-card').count();
  const assets = await page.locator('.asset-row').count();
  check(
    `releases ${tag}: published releases, assets and live data`,
    cards === 5 && assets === 23 && /v2\.4\.0/.test(text) && /Live GitHub Releases data/.test(text) && /Axion v2\.4\.0/.test(text) && /axion-v2\.4\.0-linux-aarch64\.tar\.gz/.test(text),
    `${cards} releases, ${assets} assets`
  );
  check(`releases ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();
}

// Docs index and guide: 23 guides, groups, revision, TOC, source link, pager, code.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/docs/', viewport);
  const overflow = await observeOverflow(page);
  const text = await page.locator('body').innerText();
  const guideCards = await page.locator('.guide-card').count();
  const pickerVisible = await page.locator('#docs-guide-picker').isVisible().catch(() => false);
  const revisions = ['Start and investigate', 'Understand traffic', 'Operate', 'Integrate and contribute'].every((group) => text.includes(group));
  const translation = await page.locator('a[href*="/tree/main/docs"]').count();
  check(`docs index ${tag}: 23 guides grouped with source link`, guideCards === 23 && revisions && /main@[0-9a-f]+(\s|\+|$)/.test(text) && /2\.4\.0/.test(text) && translation > 0, `${guideCards} guide cards`);
  check(`docs index ${tag}: ${viewport.width <= 760 ? 'mobile picker visible' : 'sidebar guide navigation'}`, viewport.width <= 760 ? pickerVisible : /All guides/.test(text));
  check(`docs index ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();

  const guide = await openPage('/docs/rules/', viewport);
  const gOverflow = await observeOverflow(guide.page);
  const gText = await guide.page.locator('body').innerText();
  const h1 = await guide.page.locator('article.guide h1').innerText();
  const tocVisible = viewport.width <= 760 ? await guide.page.locator('.toc-mobile').isVisible() : await guide.page.locator('.guide-toc').isVisible();
  const tocMobileExpanded = viewport.width <= 760 ? await guide.page.locator('.toc-mobile').evaluate((el) => el.hasAttribute('open')) : true;
  const pagerCount = await guide.page.locator('.pager-card').count();
  const sourceHref = await guide.page.locator('article.guide a[href*="github.com/braydos-h/Axion"]').first().getAttribute('href');
  const codeBlocks = await guide.page.locator('.prose .code-block').count();
  const copyButtons = await guide.page.locator('.prose .code-copy').count();
  check(
    `guide ${tag}: heading, TOC, pager, source and copyable code`,
    h1 === 'Rule and configuration reference' && tocVisible && pagerCount >= 1 && codeBlocks > 0 && copyButtons >= 1 && Boolean(sourceHref?.includes('docs/RULES.md')) && /main@[0-9a-f]+/.test(gText),
    `h1="${h1}", toc=${tocVisible}${viewport.width <= 760 ? ` (${tocMobileExpanded ? 'closed' : 'open'})` : ''}, pager=${pagerCount}, code=${codeBlocks}, source=${sourceHref}`
  );
  check(`guide ${tag}: no horizontal overflow`, gOverflow.overflow <= 0, `overflow=${gOverflow.overflow}`);
  await guide.context.close();
}

// 404: explicit 404 status, mark, heading, recovery and search links.
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page, response } = await openPage('/does-not-exist/', viewport);
  const overflow = await observeOverflow(page);
  const h1 = await page.locator('.not-found h1').innerText();
  const links = await page.locator('.not-found a').evaluateAll((els) => els.map((el) => el.getAttribute('href')));
  check(
    `404 ${tag}: status, message, home/docs/search recovery`,
    response?.status() === 404 && h1 === 'This page could not be found.' && links.some((l) => l?.endsWith('/')) && links.some((l) => l?.includes('/docs/')) && links.some((l) => l?.includes('/docs/#docs-search')),
    `status=${response?.status()}, h1="${h1}", links=${links.length}`
  );
  check(`404 ${tag}: no horizontal overflow`, overflow.overflow <= 0, `overflow=${overflow.overflow}`);
  await context.close();
}

console.log('\n=== Section B: manual-style keyboard, clipboard, reduced-motion and no-JS review ===');

// Keyboard-only: skip link first, then header navigation to Demo Lab via Tab/Enter.
{
  const { context, page } = await openPage('/', { width: 1440, height: 1030 });
  await page.keyboard.press('Tab');
  const firstFocus = await page.evaluate(() => ({
    tag: document.activeElement?.tagName,
    cls: document.activeElement?.className,
    text: document.activeElement?.textContent?.trim(),
    outline: getComputedStyle(document.activeElement).outlineStyle
  }));
  check('keyboard: first Tab focuses visible skip link', String(firstFocus.cls).includes('skip-link') && firstFocus.text === 'Skip to content' && firstFocus.outline !== 'none', JSON.stringify(firstFocus));
  const trail = [];
  for (let i = 0; i < 6; i += 1) {
    await page.keyboard.press('Tab');
    trail.push(await page.evaluate(() => document.activeElement?.textContent?.trim().replace(/\s+/g, ' ').slice(0, 30)));
    if (trail.at(-1)?.startsWith('Demo Lab')) break;
  }
  check('keyboard: Tab reaches Demo Lab nav link', trail.includes('Demo Lab'), trail.join(' -> '));
  await page.keyboard.press('Enter');
  await page.waitForURL('**/demo/');
  await page.waitForSelector('html[data-hydrated="true"]', { state: 'attached' });
  check('keyboard: Enter opens Demo Lab', new URL(page.url()).pathname === '/demo/', page.url());

  // Step tabs: arrow keys move and activate, live region announces once.
  await page.locator('.step-tab.active').focus();
  const initialStep = await page.locator('.step-tab.active').innerText();
  await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(100);
  const step1 = await page.locator('.step-heading').innerText();
  const activeStep1 = await page.locator('.step-tab.active').innerText();
  await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(100);
  const step2 = await page.locator('.step-heading').innerText();
  const activeStep = await page.locator('.step-tab.active').innerText();
  const announcement = await page.locator('[role="status"]').last().innerText();
  check(
    'keyboard: Demo Lab step tabs change steps and announce',
    /Traffic/.test(initialStep) && /Evidence/.test(activeStep1) && /Observed fields/.test(step1) && /Why did Axion choose DROP\?/.test(step2) && /Policy/.test(activeStep) && announcement.length > 0,
    `"${activeStep1.replace(/\n/g, ' ')}" -> "${step2}", announce="${announcement.replace(/\n/g, ' ').slice(0, 80)}"`
  );

  // Footer skip link activation check on a second load.
  await page.goto(`${server.origin}/`, { waitUntil: 'networkidle' });
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(100);
  const skipResult = await page.evaluate(() => ({
    hash: location.hash,
    activeId: document.activeElement?.id
  }));
  check('keyboard: activating skip link moves to main content', skipResult.hash === '#main-content' && skipResult.activeId === 'main-content', JSON.stringify(skipResult));
  await context.close();
}

// Console gallery keyboard: arrow tabs, dialog focus containment, Escape return.
{
  const { context, page } = await openPage('/console/', { width: 1440, height: 1030 });
  await page.locator('.screen-tab.active').focus();
  await page.keyboard.press('ArrowRight');
  await page.waitForTimeout(100);
  const secondLabel = await page.locator('.screen-tab.active').innerText();
  const dialogTitleBefore = await page.locator('.caption-text').innerText();
  await page.getByRole('button', { name: 'Enlarge screenshot' }).focus();
  await page.keyboard.press('Enter');
  await page.waitForTimeout(150);
  const open = await page.locator('dialog.shot-dialog').evaluate((el) => el.open);
  let contained = true;
  for (let i = 0; i < 12; i += 1) {
    await page.keyboard.press('Tab');
    const inside = await page.evaluate(() => {
      const dialog = document.querySelector('dialog.shot-dialog');
      return Boolean(dialog && document.activeElement && dialog.contains(document.activeElement));
    });
    if (!inside) contained = false;
  }
  await page.keyboard.press('Escape');
  await page.waitForTimeout(150);
  const closed = !(await page.locator('dialog.shot-dialog').evaluate((el) => el.open));
  const returned = await page.evaluate(() => document.activeElement?.textContent?.trim().includes('Enlarge'));
  check('keyboard: Console arrows switch screenshot', /Decision Trace/.test(secondLabel), `${secondLabel.replace(/\n/g, ' ')} — "${dialogTitleBefore}"`);
  check('keyboard: Console dialog opens, traps Tab and Escape returns focus', open && contained && closed && returned, `open=${open}, contained=${contained}, closed=${closed}, returnFocus=${returned}`);
  await context.close();
}

// Docs search: slash shortcut, keyboard navigation, three required queries, Enter navigation.
{
  const { context, page } = await openPage('/docs/', { width: 1440, height: 1030 });
  await page.keyboard.press('/');
  const focused = await page.evaluate(() => document.activeElement?.id);
  const queries = [];
  for (const term of ['NFQUEUE', 'policy precedence', 'demo']) {
    const input = page.locator('#docs-search-input');
    await input.fill('');
    await input.type(term, { delay: 10 });
    await page.waitForTimeout(120);
    const results = await page.locator('#docs-search-results [role="option"]').count();
    const first = results ? (await page.locator('#docs-search-results [role="option"]').first().innerText()).replace(/\s+/g, ' ').slice(0, 60) : '';
    queries.push(`${term}:${results}${first ? ` (${first})` : ''}`);
    if (results === 0) failures.push(`docs search ${term}`);
  }
  check('keyboard: "/" focuses docs search and required queries return results', focused === 'docs-search-input' && queries.every((q) => !q.includes(':0')), queries.join(' | '));
  await page.locator('#docs-search-input').fill('policy precedence');
  await page.waitForTimeout(120);
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(250);
  const navigated = new URL(page.url());
  check('keyboard: docs search Enter opens matching guide at heading', navigated.pathname.startsWith('/docs/') && navigated.hash.length > 1, `${navigated.pathname}${navigated.hash}`);
  await context.close();
}

// Download radios: arrow keys select architecture and regenerate commands.
{
  const { context, page } = await openPage('/download/', { width: 1440, height: 1030 });
  const x86 = page.locator('input[name="download-arch"][value="x86_64"]');
  await x86.focus();
  await page.keyboard.press('ArrowDown');
  await page.waitForTimeout(100);
  const afterDown = {
    checked: await page.locator('input[name="download-arch"]:checked').getAttribute('value'),
    file: await page.locator('.selected-file').innerText()
  };
  await page.keyboard.press('ArrowUp');
  await page.waitForTimeout(100);
  const afterUp = {
    checked: await page.locator('input[name="download-arch"]:checked').getAttribute('value'),
    file: await page.locator('.selected-file').innerText()
  };
  check(
    'keyboard: Download radio arrows switch architecture and commands',
    afterDown.checked === 'aarch64' && afterDown.file === 'axion-v2.4.0-linux-aarch64.tar.gz' && afterUp.checked === 'x86_64' && afterUp.file === 'axion-v2.4.0-linux-x86_64.tar.gz',
    `${afterDown.checked}=${afterDown.file}; ${afterUp.checked}=${afterUp.file}`
  );
  await context.close();
}

// Clipboard failure: selectable exact command text appears and receives focus.
{
  const { context, page } = await openPage('/', { width: 1440, height: 1030 });
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: () => Promise.reject(new Error('blocked for manual review')) }
    });
    Document.prototype.execCommand = () => false;
  });
  const copy = page.getByRole('button', { name: 'Copy command' });
  await copy.scrollIntoViewIfNeeded();
  await copy.click();
  await page.waitForTimeout(150);
  const fallback = page.locator('.copy-fallback textarea');
  const visible = await fallback.isVisible();
  const state = visible
    ? await fallback.evaluate((el) => ({
        value: el.value,
        readOnly: el.readOnly,
        focused: document.activeElement === el,
        selection: [el.selectionStart, el.selectionEnd]
      }))
    : null;
  const status = await page.locator('[role="status"]').last().innerText();
  check(
    'clipboard failure: exact command shown in focused, selectable textarea',
    Boolean(state && state.value === './axion demo' && state.readOnly && state.focused && state.selection[0] === 0 && state.selection[1] === state.value.length),
    state ? JSON.stringify(state) + ` announce="${status.trim()}"` : 'fallback not visible'
  );
  await context.close();
}

// Reduced motion and no-JS rendering.
{
  const { context, page } = await openPage('/', { width: 1440, height: 1030 }, { reducedMotion: 'reduce' });
  const motion = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    const btn = getComputedStyle(document.querySelector('.btn-primary'));
    const title = getComputedStyle(document.querySelector('.hero-title'));
    return {
      quick: root.getPropertyValue('--motion-quick').trim(),
      change: root.getPropertyValue('--motion-change').trim(),
      transition: btn.transitionDuration,
      titleOpacity: title.opacity,
      titleVisibility: title.visibility
    };
  });
  const tiny = (value) => value.endsWith('ms') ? parseFloat(value) <= 0.05 : parseFloat(value) <= 0.00005;
  check(
    'reduced motion: tokens collapse, transitions removed, content visible',
    ['0ms', '0s'].includes(motion.quick) && ['0ms', '0s'].includes(motion.change) && motion.transition.split(',').every((t) => tiny(t.trim())) && motion.titleOpacity === '1' && motion.titleVisibility === 'visible',
    JSON.stringify(motion)
  );
  await context.close();

  const noJs = await openPage('/', { width: 1440, height: 1030 }, { javaScriptEnabled: false });
  const noJsText = await noJs.page.locator('body').innerText();
  const noJsChecks =
    /See why a flow/.test(noJsText) &&
    /SOCKS5 CONNECT/.test(noJsText) &&
    /builtin:auto-block-proxy/.test(noJsText) &&
    /Axion evaluated the rule in monitor mode\. No packets were dropped\./.test(noJsText);
  check('no-JavaScript: homepage copy, trace and explanation render statically', noJsChecks);
  await noJs.context.close();
}

console.log('\n=== Section C: exact brief copy on the final build (1440px and 390px) ===');
for (const viewport of [
  { width: 1440, height: 1030 },
  { width: 390, height: 844 }
]) {
  const tag = `${viewport.width}px`;
  const { context, page } = await openPage('/', viewport);
  const text = (sel) => page.locator(sel).first().innerText();
  const normalized = async (sel) => (await text(sel)).replace(/\s+/g, ' ').trim();
  const eyebrow = await text('.hero .eyebrow');
  const headline = await normalized('.hero-title');
  const lead = await normalized('.hero-lead');
  const primary = await normalized('.hero-actions .btn-primary');
  const secondary = await normalized('.hero-actions .btn-secondary');
  const meta = await page.locator('.hero-meta li').allInnerTexts();
  check(
    `copy ${tag}: launch copy verbatim`,
    eyebrow === 'DEEP PACKET INSPECTION FOR LINUX' &&
      headline === 'See why a flow was flagged.' &&
      lead === 'Axion traces traffic from the first packet to the rule that matched. Inspect a capture, test a policy and decide when to enforce it.' &&
      primary === 'Explore the demo' &&
      secondary === 'Download for Linux' &&
      meta.map((m) => m.trim()).join(' | ') === 'Rust | Embedded console | GPL-3.0-only',
    `${eyebrow}; ${headline}; ${primary} / ${secondary}; ${meta.join(' / ')}`
  );
  const readTrace = async () => {
    const fields = await page.locator('.decision-trace .trace-row').evaluateAll((rows) =>
      Object.fromEntries(rows.map((r) => [r.querySelector('dt')?.textContent.trim(), r.querySelector('dd')?.textContent.trim()]))
    );
    return {
      fields,
      score: await text('.decision-trace .confidence-value'),
      threshold: await text('.decision-trace .label-long'),
      rule: await text('.decision-trace .trace-rule code'),
      verdict: await text('.decision-trace .verdict'),
      simulated: await page.locator('.decision-trace .simulated').count(),
      explanation: await text('.decision-trace .trace-explanation'),
      ruleLabel: await text('.decision-trace .rule-label-long')
    };
  };
  const tab = (name) => page.locator('.decision-trace').getByRole('tab', { name }).click();
  const socks = await readTrace();
  check(
    `copy ${tag}: SOCKS5 trace verbatim`,
    socks.fields.Evidence === 'SOCKS5 CONNECT' &&
      socks.fields['Requested target'] === 'example.com:443' &&
      socks.score === '0.97' &&
      socks.threshold === 'Default threshold 0.92' &&
      socks.rule === 'builtin:auto-block-proxy' &&
      socks.verdict === 'DROP' &&
      socks.simulated === 1 &&
      socks.ruleLabel === 'Matched rule' &&
      socks.explanation === 'Axion evaluated the rule in monitor mode. No packets were dropped.',
    `${JSON.stringify(socks.fields)} score=${socks.score} threshold="${socks.threshold}" rule=${socks.rule} ${socks.verdict}${socks.simulated ? ' · Simulated' : ''}; "${socks.explanation}"`
  );
  await tab('Normal HTTPS');
  await page.waitForTimeout(80);
  const https = await readTrace();
  check(
    `copy ${tag}: Normal HTTPS trace verbatim`,
    https.fields.Evidence === 'TLS 1.3 ClientHello' &&
      https.fields.SNI === 'www.example.com' &&
      https.score === '0.00' &&
      https.threshold === 'Default threshold 0.92' &&
      https.rule === 'Policy default' &&
      https.verdict === 'ALLOW' &&
      https.simulated === 0 &&
      https.explanation === 'The handshake reveals a hostname. This example contains no direct proxy evidence.',
    `${JSON.stringify(https.fields)} score=${https.score} threshold="${https.threshold}" rule=${https.rule} ${https.verdict}; "${https.explanation}"`
  );
  await context.close();
}

console.log('\n=== Section D: assistive-technology accessibility tree (Chromium AX tree) ===');
{
  const { context, page } = await openPage('/', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  check(
    'AX home: heading, trace tabs, explanation and actions exposed',
    ax.includes('heading "See why a flow was flagged."') &&
      ax.includes('tab "SOCKS5" [selected]') &&
      ax.includes('tab "Normal HTTPS"') &&
      ax.includes('link "Explore the demo"') &&
      ax.includes('link "Download for Linux"'),
    ax.split('\n').filter((l) => /heading|tab |link/.test(l)).slice(0, 8).map((l) => l.trim()).join(' | ')
  );
  const liveRegions = await page.locator('[role="status"][aria-live="polite"]').count();
  check('AX home: polite live region present', liveRegions >= 1, `${liveRegions} status region`);
  await context.close();
}
{
  const { context, page } = await openPage('/demo/?scenario=socks5-proxy&step=policy', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  const scenarioButtons = (ax.match(/button "0[1-7] /g) ?? []).length;
  check(
    'AX Demo Lab: named scenario list, tablist, selected Policy panel and heading',
    ax.includes('complementary "Scenarios"') &&
      scenarioButtons === 7 &&
      ax.includes('tablist "Walkthrough steps"') &&
      ax.includes('tab "3 Policy" [selected]') &&
      ax.includes('tabpanel "3 Policy"') &&
      ax.includes('heading "Why did Axion choose DROP?"') &&
      ax.includes('heading "Policy order — read rule precedence"'),
    `${scenarioButtons} scenario buttons, selected tab "3 Policy"`
  );
  await context.close();
}
{
  const { context, page } = await openPage('/console/', { width: 1440, height: 1030 });
  const ax = await page.locator('.gallery').ariaSnapshot();
  const tabs = (ax.match(/- tab "/g) ?? []).length;
  const hasAlt = /img "Axion operator console Overview: read-only notice/.test(ax);
  await page.getByRole('button', { name: 'Enlarge screenshot' }).focus();
  await page.keyboard.press('Enter');
  await page.waitForTimeout(100);
  const dialogAx = await page.locator('dialog.shot-dialog').ariaSnapshot();
  check(
    'AX Console: tablist, descriptive screenshot alt and modal dialog tree',
    ax.includes('tablist "Console screens"') && tabs === 5 && hasAlt && dialogAx.includes('dialog') && /heading "Overview screenshot"/.test(dialogAx) && dialogAx.includes('button "Close enlarged screenshot"'),
    `${tabs} tabs, dialog="${dialogAx.split('\n').find((l) => /heading/.test(l))?.trim()}"`
  );
  await page.keyboard.press('Escape');
  await context.close();
}
{
  const { context, page } = await openPage('/detection/', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  check(
    'AX Detection: heading, search box and semantic data table',
    ax.includes('heading "What can Axion see?"') && /(searchbox|combobox) "Search signals, evidence and limitations"/i.test(ax) && ax.includes('table') && ax.includes('columnheader "Signal"'),
    ax.split('\n').filter((l) => /heading|searchbox|combobox|table|columnheader/.test(l)).slice(0, 8).map((l) => l.trim()).join(' | ')
  );
  await context.close();
}
{
  const { context, page } = await openPage('/download/', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  const radios = await page.getByRole('radio', { name: /x86_64|aarch64/ }).count();
  const group = await page.getByRole('group', { name: 'Choose your architecture' }).count();
  check(
    'AX Download: architecture radio group and source/demo structure',
    group >= 1 && radios === 2 && ax.includes('radio "x86_64') && ax.includes('radio "aarch64') && ax.includes('heading "Build from source"'),
    `${radios} named radios in ${group} group(s)`
  );
  await context.close();
}
{
  const { context, page } = await openPage('/docs/', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  const search = await page.locator('#docs-search').ariaSnapshot();
  check(
    'AX Docs: search combobox and 23 guide links exposed',
    /combobox "Search documentation"/.test(search) && (ax.match(/link /g) ?? []).length >= 23 && ax.includes('heading "Documentation"'),
    `${(ax.match(/- link /g) ?? []).length} links`
  );
  await context.close();
}
{
  const { context, page } = await openPage('/does-not-exist/', { width: 1440, height: 1030 });
  const ax = await page.locator('main').ariaSnapshot();
  check(
    'AX 404: error heading and recovery links exposed',
    ax.includes('heading "This page could not be found."') &&
      ax.includes('link "Return home"') &&
      ax.includes('link "Browse documentation"') &&
      ax.includes('link "Search the documentation guides"'),
    ax.split('\n').filter((l) => /heading|link/.test(l)).slice(0, 8).map((l) => l.trim()).join(' | ')
  );
  await context.close();
}

console.log(`\nManual-style review: ${passes} passed, ${failures.length} failed`);
if (failures.length) console.log('Failures:', failures.join('; '));

await browser.close();
await server.close();
if (failures.length) process.exitCode = 1;
