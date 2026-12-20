import { expect, test, type Page } from '@playwright/test';
import {
  appPath,
  appUrl,
  expectNoHorizontalOverflow,
  failClipboard,
  gotoApp,
  readClipboard,
  trackRuntimeErrors
} from './helpers';

const SCENARIO_EXPECTATIONS = [
  {
    id: 'normal-https',
    rail: 'Normal HTTPS',
    title: 'Normal HTTPS Traffic',
    flows: [{ id: 'tls', action: 'ALLOW', rule: null }]
  },
  {
    id: 'socks5-proxy',
    rail: 'SOCKS5 proxy',
    title: 'SOCKS5 Proxy Detection',
    flows: [{ id: 'socks5', action: 'DROP', rule: 'builtin:auto-block-proxy' }]
  },
  {
    id: 'http-connect',
    rail: 'HTTP CONNECT',
    title: 'HTTP CONNECT Detection',
    flows: [{ id: 'connect', action: 'DROP', rule: 'builtin:auto-block-proxy' }]
  },
  {
    id: 'vless-trojan',
    rail: 'VLESS and Trojan',
    title: 'VLESS and Trojan Detection',
    flows: [
      { id: 'vless', action: 'DROP', rule: 'builtin:auto-block-proxy' },
      { id: 'trojan', action: 'DROP', rule: 'builtin:auto-block-proxy' }
    ]
  },
  {
    id: 'dns-http',
    rail: 'DNS and HTTP',
    title: 'DNS and HTTP Inspection',
    flows: [
      { id: 'dns', action: 'MONITOR', rule: 'demo-monitor-dns' },
      { id: 'http', action: 'MONITOR', rule: 'demo-monitor-http' }
    ]
  },
  {
    id: 'traffic-enforcement',
    rail: 'Traffic enforcement',
    title: 'Traffic Enforcement',
    flows: [
      { id: 'tls', action: 'ALLOW', rule: 'allow-trusted-https' },
      { id: 'dns', action: 'MONITOR', rule: 'monitor-dns-queries' },
      { id: 'http', action: 'LOG', rule: 'log-http-requests' },
      { id: 'socks5', action: 'DROP', rule: 'drop-plaintext-proxies' },
      { id: 'connect', action: 'DROP', rule: 'drop-plaintext-proxies' }
    ]
  },
  {
    id: 'mixed-traffic',
    rail: 'Mixed traffic',
    title: 'Mixed Traffic Simulation',
    flows: [
      { id: 'tls', action: 'ALLOW', rule: null },
      { id: 'dns', action: 'MONITOR', rule: 'mixed-monitor-dns' },
      { id: 'http', action: 'LOG', rule: 'mixed-log-http' },
      { id: 'socks5', action: 'DROP', rule: 'mixed-drop-proxies' },
      { id: 'connect', action: 'DROP', rule: 'mixed-drop-proxies' },
      { id: 'vless', action: 'DROP', rule: 'mixed-drop-proxies' },
      { id: 'trojan', action: 'DROP', rule: 'mixed-drop-proxies' },
      { id: 'fragmented-dns', action: 'MONITOR', rule: 'mixed-monitor-dns' }
    ]
  }
] as const;

function params(page: Page): URLSearchParams {
  return new URL(page.url()).searchParams;
}

function expectDemoPath(page: Page): void {
  expect(new URL(page.url()).pathname).toBe(appPath('/demo/'));
}

test.describe('Demo Lab scenarios', () => {
  for (const scenario of SCENARIO_EXPECTATIONS) {
    test(`${scenario.id}: title, flow list and all four steps`, async ({ page }) => {
      const errors = trackRuntimeErrors(page);
      await gotoApp(page, `/demo/?scenario=${scenario.id}&step=traffic`);
      await expect(page.locator('.scenario-title')).toHaveText(scenario.rail);
      await expect(page.locator('.step-heading')).toHaveText(scenario.title);
      await expect(page.locator('.step-tab')).toHaveCount(4);
      if (scenario.flows.length > 1) {
        await expect(page.locator('.flow-item')).toHaveCount(scenario.flows.length);
      } else {
        await expect(page.locator('.flow-picker')).toHaveCount(0);
      }
      await expect(page.locator('.traffic-grid .fact-card')).toHaveCount(4);
      await expect(page.locator('.traffic-grid')).toContainText('Fixture');
      await expect(page.locator('.foot-note')).toHaveText('Simulated only. No packets were dropped.');
      await expect(page.locator('.foot-prev')).toBeDisabled();
      await expect(page.getByRole('button', { name: 'Explore the demo' })).toHaveCount(0);

      // Step 1 -> Evidence
      await page.getByRole('button', { name: 'Evidence', exact: true }).click();
      await expect(page.locator('#step-tab-evidence')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#step-tab-evidence')).toBeFocused();
      await expect(page.locator('.step-heading')).toHaveText('Observed fields and derived confidence');
      await expect(page.locator('.evidence-card')).toHaveCount(2);
      expect(params(page).get('step')).toBe('evidence');
      expectDemoPath(page);

      // Step 2 -> Policy
      await page.locator('.foot-next').click();
      await expect(page.locator('#step-tab-policy')).toHaveAttribute('aria-selected', 'true');
      expect(params(page).get('step')).toBe('policy');
      const first = scenario.flows[0];
      await expect(page.locator('.step-heading')).toHaveText(`Why did Axion choose ${first.action}?`);
      await expect(page.locator('.order-item.winner .verdict')).toHaveText(first.action);
      if (first.rule) {
        await expect(page.locator('.winner-title')).toHaveText(first.rule);
        await expect(page.locator('.order-item.winner .winner-meta')).toHaveText('Matched');
      } else {
        await expect(page.locator('.winner-title')).toHaveText('Policy default');
      }
      await expect(page.locator('.summary-strip .summary-cell')).toHaveCount(3);
      await expect(page.locator('.policy-profile')).toContainText(
        scenario.id === 'normal-https' || scenario.id === 'socks5-proxy' || scenario.id === 'http-connect' || scenario.id === 'vless-trojan'
          ? 'Default demo policy'
          : scenario.id === 'dns-http'
            ? 'Inspection demo policy'
            : scenario.id === 'traffic-enforcement'
              ? 'Enforcement demo policy'
              : 'Mixed demo policy'
      );

      // Step 3 -> Network effect
      await page.locator('.foot-next').click();
      await expect(page.locator('#step-tab-effect')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('.step-heading')).toHaveText('No packets were dropped.');
      expect(params(page).get('step')).toBe('effect');
      await expect(page.locator('.effect-banner .effect-modes')).toContainText('can_enforce = false');
      await expect(page.locator('.foot-note')).toHaveText('Simulated only. No packets were dropped.');
      await expect(page.locator('.next-up .btn')).toContainText('Try ');
      await expect(page.locator('.foot-next')).toHaveText('Run locally');
      await expect(page.locator('.foot-next')).toHaveAttribute('href', appPath('/download/#run-locally'));
      await expect(page.locator('.effect-links .link-arrow').first()).toHaveAttribute('href', /\/docs\/detection\/?#/);

      // Previous and Restart
      await page.locator('.foot-prev').click();
      await expect(page.locator('#step-tab-policy')).toHaveAttribute('aria-selected', 'true');
      await page.locator('.restart-link').click();
      await expect(page.locator('#step-tab-traffic')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#step-tab-traffic')).toBeFocused();
      expect(params(page).get('step')).toBe('traffic');
      expect(errors.filter((e) => !e.includes('Failed to load resource'))).toEqual([]);
    });
  }
});

test.describe('SOCKS5 walkthrough details', () => {
  test('traffic, evidence, policy and effect match the verified product facts', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=socks5-proxy&step=traffic');
    await expect(page.locator('.scenario-title')).toHaveText('SOCKS5 proxy');
    await expect(page.locator('.guided-label')).toHaveText('Guided example');
    await expect(page.locator('.step-heading')).toHaveText('SOCKS5 Proxy Detection');
    await expect(page.locator('.traffic-grid')).toContainText('192.0.2.10:50002');
    await expect(page.locator('.traffic-grid')).toContainText('198.51.100.108:1080');
    await expect(page.locator('.traffic-grid')).toContainText('proxy_socks5.pcap');
    await expect(page.locator('.target-callout')).toContainText('198.51.100.108:1080');
    await expect(page.locator('.target-callout')).toContainText('example.com:443');
    await expect(page.locator('.target-callout')).toContainText('inside');
    await expect(page.locator('.frame-meta')).toContainText('1 frame');
    await expect(page.locator('.frame-meta')).toContainText('75 B');
    await expect(page.locator('.flow-picker')).toHaveCount(0);

    // Evidence: observed vs derived, score 0.97 and threshold 0.92.
    await page.getByRole('tab', { name: '2 Evidence' }).click();
    await expect(page.locator('.evidence-card').nth(0)).toContainText('Observed from packets');
    await expect(page.locator('.evidence-card').nth(0)).toContainText('Complete plaintext request');
    await expect(page.locator('.evidence-card').nth(0)).toContainText('Requested target example.com:443');
    await expect(page.locator('.evidence-card').nth(1)).toContainText('Derived by the classifier');
    await expect(page.locator('.derived-list')).toContainText(/Proxy confidence\s*0\.97/);
    await expect(page.locator('.derived-list')).toContainText('0.92');
    await expect(page.locator('.evidence-card .scale-rail')).toBeVisible();
    await expect(page.locator('.evidence-card .label-short')).toHaveCount(1);
    await expect(page.locator('.evidence-notes')).toContainText('Legitimate apps can also use SOCKS5');
    await expect(page.locator('.evidence-notes')).toContainText('198.51.100.108:1080');

    // Policy: exact title/description, inputs, trace stops at builtin winner.
    await page.getByRole('tab', { name: '3 Policy' }).click();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await expect(page.locator('.step-lead')).toHaveText(
      'The request names a proxy target. Its score exceeds the default threshold.'
    );
    const cells = page.locator('.summary-strip .summary-cell');
    await expect(cells.nth(0)).toContainText('Requested target');
    await expect(cells.nth(0)).toContainText('example.com:443');
    await expect(cells.nth(1)).toContainText('Proxy confidence');
    await expect(cells.nth(1)).toContainText('0.97');
    await expect(cells.nth(2)).toContainText('Auto-block threshold');
    await expect(cells.nth(2)).toContainText('0.92');
    await expect(page.locator('.policy-profile')).toHaveText('Default demo policy');

    const items = page.locator('.policy-order .order-item');
    await expect(items).toHaveCount(4);
    await expect(items.nth(0)).toContainText('Global allowlist');
    await expect(items.nth(0)).toContainText('No match');
    await expect(items.nth(1)).toContainText('Global blocklist');
    await expect(items.nth(1)).toContainText('No match');
    await expect(items.nth(2)).toContainText('Explicit policy rules');
    await expect(items.nth(2)).toContainText('None configured');
    await expect(items.nth(2)).not.toContainText('No [[');
    await expect(items.nth(3)).toHaveClass(/winner/);
    await expect(items.nth(3)).toContainText('builtin:auto-block-proxy');
    await expect(items.nth(3)).toContainText('Matched');
    await expect(items.nth(3)).toContainText('DROP');
    await expect(page.locator('.policy-order')).not.toContainText('Policy default');
    await expect(page.locator('.policy-order-head h3 a.precedence-link')).toHaveAttribute('href', appPath('/docs/rules/#precedence'));
    await expect(page.locator('.policy-order-head h3 a.precedence-link')).toHaveText('Policy order');
    await expect(page.locator('.policy-order-head .policy-profile')).toHaveText('Default demo policy');
    await expect(page.locator('.panel-foot .foot-note')).toHaveText('Simulated only. No packets were dropped.');
    await expect(page.locator('.foot-next')).toContainText('Network effect');

    // Network effect.
    await page.locator('.foot-next').click();
    await expect(page.locator('.step-heading')).toHaveText('No packets were dropped.');
    await expect(page.locator('.effect-lead')).toContainText('The policy decided DROP');
    await expect(page.locator('.effect-lead')).toContainText('simulated');
    await expect(page.locator('.effect-banner .effect-modes')).toContainText('can_enforce = false');
    await expect(page.locator('.effect-list')).toContainText('Only configured inline NFQUEUE enforcement with dry run off');
    await expect(page.locator('.effect-list')).toContainText('NFQUEUE verdicts are per packet');
    await expect(page.locator('.effect-list')).toContainText('Legitimate apps can also use SOCKS5');
    await expect(page.locator('.effect-list')).toContainText('198.51.100.108:1080');
    await expect(page.locator('.effect-links .link-arrow').nth(0)).toHaveAttribute(
      'href',
      appPath('/docs/detection/#socks44a-and-socks5')
    );
    await expect(page.locator('.effect-links .link-arrow').nth(1)).toHaveAttribute('href', appPath('/docs/deployment/'));
  });

  test('compare with normal HTTPS works in both directions and hides the redundant action', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=socks5-proxy&step=policy');
    const compareLink = page.locator('.pill-link');
    await expect(compareLink).toHaveText('Compare with normal HTTPS');
    await compareLink.click();
    await expect(page.locator('.scenario-title')).toHaveText('Normal HTTPS');
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose ALLOW?');
    expect(params(page).get('scenario')).toBe('normal-https');
    expect(params(page).get('step')).toBe('policy');
    await expect(page.locator('.order-item.winner .verdict')).toHaveText('ALLOW');
    await expect(page.locator('.winner-title')).toHaveText('Policy default');
    await expect(page.locator('.policy-order')).toContainText('Built-in automatic policy');
    await expect(page.locator('.policy-order')).toContainText('No match');
    await expect(page.locator('.pill-link')).toHaveText('Compare with SOCKS5 proxy');
    await expect(page.getByRole('button', { name: 'Compare with normal HTTPS' })).toHaveCount(0);
    await page.locator('.pill-link').click();
    await expect(page.locator('.scenario-title')).toHaveText('SOCKS5 proxy');
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    expect(params(page).get('scenario')).toBe('socks5-proxy');
  });

  test('history, reload, share link, copy fallback, and focus/announcements', async ({ page, context }) => {
    const errors = trackRuntimeErrors(page);
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoApp(page, '/demo/');
    const initialUrl = page.url();
    expect(new URL(initialUrl).search).toBe('');
    const historyAfterLoad = await page.evaluate(() => history.length);
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => history.length)).toBe(historyAfterLoad);

    // Footer navigation focuses the newly active tab and announces once.
    await expect(page.locator('body')).not.toContainText('Step 2 of 4');
    await page.locator('.foot-next').click();
    await expect(page.locator('#step-tab-evidence')).toBeFocused();
    expect(params(page).get('step')).toBe('evidence');
    expect(await page.locator('[role="status"][aria-live="polite"]').last().innerText()).toContain('Step 2 of 4, Evidence.');
    const historyAfterStep = await page.evaluate(() => history.length);
    expect(historyAfterStep).toBe(historyAfterLoad + 1);

    // Keyboard arrow on step tabs.
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#step-tab-policy')).toBeFocused();
    await expect(page.locator('#step-tab-policy')).toHaveAttribute('aria-selected', 'true');
    expect(params(page).get('step')).toBe('policy');
    await page.keyboard.press('End');
    await expect(page.locator('#step-tab-effect')).toHaveAttribute('aria-selected', 'true');

    // Back / forward restore the visible state.
    await page.goBack();
    await expect(page.locator('#step-tab-policy')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await page.goForward();
    await expect(page.locator('#step-tab-effect')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('.step-heading')).toHaveText('No packets were dropped.');

    // Reload retains state.
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('html[data-hydrated="true"]');
    await expect(page.locator('#step-tab-effect')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('.step-heading')).toHaveText('No packets were dropped.');

    // Copy link copies the full canonical URL.
    await page.locator('.panel-head .copy-trigger').click();
    await expect(page.locator('.panel-head .copy-trigger')).toContainText('Link copied');
    expect(await readClipboard(page)).toBe(`${appUrl('/demo/')}?scenario=socks5-proxy&step=effect`);

    // Clipboard failure shows a selectable fallback with the exact link.
    await failClipboard(page);
    await page.locator('.panel-head .copy-trigger').click();
    const fallback = page.locator('.panel-head .copy-fallback textarea');
    await expect(fallback).toBeVisible();
    await expect(fallback).toHaveValue(`${appUrl('/demo/')}?scenario=socks5-proxy&step=effect`);
    await expect(page.locator('.panel-head .copy-trigger')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('invalid query parameters fall back gracefully and normalize without duplicate history', async ({ page }) => {
    await gotoApp(
      page,
      '/demo/?scenario=%3Cscript%3Ealert(1)%3C%2Fscript%3E&step=bogus&flow=%22%3E%3Cimg+src%3Dx%3E&compare=1&profile=hax&protocol=drop&action=run'
    );
    await expect(page.locator('.scenario-title')).toHaveText('SOCKS5 proxy');
    await expect(page.locator('.step-heading')).toHaveText('SOCKS5 Proxy Detection');
    expect(new URL(page.url()).search).toBe('?scenario=socks5-proxy&step=traffic');
    await expect(page.locator('img[src="x"]')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText('<img');
    const len = await page.evaluate(() => history.length);
    await page.waitForTimeout(250);
    expect(await page.evaluate(() => history.length)).toBe(len);
  });
});

test.describe('multi-flow, comparison and filters', () => {
  test('VLESS vs Trojan flow selection updates all steps, the summary and the URL', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=vless-trojan&step=traffic');
    await expect(page.locator('.flow-item')).toHaveCount(2);
    await expect(page.locator('.flow-item').nth(0)).toContainText('xray-vless');
    await expect(page.locator('.flow-item').nth(0)).toContainText('DROP');
    await expect(page.locator('.flow-item').nth(0)).toContainText('simulated');
    await expect(page.locator('.flow-item').nth(1)).toContainText('trojan-plaintext');
    await expect(page.locator('.flow-item').nth(0)).toHaveAttribute('aria-pressed', 'true');
    expect(params(page).get('flow')).toBe('vless');

    await page.locator('.flow-item').nth(1).click();
    expect(params(page).get('flow')).toBe('trojan');
    await expect(page.locator('.flow-item').nth(1)).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#flow-summary')).toContainText('Trojan');
    await expect(page.locator('.target-callout')).toContainText('198.51.100.70:8443');
    await expect(page.locator('.target-callout')).toContainText('example.com:443');

    await page.getByRole('tab', { name: '2 Evidence' }).click();
    await expect(page.locator('.observed-chip-row .observation-chip')).toHaveText('Plaintext Trojan');
    await expect(page.locator('.derived-list')).toContainText('0.97');
    await expect(page.locator('.observed-chip-row')).toContainText('proxy_trojan_plaintext.pcap');

    await page.getByRole('tab', { name: '3 Policy' }).click();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await expect(page.locator('.summary-strip')).toContainText('0.97');
    await expect(page.locator('.winner-title')).toHaveText('builtin:auto-block-proxy');

    await page.getByRole('tab', { name: '4 Network effect' }).click();
    await expect(page.locator('.effect-list')).toContainText('Plaintext requirement');

    await page.goBack();
    await page.waitForTimeout(200);
    expect(params(page).get('flow')).toBe('trojan');
    expect(params(page).get('step')).toBe('policy');
    await expect(page.locator('.winner-title')).toHaveText('builtin:auto-block-proxy');
    await page.goBack();
    await page.waitForTimeout(200);
    expect(params(page).get('step')).toBe('evidence');
    await expect(page.locator('.observed-chip-row .observation-chip')).toHaveText('Plaintext Trojan');
    await page.locator('.flow-item').nth(0).click();
    expect(params(page).get('flow')).toBe('vless');
    await expect(page.locator('.observed-chip-row')).toContainText('proxy_vless_plaintext.pcap');
    await expect(page.locator('.derived-list')).toContainText('0.95');
    await page.goBack();
    await page.waitForTimeout(200);
    expect(params(page).get('flow')).toBe('trojan');
    await expect(page.locator('.observed-chip-row .observation-chip')).toHaveText('Plaintext Trojan');
  });

  test('DNS and HTTP exposes missing scores and the Inspection vs Enforcement comparison', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=dns-http&flow=dns&step=evidence');
    await expect(page.locator('.observed-chip-row .observation-chip')).toHaveText('DNS question');
    await expect(page.locator('.evidence-card .scale-rail')).toHaveCount(0);
    await expect(page.locator('.no-score-note')).toContainText('No proxy score is supplied');
    await expect(page.locator('.derived-list')).toContainText('Not supplied');
    await expect(page.locator('.derived-list')).not.toContainText('Proxy confidence0.00');

    await page.getByRole('tab', { name: '3 Policy' }).click();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose MONITOR?');
    await expect(page.locator('.winner-title')).toHaveText('demo-monitor-dns');
    await expect(page.locator('.policy-profile')).toHaveText('Inspection demo policy');
    await expect(page.locator('.summary-strip')).toContainText('www.example.com');
    await expect(page.locator('.compare-prompt')).toHaveCount(0);

    // Switch to the HTTP flow.
    await page.locator('.flow-item').nth(1).click();
    expect(params(page).get('flow')).toBe('http');
    await expect(page.locator('.winner-title')).toHaveText('demo-monitor-http');
    await expect(page.locator('.step-lead')).toContainText('demo-monitor-http');
    await expect(page.locator('.compare-prompt')).toBeVisible();

    await page.getByRole('button', { name: 'Compare profiles' }).click();
    expect(params(page).get('compare')).toBe('1');
    expect(params(page).get('flow')).toBe('http');
    await expect(page.locator('.step-heading')).toHaveText('Same request, different policy');
    const compare = page.locator('.http-compare');
    await expect(compare.locator('.request-card')).toContainText('192.0.2.10:50001');
    await expect(compare.locator('.request-card')).toContainText('198.51.100.30:80');
    await expect(compare.locator('.request-card')).toContainText('GET / HTTP/1.1');
    await expect(compare.locator('.request-card')).toContainText('Host: example.com');
    await expect(compare.locator('.compare-row dd code')).toHaveText('demo-monitor-http');
    await expect(compare.locator('.compare-row .verdict')).toHaveText('MONITOR');
    const requestBefore = await compare.locator('.request-card').innerText();

    await compare.locator('.profile-option').filter({ hasText: 'Enforcement example' }).click();
    expect(params(page).get('profile')).toBe('enforcement');
    await expect(compare.locator('.compare-row dd code')).toHaveText('log-http-requests');
    await expect(compare.locator('.compare-row .verdict')).toHaveText('LOG');
    await expect(compare.locator('.compare-row dd.effect')).toHaveText('No packets dropped');
    expect(await compare.locator('.request-card').innerText()).toBe(requestBefore);
    await expect(compare.locator('.compare-row.flash')).toHaveCount(3);
    await expect(page.locator('.step-heading')).toHaveText('Same request, different policy');

    await page.goBack();
    await page.waitForTimeout(200);
    expect(params(page).get('profile')).toBeNull();
    expect(params(page).get('compare')).toBe('1');
    await expect(compare.locator('.compare-row dd code')).toHaveText('demo-monitor-http');

    await page.getByRole('button', { name: 'Back to single-policy trace' }).click();
    expect(params(page).get('compare')).toBeNull();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose MONITOR?');
    await expect(page.locator('.winner-title')).toHaveText('demo-monitor-http');
    await expect(page.locator('.compare-prompt')).toBeVisible();
  });

  test('enforcement profile evaluates explicit allow, monitor, log and drop rules in order', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=traffic-enforcement&flow=socks5&step=policy');
    await expect(page.locator('.flow-item')).toHaveCount(5);
    await expect(page.locator('.policy-profile')).toHaveText('Enforcement demo policy');
    await expect(page.locator('.winner-title')).toHaveText('drop-plaintext-proxies');
    await expect(page.locator('.order-item.winner .verdict')).toHaveText('DROP');
    const socksItems = await page.locator('.policy-order .order-item').allInnerTexts();
    expect(socksItems.join(' ')).toContain('allow-trusted-https');
    expect(socksItems.join(' ')).toContain('No match');
    expect(socksItems.join(' ')).toContain('drop-plaintext-proxies');
    expect(socksItems.join(' ')).not.toContain('monitor-dns-queries');
    expect(socksItems.join(' ')).not.toContain('log-http-requests');

    await page.locator('.flow-item').nth(0).click(); // tls
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose ALLOW?');
    await expect(page.locator('.winner-title')).toHaveText('allow-trusted-https');
    await expect(page.locator('.order-item.winner .verdict')).toHaveText('ALLOW');
    const tlsItems = await page.locator('.policy-order .order-item').allInnerTexts();
    expect(tlsItems.join(' ')).not.toContain('drop-plaintext-proxies');
    await expect(page.locator('.step-lead')).toContainText('allow_overrides is enabled');

    await page.locator('.flow-item').nth(1).click(); // dns
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose MONITOR?');
    await expect(page.locator('.winner-title')).toHaveText('monitor-dns-queries');
    const dnsItems = await page.locator('.policy-order .order-item').allInnerTexts();
    expect(dnsItems.join(' ')).toContain('allow-trusted-https');
    expect(dnsItems.join(' ')).toContain('drop-plaintext-proxies');
    expect(dnsItems.join(' ')).toContain('monitor-dns-queries');
    expect(dnsItems.join(' ')).not.toContain('log-http-requests');

    await page.locator('.flow-item').nth(2).click(); // http
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose LOG?');
    await expect(page.locator('.winner-title')).toHaveText('log-http-requests');
    await expect(page.locator('.summary-strip')).toContainText('GET /');
    const httpItems = await page.locator('.policy-order .order-item').allInnerTexts();
    expect(httpItems.join(' ')).toContain('monitor-dns-queries');
    expect(httpItems.join(' ')).toContain('log-http-requests');

    await page.locator('.flow-item').nth(4).click(); // connect
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await expect(page.locator('.winner-title')).toHaveText('drop-plaintext-proxies');
    await expect(page.locator('.effect-banner')).toHaveCount(0);
    await expect(page.locator('.foot-note')).toHaveText('Simulated only. No packets were dropped.');
    await page.getByRole('tab', { name: '4 Network effect' }).click();
    await expect(page.locator('.effect-lead')).toContainText('simulated');
    await expect(page.locator('.effect-list')).toContainText('Encrypted traffic inside the tunnel stays opaque');
  });

  test('mixed traffic filters, empty state, clear action and fragmented DNS teaching', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=mixed-traffic&step=policy');
    await expect(page.locator('.flow-item')).toHaveCount(8);
    await expect(page.locator('.filter-count')).toHaveText('Showing 8 of 8 flows');
    await expect(page.locator('.filter-clear')).toBeDisabled();
    await expect(page.locator('.winner-title')).toHaveText('Policy default');
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose ALLOW?');

    await page.selectOption('#filter-protocol', 'dns');
    await expect(page.locator('.flow-item')).toHaveCount(2);
    await expect(page.locator('.filter-count')).toHaveText('Showing 2 of 8 flows');
    expect(params(page).get('protocol')).toBe('dns');
    expect(params(page).get('flow')).toBe('dns');
    await expect(page.locator('.filter-clear')).toBeEnabled();

    await page.selectOption('#filter-action', 'monitor');
    await expect(page.locator('.flow-item')).toHaveCount(2);
    await expect(page.locator('.flow-item').nth(1)).toContainText('Fragmented DNS');
    expect(params(page).get('action')).toBe('monitor');

    await page.selectOption('#filter-protocol', 'tls');
    await page.selectOption('#filter-action', 'drop');
    await expect(page.locator('.flow-item')).toHaveCount(0);
    await expect(page.locator('.filter-count')).toHaveText('Showing 0 of 8 flows');
    await expect(page.locator('.demo-empty')).toBeVisible();
    await expect(page.locator('.demo-empty h2')).toHaveText('No flows match these filters');
    await expect(page.locator('.step-heading')).toHaveCount(0);
    await expect(page.locator('.foot-next')).toBeDisabled();
    expect(params(page).get('flow')).toBeNull();
    expect(params(page).get('protocol')).toBe('tls');
    expect(params(page).get('action')).toBe('drop');

    // Reload preserves the empty filtered state.
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForSelector('html[data-hydrated="true"]');
    await expect(page.locator('.demo-empty')).toBeVisible();
    await expect(page.locator('.filter-count')).toHaveText('Showing 0 of 8 flows');

    await page.locator('.demo-empty .btn').click();
    await expect(page.locator('.flow-item')).toHaveCount(8);
    await expect(page.locator('.filter-count')).toHaveText('Showing 8 of 8 flows');
    expect(params(page).get('protocol')).toBeNull();
    expect(params(page).get('flow')).toBe('tls');

    // Fragmented DNS flow details.
    await page.locator('.flow-item').filter({ hasText: 'Fragmented DNS' }).click();
    expect(params(page).get('flow')).toBe('fragmented-dns');
    await page.getByRole('tab', { name: '1 Traffic' }).click();
    await expect(page.locator('.traffic-grid')).toContainText('ipv4_fragmented_dns.pcap');
    await expect(page.locator('.step-notes')).toContainText('offset 32 first');
    await expect(page.locator('.step-notes')).toContainText('offset 0 second');
    await expect(page.locator('.frame-meta')).toContainText('2 frames');
    await expect(page.locator('.frame-meta')).toContainText('43 B, 66 B');
    await expect(page.locator('.frame-meta')).toContainText('32 → 0');

    await page.getByRole('tab', { name: '2 Evidence' }).click();
    await expect(page.locator('.observed-chip-row .observation-chip')).toHaveText('Fragmented DNS');
    await expect(page.locator('.no-score-note')).toBeVisible();
    await expect(page.locator('.evidence-notes')).toContainText('32 → 0');
    await expect(page.locator('.evidence-notes')).toContainText('43 B and 66 B');

    await page.getByRole('tab', { name: '3 Policy' }).click();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose MONITOR?');
    await expect(page.locator('.winner-title')).toHaveText('mixed-monitor-dns');
    await expect(page.locator('.summary-strip')).toContainText('2 frames · offsets 32 → 0');

    await page.getByRole('tab', { name: '4 Network effect' }).click();
    await expect(page.locator('.effect-list')).toContainText('offset 32 arrived first and offset 0 arrived second');
    await expect(page.locator('.effect-extra')).toContainText('synthetic and deterministic');
  });

  test('changing scenarios resets incompatible flow and filters while preserving the step', async ({ page }) => {
    await gotoApp(page, '/demo/?scenario=mixed-traffic&flow=fragmented-dns&step=policy&protocol=dns&action=monitor');
    await expect(page.locator('.flow-item')).toHaveCount(2);
    await page.getByRole('button', { name: /SOCKS5 proxy/ }).click();
    await expect(page.locator('.scenario-title')).toHaveText('SOCKS5 proxy');
    const p = params(page);
    expect(p.get('scenario')).toBe('socks5-proxy');
    expect(p.get('step')).toBe('policy');
    expect(p.get('protocol')).toBeNull();
    expect(p.get('action')).toBeNull();
    expect(p.get('flow')).toBeNull();
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');

    await page.goBack();
    await page.waitForTimeout(250);
    await expect(page.locator('.scenario-title')).toHaveText('Mixed traffic');
    await expect(page.locator('.filter-count')).toHaveText('Showing 2 of 8 flows');
    await expect(page.locator('.flow-item')).toHaveCount(2);
  });

  test('mobile layout uses the labelled native selector and avoids overflow at 320px', async ({ page }) => {
    const errors = trackRuntimeErrors(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/demo/?scenario=socks5-proxy&step=policy');
    await expect(page.locator('.scenario-rail')).toBeHidden();
    const select = page.locator('#demo-scenario-select');
    await expect(select).toBeVisible();
    await expect(page.locator('label[for="demo-scenario-select"]')).toHaveCount(1);
    expect(await select.locator('option').count()).toBe(7);
    await expect(page.locator('.step-label-short').filter({ hasText: 'Effect' })).toBeVisible();
    await expect(page.locator('#step-tab-effect')).toHaveAttribute('aria-label', '4 Network effect');
    await expectNoHorizontalOverflow(page);

    await select.selectOption('http-connect');
    await expect(page.locator('#step-tab-policy')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('.step-heading')).toHaveText('Why did Axion choose DROP?');
    await expect(page.locator('.winner-title')).toHaveText('builtin:auto-block-proxy');
    expect(params(page).get('scenario')).toBe('http-connect');

    await page.setViewportSize({ width: 320, height: 720 });
    await page.waitForTimeout(150);
    await expectNoHorizontalOverflow(page);
    for (const tab of ['1 Traffic', '2 Evidence', '3 Policy', '4 Network effect']) {
      await page.getByRole('tab', { name: tab }).click();
      await expectNoHorizontalOverflow(page);
    }
    expect(errors).toEqual([]);
  });
});
