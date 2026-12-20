import { expect, test } from '@playwright/test';
import { appPath, expectNoHorizontalOverflow, gotoApp, trackRuntimeErrors } from './helpers';

test.describe('detection matrix', () => {
  test('groups, searches and filters signals with live result counts', async ({ page }) => {
    const errors = trackRuntimeErrors(page);
    await gotoApp(page, '/detection/');
    await expect(page.locator('h1')).toHaveText('What can Axion see?');
    await expect(page.locator('.result-count')).toHaveText('Showing 21 of 21 signals');
    await expect(page.locator('.matrix-table')).toBeVisible();
    await expect(page.locator('.matrix-table .signal-row')).toHaveCount(21);
    await expect(page.locator('.matrix-table .group-row')).toHaveCount(5);
    expect(await page.locator('.group-chip').allInnerTexts()).toEqual([
      'All',
      'Direct proxy evidence',
      'Protocol metadata',
      'Transport hints',
      'Weak heuristics',
      'Encrypted or unavailable observations'
    ]);
    await expect(page.locator('.group-chip').first()).toHaveAttribute('aria-pressed', 'true');
    const text = await page.locator('.matrix-table').innerText();
    for (const needle of ['SOCKS5 request', 'SOCKS4/4a request', 'HTTP CONNECT', 'Plaintext VLESS', 'Plaintext Trojan', 'TLS ClientHello', 'QUIC Initial', 'HTTP/1.1 request', 'DNS query', 'WebSocket', 'gRPC', 'VMess', 'REALITY', 'XTLS', 'Unavailable']) {
      expect(text).toContain(needle);
    }
    expect(text).toContain('0.99');
    expect(text).toContain('Auto-block eligible');
    expect(text).toContain('0.92');

    const historyBefore = await page.evaluate(() => history.length);
    const search = page.locator('#detection-search');
    await search.fill('quic');
    await expect(page.locator('.result-count')).toHaveText('Showing 2 of 21 signals');
    await expect(page.locator('.signal-row')).toHaveCount(2);
    expect(new URL(page.url()).searchParams.get('q')).toBe('quic');
    expect(await page.evaluate(() => history.length)).toBe(historyBefore);

    await search.fill('quantum');
    await expect(page.locator('.matrix-empty')).toBeVisible();
    await expect(page.locator('.matrix-empty h2')).toContainText('No signals match');
    await expect(page.locator('.matrix-empty')).toContainText('quantum');
    await expect(page.locator('.result-count')).toHaveText('Showing 0 of 21 signals');
    await page.locator('.matrix-empty button').click();
    await expect(page.locator('.result-count')).toHaveText('Showing 21 of 21 signals');
    await expect(page.locator('#detection-search')).toHaveValue('');
    expect(new URL(page.url()).search).toBe('');

    await page.getByRole('button', { name: 'Direct proxy evidence' }).click();
    await expect(page.locator('.result-count')).toHaveText('Showing 5 of 21 signals');
    await expect(page.locator('.signal-row')).toHaveCount(5);
    expect(new URL(page.url()).searchParams.get('group')).toBe('direct');
    await expect(page.getByRole('button', { name: 'Direct proxy evidence' })).toHaveAttribute('aria-pressed', 'true');

    await page.fill('#detection-search', 'socks5 greeting');
    await expect(page.locator('.signal-row')).toHaveCount(1);
    await expect(page.locator('.signal-row')).toContainText('SOCKS5 request');
    const reset = page.locator('.reset-btn');
    await expect(reset).toBeVisible();
    await reset.click();
    await expect(page.locator('.result-count')).toHaveText('Showing 21 of 21 signals');
    await expect(page.locator('#detection-search')).toBeFocused();
    expect(errors).toEqual([]);
  });

  test('expands rows with examples, demos and guide headings; anchors are linkable', async ({ page }) => {
    await gotoApp(page, '/detection/');
    const toggle = page.getByRole('button', { name: /SOCKS5 request/ });
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const detail = page.locator('.detail-row');
    await expect(detail).toHaveCount(1);
    await expect(detail).toContainText('Plain-language example');
    await expect(detail).toContainText('A program opens a TCP connection to a SOCKS5 server');
    await expect(detail).toContainText('Matching guided demo');
    await expect(detail.locator('a').first()).toHaveAttribute('href', appPath('/demo/?scenario=socks5-proxy&step=evidence'));
    await expect(detail.locator('a').last()).toHaveAttribute('href', appPath('/docs/detection/#socks44a-and-socks5'));
    await expect(detail.locator('a').last()).toContainText('SOCKS4/4a and SOCKS5');

    // Expand a row without a demo.
    await page.getByRole('button', { name: /QUIC Initial/ }).click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    const detailNow = page.locator('.detail-row');
    await expect(detailNow).toHaveCount(1);
    await expect(detailNow).toContainText('No matching guided demo');
    await expect(detailNow.locator('a').last()).toHaveAttribute('href', appPath('/docs/detection/#quic-initial'));

    // Demo link navigates to the right scenario and step.
    await page.getByRole('button', { name: /SOCKS5 request/ }).click();
    await page.locator('.detail-row a').first().click();
    await expect(page).toHaveURL(/\/demo\/\?scenario=socks5-proxy&step=evidence$/);
    await expect(page.locator('#step-tab-evidence')).toHaveAttribute('aria-selected', 'true');
    await page.goBack();
    await page.waitForSelector('html[data-hydrated="true"]');

    // Direct fragment link expands the matching row.
    await gotoApp(page, '/detection/#signal-http-connect');
    await expect(page.getByRole('button', { name: /HTTP CONNECT/ })).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('.detail-row')).toContainText('CONNECT example.com:443 HTTP/1.1');

    // Row anchor link updates the hash target.
    await page.locator('#signal-quic-initial .row-anchor').click();
    await expect(page).toHaveURL(/#signal-quic-initial$/);
    await expect(page.getByRole('button', { name: /QUIC Initial/ })).toHaveAttribute('aria-expanded', 'true');
  });

  test('deep-link query state and mobile labelled records work without overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/detection/?q=ech&group=unavailable');
    await expect(page.locator('.matrix-table-wrap')).toBeHidden();
    await expect(page.locator('.matrix-cards')).toBeVisible();
    await expect(page.locator('.result-count')).toHaveText('Showing 1 of 21 signals');
    const card = page.locator('#signal-m-ech');
    await expect(card).toBeVisible();
    await expect(card.locator('dt')).toHaveText([
      'Visible evidence',
      'Category',
      'Score / range',
      'Automatic blocking',
      'Limitations'
    ]);
    await expect(card).toContainText('Unavailable');
    await expect(card).toContainText('Encrypted ClientHello');
    await card.locator('.signal-toggle').click();
    await expect(card.locator('.card-detail')).toContainText('Plain-language example');
    await expect(card.locator('.card-detail')).toContainText('With ECH, the outer ClientHello');
    await expect(card.locator('.card-detail a').last()).toHaveAttribute('href', appPath('/docs/detection/#tls'));
    await expectNoHorizontalOverflow(page);

    // Hash link on mobile expands the visible record.
    await gotoApp(page, '/detection/#signal-socks5-request');
    await expect(page.locator('#signal-m-socks5-request')).toBeVisible();
    await expect(page.locator('#signal-m-socks5-request .signal-toggle')).toHaveAttribute('aria-expanded', 'true');
    await expectNoHorizontalOverflow(page);
  });
});
