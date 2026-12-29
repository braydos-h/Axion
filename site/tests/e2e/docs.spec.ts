import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { appPath, expectNoHorizontalOverflow, failClipboard, gotoApp, readClipboard, trackRuntimeErrors } from './helpers';

const siteRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const manifest = JSON.parse(
  fs.readFileSync(path.join(siteRoot, 'src/lib/content/generated/guides-manifest.json'), 'utf8')
) as { guides: Array<{ slug: string; title: string; file: string; description: string }> };

test.describe('documentation', () => {
  test('builds all repository guides with metadata and source links', async ({ request }) => {
    expect(manifest.guides).toHaveLength(18);
    const baseline = [
      'CONSOLE.md',
      'DEMOS.md',
      'ARCHITECTURE.md',
      'DETECTION.md',
      'RULES.md',
      'DEPLOYMENT.md',
      'SECURITY.md',
      'UPGRADING.md',
      'API.md',
      'TESTING.md',
      'DEVELOPMENT.md',
      'RELEASING.md'
    ];
    const files = manifest.guides.map((guide: { file: string }) => guide.file);
    for (const file of baseline) expect(files).toContain(file);
    expect(files).toContain('INTEGRATIONS.md');
    expect(files).toContain('COMPATIBILITY.md');

    for (const guide of manifest.guides) {
      const response = await request.get(appPath(`/docs/${guide.slug}/`));
      expect(response.status(), guide.slug).toBe(200);
      const html = await response.text();
      expect(html).toContain(guide.title);
      expect(html).toContain(`href="${appPath(`/docs/${guide.slug}/`)}"`);
      expect(html).toContain(`https://github.com/braydos-h/Axion/blob/main/docs/${guide.file}`);
      expect(html).toContain('rel="canonical"');
      expect(html).toContain('class="prose');
    }
  });

  test('docs index groups guides, labels the revision and links the matching release tag', async ({ page }) => {
    await gotoApp(page, '/docs/');
    await expect(page.locator('h1')).toHaveText('Documentation');
    await expect(page.locator('.guide-group')).toHaveCount(5);
    await expect(page.locator('.guide-card')).toHaveCount(18);
    const revision = page.locator('.revision-banner');
    await expect(revision).toContainText('v2.3.0');
    await expect(revision).toContainText('v1.0.0');
    await expect(revision.locator('a')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/tree/v1.0.0/docs'
    );
    await expect(page.locator('.docs-source-line a')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/tree/main/docs'
    );
    await expect(page.locator('.sidebar-home')).toHaveAttribute('aria-current', 'page');
    await expect(page.locator('.docs-sidebar .nav-group a').first()).toBeVisible();
    await expect(page.locator('.nav-group a[href="' + appPath('/docs/rules/') + '"]')).toBeVisible();
    await expect(page.locator('.nav-group a[href="' + appPath('/docs/integrations/') + '"]')).toBeVisible();
    await expect(page.locator('.nav-group a[href="' + appPath('/docs/compatibility/') + '"]')).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });

  test('loads the search index on demand and supports keyboard search navigation', async ({ page }) => {
    const errors = trackRuntimeErrors(page);
    const indexRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('search-index.json')) indexRequests.push(request.url());
    });
    await gotoApp(page, '/docs/');
    await page.waitForTimeout(250);
    expect(indexRequests).toHaveLength(0);

    const input = page.locator('#docs-search-input');
    await input.focus();
    await expect(page.locator('.search-panel')).toBeVisible();
    await expect(page.locator('.panel-hint')).toContainText('Search guide titles, headings and excerpts');
    await expect.poll(() => indexRequests.length).toBe(1);

    await page.keyboard.type('NFQUEUE');
    await expect(page.locator('.search-panel')).toContainText('results for');
    const count = await page.locator('.result-item').count();
    expect(count).toBeGreaterThan(0);
    await expect(page.locator('.result-item').first().locator('mark').first()).toBeVisible();
    expect(indexRequests).toHaveLength(1);

    // Arrow navigation and Enter open a result.
    await page.keyboard.press('ArrowDown');
    const activeText = await page.locator('.result-item.active .result-heading').innerText();
    await page.keyboard.press('Enter');
    await page.waitForURL(/\/docs\/[a-z0-9-]+\/(?:#.*)?$/);
    await expect(page.locator('.prose h1')).toHaveCount(0);
    await expect(page.locator('article.guide h1')).toBeVisible();
    expect(errors).toEqual([]);
  });

  test('search finds policy precedence and demo, closes with Escape and supports the / shortcut', async ({ page }) => {
    await gotoApp(page, '/docs/rules/');
    await page.keyboard.press('/');
    await expect(page.locator('#docs-search-input')).toBeFocused();
    await page.keyboard.type('policy precedence');
    await expect(page.locator('.result-item').first()).toContainText('Precedence');
    await expect(page.locator('.result-item').first()).toContainText('Rule and configuration reference');
    await expect(page.locator('.result-item').first().locator('a')).toHaveAttribute(
      'href',
      appPath('/docs/rules/#precedence')
    );
    await page.keyboard.press('Escape');
    await expect(page.locator('.search-panel')).toHaveCount(0);
    await expect(page.locator('#docs-search-input')).toBeFocused();
    await expect(page.locator('#docs-search-input')).toHaveValue('policy precedence');
    await page.keyboard.press('Escape');
    await expect(page.locator('#docs-search-input')).toHaveValue('');
    await page.keyboard.press('Escape');
    await expect(page.locator('#docs-search-input')).not.toBeFocused();

    await page.keyboard.press('/');
    await page.keyboard.type('demo');
    await expect(page.locator('.result-item').first()).toContainText('Live Demos');

    await page.keyboard.press('Enter');
    await page.waitForURL(/\/docs\/demos\/(?:#.*)?$/);
    await expect(page.locator('article.guide h1')).toHaveText('Live Demos');
    const historyLength = await page.evaluate(() => history.length);

    // '/' is not intercepted while typing in the search field.
    await page.locator('#docs-search-input').focus();
    await page.keyboard.type('a/b');
    await expect(page.locator('#docs-search-input')).toHaveValue('a/b');
    expect(await page.evaluate(() => history.length)).toBe(historyLength);

    // The empty-state message appears for unmatched queries.
    await page.locator('#docs-search-input').fill('zzzz-no-match');
    await expect(page.locator('.panel-empty')).toContainText('No guides match');
    await page.locator('#docs-search-input').press('Escape');
  });

  test('guide pages render contents, headings, source link and copyable code', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoApp(page, '/docs/rules/');
    await expect(page.locator('article.guide h1')).toHaveText('Rule and configuration reference');
    await expect(page.locator('.breadcrumb')).toContainText('Documentation');
    await expect(page.locator('.guide-meta .source-link')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/blob/main/docs/RULES.md'
    );
    await expect(page.locator('.revision-banner')).toContainText('v2.3.0');
    await expect(page.locator('.revision-banner a')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/tree/v1.0.0/docs'
    );
    const tocLinks = page.locator('.guide-toc a[href^="#"]');
    expect(await tocLinks.count()).toBeGreaterThan(4);
    await page.locator('.guide-toc a[href="#precedence"]').click();
    await expect(page).toHaveURL(/#precedence$/);
    await expect(page.locator('#precedence')).toBeVisible();
    await expect(page.locator('#precedence .heading-anchor')).toHaveAttribute('href', '#precedence');

    // Code block language label + copy + failure fallback.
    const block = page.locator('.prose .code-block').first();
    await expect(block.locator('.code-lang')).toHaveText('toml');
    await expect(block.locator('pre')).toHaveAttribute('tabindex', '0');
    await block.locator('pre').scrollIntoViewIfNeeded();
    await page.locator('.prose .code-copy').first().click();
    await expect(page.locator('.prose .code-copy').first()).toHaveText('Copied');
    expect(await readClipboard(page)).toContain('[general]');
    await expect(page.locator('.prose .code-copy').first()).toHaveAttribute('data-copied', 'true');

    await failClipboard(page);
    await page.locator('.prose .code-copy').nth(1).click();
    await expect(page.locator('.prose .code-copy').nth(1)).toHaveText('Copy failed — selected');
    const selection = await page.evaluate(() => window.getSelection()?.toString() ?? '');
    expect(selection.length).toBeGreaterThan(5);

    // Tables are wrapped in keyboard-focusable scroll regions.
    await expect(page.locator('.prose .table-wrap').first()).toHaveAttribute('tabindex', '0');
    await expect(page.locator('.prose .table-wrap').first()).toHaveAttribute('role', 'region');

    // Previous/next guide links.
    const pager = page.locator('.guide-pager .pager-card');
    await expect(pager).toHaveCount(2);
    await expect(pager.first()).toContainText('Detection methodology and limitations');
    await expect(pager.last()).toContainText('Deployment and operations');
    await pager.last().click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/docs/deployment/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await expect(page.locator('article.guide h1')).toHaveText('Deployment and operations');
  });

  test('mobile docs picker, contents disclosure, code scrolling and no page overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/docs/rules/');
    await expect(page.locator('.docs-sidebar')).toBeHidden();
    const picker = page.locator('#docs-guide-picker');
    await expect(picker).toBeVisible();
    await expect(picker).toHaveValue('rules');
    await expect(page.locator('.toc-mobile')).toBeVisible();
    await page.locator('.toc-mobile summary').click();
    await expect(page.locator('.toc-mobile nav')).toBeVisible();
    await expect(page.locator('.toc-mobile')).toContainText('Precedence');

    const pre = page.locator('.prose .code-block pre').first();
    await pre.scrollIntoViewIfNeeded();
    const metrics = await pre.evaluate((element) => ({
      scrollWidth: element.scrollWidth,
      clientWidth: element.clientWidth
    }));
    expect(metrics.scrollWidth).toBeGreaterThan(metrics.clientWidth);
    await expectNoHorizontalOverflow(page);

    await picker.selectOption('api');
    await expect(page).toHaveURL(new RegExp(`${appPath('/docs/api/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await expect(page.locator('article.guide h1')).toHaveText('Management API reference');
    await expect(picker).toHaveValue('api');
    await expectNoHorizontalOverflow(page);
  });

  test('search result returns to its source and source links include real repository paths', async ({ page }) => {
    await gotoApp(page, '/docs/');
    await page.locator('#docs-search-input').focus();
    await page.keyboard.type('policy precedence');
    await page.locator('.result-item').first().locator('a').click();
    await expect(page).toHaveURL(/\/docs\/rules\/#precedence$/);
    await expect(page.locator('#precedence')).toBeVisible();
    const sourceHref = await page.locator('.guide-meta .source-link').getAttribute('href');
    expect(sourceHref).toBe('https://github.com/braydos-h/Axion/blob/main/docs/RULES.md');
    const fileExists = fs.existsSync(path.join(siteRoot, '..', 'docs', 'RULES.md'));
    expect(fileExists).toBe(true);
  });
});
