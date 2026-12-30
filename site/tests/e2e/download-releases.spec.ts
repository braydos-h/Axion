import { expect, test } from '@playwright/test';
import { appPath, expectNoHorizontalOverflow, gotoApp, readClipboard, trackRuntimeErrors } from './helpers';

const TAG = 'v2.4.0';
const X86_ARCHIVE = `axion-${TAG}-linux-x86_64.tar.gz`;
const ARM_ARCHIVE = `axion-${TAG}-linux-aarch64.tar.gz`;
const X86_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/${X86_ARCHIVE}`;
const ARM_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/${ARM_ARCHIVE}`;
const SHA_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/SHA256SUMS`;
const MANIFEST_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/manifest.json`;
const SIG_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/manifest.json.sig`;
const INSTALL_URL = `https://github.com/braydos-h/Axion/releases/download/${TAG}/install.sh`;

function verifyCommands(archive: string): string {
  return `archive='${archive}'\nawk -v name="$archive" '$2 == name {print}' SHA256SUMS | sha256sum --check - &&\n  tar -xzf "$archive" &&\n  ./axion demo`;
}

test.describe('download page', () => {
  test('requires an explicit architecture choice and generates exact verified commands', async ({ page, context }) => {
    const errors = trackRuntimeErrors(page);
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await gotoApp(page, '/download/');
    await expect(page.locator('h1')).toHaveText('Run Axion on Linux');
    await expect(page.locator('.source-status')).toContainText('Live GitHub Releases data · fetched');
    await expect(page.locator('.release-kicker')).toHaveText('Latest stable release');
    await expect(page.locator('.release-banner h2')).toContainText('Axion v2.4.0');
    await expect(page.locator('.release-meta')).toContainText('Published 30 Dec 2026');
    await expect(page.locator('.snapshot-note')).toHaveCount(0);
    await expect(page.locator('.dev-callout')).toHaveCount(0);

    // The published signed release exposes manifest verification commands and
    // keeps the offline candidate path available.
    const installer = page.locator('#one-file-installer');
    await expect(installer).toContainText('Axion 2.4.0 one-file installer');
    await expect(installer).not.toContainText('prepared, not published');
    await expect(installer).toContainText('latest published release');
    await expect(installer).not.toContainText('Unsigned release:');
    await expect(installer).toContainText('manifest.json');
    await expect(installer).toContainText('openssl pkeyutl -verify');
    await expect(installer).toContainText('sha256sum --check --ignore-missing SHA256SUMS');
    await expect(installer).toContainText('Quick Monitor');
    await expect(installer).toContainText('/etc/axion/axion.token');
    await expect(installer).toContainText('sudo bash ./install.sh --offline --binary ./axion');
    await expect(installer).toContainText('token that is never printed');
    await expect(installer).toContainText('at least 12 characters');
    await expect(installer).not.toContainText('/var/lib/axion/install-backups');
    await expect(installer).toContainText('/var/lib/axion-install-backups');
    await expect(installer).toContainText('0700 root:root');
    await expect(installer).toContainText('symlink/ownership checks');
    await expect(installer).toContainText('setuid/setgid/sticky bits stripped');
    await expect(installer).toContainText('Purge aborts if its root-only backup archive cannot be created');

    const radios = page.locator('.arch-option input[type="radio"]');
    await expect(radios).toHaveCount(2);
    await expect(radios.nth(0)).not.toBeChecked();
    await expect(radios.nth(1)).not.toBeChecked();
    await expect(page.locator('.selection-empty')).toBeVisible();
    await expect(page.locator('.selection-actions a')).toHaveCount(0);
    await expect(page.locator('#run-locally .code-block')).toHaveCount(1); // fixture inspect block only
    await expect(page.locator('#run-locally')).toContainText('Choose an x86_64 or aarch64 archive above first');

    // Choose x86_64.
    await page.locator('.arch-option').filter({ hasText: 'x86_64' }).click();
    await expect(radios.nth(0)).toBeChecked();
    await expect(page.locator('.selected-file')).toHaveText(X86_ARCHIVE);
    await expect(page.locator('.selection-size')).toContainText('7.64 MiB');
    const download = page.locator('.selection-actions a.btn-primary');
    await expect(download).toHaveAttribute('href', X86_URL);
    await expect(download).toHaveAttribute('download', X86_ARCHIVE);
    const manifests = page.locator('.selection-actions a[download="SHA256SUMS"]');
    await expect(manifests).toHaveAttribute('href', SHA_URL);

    const verifyBlock = page.locator('#run-locally .code-block').first();
    await expect(verifyBlock.locator('pre code')).toHaveText(verifyCommands(X86_ARCHIVE));
    await expect(verifyBlock.locator('.code-lang')).toHaveText('bash');
    await expect(page.locator('.ok-code')).toHaveText(`${X86_ARCHIVE}: OK`);
    await expect(page.locator('.expected-line')).toContainText('FAILED');
    const commandText = await verifyBlock.locator('pre code').innerText();
    expect(commandText).not.toMatch(/^\s*\$/m);
    expect(commandText).not.toMatch(/[\u200B-\u200D\uFEFF]/);

    await verifyBlock.locator('.copy-trigger').click();
    await expect(verifyBlock.locator('.copy-trigger')).toContainText('Copied');
    expect((await readClipboard(page)).replace(/\r\n/g, '\n')).toBe(verifyCommands(X86_ARCHIVE));

    // Switch to aarch64 — everything updates together.
    await page.locator('.arch-option').filter({ hasText: 'aarch64' }).click();
    await expect(radios.nth(1)).toBeChecked();
    await expect(page.locator('.selected-file')).toHaveText(ARM_ARCHIVE);
    await expect(download).toHaveAttribute('href', ARM_URL);
    await expect(download).toHaveAttribute('download', ARM_ARCHIVE);
    await expect(verifyBlock.locator('pre code')).toHaveText(verifyCommands(ARM_ARCHIVE));
    await expect(page.locator('.ok-code')).toHaveText(`${ARM_ARCHIVE}: OK`);

    // The bundled-fixture command is a separate path and the archive difference is explained.
    const inspectBlock = page.locator('#run-locally .code-block').nth(1);
    await expect(inspectBlock.locator('pre code')).toHaveText(
      './target/release/axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve'
    );
    await expect(page.locator('.step-caveat')).toContainText('release archive does not');
    await expect(page.locator('.step-caveat')).toContainText('tests/fixtures/');
    await expect(page.locator('#run-locally')).toContainText('Ctrl');

    // Keyboard selection works with native radios.
    await radios.nth(0).focus();
    await page.keyboard.press('Space');
    await expect(radios.nth(0)).toBeChecked();
    await expect(page.locator('.selected-file')).toHaveText(X86_ARCHIVE);

    // Build from source stays a separate, complete path.
    const source = page.locator('#build-from-source');
    await expect(source).toContainText('Rust 1.95+');
    await expect(source.locator('.code-block pre code')).toHaveText(
      'git clone https://github.com/braydos-h/Axion.git\ncd Axion\ncargo build --release --locked\n./target/release/axion demo'
    );
    await expect(source.locator('a[href="' + appPath('/docs/development/') + '"]')).toHaveCount(1);
    await expect(source.locator('a[href="' + appPath('/docs/releasing/') + '"]')).toHaveCount(1);
    await expect(source).toContainText('GPL-3.0-only');
    await expectNoHorizontalOverflow(page);
    expect(errors).toEqual([]);
  });

  test('mobile layout remains usable and copy fallback shows exact commands', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await gotoApp(page, '/download/');
    await expectNoHorizontalOverflow(page);
    await page.locator('.arch-option').filter({ hasText: 'x86_64' }).click();
    await expect(page.locator('.selected-file')).toHaveText(X86_ARCHIVE);
    await expectNoHorizontalOverflow(page);
    const verifyBlock = page.locator('#run-locally .code-block').first();
    await verifyBlock.scrollIntoViewIfNeeded();
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: () => Promise.reject(new Error('no')), readText: () => Promise.reject(new Error('no')) }
      });
      (document as unknown as { execCommand: () => boolean }).execCommand = () => false;
    });
    await verifyBlock.locator('.copy-trigger').click();
    const fallback = verifyBlock.locator('.copy-fallback textarea');
    await expect(fallback).toBeVisible();
    await expect(fallback).toHaveValue(verifyCommands(X86_ARCHIVE));
  });
});

test.describe('releases page and 404 recovery', () => {
  test('lists published releases newest first with validated assets and links', async ({ page }) => {
    await gotoApp(page, '/releases/');
    await expect(page.locator('h1')).toHaveText('Releases');
    await expect(page.locator('.source-status')).toContainText('Live GitHub Releases data · fetched');
    await expect(page.locator('.count-label').first()).toHaveText('5 stable releases');
    await expect(page.locator('.release-card')).toHaveCount(5);
    await expect(page.locator('.prerelease-section')).toHaveCount(0);
    const card = page.locator('#v2\\.4\\.0');
    await expect(card).toBeVisible();
    await expect(card).toContainText('v2.4.0');
    await expect(card).toContainText('30 Dec 2026');
    await expect(card).toContainText('Stable');
    await expect(card).toContainText('Managed gateway');
    const links = await card.locator('.asset-list a.asset-download').evaluateAll((elements) =>
      elements.map((el) => ({ href: el.getAttribute('href'), download: el.getAttribute('download') }))
    );
    expect(links).toEqual([
      { href: INSTALL_URL, download: 'install.sh' },
      { href: MANIFEST_URL, download: 'manifest.json' },
      { href: SIG_URL, download: 'manifest.json.sig' },
      { href: SHA_URL, download: 'SHA256SUMS' },
      { href: X86_URL, download: X86_ARCHIVE },
      { href: ARM_URL, download: ARM_ARCHIVE }
    ]);
    await expect(card.locator('.release-gh-link')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/releases/tag/v2.4.0'
    );
    await expect(card.locator('.release-doc-link')).toHaveAttribute(
      'href',
      'https://github.com/braydos-h/Axion/tree/v2.4.0/docs'
    );
    await expect(card.locator('.release-foot .link-arrow')).toHaveAttribute('href', appPath('/download/'));
    for (const tag of ['v2.3.0', 'v2.1.0', 'v2.0.0', 'v1.0.0']) {
      await expect(page.locator(`#${tag.replace(/\./g, '\\.')}`)).toBeVisible();
    }
    const aside = page.locator('.releases-aside');
    await expect(aside).not.toContainText('Development');
    await expect(aside).toContainText('Verify before running');
    await expect(aside).toContainText('current one-file installer');
    await expect(aside).toContainText('public GitHub Releases API');
    await expect(aside.locator('a[href="' + appPath('/docs/upgrading/') + '"]')).toBeVisible();
    await expect(aside.locator('a[href="https://github.com/braydos-h/Axion/releases"]')).toBeVisible();

    await gotoApp(page, '/releases/#v2.4.0');
    await expect(page.locator('#v2\\.4\\.0')).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });

  test('direct deep links work and missing routes serve the static 404 page with recovery links', async ({ page, request }) => {
    const deep = await request.get(appPath('/demo/?scenario=dns-http&flow=http&step=policy&compare=1'));
    expect(deep.status()).toBe(200);
    const nestedDoc = await request.get(appPath('/docs/console/'));
    expect(nestedDoc.status()).toBe(200);
    const missingAsset = await request.get(appPath('/console/not-a-real-image.png'));
    expect(missingAsset.status()).toBe(404);
    const missingPage = await request.get(appPath('/not-a-real-page/'));
    expect(missingPage.status()).toBe(404);
    const missingHtml = await missingPage.text();
    expect(missingHtml).toContain('This page could not be found.');
    expect(missingHtml).toContain(`href="${appPath('/')}"`);
    expect(missingHtml).toContain(`href="${appPath('/docs/')}"`);
    expect(missingHtml).toContain(`href="${appPath('/docs/#docs-search')}"`);

    // Nested documentation miss also serves the recovery page.
    await gotoApp(page, '/docs/does-not-exist/', { waitForHydration: true });
    await expect(page.locator('h1')).toHaveText('This page could not be found.');
    await expect(page.getByRole('link', { name: 'Return home' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Browse documentation' })).toBeVisible();

    // The docs search link lands on docs with the search field focused and the panel open.
    await page.getByRole('link', { name: /Search the documentation guides/ }).click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/docs/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}#docs-search$`));
    await page.waitForSelector('html[data-hydrated="true"]');
    await expect(page.locator('#docs-search-input')).toBeFocused();
    await expect(page.locator('.search-panel')).toBeVisible();

    await page.goto(appPath('/not-found-check/'));
    await expect(page.locator('h1')).toHaveText('This page could not be found.');
    await page.getByRole('link', { name: 'Return home' }).click();
    await expect(page).toHaveURL(new RegExp(`${appPath('/').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`));
    await expect(page.locator('h1')).toHaveText(/See why a flow/);
  });
});
