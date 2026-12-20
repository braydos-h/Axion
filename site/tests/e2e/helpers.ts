import { expect, type Page } from '@playwright/test';

export const rawBase = process.env.BASE_PATH ?? '';
export const basePath = rawBase && rawBase !== '/' ? `/${rawBase.replace(/^\/+|\/+$/g, '')}` : '';

/** Prefix a site path with the configured base path. */
export function appPath(pathname: string): string {
  const clean = pathname.startsWith('/') ? pathname : `/${pathname}`;
  return `${basePath}${clean}`;
}

export function appUrl(pathname: string): string {
  const origin = process.env.E2E_BASE_URL || 'http://127.0.0.1:4173';
  return `${origin}${appPath(pathname)}`;
}

export async function gotoApp(page: Page, pathname: string, options: { waitForHydration?: boolean } = {}): Promise<void> {
  const response = await page.goto(appPath(pathname), { waitUntil: 'networkidle' });
  if (options.waitForHydration !== false) {
    await page.waitForSelector('html[data-hydrated="true"]', { state: 'attached', timeout: 10_000 });
  }
  if (response && !pathname.includes('does-not-exist')) {
    expect(response.status(), `status for ${pathname}`).toBe(200);
  }
}

export function trackRuntimeErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(`console: ${message.text()}`);
  });
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  return errors;
}

export async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  const metrics = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
    innerWidth: window.innerWidth
  }));
  expect(metrics.scrollWidth, 'document scrollWidth must not exceed the viewport').toBeLessThanOrEqual(
    metrics.clientWidth + 1
  );
}

export async function waitForFonts(page: Page): Promise<void> {
  await page.evaluate(() => document.fonts.ready);
}

export async function failClipboard(page: Page): Promise<void> {
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: () => Promise.reject(new Error('clipboard blocked for test')),
        readText: () => Promise.reject(new Error('clipboard blocked for test'))
      }
    });
    (document as unknown as { execCommand: () => boolean }).execCommand = () => false;
  });
}

export async function readClipboard(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}

export function dialogLocator(page: Page) {
  return page.locator('dialog.shot-dialog');
}
