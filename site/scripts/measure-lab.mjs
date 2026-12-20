#!/usr/bin/env node
/**
 * Local lab Web Vitals measurement against the production build.
 *
 * Measures LCP, CLS and INP on the homepage and Demo Lab in headless Chromium:
 *  - LCP / CLS via PerformanceObserver (largest-contentful-paint / layout-shift).
 *  - INP via the Event Timing API (event entries with an interactionId; for
 *    fewer than 50 interactions the INP definition is the worst interaction)
 *    and an independent interaction-to-next-paint probe (capture listener ->
 *    double requestAnimationFrame) for every trusted click/keydown.
 *
 * These are lab numbers from this machine, not field data. Requires `npm run build`.
 */
import { chromium } from '@playwright/test';
import { normalizeBase, startStaticServer } from './serve-build.mjs';

const base = normalizeBase(process.env.BASE_PATH ?? '');
const server = await startStaticServer({ base });
const browser = await chromium.launch({ headless: true });

function initScript() {
  const record = { lcp: 0, cls: 0, events: [], paints: [] };
  window.__lab = record;
  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        const shift = entry;
        if (!shift.hadRecentInput) record.cls += shift.value ?? 0;
      }
    }).observe({ type: 'layout-shift', buffered: true });
    new PerformanceObserver((list) => {
      const entries = list.getEntries();
      if (entries.length) record.lcp = entries[entries.length - 1].startTime;
    }).observe({ type: 'largest-contentful-paint', buffered: true });
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.interactionId && entry.interactionId > 0) {
          record.events.push({ interactionId: entry.interactionId, name: entry.name, duration: entry.duration });
        }
      }
    }).observe({ type: 'event', buffered: true, durationThreshold: 16 });
  } catch {
    // Observers unavailable in this browser build.
  }
  for (const type of ['click', 'keydown']) {
    document.addEventListener(
      type,
      (event) => {
        if (!event.isTrusted) return;
        const start = performance.now();
        requestAnimationFrame(() => {
          requestAnimationFrame(() => {
            record.paints.push({ type, latency: performance.now() - start });
          });
        });
      },
      true
    );
  }
}

async function summary(page) {
  return page.evaluate(() => {
    const record = window.__lab;
    const byInteraction = new Map();
    for (const event of record.events) {
      byInteraction.set(event.interactionId, Math.max(byInteraction.get(event.interactionId) ?? 0, event.duration));
    }
    const eventDurations = [...byInteraction.values()].sort((a, b) => a - b);
    const latencies = record.paints.map((sample) => sample.latency).sort((a, b) => a - b);
    const pick = (values, q) => (values.length ? values[Math.min(values.length - 1, Math.floor(q * (values.length - 1)))] : 0);
    return {
      lcpMs: Math.round(record.lcp),
      cls: Number(record.cls.toFixed(4)),
      interactions: record.paints.length,
      paintLatencyMaxMs: Number(pick(latencies, 1).toFixed(1)),
      paintLatencyP98Ms: Number(pick(latencies, 0.98).toFixed(1)),
      eventTimingEntries: record.events.length,
      eventTimingInteractions: byInteraction.size,
      inpMs: Number((eventDurations.length ? eventDurations[eventDurations.length - 1] : 0).toFixed(0))
    };
  });
}

try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1030 } });
  await page.addInitScript(initScript);

  // Homepage: hero tab switch, FAQ disclosure, keyboard tab navigation.
  await page.goto(`${server.url}`, { waitUntil: 'networkidle' });
  await page.waitForSelector('html[data-hydrated="true"]', { state: 'attached' });
  await page.waitForTimeout(150);
  const trace = page.locator('.decision-trace');
  await trace.getByRole('tab', { name: 'Normal HTTPS' }).click();
  await trace.getByRole('tab', { name: 'SOCKS5' }).click();
  const faq = page.locator('.faq-item summary').first();
  await faq.click();
  await faq.click();
  await trace.getByRole('tab', { name: 'SOCKS5' }).focus();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowLeft');
  await page.waitForTimeout(250);
  const homepage = await summary(page);

  // Demo Lab: scenario selection, policy step, profile switch, filter toggle.
  await page.goto(`${server.url}demo/?scenario=socks5-proxy&step=policy`, { waitUntil: 'networkidle' });
  await page.waitForSelector('html[data-hydrated="true"]', { state: 'attached' });
  await page.waitForTimeout(150);
  await page.locator('.scenario-rail .rail-item').filter({ hasText: 'Normal HTTPS' }).click();
  await page.locator('.scenario-rail .rail-item').filter({ hasText: 'SOCKS5 proxy' }).click();
  await page.waitForTimeout(250);
  const demo = await summary(page);

  console.log(JSON.stringify({ base: base || '/', homepage, demo }, null, 2));
  const failures = [];
  if (!(homepage.lcpMs > 0 && homepage.lcpMs < 2500)) failures.push('homepage LCP');
  if (!(homepage.cls <= 0.1)) failures.push('homepage CLS');
  for (const [name, m] of [
    ['homepage', homepage],
    ['demo', demo]
  ]) {
    if (!(m.paintLatencyMaxMs < 200)) failures.push(`${name} paint latency max`);
    if (!(m.inpMs < 200)) failures.push(`${name} INP`);
  }
  if (failures.length) {
    console.error(`Lab metric thresholds failed: ${failures.join(', ')}`);
    process.exitCode = 1;
  }
} finally {
  await browser.close();
  await server.close();
}
