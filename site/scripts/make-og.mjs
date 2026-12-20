#!/usr/bin/env node
/**
 * Regenerate static/og-card.png (1200x630) with the local Chromium used by the
 * Playwright test suite. Run manually after changing the brand headline:
 *   node scripts/make-og.mjs
 */
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from '@playwright/test';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const fontBase = pathToFileURL(path.join(siteRoot, 'static/fonts')).href;

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  @font-face { font-family: 'IBM Plex Sans'; font-weight: 400; src: url('${fontBase}/ibm-plex-sans-latin-400-normal.woff2') format('woff2'); }
  @font-face { font-family: 'IBM Plex Sans'; font-weight: 500; src: url('${fontBase}/ibm-plex-sans-latin-500-normal.woff2') format('woff2'); }
  @font-face { font-family: 'IBM Plex Sans'; font-weight: 600; src: url('${fontBase}/ibm-plex-sans-latin-600-normal.woff2') format('woff2'); }
  @font-face { font-family: 'IBM Plex Mono'; font-weight: 400; src: url('${fontBase}/ibm-plex-mono-latin-400-normal.woff2') format('woff2'); }
  @font-face { font-family: 'IBM Plex Mono'; font-weight: 500; src: url('${fontBase}/ibm-plex-mono-latin-500-normal.woff2') format('woff2'); }
  * { box-sizing: border-box; }
  html, body { margin: 0; width: 1200px; height: 630px; overflow: hidden; }
  body {
    position: relative;
    background: #080b11;
    color: #e9eff8;
    font-family: 'IBM Plex Sans', sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .dots {
    position: absolute; inset: 0;
    background-image: radial-gradient(circle, rgba(110,168,255,0.22) 1px, transparent 1.2px);
    background-size: 20px 20px;
    -webkit-mask-image: radial-gradient(ellipse 62% 82% at 78% 52%, rgba(0,0,0,0.9), transparent 76%);
    mask-image: radial-gradient(ellipse 62% 82% at 78% 52%, rgba(0,0,0,0.9), transparent 76%);
  }
  .topline { position: absolute; left: 0; top: 0; right: 0; height: 2px; background: linear-gradient(90deg, #6ea8ff 0 18%, #1d2a3b 18% 100%); }
  .brand { position: absolute; left: 64px; top: 48px; display: flex; align-items: center; gap: 10px; }
  .brand svg { width: 46px; height: 38px; }
  .brand .word { font-size: 30px; font-weight: 600; letter-spacing: -0.015em; }
  .copy { position: absolute; left: 64px; top: 152px; width: 620px; }
  .eyebrow { display: flex; align-items: center; gap: 10px; font-family: 'IBM Plex Mono', monospace; font-size: 13px; font-weight: 500; letter-spacing: 0.14em; text-transform: uppercase; color: #95a8c1; }
  .eyebrow .line { position: relative; width: 44px; height: 1px; background: #6ea8ff; }
  .eyebrow .line::after { content: ''; position: absolute; right: -3px; top: 50%; width: 8px; height: 8px; border-radius: 50%; background: #f0b95b; transform: translateY(-50%); }
  h1 { margin: 24px 0 0; font-size: 78px; line-height: 1.03; letter-spacing: -0.047em; font-weight: 600; }
  .sub { margin: 24px 0 0; font-size: 22px; line-height: 1.48; color: #bcc9dc; max-width: 560px; }
  .meta { position: absolute; left: 64px; bottom: 48px; font-family: 'IBM Plex Mono', monospace; font-size: 13px; color: #95a8c1; letter-spacing: 0.01em; }
  .card {
    position: absolute; right: 56px; top: 118px; width: 420px;
    background: linear-gradient(180deg, #101927, #0f1622 46%);
    border: 1px solid #1d2a3b; border-radius: 16px;
    box-shadow: 0 24px 60px rgba(0,0,0,0.46);
  }
  .card-head { display: flex; align-items: center; justify-content: space-between; padding: 18px 20px; border-bottom: 1px solid #1d2a3b; }
  .card-title { display: flex; align-items: center; gap: 8px; font-size: 17px; font-weight: 600; }
  .card-title svg { color: #6ea8ff; }
  .sample { display: flex; align-items: center; gap: 6px; font-family: 'IBM Plex Mono', monospace; font-size: 11.5px; color: #95a8c1; }
  .sample i { width: 6px; height: 6px; border-radius: 50%; background: #f0b95b; }
  .tabs { display: flex; gap: 22px; padding: 11px 20px; border-bottom: 1px solid #1d2a3b; font-size: 13.5px; font-weight: 500; color: #95a8c1; }
  .tabs .on { color: #6ea8ff; position: relative; }
  .tabs .on::after { content: ''; position: absolute; left: 0; right: 0; bottom: -12px; height: 2px; background: #6ea8ff; }
  .body { padding: 16px 20px 18px; }
  .row { display: flex; justify-content: space-between; gap: 12px; font-size: 13.5px; margin-bottom: 9px; }
  .row span:first-child { color: #95a8c1; }
  .row code { font-family: 'IBM Plex Mono', monospace; font-size: 13px; font-weight: 500; color: #e9eff8; }
  .conf { display: flex; justify-content: space-between; align-items: baseline; margin-top: 17px; }
  .conf .lbl { font-size: 15px; font-weight: 600; }
  .conf .val { font-family: 'IBM Plex Mono', monospace; font-size: 30px; font-weight: 600; color: #6ea8ff; line-height: 1; letter-spacing: -0.03em; }
  .scale { position: relative; height: 22px; margin-top: 10px; }
  .rail { position: absolute; left: 0; right: 0; top: 9px; height: 2px; background: #2b3d56; border-radius: 2px; }
  .fill { position: absolute; left: 0; top: 9px; width: 97%; height: 2px; background: #6ea8ff; border-radius: 2px; }
  .tick { position: absolute; top: 2px; width: 2px; height: 16px; background: #f0b95b; left: 92%; transform: translateX(-50%); border-radius: 1px; }
  .dot { position: absolute; top: 10px; left: 97%; width: 10px; height: 10px; border-radius: 50%; background: #fff; border: 2px solid #6ea8ff; transform: translate(-50%, -50%); }
  .scale-labels { display: flex; justify-content: space-between; margin-top: 5px; font-family: 'IBM Plex Mono', monospace; font-size: 11px; color: #95a8c1; }
  .scale-labels .thr { color: #f0b95b; }
  .rule { display: flex; justify-content: space-between; gap: 12px; margin-top: 15px; padding-top: 13px; border-top: 1px solid rgba(29,42,59,0.7); font-size: 13.5px; color: #95a8c1; }
  .rule code { font-family: 'IBM Plex Mono', monospace; font-size: 12.5px; color: #e9eff8; }
  .foot { padding: 15px 20px 17px; border-top: 1px solid #1d2a3b; background: rgba(11,16,24,0.45); border-radius: 0 0 16px 16px; }
  .foot-row { display: flex; align-items: center; gap: 10px; }
  .drop { display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border: 1px solid rgba(255,113,131,0.45); border-radius: 6px; background: rgba(255,113,131,0.12); color: #ff7183; font-family: 'IBM Plex Mono', monospace; font-size: 11.5px; font-weight: 500; letter-spacing: 0.04em; }
  .sim { color: #f0b95b; font-size: 13px; font-weight: 500; }
  .why { margin-left: auto; color: #6ea8ff; font-size: 13px; font-weight: 500; }
  .foot p { margin: 11px 0 0; color: #95a8c1; font-size: 12.5px; line-height: 1.5; }
</style>
</head>
<body>
  <div class="topline"></div>
  <div class="dots"></div>
  <div class="brand">
    <svg viewBox="8 9 48 39"><path d="M14 42 L29 18 L39 34 L50 20" fill="none" stroke="#6ea8ff" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="39" cy="34" r="5" fill="#f0b95b"/></svg>
    <span class="word">Axion</span>
  </div>
  <div class="copy">
    <div class="eyebrow"><span class="line"></span>Deep packet inspection for Linux</div>
    <h1>See why a flow<br/>was flagged.</h1>
    <p class="sub">Axion traces traffic from the first packet to the rule that matched.</p>
  </div>
  <div class="meta">Rust · Embedded console · GPL-3.0-only · github.com/braydos-h/Axion</div>
  <div class="card">
    <div class="card-head">
      <span class="card-title"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#6ea8ff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 2 10 6-10 6L2 8Z"/><path d="m2 13 10 6 10-6"/><path d="m2 18 10 6 10-6"/></svg>Decision Trace</span>
      <span class="sample"><i></i>Sample data</span>
    </div>
    <div class="tabs"><span class="on">SOCKS5</span><span>Normal HTTPS</span></div>
    <div class="body">
      <div class="row"><span>Evidence</span><code>SOCKS5 CONNECT</code></div>
      <div class="row"><span>Requested target</span><code>example.com:443</code></div>
      <div class="conf"><span class="lbl">Proxy confidence</span><span class="val">0.97</span></div>
      <div class="scale">
        <div class="rail"></div>
        <div class="fill"></div>
        <div class="tick"></div>
        <div class="dot"></div>
      </div>
      <div class="scale-labels"><span>0.00</span><span class="thr">Threshold 0.92</span><span>1.00</span></div>
      <div class="rule"><span>Matched rule</span><code>builtin:auto-block-proxy</code></div>
    </div>
    <div class="foot">
      <div class="foot-row">
        <span class="drop"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#ff7183" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="m5.7 5.7 12.6 12.6"/></svg>DROP</span>
        <span class="sim">Simulated</span>
        <span class="why">Why this verdict? →</span>
      </div>
      <p>No packets were dropped. Monitor-only example.</p>
    </div>
  </div>
</body>
</html>`;

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await page.setContent(html, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: path.join(siteRoot, 'static/og-card.png'), type: 'png' });
  console.log('[make-og] wrote static/og-card.png (1200x630)');
} finally {
  await browser.close();
}
