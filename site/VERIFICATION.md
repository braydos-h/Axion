# BUILD.md acceptance checklist

Verification of `axion-brief/BUILD.md` (359 numbered lines, 44,718 bytes, sha256 `aebdd3b3d2dea75a1f3dada0cd767f6a9d945ecc22b8b6ad66755e331a8807ea`) against the implementation in this directory. Updated 2026-12-30 for the published Axion 2.4.0 docs/site sync (managed gateway, SQLite history, passive devices, multi-queue NFQUEUE and signed release assets): 23 public guides (including `GATEWAY.md`, `HISTORY.md`, `DEVICES.md`, `BENCHMARKS.md` and `RELEASE_NOTES_v2.4.0.md`, excluding internal `AXION_2_PROGRESS.md`), source version 2.4.0 matching the live-refreshed published v2.4.0 release and snapshot, and manual-review checks updated for the signed release flow.

## Chronology

The brief and all companion inputs were read before any implementation write in the session that produced this site:

| UTC time | Input |
| --- | --- |
| 2026-12-19 09:26:30 | `BUILD.md` read in full (numbered lines 1–359) |
| 2026-12-19 09:26:34 | `tokens.css`, `release.snapshot.json`, `scenarios.json` read |
| 2026-12-19 09:26:39 | `references/home-desktop.png`, `home-mobile.png`, `demo-desktop.png`, `demo-mobile.png` read |
| 2026-12-19 09:37:58 | First mutation: `mkdir -p /home/bh/Axion/site/...` |

## Acceptance commands

```bash
cd site
npm ci
npm run check                         # 0 errors, 0 warnings
npm test                              # 52 unit tests
npm run build                         # root build
npm run test:e2e                      # 54 browser tests
npm run check:links                   # 25 HTML files, 2697 refs, 776 fragments
npm run measure:lab                   # lab LCP / CLS / INP
npm run review:manual                 # 69 printed page/keyboard/clipboard/motion/copy/AX checks
BASE_PATH=/Axion npm run build
BASE_PATH=/Axion npm run test:e2e
BASE_PATH=/Axion npm run check:links
```

The regular suite starts its own strict static server through `scripts/run-e2e.mjs`; no live GitHub, Rust toolchain, daemon or privileged capability is required.

## Section-by-section mapping

| BUILD.md | Requirement | Implementation and evidence |
| --- | --- | --- |
| 1 | Five public jobs: explain, try, adopt, trust | Homepage, Demo Lab, Download, Console, Detection, Docs, Releases; product facts in `src/lib/content/*` and `src/lib/demo/*` |
| 2 | Work in `site/`, independent dependencies, preserve engine/console, use companion data | Standalone SvelteKit 3 project with own `package.json`/lockfile; `data/` copies and validates companion JSON/tokens; preservation diff below |
| 3 | Product facts and limits: monitoring vs enforcement, scores, privileges, no invented stats | `src/lib/demo/profiles.ts`, `src/lib/content/releases.ts`, homepage FAQ/run-modes table, detection limitations, guide prose |
| 4 | Design references translated to decisions | Decision Trace first-screen focus, live console gallery, named Demo Lab scenarios shareable by URL, score bar + amber threshold |
| 5 | Tokens, IBM Plex fonts, icons, responsive grids, motion and art direction | `src/lib/styles/tokens.css` matches brief palette; self-hosted WOFF2 + license notices in `static/fonts/`; Lucide icons; 1200px container, 76/64px headers, 266px rail, 390/320px mobile rules; reduced-motion tokens |
| 6 | Seven destinations, navigation order, active state and footer links | `Header.svelte`, `Footer.svelte`, `config/site.ts`; header Product / Demo Lab / Console / Detection / Docs / GitHub / Download with `aria-current`; Releases in header via Download/footer; 404 route; no invented social/support links |
| 7 | Homepage launch copy, Decision Trace samples and scale, hero links, six sections in order | `routes/+page.svelte`, `DecisionTrace.svelte`, `ScoreScale.svelte`, `HttpComparison.svelte`; exact SOCKS5/Normal HTTPS fields and full explanation visible at all widths; `home.spec.ts` |
| 8 | Demo Lab: seven scenarios, four steps, URL state, history, filters, HTTP comparison, optional live link | `DemoLab.svelte`, `src/lib/demo/url-state.ts`, `scenarios.ts`, `profiles.ts`, `content.ts`; `data/scenarios.json`; all seven scenario, history, invalid-param, multi-flow, filter and comparison tests in `demo.spec.ts`; live link hidden unless validated HTTPS `PUBLIC_DEMO_URL` |
| 9 | Console tour: five real screenshots, captions, guide links, accessible zoom dialog | `Gallery.svelte`, `consoleScreens.ts`, crops in `static/console/`; `console.spec.ts` covers captions, rule-context note, dialog focus trap/Escape/return and mobile crop |
| 10 | Detection matrix: five groups, all signals, evidence/category/score/eligibility/limitations, search, empty state | `Detection.svelte`, `src/lib/content/detection.ts` (21 rows); `detection.spec.ts`, `detection.test.ts`; desktop table, mobile labelled records, missing data labelled "Unavailable", testing guide link |
| 11 | Download, verified archive/manifest commands, build from source, release refresh and releases page | `routes/download/+page.svelte`, `routes/releases/+page.svelte`, `src/lib/content/releases.ts`, `scripts/refresh-releases.mjs`; explicit architecture choice, `uname -m`, dynamic commands, missing assets/checksums omitted, snapshot date labelling, empty/one/truncated/draft/prerelease handling; `download-releases.spec.ts`, `releases.test.ts`, `refresh.test.ts` |
| 12 | Docs from repository Markdown; all baseline + added guides; TOC, prev/next, source/tag links, search; 404 recovery | `scripts/prepare-content.mjs`, `routes/docs/*`, `DocsSearch.svelte`, `src/lib/content/search.ts`; 23 guides (12 baseline + `INTEGRATIONS.md` + `GATEWAY.md` + `HISTORY.md` + `DEVICES.md` + `WIREGUARD.md` + `COMPATIBILITY.md` + `BENCHMARKS.md` + `RELEASE_NOTES_v1.2.0.md` + `RELEASE_NOTES_v2.0.0.md` + `RELEASE_NOTES_v2.3.0.md` + `RELEASE_NOTES_v2.4.0.md`; internal `AXION_2_PROGRESS.md` excluded); sanitized HTML, anchors, mobile picker, lazy search index, `/` shortcut, Escape, results return to source; `guides.test.ts`, `search.test.ts`, `docs.spec.ts`, 404 page links |
| 13 | Static engineering, shared URL helpers, base path, SEO/OG/sitemap, lazy assets, no analytics, README hosting recipe | `vite.config.ts` (`adapter-static`, `paths.base/relative`), `config/site.ts`, `Seo.svelte`, `static/og-card.png` (1200×630), `scripts/postbuild.mjs` (root/`/Axion`, robots, sitemap only with `SITE_ORIGIN`), `README.md`; same-origin checks, lazy dialog/search loading, no tracking scripts |
| 14 | Acceptance workflow and checklists | Verified through the commands and checklist below |

## Functional checklist (BUILD.md §14)

- [x] **Pre-hydration homepage and trace switching:** `home.spec.ts` checks prerendered HTML, all fields/links for both samples, return to SOCKS5, zero score, 0.92 threshold and 320px label placement.
- [x] **Why this verdict / Network effect / ALLOW / comparison both ways:** `home.spec.ts` and `demo.spec.ts` cover Policy links, simulated zero drops, Normal HTTPS ALLOW and both compare directions.
- [x] **Seven scenarios and four steps:** `demo.spec.ts` iterates all seven scenarios and steps; verifies evidence, profiles, explicit rules, simulated drop, fragmented DNS ordering, missing scores, invalid params, empty filters, share/reload/back/forward and copy failure.
- [x] **Console, detection and docs:** five screenshots with dialog zoom; matrix filters/expansion/anchors/mobile records; 23 guides, heading links, code copy, search and result-return-to-source.
- [x] **Download/release edge cases:** `releases.test.ts` covers both architectures, development version vs release, missing archive, missing manifest, one release, empty list, drafts/prereleases and untrusted data; `refresh.test.ts` covers timeout/outage/rate-limit rejection and atomic no-write failure.
- [x] **Link crawl and static-server routes:** `check:links` crawls 25 HTML files and reports 2697 internal references, 776 fragments and 5 CSS `url()` references checked; `appPath`-aware e2e runs at root and `/Axion/`, including nested docs, shared demo URL, strict 404 and recovery links.
- [x] **Console and network log:** `layout-a11y.spec.ts` visits every page type at root and verifies no console errors/warnings (except the expected 404 document response), no page errors, no failed requests and no external origins; homepage lab test checks only same-origin requests and no search-index fetch.
- [x] **Visual mockup review:** fresh 1440×1030 and 390×994/1060 side-by-side inspections of homepage and Demo Lab against all four references. A mobile Policy review caught the non-winning "Explicit policy rules" row rendering at weight 500 while the mockup (and other non-winning rows) use weight 400; the extra `.is-info` rule was removed and the recaptured side-by-side confirms all three non-winning rows match. Step tabs hide icons/chevrons and show the short label on mobile, matching the mockup; spacing, header, headline, trace scale, rail, timeline and Policy panel align. The only intentional copy difference is the mobile hero explanation, which wraps the full brief sentence rather than the mockup's shortened placeholder.
- [x] **Every other page type visually and structurally reviewed:** Console, Detection, Download, Releases, Docs index, Rules guide and 404 were captured at 1440×1030 and 390×844 (14 captures) and inspected. All report 0 horizontal overflow; typography, active header states, layout spacing, cards, tables, code blocks, breadcrumbs, revision banners and mobile controls render cleanly. The Console mobile screen tabs wrap onto a second row as designed, and the Download route's active header button gets the accent outline. `npm run review:manual` additionally confirms each page against its brief section at both widths: Console 5 tabs + loaded real desktop/mobile crops + guide links; Detection 21 desktop rows and 21 mobile labelled cards with guide links; Download 2 radios with none preselected, `uname -m`, post-selection manifest/verification command, build-from-source and archive-caveat notes; Releases 5 published cards with validated assets and live data source; Downloads show the published v2.4.0 signed archive assets with manifest verification commands plus offline candidate callout; Docs 23 grouped guide cards with `/tree/main/docs` link and mobile picker; Rules guide heading, TOC (visible desktop, disclosure mobile), 2 pager cards, source link, 7 copyable code blocks; 404 with HTTP 404 and 8 recovery/search links.
- [x] **Responsive sweep:** `layout-a11y.spec.ts` covers 320/390/768/1024/1440px, short laptop, 720px 200%-zoom equivalent, long rule name, table/code scrolling and no hidden page overflow.
- [x] **Keyboard, motion and resilience:** re-run explicitly on the final build after the Policy-order CSS fix: 9 targeted Playwright tests plus `npm run review:manual` (**69/69 printed checks**) passed. The one-pass manual-style run also re-confirms the launch copy and both trace samples verbatim at 1440px and 390px (6/6 copy checks: eyebrow, headline, lead, both actions, meta line, SOCKS5 and Normal HTTPS fields/score/threshold/rule/verdict/explanation) and inspects the Chromium accessibility tree (8/8 AX checks: home heading/trace tabs/live region, Demo Lab scenario list/tablist/selected Policy panel, Console tablist/screenshot alt/dialog heading, Detection searchbox and semantic table headers, Download named radio group, Docs search combobox and 23 guide links, 404 heading and recovery links). Observed keyboard/motion details: first Tab focuses the visible skip link (`outline: solid`) and Enter moves to `#main-content`; Tab reaches Demo Lab and Enter navigates; arrow keys move Traffic → Evidence → Policy with a live announcement; Console arrows switch screens, the dialog opens with Enter, Tab stays contained for 12 presses and Escape closes and returns focus; `/` focuses docs search and NFQUEUE / policy precedence / demo return 12 / 4 / 12 results, Enter opens `/docs/console/#flows-and-decision-trace`; Download radio arrows switch x86_64 ↔ aarch64 and regenerate both archive names; clipboard failure shows a focused read-only textarea containing exactly `./axion demo` with full selection and announces the fallback; reduced motion sets tokens to `0s` with transitions at 0.01 ms and hero visible; no-JS pages render copy, trace, explanation, pipeline and guides.
- [x] **Accessibility:** axe WCAG 2.2 AA zero violations on all page types at 1440px and 390px; semantic tabs, native dialog with focus containment, labelled controls and alt text.
- [x] **Lab Web Vitals:** latest post-fix root `measure:lab` run gives homepage LCP 112ms / CLS 0 / Event Timing INP 40ms and Demo Lab LCP 136ms / CLS 0 / INP 24ms; repeated runs vary by a few ms (earlier: homepage 112ms / 0 / 32ms, Demo Lab 96ms / 0.0028 / 40ms; `/Axion`: homepage 104ms / 0 / 48ms, Demo Lab 120ms / 0.0028 / 24ms). E2E asserts LCP < 2.5s, CLS ≤ 0.1 and real tab/FAQ/arrow-key interactions under 200ms (measured 56ms INP, 39.5ms paint max in the last targeted run). Reported as lab numbers only.
- [x] **Scope and embedded console:** session writes are confined to `site/`; direct pre-session snapshot diff of all 173 project files, including the entire Rust engine and operator console, shows **0 differences** (below).

## Engine and console preservation evidence

A complete pre-session snapshot was recovered from the local opencode snapshot store (`~/.local/share/opencode/snapshot/5fd44aa661243f3e9f2cd31a1f4149642dd68456/92ed751c39b51706ccb5a5422a8dc98249bcabe3`, worktree `/home/bh/Axion`). Its index lists **173 files**, and its newest object has mtime **2026-12-18 09:11:15 UTC** — before the session began at 09:26 UTC. Independent provenance: `opencode.db` maps project `5fd44aa661243f3e9f2cd31a1f4149642dd68456` to `/home/bh/Axion`; the prior session `ses_d77a96efaffeXRoaSEr1K280Yh` ran 2026-12-18 08:48:25–09:11:49 UTC; every snapshot object mtime lies between 2026-11-09 and **2026-12-18 09:11:15 UTC**, within that prior session and a day before this session began (2026-12-19 09:26 UTC). All 173 blobs were exported to `/tmp/axion-presession-full/` and compared with `diff -q` against the current tree's 173 non-site project files (excluding `.git`, `target`, `site`, `web/node_modules`): **0 differences**, including all **16 pre-existing modified Rust files** (`src/engine/mod.rs`, `src/runtime.rs`, `src/config/mod.rs`, `src/alerts.rs`, `src/api/*.rs`, `src/demo/mod.rs`, `src/dpi/mod.rs`, `src/flow/mod.rs`, `src/inspect.rs`, `src/lib.rs`, `src/main.rs`, `src/protocols/dns.rs`, `src/telemetry/mod.rs`), the operator console sources (`web/src/app.css`, `web/public/favicon.svg`, `web/src/App.svelte`, routes and embedded assets) and the tracked config/docs/packaging files.

Additional corroboration:

1. Initial `git status --short` contained 67 entries; current status minus `?? site/` has the identical 67 entries (same 56 modified/deleted and 11 untracked pre-existing paths).
2. The 14 files fully read before implementation likewise reconstruct byte-for-byte to their current contents (0 differences), independently of the opencode snapshot.
3. `git archive HEAD` extracted to `/tmp/axion-head-snapshot/` matches the 105 tracked non-site files that were clean at session start (0 differences, 37 Rust sources).
4. Zero non-site files have mtime or inode change time (ctime) after session start (`find ... -newerct` returns 0 files; any write updates ctime), and the initial status set is unchanged.

## Hosting, data and limitations

- **Release data:** committed live refresh (`data/releases.json`, fetched 2026-12-30) lists five published stable releases with v2.4.0 newest; the offline fallback snapshot is also updated to v2.4.0. Source version 2.4.0 matches the published release, so docs show no revision banner; the Download page shows v2.4.0's signed manifest assets and verification commands. `npm run refresh:releases` is covered against mocked API responses and was run against the live GitHub Releases API after publication.
- **Hosting:** build output is `site/build/` for root or `/Axion`; configure `SITE_ORIGIN`, `BASE_PATH` and optional HTTPS `PUBLIC_DEMO_URL` per README. Manual GitHub Pages instructions are in README; activation, publishing and repository settings were left to the owner.
- **Field data:** no real-user metrics exist; Web Vitals are headless Chromium lab measurements on this machine.
- **Unverified live claims:** no live demo deployment is advertised by default; the optional live link appears only when a validated HTTPS non-loopback URL is configured.
