# Axion public website

The public product website for [braydos-h/Axion](https://github.com/braydos-h/Axion), built as an independent static site in `Axion/site/`.

It is a SvelteKit 3 + Svelte 5 + TypeScript project with `@sveltejs/adapter-static`. It explains the product, lets visitors try seven guided scenarios in the browser, tours the real operator console, publishes the detection matrix, hosts the repository documentation and serves verified release downloads. The Rust engine, tests, fixtures and the embedded operator console in `web/` are not modified or required to build this site.

## Requirements

- Node.js **22.12+** and npm (the project was built and tested on Node 22.23.1 / npm 10.9.8).
- For browser tests: Playwright Chromium. If no browser is installed locally:
  ```bash
  cd site
  npx playwright install chromium
  ```
  On a minimal Linux host also install the system dependencies for Chromium (`npx playwright install --with-deps chromium`).
- No Rust toolchain is needed to build or test this site. No database, backend, API key, runtime CDN or third-party service is used.

## Quick start

```bash
cd site
npm ci
npm run dev          # Vite dev server (http://localhost:5173)
npm run build        # static production output in site/build/
npm run preview      # strict static server for site/build/ (http://127.0.0.1:4173)
```

`npm run prepare:content` runs automatically before `dev`, `build`, `check`, `test`, `test:e2e` and `check:links`. It regenerates the documentation HTML, search index and repository metadata from the files beside this folder.

### Acceptance commands

```bash
cd site
npm ci
npm run check
npm test
npm run build
npm run test:e2e
npm run check:links

BASE_PATH=/Axion npm run build
BASE_PATH=/Axion npm run test:e2e
BASE_PATH=/Axion npm run check:links
```

`npm run test:e2e` starts its own strict static server mounted at the current `BASE_PATH`, so it needs no separate preview process. It builds automatically if `build/` is missing, stale, or built for a different base path. Unit and browser tests never call GitHub or any external network service.

## Scripts

| Command | Purpose |
|---|---|
| `npm run dev` | Local Vite development server. |
| `npm run build` | Runs content preparation, `vite build`, and `postbuild.mjs` (copies `404.html`, writes `robots.txt`, writes `sitemap.xml` only when `SITE_ORIGIN` is set). |
| `npm run preview` | Serves `site/build/` at `/` (or `--base /Axion` / `BASE_PATH=/Axion`) with directory redirects, `404.html` responses and no history fallback. |
| `npm run check` | `svelte-kit sync` + `svelte-check` (TypeScript and Svelte diagnostics). |
| `npm test` | Vitest unit tests (`tests/unit`). |
| `npm run test:e2e` | Playwright browser journeys (`tests/e2e`) against the production build. |
| `npm run check:links` | Crawls `build/` for broken internal routes, fragments, images, CSS `url()` references, missing guides/assets, insecure links and accidental local paths. |
| `npm run review:manual` | Prints a manual-style browser review (currently 69 checks) against the built site: brief-section alignment of every non-mockup page at desktop/mobile, verbatim copy checks, keyboard-only navigation, dialog focus containment, docs search, radio keys, clipboard-failure fallback, reduced motion, no-JS rendering and Chromium accessibility-tree inspection. |
| `npm run prepare:content` | Rebuilds guide HTML, TOC, search index and metadata from `../docs`, `../Cargo.toml` and `data/`. |
| `npm run refresh:releases` | Explicit GitHub Releases API refresh (bounded, 10 s timeout). Writes `data/releases.json` only after validation; on failure exits non-zero and writes nothing. |

## Environment variables

All are optional and read at build time only.

| Variable | Default | Meaning |
|---|---|---|
| `BASE_PATH` | unset (domain root) | Subpath the site is hosted under, e.g. `/Axion`. Internal links, assets, generated docs links, canonical URLs and `_app` assets are prefixed. Must match the hosting path's case. |
| `SITE_ORIGIN` | unset | Public origin such as `https://example.org` (no path). When set: canonical/Open Graph URLs become absolute and `build/sitemap.xml` + a `Sitemap:` line in `robots.txt` are generated. When unset: canonical/OG URLs are base-prefixed paths, and no sitemap is emitted. Never invented. |
| `PUBLIC_DEMO_URL` | unset (hidden) | Explicit external **HTTPS** demo-only destination. Only shown as an "Open live Demo Lab" link when it is a valid `https:` URL without embedded credentials and not a loopback address. Default hides it entirely. |
| `AXION_GITHUB_API_BASE` | `https://api.github.com` | Override used by the refresh script (also useful for local mock tests). |
| `AXION_RELEASES_OUTPUT` | `data/releases.json` | Output path override for the refresh script. |

See `preview` with a base path:

```bash
BASE_PATH=/Axion npm run build
BASE_PATH=/Axion npm run preview   # http://127.0.0.1:4173/Axion/
```

## Data sources and provenance

The site is static and self-contained; nothing imports the temporary `axion-brief/` folder at build or runtime.

| Location | Source and maintenance |
|---|---|
| `data/scenarios.json` | Copied companion scenario data (schemaVersion 1, 7 scenarios, 9 fixture records) matching `src/demo/mod.rs` and `tests/fixtures/`. Validated by `scripts/prepare-content.mjs` and unit tests. Update if the repository scenario registry changes. |
| `data/release.snapshot.json` | Offline reference snapshot of the public GitHub Release API, checked **2026-12-30** (v2.4.0 assets, including signed manifest files). Used when no validated live file exists. Update by editing this snapshot or running `npm run refresh:releases`. |
| `data/releases.json` | Committed live GitHub Releases refresh (`npm run refresh:releases`) fetched 2026-12-30: v2.4.0, v2.3.0, v2.1.0, v2.0.0 and v1.0.0 with their validated assets. Regular builds/tests never call GitHub. |
| `data/reference-tokens.css` | The supplied design token reference (the live tokens are in `src/lib/styles/tokens.css`). |
| `src/lib/content/generated/` | Build output from `scripts/prepare-content.mjs`; regenerate with `npm run prepare:content` (run automatically before builds/tests). Contains guide HTML/TOC, manifest, repository metadata and the selected release data. |
| `static/docs/search-index.json` | Generated search index over guide titles, headings and excerpts. Fetched on demand only when the docs search is used. |
| `../docs/*.md` | Canonical documentation source. All 23 public Markdown files (the 12 baseline guides, `INTEGRATIONS.md`, `GATEWAY.md`, `HISTORY.md`, `DEVICES.md`, `WIREGUARD.md`, `COMPATIBILITY.md`, `BENCHMARKS.md`, `RELEASE_NOTES_v1.2.0.md`, `RELEASE_NOTES_v2.0.0.md`, `RELEASE_NOTES_v2.3.0.md` and `RELEASE_NOTES_v2.4.0.md`) are rendered at build time. Internal `AXION_2_PROGRESS.md` is excluded by `prepare-content.mjs`. Sanitized, with `.md` links rewritten to site routes and repository-only links resolved to GitHub. Allowed embedded images are limited to the five console screenshots. |
| `../docs/assets/console-*.png` | Real operator console screenshots copied to `static/console/`. Mobile detail crops and the homepage Decision Trace crop are derived from the same files (committed under `static/console/mobile/` and `static/console/decision-trace-crop.png`). |
| `static/fonts/` | Self-hosted IBM Plex Sans 400/500/600 and IBM Plex Mono 400/500 Latin WOFF2 files (from the packaged `@fontsource` resources used by the console), with SIL OFL 1.1 license notices. |
| `static/favicon.svg` | Original square Axion mark from `web/public/favicon.svg`, preserved unchanged. |
| `static/og-card.png` | 1200×630 sharing card. Regenerate with `node scripts/make-og.mjs` (uses local Chromium and the local fonts; no remote assets). |
| `static/robots.txt` | Not committed; `postbuild.mjs` writes it into `build/`. |

### Release data behaviour

- **Default build:** uses `data/releases.json` only if it exists and passes validation as live data; otherwise it uses `data/release.snapshot.json`. Snapshot data is always labelled `Verified snapshot · checked <date>` (never "Latest"), while `source: "live"` data is labelled `Live GitHub Releases data · fetched …`.
- **Refresh:** `npm run refresh:releases` calls `/repos/braydos-h/Axion/releases/latest` and `/releases?per_page=30` with a 10 s timeout. It skips drafts, separates prereleases, validates the repository/tag/asset names and download URLs, detects a truncated page, and writes atomically. On timeout, rate limit (403), HTTP error, redirect/malformed JSON or unexpected repository it exits non-zero and leaves any existing file untouched; the next build still works from the snapshot.
- **Published release and signed assets:** `../Cargo.toml` is at `2.4.0` and matches the latest published stable release `v2.4.0`, so docs pages show no revision banner and link to the `main` docs this build was generated from. The Download page shows the live-refreshed v2.4.0 archives, `SHA256SUMS`, and signed `manifest.json`/`manifest.json.sig` assets with the manifest-verification and installer flow; historical unsigned v2.3.0 remains labeled honestly.
- **Missing assets:** expected archives are `axion-${tag}-linux-x86_64.tar.gz`, `axion-${tag}-linux-aarch64.tar.gz` and `SHA256SUMS` under `https://github.com/braydos-h/Axion/releases/download/${tag}/`; release normalization also accepts future `install.sh`, `manifest.json` and `manifest.json.sig` assets. Invalid or missing assets are omitted; unavailable architecture options are disabled; missing `SHA256SUMS` omits checksum instructions and links to the release details; an empty list shows an explanatory empty state while keeping source builds available.

To update the site when repository docs or a release changes:

```bash
cd site
npm run refresh:releases   # optional: fetch current GitHub release metadata
npm run build              # prepare:content re-reads ../docs and ../Cargo.toml
npm run check:links
```

## Architecture

```text
src/routes/                 Home, Demo Lab, Console, Detection, Download, Releases, Docs (+ [slug]), 404, +error
src/lib/components/         Header, Footer, Logo, DecisionTrace, ScoreScale, HttpComparison, DemoLab, DemoPolicyOrder,
                            Gallery, DocsSearch, CopyButton, CodeSample, VerdictBadge, Seo
src/lib/demo/               Typed scenarios, fixture facts, demo policy profiles/evaluator, URL state, presentation helpers
src/lib/content/            Guides manifest helpers, release validation/normalisation, detection matrix, search logic, constants
src/lib/styles/             Tokens, IBM Plex @font-face, base primitives, documentation prose
src/lib/config/site.ts      Single place for base-aware internal URLs, assets, canonical URLs and validated PUBLIC_DEMO_URL
scripts/                    prepare-content.mjs, postbuild.mjs, serve-build.mjs, run-e2e.mjs, check-links.mjs,
                            refresh-releases.mjs, make-og.mjs
static/                     Console screenshots + mobile crops, fonts, favicon, og-card, generated search index
tests/unit/                 Vitest: scenarios/policy/URL state, releases, search, detection, docs, refresh script, config
tests/e2e/                  Playwright: home, Demo Lab, console gallery, detection, docs, download/releases/404,
                            accessibility/axe, responsive, keyboard, reduced motion, no-JS, lab Web Vitals (LCP/CLS/INP)
```

Key implementation notes:

- All internal URL generation goes through `href()` / `assetUrl()` / `absoluteUrl()` in `src/lib/config/site.ts`; generated docs HTML is base-prefixed at build time. The `#lib` subpath import (Kit 3) maps to `src/lib`.
- All public routes are prerendered (`export const prerender = true; trailingSlash = 'always'`). Query strings are parsed only in the browser after hydration; the Demo Lab parses state in `onMount`, validates every parameter against known scenario/flow/step/filter tables, falls back without reflecting arbitrary values, and keeps canonical state in the URL (`replaceState` via SvelteKit shallow routing `goto`; one history entry per user action, none during initialisation or typing).
- Demo Lab policy evaluation mirrors the built-in demo profiles in `src/demo/mod.rs`: global allowlist → blocklist → explicit rules (ALLOW rules first when `allow_overrides` is true, then by descending priority) → built-in automatic policy (`proxy` category vs threshold 0.92, monitor threshold 0.50) → policy default. Every trace stops at the winner; drops are always simulated (`blocked: false`, monitor-only).
- The HTTP comparison is one shared component (`HttpComparison.svelte`) reused on the homepage and in Demo Lab Policy step, carrying profile state through the URL.
- Raw generated docs HTML is `{@html}`-rendered only after `sanitize-html` with an explicit tag/attribute/class/protocol allow-list; code and raw HTML tokens are escaped; link protocols are restricted to `http`, `https`, `mailto` and site-relative/base-prefixed paths.
- No analytics, consent banner, remote fonts, CDNs, iframes or external API calls exist in the public pages. `docs/search-index.json` is only fetched when the docs search is first opened/focused.
- Accessibility: semantic landmarks and headings, skip link, native tabs with roving tabindex and arrow keys, native dialogs with explicit Tab wrapping and focus return, visible focus rings, polite live announcements for state changes, native `<details>` FAQ, labelled controls, 44px touch targets, reduced-motion tokens, and no-JS readable prerendered content. Axe (WCAG 2.2 AA tags) passes on every page type at 1440px and 390px.

## Hosting

The build output is the entirely static `site/build/` directory. It has no server-side rendering, rewrite rules or API dependencies. `404.html` is copied from the prerendered `/404/` page; `build/404.html` contains base-aware recovery links (home, documentation index and docs search).

### Manual GitHub Pages recipe (owner-operated)

For a project site at `https://<owner>.github.io/Axion/` (case-sensitive base `/Axion`):

```bash
cd site
npm ci
BASE_PATH=/Axion SITE_ORIGIN=https://<owner>.github.io npm run build
npm run check:links        # with BASE_PATH=/Axion
```

Then publish the contents of `site/build/` to the `gh-pages` branch (or configure Pages to deploy from a branch/artifact produced from that directory). Leave repository settings, branch creation and Pages activation to the repository owner.

- **Root / custom domain:** omit `BASE_PATH` and set `SITE_ORIGIN=https://your.domain`; build and publish `site/build/` at the domain root.
- **Case:** GitHub project Pages paths are case-sensitive; use `/Axion` to match the repository name.
- **Sitemap:** only generated when `SITE_ORIGIN` is configured. Keep transient query URLs (such as Demo Lab state) out of it — `postbuild.mjs` enumerates static routes and guide slugs only.
- **robots.txt below a subpath:** the build writes `build/robots.txt`. Crawlers only read `robots.txt` at the domain root, so for subpath hosting copy/point the domain-root `/robots.txt` to `Sitemap: https://<owner>.github.io/Axion/sitemap.xml`. On `*.github.io` project sites the root robots file may not be controllable; the sitemap remains available at `/Axion/sitemap.xml`.
- **Rebuild triggers:** re-run `npm run build` whenever `../docs/` or release data changes. Run `npm run refresh:releases` before building if published release information should be refreshed from GitHub; otherwise the verified snapshot is used and clearly labelled with its check date.
- **Local preview of a subpath build:** `BASE_PATH=/Axion npm run preview`, then open `http://127.0.0.1:4173/Axion/`. The preview script mounts `build/` strictly at the base path, returns real 404 responses with `404.html`, and never uses an SPA history fallback.

## Testing notes

- Unit tests cover scenario/fixture invariants against `data/scenarios.json`, policy profile evaluation/precedence, URL state parsing/serialisation and transitions, score formatting, hero/evidence/effect content, release normalisation/validation for both architectures, development-vs-release version mismatch, missing archives/checksums, drafts/prereleases, one-release/empty-list/malformed cases, the refresh script against a local mock GitHub API (success, truncation, outage, rate limit, malformed JSON, wrong repository, unreachable host), documentation generation/sanitisation and search ranking, including assertions that generated guides carry `expires_ms`/time-limited rules, root-only backup paths, webhook/CSPRNG security notes, Overview answer-card copy and derived small-VPS profile copy.
- Browser tests cover all seven Demo Lab scenarios and four steps, multi-flow selection, both HTTP comparison entry points, mixed-traffic filters and empty states, history/reload/copy-link/copy-failure behaviour, invalid URL fallback, all five console screenshots plus dialog zoom/focus trap, detection search/filter/expand/anchors/mobile records, all guides and docs search shortcut/keyboard navigation/code copy, download architecture selection and exact commands (plus root-only backup path/setup hardening copy), release list assets, 404 recovery through the strict static server, axe accessibility, responsive overflow sweeps at 320/390/768/1024/1440px plus a 200%-zoom-equivalent 720px viewport, a keyboard-only journey from header to Demo Lab, gallery dialog, docs search and Download, reduced motion, no-JS content, long-rule wrapping, an all-pages console/network error sweep (no unexpected console errors/warnings, page errors, failed or external requests), and lab LCP/CLS checks plus a real lab INP test (Event Timing API + interaction-to-paint probe on trusted tab/FAQ/arrow-key interactions, under 200 ms) on the production homepage. The 2026-12-30 WSL run passed the site browser and unit suites (a prior parallel run briefly hit a 2536 ms lab LCP against the 2500 ms threshold; the clean rerun passed). `npm run review:manual` additionally prints 69/69 explicit observations covering page-by-page brief alignment, verbatim launch/trace copy at 1440px and 390px, manual-style keyboard, clipboard-failure, reduced-motion and no-JS checks, published v2.4.0 signed installer status, and Chromium accessibility-tree (assistive-technology) inspection. The full BUILD.md acceptance mapping and preservation diff are recorded in [VERIFICATION.md](VERIFICATION.md).
- Lab Web Vitals are local headless Chromium measurements of this static build, not field data. `npm run measure:lab` (after `npm run build`) measures homepage LCP/CLS and real tab/FAQ/arrow-key interaction latency on the homepage and Demo Lab via the Event Timing API plus a capture-listener-to-double-requestAnimationFrame paint probe; the Playwright suite asserts lab INP and interaction-to-paint latency stay under 200 ms.

## Known scope and limitations

- The standalone Demo Lab replays curated synthetic fixtures in the browser; it is not a live capture, does not connect to a console or backend, and does not execute the Rust parser. It teaches the documented decisions and limits using data verified against the repository.
- The static site has no account system, checkout, upload endpoint or server-side search; Docs search uses a prebuilt local index.
- `PUBLIC_DEMO_URL` is hidden by default. Only configure it for an HTTPS demo-only deployment you operate; never point it at a normal management console.
- Release refresh requires network access to `api.github.com`; regular builds and tests do not.
