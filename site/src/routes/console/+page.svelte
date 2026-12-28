<script lang="ts">
  import { ArrowRight, BookOpen, LockKeyhole, Plug } from '@lucide/svelte';
  import Gallery from '#lib/components/Gallery.svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import { consoleScreens } from '#lib/content/consoleScreens';
</script>

<Seo
  title="Inside the operator console | Axion"
  description="Tour Axion's self-hosted Svelte 5 operator console: Decision Trace, detections triage, Policy Studio, Demo Lab and the supporting screens. Embedded in the binary; read-only by default."
  path="/console/"
/>

<div class="console-page">
  <section class="console-hero">
    <div class="container">
      <p class="eyebrow">
        <span class="eyebrow-line" aria-hidden="true"></span>
        Operator console
      </p>
      <h1>Inside the operator console</h1>
      <p class="console-lead">
        Axion embeds a self-hosted Svelte 5 console in the Rust binary and serves it from the same loopback
        listener as the management API. No Node server, CDN or external asset is needed at runtime — and the
        browser walkthrough on this site never connects to it.
      </p>
      <ul class="console-facts" aria-label="Console facts">
        <li>Embedded with rust-embed</li>
        <li>Read-only until a management token is configured</li>
        <li>Same-origin API, no CORS, no external assets</li>
      </ul>
    </div>
  </section>

  <section class="section console-gallery-section" aria-labelledby="gallery-heading">
    <div class="container">
      <div class="section-head gallery-head">
        <h2 id="gallery-heading">Five screens, real captures</h2>
        <p>
          These are committed screenshots from the real console in <code>docs/assets/</code>. Select a screen,
          read the task it supports, or enlarge it to inspect the details. Each control below is a real button;
          nothing is overlaid on the screenshots.
        </p>
      </div>
      <Gallery screens={consoleScreens} />
    </div>
  </section>

  <section class="section section--strip supporting-section" aria-labelledby="supporting-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="supporting-heading">Beyond the five screens</h2>
        <p>Every operational view shares the same auth model, bounded state and audit trail.</p>
      </div>

      <div class="support-grid">
        <article class="support-block">
          <h3><span class="block-icon" aria-hidden="true"><LockKeyhole size={17} strokeWidth={1.8} /></span>Quick Monitor and Read-only by default</h3>
          <p>
            The one-file installer's Quick Monitor writes a private loopback monitor config with a generated
            token (minimum 12 characters for configured/setup tokens) and blocking off. Without <code>api.token</code>, the console and API are read-only: status,
            flows, detections, diagnostics, exports, config validation, lint and draft simulation work, while
            every mutation is rejected by the server. To unlock management, a token is exchanged once for an
            <code>HttpOnly; SameSite=Strict</code> session cookie plus a per-session CSRF token; the token is
            never stored in browser storage. <code>axion demo</code> is demo-only and keeps a default-deny router
            for production controls.
          </p>
          <a class="link-arrow" href={href('/docs/console/#opening-the-console')}>
            Read the auth, Quick Monitor and read-only guide
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </article>

        <article class="support-block">
          <h3><span class="block-icon" aria-hidden="true"><BookOpen size={17} strokeWidth={1.8} /></span>Investigate, triage, enforce</h3>
          <ul class="support-list">
            <li>
              <strong>Overview and readiness</strong> start with three answer cards - <em>Am I seeing traffic?</em>,
              <em>What was detected?</em> and <em>What would happen if I enabled blocking?</em> (windowed
              retained-flow impact estimate with caveat). Readiness and the visibility check separate a live API
              from real capture: state, observed scope, last packet, drops/truncations, gateway/WireGuard warnings,
              SSH forwarding command and a harmless UDP probe with recovery advice; results appear immediately
              under the panel header. The System page derives an advisory small-VPS profile from
              <code>/proc/meminfo</code>, showing recommended vs configured limits and host available/total memory
              (never auto-written).
            </li>
            <li>
              <strong>Decision Trace and structured findings</strong> show per-finding protocol, family, layer,
              direction, handshake stage, evidence strength, score, reason codes and limitations, plus a Handshake
              stage timeline with the strongest-evidence badge and why allowed/blocked/action transitions.
              <strong>Policies</strong> adds preview grouping/collateral, rule <code>expires_ms</code> editing for
              time-limited rules and temporary ALLOW exceptions (expired rules show "rule expired"; deletion/config
              restore remains rollback), and explicit <strong>Endpoint policies</strong> that deny enrolled
              destinations with no protocol-detection credit. System raw-config apply requires confirmation with
              changed-section warnings and a dedicated arm-enforcement button.
            </li>
            <li>
              <strong>PCAP Lab</strong> accepts a capture up to 64 MiB or an embedded sample, replays it through
              an isolated monitor-only engine with bounded reports (2,000 flows, pcapng ≤64 interface blocks),
              uses ARIA tabs with arrow keys, and expires jobs after one hour.
            </li>
            <li>
              <strong>Alerts</strong> adds an in-app inbox, configurable matching rules and cooldowns, and opt-in
              webhooks signed with HMAC-SHA256; URLs reject embedded credentials/fragments and errors redact URL
              query tokens.
            </li>
            <li>
              <strong>Capture &amp; Enforcement</strong> runs the capability and interface preflight, shows
              NFQUEUE state and the monitor -&gt; dry run -&gt; enforce ladder, and offers an emergency disarm back
              to monitor + dry run. Axion never edits nftables for you; the helper keeps destination-only
              management bypasses and root-only state.
            </li>
            <li>
              <strong>Detections</strong> includes Detection quality local summary JSON import (including the real
              Axion two-VPS lab summary schema, with lab/not-Internet-wide warnings) plus local false-positive
              feedback review/JSON export; <strong>System</strong> holds the raw TOML editor with a changed-section
              confirmation modal and dedicated arm-enforcement warning, logs, rotating audit trail, backups, the
              derived small-VPS profile and redacted diagnostics bundle. Light/dark contrast, keyboard focus,
              command palette and mobile sidebar behavior follow WCAG AA/accessibility fixes.
            </li>
          </ul>
          <div class="support-links">
            <a class="link-arrow" href={href('/docs/console/')}>
              Console guide
              <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
            </a>
            <a class="link-arrow" href={href('/docs/api/')}>
              API reference
              <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
            </a>
            <a class="link-arrow" href={href('/docs/deployment/')}>
              Deployment
              <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
            </a>
          </div>
        </article>

        <article class="support-block support-block--wide">
          <h3><span class="block-icon" aria-hidden="true"><Plug size={17} strokeWidth={1.8} /></span>Optional integrations and Demo Lab</h3>
          <p>
            The source tree includes an optional, read-only Pi-hole v6 integration for DNS analytics and
            DNS-to-flow correlation, plus an optional built-in WireGuard ingress. Both are disabled by default;
            Pi-hole runs on a bounded background worker, never sits in the packet path and never triggers
            automatic blocking. The console also has its own Demo Lab screen for replaying embedded fixtures
            inside a real local instance; the standalone Demo Lab on this website is a separate browser
            walkthrough built from the same synthetic fixtures and never contacts your host.
          </p>
          <div class="support-links">
            <a class="link-arrow" href={href('/docs/integrations/')}>
              Integrations guide
              <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
            </a>
            <a class="link-arrow" href={href('/demo/')}>
              Open the browser Demo Lab
              <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
            </a>
          </div>
        </article>
      </div>
    </div>
  </section>
</div>

<style>
  .console-page {
    background: var(--bg);
  }

  .console-hero {
    padding-top: clamp(36px, 4.6vw, 64px);
    padding-bottom: clamp(28px, 3.2vw, 42px);
    border-bottom: 1px solid var(--border);
  }

  .console-hero h1 {
    margin-top: 16px;
    font-size: clamp(36px, 4.2vw, 54px);
    line-height: 1.06;
    letter-spacing: -0.038em;
  }

  .console-lead {
    margin-top: 16px;
    max-width: 760px;
    color: var(--body);
    font-size: var(--lead);
    line-height: 1.58;
  }

  .console-facts {
    list-style: none;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px 0;
    margin-top: 18px;
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.5;
  }

  .console-facts li {
    display: inline-flex;
    align-items: center;
  }

  .console-facts li + li::before {
    content: '/';
    margin: 0 9px;
    color: var(--edge);
  }

  .console-gallery-section {
    padding-top: clamp(36px, 4vw, 56px);
    padding-bottom: clamp(52px, 6vw, 88px);
  }

  .gallery-head {
    margin-bottom: 24px;
  }

  .gallery-head p {
    margin-top: 0;
    max-width: 520px;
    color: var(--body);
    font-size: 15px;
    line-height: 1.62;
  }

  .gallery-head code {
    font-family: var(--mono);
    font-size: 0.9em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 5px;
  }

  .supporting-section {
    padding-block: clamp(52px, 6vw, 88px);
  }

  .support-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px 22px;
  }

  .support-block {
    min-width: 0;
    padding: 20px 20px 22px;
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
  }

  .support-block--wide {
    grid-column: 1 / -1;
  }

  .support-block h3 {
    display: flex;
    align-items: center;
    gap: 9px;
    font-size: 17px;
    letter-spacing: -0.012em;
  }

  .block-icon {
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    flex: none;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--strip);
    color: var(--accent);
  }

  .support-block p {
    margin-top: 12px;
    color: var(--body);
    font-size: 14px;
    line-height: 1.66;
  }

  .support-block code {
    font-family: var(--mono);
    font-size: 0.9em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 4px;
    overflow-wrap: anywhere;
  }

  .support-block .link-arrow {
    margin-top: 14px;
    font-size: 14px;
  }

  .support-list {
    list-style: none;
    margin-top: 12px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .support-list li {
    position: relative;
    padding-left: 14px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.62;
  }

  .support-list li::before {
    content: '';
    position: absolute;
    left: 0;
    top: 0.66em;
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: var(--secondary);
  }

  .support-list strong {
    color: var(--text);
    font-weight: 600;
  }

  .support-links {
    display: flex;
    align-items: center;
    gap: 8px 20px;
    flex-wrap: wrap;
    margin-top: 14px;
  }

  .support-links .link-arrow {
    margin-top: 0;
    font-size: 13.5px;
  }

  @media (max-width: 860px) {
    .support-grid {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 760px) {
    .console-hero {
      padding-top: 28px;
      padding-bottom: 24px;
    }

    .console-hero h1 {
      font-size: clamp(32px, 9vw, 42px);
    }

    .console-lead {
      font-size: 16.5px;
    }

    .console-facts li + li::before {
      margin: 0 7px;
    }

    .support-block {
      padding: 16px;
    }

    .support-block p {
      font-size: 13.5px;
    }
  }
</style>
