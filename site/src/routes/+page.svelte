<script lang="ts">
  import {
    ArrowRight,
    ArrowUpRight,
    Box,
    Check,
    ChevronDown,
    Download,
    Layers,
    ScanSearch,
    ShieldCheck,
    SlidersHorizontal,
    Terminal
  } from '@lucide/svelte';
  import { assetUrl, href } from '#lib/config/site';
  import { CONTRIBUTING_URL, DEMO_COMMAND } from '#lib/content/constants';
  import { buildHeroTraces } from '#lib/demo/content';
  import CopyButton from '#lib/components/CopyButton.svelte';
  import DecisionTrace from '#lib/components/DecisionTrace.svelte';
  import HttpComparison from '#lib/components/HttpComparison.svelte';
  import Seo from '#lib/components/Seo.svelte';

  let activeTraceId = $state<'socks5' | 'https'>('socks5');
  const traces = buildHeroTraces();
  const activeTrace = $derived(traces.find((trace) => trace.id === activeTraceId) ?? traces[0]);

  const pipeline = [
    {
      title: 'Capture',
      text: 'PCAP or live traffic',
      icon: Box,
      tone: 'accent'
    },
    {
      title: 'Reassemble',
      text: 'Fragments and streams',
      icon: Layers,
      tone: 'accent'
    },
    {
      title: 'Inspect',
      text: 'Protocol evidence',
      icon: ScanSearch,
      tone: 'accent'
    },
    {
      title: 'Match',
      text: 'Policy and confidence',
      icon: SlidersHorizontal,
      tone: 'accent'
    },
    {
      title: 'Decide',
      text: 'Record or enforce',
      icon: ShieldCheck,
      tone: 'threshold'
    }
  ];

  const runModes = [
    {
      name: 'Offline PCAP inspection',
      command: 'axion inspect --pcap FILE',
      input: 'A pcap or pcapng file, or an embedded sample in the console.',
      privilege: 'None — ordinary user.',
      drop: 'No. Offline analysis is always monitor-only and the workbench is read-only.'
    },
    {
      name: 'Passive monitoring',
      command: 'axion start --mode monitor',
      input: 'A live interface through AF_PACKET or libpcap.',
      privilege: 'root or CAP_NET_RAW for live capture.',
      drop: 'No. Rules and built-in checks produce verdicts and events, but packets are never modified.'
    },
    {
      name: 'Inline NFQUEUE',
      command: 'axion start --mode enforce',
      input: 'Packets queued by operator-installed nftables queue rules.',
      privilege: 'root or CAP_NET_ADMIN, plus nftables.',
      drop: 'Yes — only when inline enforcement is active and dry run is off.'
    }
  ];

  const faqs = [
    {
      q: 'Does Axion run on Linux only?',
      a: 'Yes. The prepared Axion 2.1.0 one-file installer targets Linux x86_64 and aarch64 and defaults to Quick Monitor (passive capture, loopback console, generated token of at least 12 characters, blocking off), with root-only snapshots in /var/lib/axion-install-backups outside the service-writable state directory; the latest published v1.0.0 archives target the same platforms. Live capture uses AF_PACKET or libpcap, and inline enforcement uses NFQUEUE with nftables queue rules. Offline inspection, the local demo and the embedded console are ordinary userspace tools.'
    },
    {
      q: 'Do I need root to inspect traffic?',
      a: 'Not for offline analysis or the isolated demo: axion inspect --pcap FILE and axion demo need no special privileges. Live passive capture needs root or CAP_NET_RAW; NFQUEUE needs root or CAP_NET_ADMIN. Axion itself does not install firewall rules — see the deployment guide.',
      links: [{ label: 'Deployment guide', path: '/docs/deployment/' }]
    },
    {
      q: 'Can Axion read encrypted traffic?',
      a: 'No application payload inside TLS, QUIC or encrypted proxy tunnels. Axion can use visible handshake metadata such as TLS SNI and ALPN, QUIC Initial packets (decrypted with public initial keys), and cleartext HTTP or DNS. ECH, DoH/DoT and TLS-wrapped VLESS, Trojan, VMess or REALITY stay opaque. Structured findings carry per-finding confidence/stage/limitations; weak heuristics for VMess, REALITY and XTLS never auto-block. An explicit endpoint policy can deny a dedicated enrolled endpoint, but it earns no protocol-detection credit.',
      links: [{ label: 'Detection methodology and limits', path: '/docs/detection/' }]
    },
    {
      q: 'Does the operator console need Node.js or an internet connection?',
      a: 'No. The Svelte 5 console is compiled into the Rust binary with rust-embed and served from the same listener as the management API (default 127.0.0.1:8787). Production binaries make no external asset requests. Node.js is only a development tool for the frontend.'
    },
    {
      q: 'Do these public examples use my traffic or a live server?',
      a: 'No. Every example on this site runs in your browser from synthetic fixtures copied from Axion’s repository tests. The site is static, makes no API calls, captures nothing and never asks for a management token. Inspect your own traffic only on a host you control with the installed binary.'
    },
    {
      q: 'Why does a DROP say simulated?',
      a: 'Demo playback uses a private monitor-only engine with can_enforce set to false. The real rule engine decides DROP, but passive monitoring never alters packets, so nothing is discarded. Actual dropping requires configured inline NFQUEUE enforcement on Linux with dry run off.',
      links: [{ label: 'Deployment and enforcement', path: '/docs/deployment/' }]
    }
  ];
</script>

<Seo
  title="Axion — Deep packet inspection for Linux"
  description="Axion traces traffic from the first packet to the rule that matched. Inspect a capture, test a policy in the browser and decide when to enforce it. Open source, GPL-3.0-only."
  path="/"
/>

<div class="home">
  <section class="hero">
    <div class="container hero-grid">
      <div class="hero-copy">
        <p class="eyebrow">
          <span class="eyebrow-line" aria-hidden="true"></span>
          Deep packet inspection for Linux
        </p>
        <h1 class="hero-title">
          <span class="hero-line">See why a flow</span>
          <span class="hero-line">was flagged.</span>
        </h1>
        <p class="hero-lead">
          Axion traces traffic from the first packet to the rule that matched. Inspect a capture, test a policy
          and decide when to enforce it.
        </p>
        <div class="hero-actions">
          <a class="btn btn-primary hero-btn" href={activeTrace.trafficHref}>
            Explore the demo
            <ArrowRight size={17} strokeWidth={2} aria-hidden="true" />
          </a>
          <a class="btn btn-secondary hero-btn" href={href('/download/')}>
            <Download size={17} strokeWidth={1.9} aria-hidden="true" />
            Download for Linux
          </a>
        </div>
        <ul class="hero-meta" aria-label="Product facts">
          <li>Rust</li>
          <li>Embedded console</li>
          <li>GPL-3.0-only</li>
        </ul>
      </div>

      <div class="hero-visual">
        <DecisionTrace traces={traces} bind:activeId={activeTraceId} />
      </div>
    </div>
  </section>

  <section class="section section--strip pipeline-section" aria-labelledby="pipeline-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="pipeline-heading">From packet to verdict</h2>
        <a class="link-arrow" href={href('/docs/architecture/')}>
          Read the architecture guide
          <ArrowRight size={16} strokeWidth={1.9} aria-hidden="true" />
        </a>
      </div>

      <ol class="pipeline" aria-label="Packet-to-verdict sequence">
        {#each pipeline as item, index (item.title)}
          {@const Icon = item.icon}
          <li class="pipeline-step">
            <div class="pipe-icon pipe-icon--{item.tone}">
              <Icon size={21} strokeWidth={1.75} aria-hidden="true" />
            </div>
            {#if index < pipeline.length - 1}
              <span class="pipe-connector" aria-hidden="true"></span>
            {/if}
            <h3>{item.title}</h3>
            <p>{item.text}</p>
          </li>
        {/each}
      </ol>
    </div>
  </section>

  <section class="section evidence-section" aria-labelledby="evidence-heading">
    <div class="container evidence-grid">
      <figure class="evidence-figure">
        <div class="evidence-shot">
          <img
            src={assetUrl('console/decision-trace-crop.png')}
            width="834"
            height="640"
            loading="lazy"
            decoding="async"
            alt="Axion operator console Decision Trace drawer for a SOCKS5 flow showing the matched rule block-plaintext-proxies, 97% confidence, proxy score 0.97, observed evidence and a DROP verdict marked not enforced in monitor dry-run mode."
          />
        </div>
        <figcaption>
          Real console screenshot under a demo policy: custom rule <code>block-plaintext-proxies</code>, DROP not
          enforced (monitor · dry run).
        </figcaption>
      </figure>

      <div class="evidence-copy">
        <p class="eyebrow"><span class="eyebrow-line" aria-hidden="true"></span> Investigation</p>
        <h2 id="evidence-heading">Follow a decision back to the evidence.</h2>
        <p class="section-lead">
          Selecting a flow opens a Decision Trace with the exact rule that matched, the evidence behind it, the
          confidence score and whether the verdict was actually enforced. Here the custom rule
          <code>block-plaintext-proxies</code> matched a SOCKS5 request at 0.97 proxy confidence, and the console
          shows DROP as not enforced because the instance is in monitor · dry run.
        </p>
        <ul class="evidence-points">
          <li><Check size={15} strokeWidth={2.1} aria-hidden="true" /><span>The matched rule and precedence step, not just an action.</span></li>
          <li><Check size={15} strokeWidth={2.1} aria-hidden="true" /><span>Observed evidence separated from derived scores and categories.</span></li>
          <li><Check size={15} strokeWidth={2.1} aria-hidden="true" /><span>Enforcement provenance, plus what the finding does not prove.</span></li>
        </ul>
        <p class="evidence-caveat">
          The standalone SOCKS5 walkthrough on this site uses the default built-in rule
          <code>builtin:auto-block-proxy</code>. Each screenshot on the console tour keeps its own policy context.
        </p>
        <a class="link-arrow" href={href('/console/')}>
          Take the console tour
          <ArrowRight size={16} strokeWidth={1.9} aria-hidden="true" />
        </a>
      </div>
    </div>
  </section>

  <section class="section section--strip policy-section" aria-labelledby="policy-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="policy-heading">Same request, different policy</h2>
        <p>
          One HTTP request, two built-in demo profiles. Switch in place and watch only the policy-dependent
          fields change — the request, the monitor mode and the actual effect do not.
        </p>
      </div>

      <HttpComparison context="home" demoLink={true} showContextNote={true} />

      <div class="policy-studio">
        <h3>Where Policy Studio fits</h3>
        <p>
          In the real console, Policy Studio turns policy changes into a reviewable workflow:
        </p>
        <ol class="policy-steps">
          <li><span class="step-tag mono">01</span><div><strong>Lint</strong><span>Flag disabled rules, catch-alls, shadowed matchers and allow-override interactions.</span></div></li>
          <li><span class="step-tag mono">02</span><div><strong>Simulate</strong><span>Evaluate the draft in isolation against retained flows, an embedded fixture or a PCAP job.</span></div></li>
          <li><span class="step-tag mono">03</span><div><strong>Review the diff</strong><span>Compare current and draft actions per flow, then validate and compile.</span></div></li>
          <li><span class="step-tag mono">04</span><div><strong>Apply with a backup</strong><span>Swap atomically with optimistic concurrency; invalid drafts leave the active policy untouched.</span></div></li>
        </ol>
        <p class="policy-studio-note">
          Rules can carry an optional <code>expires_ms</code> (UI "Expires at") for time-limited blocks or temporary
          ALLOW exceptions; expired rules are skipped with a Decision Trace "rule expired" step. Raw TOML apply
          opens a confirmation modal listing changed sections/warnings, and arming <code>mode = "enforce"</code>
          with <code>dry_run = false</code> requires a dedicated danger confirmation. The comparison above is a
          curated example and is kept separate from those operator controls. There is no Apply button here.
          <a class="link-subtle" href={href('/console/')}>See the console tour</a>
          or read the <a class="link-subtle" href={href('/docs/console/#policies')}>Policy Studio guide</a>.
        </p>
      </div>
    </div>
  </section>

  <section class="section run-section" aria-labelledby="run-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="run-heading">Choose how to run Axion</h2>
        <p>
          The same engine, three operating postures. Only configured inline enforcement with dry run off can
          discard traffic.
        </p>
      </div>

      <div class="run-table-wrap run-table-desktop">
        <table class="run-table">
          <caption class="sr-only">Comparison of Axion run modes, inputs, privileges and ability to drop packets</caption>
          <thead>
            <tr>
              <th scope="col">Mode</th>
              <th scope="col">Input</th>
              <th scope="col">Privilege</th>
              <th scope="col">Can drop packets?</th>
            </tr>
          </thead>
          <tbody>
            {#each runModes as mode (mode.name)}
              <tr>
                <th scope="row">
                  <span class="run-mode">{mode.name}</span>
                  <code>{mode.command}</code>
                </th>
                <td>{mode.input}</td>
                <td>{mode.privilege}</td>
                <td>{mode.drop}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>

      <ul class="run-cards-mobile" aria-label="Axion run modes">
        {#each runModes as mode (mode.name)}
          <li class="run-card">
            <h3>{mode.name}</h3>
            <code>{mode.command}</code>
            <dl>
              <div><dt>Input</dt><dd>{mode.input}</dd></div>
              <div><dt>Privilege</dt><dd>{mode.privilege}</dd></div>
              <div><dt>Can drop packets?</dt><dd>{mode.drop}</dd></div>
            </dl>
          </li>
        {/each}
      </ul>

      <div class="run-notes">
        <div class="run-callout">
          <ShieldCheck size={18} strokeWidth={1.8} aria-hidden="true" />
          <p>
            <strong>Only configured inline enforcement with dry run off can discard traffic.</strong>
            Passive monitoring records verdicts; the isolated demo and offline inspection never touch packets.
            Axion does not install nftables rules itself — rules must queue matching traffic to Axion’s NFQUEUE.
          </p>
        </div>
        <p class="run-timing">
          Classification can occur after earlier packets have passed. NFQUEUE verdicts are per packet, so initial
          fragments or the first payload packets can already be accepted before a later packet completes the
          picture. Use nftables or conntrack defragmentation where strict fragment policy matters.
          <a class="link-arrow inline-link" href={href('/docs/deployment/')}>
            Read the deployment guide
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </p>
      </div>
    </div>
  </section>

  <section class="section section--strip local-section" aria-labelledby="local-heading">
    <div class="container local-grid">
      <div class="local-copy">
        <h2 id="local-heading">Try it locally</h2>
        <p>
          One command starts the isolated demo server at <code>http://127.0.0.1:8787/</code>. It replays embedded
          fixtures through the real parser, classifier and rule engine in monitor mode — no root, capture
          privilege, firewall change or account.
        </p>
        <div class="local-links">
          <a class="link-arrow" href={href('/download/#run-locally')}>
            Full installation and verification
            <ArrowRight size={16} strokeWidth={1.9} aria-hidden="true" />
          </a>
          <a class="link-subtle local-contrib" href={CONTRIBUTING_URL} target="_blank" rel="noopener noreferrer">
            Contribution guide
            <ArrowUpRight size={13} strokeWidth={1.9} aria-hidden="true" />
          </a>
        </div>
      </div>

      <div class="local-demo">
        <div class="demo-label mono">For an extracted Linux release archive</div>
        <div class="demo-command">
          <Terminal size={18} strokeWidth={1.8} aria-hidden="true" />
          <code>{DEMO_COMMAND}</code>
          <CopyButton text={DEMO_COMMAND} label="Copy command" copiedLabel="Copied" variant="code" />
        </div>
        <p class="demo-hint">
          Open <code>http://127.0.0.1:8787/</code>, choose SOCKS5 Proxy Detection and look for a simulated DROP.
          Stop the server with <kbd class="kbd">Ctrl</kbd>+<kbd class="kbd">C</kbd>.
        </p>
      </div>
    </div>
  </section>

  <section class="section faq-section" aria-labelledby="faq-heading">
    <div class="container faq-layout">
      <div class="faq-intro">
        <h2 id="faq-heading">Questions operators ask</h2>
        <p>Short answers grounded in what the engine observes and what a Linux deployment requires.</p>
      </div>

      <div class="faq-list">
        {#each faqs as item (item.q)}
          <details class="faq-item">
            <summary>
              <span>{item.q}</span>
              <ChevronDown class="faq-chevron" size={18} strokeWidth={1.9} aria-hidden="true" />
            </summary>
            <div class="faq-answer">
              <p>{item.a}</p>
              {#if item.links}
                <p class="faq-links">
                  {#each item.links as link (link.path)}
                    <a class="link-arrow" href={href(link.path)}>
                      {link.label}
                      <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" />
                    </a>
                  {/each}
                </p>
              {/if}
            </div>
          </details>
        {/each}
      </div>
    </div>
  </section>
</div>

<style>
  .home {
    background: var(--bg);
  }

  /* Hero */
  .hero {
    position: relative;
    overflow: hidden;
    padding-top: clamp(48px, min(7.2vw, 11vh), 104px);
    padding-bottom: clamp(56px, 7vw, 104px);
  }

  .hero-grid {
    display: grid;
    grid-template-columns: minmax(0, 540fr) minmax(0, 606fr);
    gap: clamp(32px, 3.75vw, 54px);
    align-items: start;
  }

  .hero-copy {
    min-width: 0;
    padding-top: 14px;
  }

  .hero-title {
    margin-top: 22px;
    font-size: var(--display);
    font-weight: 600;
    line-height: 1.04;
    letter-spacing: -0.045em;
    color: var(--text);
  }

  .hero-line {
    display: block;
  }

  .hero-lead {
    margin-top: 28px;
    max-width: 460px;
    color: var(--body);
    font-size: var(--lead);
    line-height: 1.56;
  }

  .hero-actions {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin-top: 29px;
  }

  .hero-btn {
    min-height: 50px;
    padding: 0 21px;
    font-size: 15px;
  }

  .hero-meta {
    list-style: none;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px 0;
    margin-top: 31px;
    font-family: var(--mono);
    font-size: 13px;
    line-height: 1.5;
    color: var(--secondary);
  }

  .hero-meta li {
    display: inline-flex;
    align-items: center;
  }

  .hero-meta li + li::before {
    content: '·';
    margin: 0 10px;
    color: var(--secondary);
  }

  .hero-visual {
    position: relative;
    min-width: 0;
  }

  .hero-visual::before {
    content: '';
    position: absolute;
    inset: -80px -110px -50px -30px;
    background-image: radial-gradient(circle, rgba(110, 168, 255, 0.22) 1px, transparent 1.2px);
    background-size: 20px 20px;
    -webkit-mask-image: radial-gradient(ellipse 58% 60% at 55% 48%, rgba(0, 0, 0, 0.95) 0%, rgba(0, 0, 0, 0.55) 44%, transparent 76%);
    mask-image: radial-gradient(ellipse 58% 60% at 55% 48%, rgba(0, 0, 0, 0.95) 0%, rgba(0, 0, 0, 0.55) 44%, transparent 76%);
    pointer-events: none;
    z-index: 0;
  }

  .hero-visual :global(.decision-trace) {
    position: relative;
    z-index: 1;
  }

  /* Pipeline */
  .pipeline-section {
    padding-block: clamp(30px, 2.7vw, 39px) clamp(44px, 4.8vw, 68px);
  }

  .pipeline-section .section-head {
    margin-bottom: 18px;
  }

  .pipeline {
    list-style: none;
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 0;
  }

  .pipeline-step {
    position: relative;
    min-width: 0;
    padding-right: 20px;
  }

  .pipe-icon {
    display: grid;
    place-items: center;
    width: 46px;
    height: 46px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
    color: var(--accent);
  }

  .pipe-icon--threshold {
    color: var(--threshold);
  }

  .pipe-connector {
    position: absolute;
    top: 23px;
    left: 58px;
    right: 10px;
    height: 1px;
    background: linear-gradient(90deg, var(--edge), rgba(43, 61, 86, 0.35));
  }

  .pipe-connector::after {
    content: '';
    position: absolute;
    right: 0;
    top: -3px;
    width: 7px;
    height: 7px;
    border-top: 1px solid var(--edge);
    border-right: 1px solid var(--edge);
    transform: rotate(45deg);
  }

  .pipeline-step h3 {
    margin-top: 16px;
    font-size: 15.5px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: var(--text);
  }

  .pipeline-step p {
    margin-top: 5px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.5;
  }

  /* Evidence */
  .evidence-section {
    padding-block: clamp(56px, 6.6vw, 98px);
  }

  .evidence-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.04fr) minmax(0, 0.96fr);
    gap: clamp(32px, 4.6vw, 68px);
    align-items: center;
  }

  .evidence-figure {
    margin: 0;
    min-width: 0;
  }

  .evidence-shot {
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--strip);
    overflow: hidden;
    box-shadow: var(--shadow-panel);
  }

  .evidence-shot img {
    display: block;
    width: 100%;
    height: auto;
  }

  .evidence-figure figcaption {
    margin-top: 11px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .evidence-figure figcaption code,
  .evidence-copy code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 5px;
    overflow-wrap: anywhere;
  }

  .evidence-copy h2,
  .local-copy h2,
  .faq-intro h2 {
    margin-top: 14px;
    font-size: var(--h2);
    line-height: 1.08;
    letter-spacing: -0.03em;
  }

  .section-lead {
    margin-top: 16px;
    color: var(--body);
    font-size: 16.5px;
    line-height: 1.62;
  }

  .evidence-points {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 9px;
    margin-top: 18px;
  }

  .evidence-points li {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    color: var(--text);
    font-size: 14.5px;
    line-height: 1.55;
  }

  .evidence-points :global(svg) {
    flex: none;
    margin-top: 3px;
    color: var(--accent);
  }

  .evidence-caveat {
    margin-top: 16px;
    padding: 11px 13px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.6;
  }

  .evidence-copy .link-arrow {
    margin-top: 18px;
  }

  /* Policy comparison */
  .policy-section .section-head p {
    margin-top: 0;
    max-width: 470px;
    font-size: 15.5px;
  }

  .policy-studio {
    margin-top: clamp(24px, 3vw, 36px);
    padding-top: 26px;
    border-top: 1px solid var(--border);
  }

  .policy-studio h3 {
    font-size: 19px;
    letter-spacing: -0.015em;
  }

  .policy-studio > p {
    margin-top: 8px;
    color: var(--body);
    font-size: 14.5px;
    line-height: 1.6;
    max-width: 720px;
  }

  .policy-steps {
    list-style: none;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px 20px;
    margin-top: 18px;
  }

  .policy-steps li {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-width: 0;
  }

  .step-tag {
    flex: none;
    padding-top: 1px;
    color: var(--accent);
    font-size: 11.5px;
    font-weight: 500;
    line-height: 1.5;
  }

  .policy-steps strong {
    display: block;
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    line-height: 1.4;
  }

  .policy-steps span {
    display: block;
    margin-top: 3px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .policy-studio-note {
    margin-top: 18px;
    color: var(--secondary);
    font-size: 13.5px;
    line-height: 1.65;
  }

  .policy-studio-note .link-subtle {
    margin-inline: 2px;
  }

  /* Run modes */
  .run-section .section-head p {
    margin-top: 0;
  }

  .run-table-wrap {
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
    overflow-x: auto;
  }

  .run-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
    line-height: 1.55;
  }

  .run-table th,
  .run-table td {
    padding: 14px 16px;
    text-align: left;
    vertical-align: top;
    border-top: 1px solid var(--border);
  }

  .run-table thead th {
    border-top: 0;
    background: var(--strip);
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    white-space: nowrap;
  }

  .run-table tbody th {
    width: 27%;
    min-width: 190px;
    font-weight: 500;
    color: var(--text);
  }

  .run-mode {
    display: block;
    font-size: 14.5px;
    font-weight: 600;
    color: var(--text);
  }

  .run-table code,
  .run-card code {
    display: inline-block;
    margin-top: 5px;
    color: var(--accent-hover);
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.5;
    overflow-wrap: anywhere;
  }

  .run-table td {
    color: var(--body);
  }

  .run-table tbody td:last-child {
    color: var(--text);
  }

  .run-cards-mobile {
    display: none;
    list-style: none;
    flex-direction: column;
    gap: 12px;
  }

  .run-card {
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
  }

  .run-card h3 {
    font-size: 15.5px;
  }

  .run-card dl {
    margin: 12px 0 0;
  }

  .run-card dl > div {
    display: grid;
    grid-template-columns: minmax(90px, 0.6fr) minmax(0, 1.4fr);
    gap: 10px;
    padding: 8px 0;
    border-top: 1px solid rgba(29, 42, 59, 0.72);
  }

  .run-card dt {
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.5;
  }

  .run-card dd {
    margin: 0;
    color: var(--body);
    font-size: 13px;
    line-height: 1.55;
  }

  .run-notes {
    display: grid;
    grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
    gap: 16px 28px;
    align-items: start;
    margin-top: 20px;
  }

  .run-callout {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 13px 14px;
    border: 1px solid var(--border);
    border-left: 3px solid var(--threshold);
    border-radius: 9px;
    background: var(--strip);
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.6;
  }

  .run-callout :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .run-callout strong {
    color: var(--text);
    font-weight: 600;
  }

  .run-timing {
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.62;
  }

  .inline-link {
    margin-top: 8px;
    font-size: 13.5px;
    display: flex;
    width: fit-content;
  }

  /* Try locally */
  .local-section {
    padding-block: clamp(52px, 6.2vw, 92px);
  }

  .local-grid {
    display: grid;
    grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.1fr);
    gap: clamp(28px, 4.5vw, 64px);
    align-items: center;
  }

  .local-copy h2 {
    margin-top: 0;
  }

  .local-copy > p {
    margin-top: 14px;
    color: var(--body);
    font-size: 16px;
    line-height: 1.62;
  }

  .local-copy code {
    font-family: var(--mono);
    font-size: 0.9em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 5px;
    white-space: nowrap;
  }

  .local-links {
    display: flex;
    align-items: center;
    gap: 12px 22px;
    flex-wrap: wrap;
    margin-top: 20px;
  }

  .local-contrib {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 13.5px;
  }

  .local-demo {
    min-width: 0;
    padding: 18px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--panel);
    box-shadow: var(--shadow-panel);
  }

  .demo-label {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.09em;
    text-transform: uppercase;
  }

  .demo-command {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 10px;
    padding: 13px 14px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--bg);
    color: var(--accent);
  }

  .demo-command code {
    flex: 1;
    min-width: 120px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 16px;
    font-weight: 500;
    overflow-wrap: anywhere;
  }

  .demo-hint {
    margin-top: 12px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.65;
  }

  .demo-hint code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--body);
    overflow-wrap: anywhere;
  }

  .demo-hint .kbd + .kbd {
    margin-left: 2px;
  }

  /* FAQ */
  .faq-section {
    padding-block: clamp(56px, 6.4vw, 96px) clamp(64px, 7vw, 108px);
  }

  .faq-layout {
    display: grid;
    grid-template-columns: minmax(0, 0.74fr) minmax(0, 1.26fr);
    gap: clamp(28px, 5vw, 72px);
    align-items: start;
  }

  .faq-intro h2 {
    margin-top: 0;
  }

  .faq-intro p {
    margin-top: 14px;
    color: var(--body);
    font-size: 15.5px;
    line-height: 1.62;
    max-width: 360px;
  }

  .faq-list {
    border-top: 1px solid var(--border);
  }

  .faq-item {
    border-bottom: 1px solid var(--border);
  }

  .faq-item summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    min-height: 58px;
    padding: 14px 2px;
    color: var(--text);
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.01em;
    line-height: 1.4;
    cursor: pointer;
    list-style: none;
  }

  .faq-item summary::-webkit-details-marker {
    display: none;
  }

  .faq-item summary:hover {
    color: var(--accent-hover);
  }

  :global(.faq-chevron) {
    flex: none;
    color: var(--secondary);
    transition: transform var(--motion-change) var(--easing);
  }

  .faq-item[open] :global(.faq-chevron) {
    transform: rotate(180deg);
    color: var(--accent);
  }

  .faq-answer {
    padding: 0 2px 18px;
    max-width: 680px;
  }

  .faq-answer p {
    color: var(--body);
    font-size: 14.5px;
    line-height: 1.68;
  }

  .faq-links {
    margin-top: 8px;
  }

  .faq-links .link-arrow {
    font-size: 13.5px;
  }

  @media (max-width: 1080px) {
    .policy-steps {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 16px 24px;
    }
  }

  @media (max-width: 1000px) {
    .hero-grid {
      grid-template-columns: minmax(0, 1fr);
      gap: 40px;
    }

    .hero-copy {
      padding-top: 0;
    }

    .hero-lead {
      max-width: 560px;
    }

    .hero-visual::before {
      inset: -22px -18px;
    }

    .evidence-grid,
    .local-grid,
    .faq-layout {
      grid-template-columns: minmax(0, 1fr);
      gap: 28px;
    }

    .evidence-copy {
      max-width: 640px;
    }

    .faq-intro p {
      max-width: 560px;
    }

    .run-notes {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  @media (max-width: 820px) {
    .pipeline {
      grid-template-columns: minmax(0, 1fr);
      gap: 0;
    }

    .pipeline-step {
      position: relative;
      padding: 0 0 22px 58px;
    }

    .pipeline-step:last-child {
      padding-bottom: 0;
    }

    .pipe-icon {
      position: absolute;
      left: 0;
      top: 0;
      width: 42px;
      height: 42px;
    }

    .pipe-connector {
      top: 50px;
      left: 20.5px;
      right: auto;
      bottom: 6px;
      width: 1px;
      height: auto;
      background: linear-gradient(180deg, var(--edge), rgba(43, 61, 86, 0.3));
    }

    .pipe-connector::after {
      right: auto;
      left: -3px;
      top: auto;
      bottom: 0;
      transform: rotate(135deg);
    }

    .pipeline-step h3 {
      margin-top: 1px;
    }

    .run-table-desktop {
      display: none;
    }

    .run-cards-mobile {
      display: flex;
    }
  }

  @media (max-width: 760px) {
    .hero {
      padding-top: 34px;
      padding-bottom: 47px;
    }

    .hero-title {
      margin-top: 22px;
    }

    .hero-lead {
      margin-top: 19px;
      font-size: 17px;
      line-height: 1.55;
    }

    .hero-actions {
      margin-top: 23px;
      gap: 10px;
    }

    .hero-actions .btn-primary {
      padding-inline: 15px;
    }

    .hero-actions .btn-secondary {
      padding-inline: 10px;
    }

    .hero-btn {
      min-height: 46px;
      padding: 0 12px;
      font-size: 14px;
      gap: 6px;
    }

    .hero-meta {
      margin-top: 24px;
      font-size: 11.5px;
    }

    .hero-meta li + li::before {
      content: '/';
      margin: 0 8px;
    }

    .hero-visual::before {
      inset: -18px -14px;
    }

    .section {
      padding-block: 52px;
    }

    .section-head {
      margin-bottom: 26px;
      align-items: flex-start;
    }

    .section-head h2 {
      max-width: none;
    }

    .policy-steps {
      grid-template-columns: minmax(0, 1fr);
      gap: 14px;
    }

    .evidence-copy h2,
    .local-copy h2,
    .faq-intro h2 {
      font-size: clamp(28px, 8.2vw, 34px);
    }

    .evidence-shot {
      border-radius: 10px;
    }

    .policy-studio {
      padding-top: 22px;
    }

    .local-demo {
      padding: 14px;
    }

    .demo-command code {
      font-size: 15px;
    }

    .faq-item summary {
      min-height: 54px;
      font-size: 15px;
      padding: 12px 0;
    }
  }

  @media (max-width: 380px) {
    .hero-actions {
      flex-direction: column;
      align-items: stretch;
    }

    .hero-btn {
      width: 100%;
    }

    .run-card dl > div {
      grid-template-columns: minmax(0, 1fr);
      gap: 2px;
    }
  }
</style>
