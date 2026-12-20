<script lang="ts">
  import { ArrowUpRight, LockKeyhole } from '@lucide/svelte';
  import Logo from './Logo.svelte';
  import { footerGroups, href, site } from '#lib/config/site';
  import repoMeta from '#lib/content/generated/repo.json';
</script>

<footer class="site-footer">
  <div class="container">
    <div class="footer-top">
      <div class="footer-brand">
        <a class="footer-logo" href={href('/')} aria-label="Axion home">
          <Logo size={28} />
        </a>
        <p class="footer-blurb">
          Open-source deep packet inspection and Linux traffic enforcement in Rust, with a self-hosted
          operator console.
        </p>
        <p class="footer-meta mono">Rust · Embedded console · GPL-3.0-only</p>
        <div class="footer-security">
          <LockKeyhole size={16} strokeWidth={1.75} aria-hidden="true" />
          <p>
            Report security issues privately via
            <a href={repoMeta.links.securityAdvisories} target="_blank" rel="noopener noreferrer">GitHub Security Advisories</a>
            or the instructions in
            <a href={repoMeta.links.security} target="_blank" rel="noopener noreferrer">SECURITY.md</a>. Never open a public issue for a vulnerability.
          </p>
        </div>
      </div>

      <div class="footer-groups">
        {#each footerGroups as group (group.title)}
          <div class="footer-group">
            <h2 class="footer-heading">{group.title}</h2>
            <ul>
              {#each group.links as link (link.label)}
                <li>
                  {#if link.external}
                    <a href={link.path} target="_blank" rel="noopener noreferrer">
                      <span>{link.label}</span>
                      <ArrowUpRight size={13} strokeWidth={1.75} aria-hidden="true" />
                    </a>
                  {:else}
                    <a href={href(link.path)}>{link.label}</a>
                  {/if}
                </li>
              {/each}
            </ul>
          </div>
        {/each}
      </div>
    </div>

    <div class="footer-bottom">
      <p>Axion is free software under GPL-3.0-only. This site is static, makes no tracking calls and needs no account.</p>
      <p class="footer-bottom-links">
        <a href={href('/releases/')}>Releases</a>
        <span aria-hidden="true">·</span>
        <a href={href('/docs/')}>Documentation</a>
        <span aria-hidden="true">·</span>
        <a href={href('/download/')}>Download</a>
      </p>
    </div>
  </div>
</footer>

<style>
  .site-footer {
    background: var(--strip);
    border-top: 1px solid var(--border);
    padding: clamp(40px, 5vw, 60px) 0 26px;
    color: var(--secondary);
  }

  .footer-top {
    display: grid;
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 2.2fr);
    gap: clamp(28px, 4vw, 64px);
    padding-bottom: 36px;
  }

  .footer-brand {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 12px;
    max-width: 380px;
  }

  .footer-logo {
    display: inline-flex;
    border-radius: 6px;
    padding: 2px 0;
  }

  .footer-blurb {
    color: var(--body);
    font-size: 14.5px;
    line-height: 1.55;
  }

  .footer-meta {
    font-size: 12px;
    color: var(--secondary);
    letter-spacing: 0.01em;
  }

  .footer-security {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    margin-top: 4px;
    padding: 11px 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--panel);
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .footer-security :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .footer-security a {
    color: var(--accent);
    text-decoration: underline;
    text-decoration-color: rgba(110, 168, 255, 0.4);
    text-underline-offset: 2px;
  }

  .footer-groups {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 24px;
  }

  .footer-heading {
    margin: 0 0 12px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 11.5px;
    font-weight: 500;
    letter-spacing: 0.12em;
    text-transform: uppercase;
  }

  .footer-group ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .footer-group a {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    min-height: 32px;
    padding: 4px 0;
    color: var(--body);
    font-size: 14px;
    line-height: 1.4;
    text-decoration: none;
    transition: color var(--motion-quick) var(--easing);
  }

  .footer-group a:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .footer-group a :global(svg) {
    flex: none;
    color: var(--secondary);
  }

  .footer-bottom {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px 24px;
    flex-wrap: wrap;
    padding-top: 20px;
    border-top: 1px solid var(--border);
    font-size: 12.5px;
    color: var(--secondary);
    line-height: 1.5;
  }

  .footer-bottom-links {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .footer-bottom-links a {
    color: var(--secondary);
    text-decoration: none;
    padding: 4px 2px;
  }

  .footer-bottom-links a:hover {
    color: var(--accent-hover);
    text-decoration: underline;
  }

  @media (max-width: 960px) {
    .footer-top {
      grid-template-columns: minmax(0, 1fr);
    }

    .footer-brand {
      max-width: 560px;
    }
  }

  @media (max-width: 680px) {
    .footer-groups {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 24px 20px;
    }

    .footer-group:last-child {
      grid-column: 1 / -1;
    }

    .footer-group a {
      min-height: 40px;
    }
  }

  @media (max-width: 360px) {
    .footer-groups {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
