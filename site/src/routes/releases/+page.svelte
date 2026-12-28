<script lang="ts">
  import { ArrowRight, ArrowUpRight, Download, FileText, Info, ShieldCheck } from '@lucide/svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import repoMeta from '#lib/content/generated/repo.json';
  import {
    formatBytes,
    formatDateLong,
    releaseModel,
    sourceAheadOfRelease,
    sourceVersion
  } from '#lib/content/releases';

  const model = releaseModel;
  const sourceLabel =
    model.source === 'live'
      ? `Live GitHub Releases data · fetched ${model.checkedLabel}`
      : model.source === 'snapshot'
        ? `Verified snapshot · checked ${formatDateLong(model.checkedAt)}`
        : 'Release data unavailable';
  const stableCountLabel = `${model.stable.length} stable release${model.stable.length === 1 ? '' : 's'}`;
</script>

<Seo
  title="Releases | Axion"
  description="Published Axion releases newest first: tags, dates, factual summaries, validated Linux x86_64 and aarch64 archives, SHA256SUMS, full GitHub release links, upgrade guidance and development changelog notes."
  path="/releases/"
/>

<div class="releases-page">
  <section class="releases-hero">
    <div class="container">
      <p class="eyebrow">
        <span class="eyebrow-line" aria-hidden="true"></span>
        Published builds
      </p>
      <h1>Releases</h1>
      <p class="releases-lead">
        Published Axion releases appear newest first with their tags, dates, assets and links to the full GitHub
        release. Development changes stay separate from published binaries.
      </p>
      <div class="source-status">
        <span class="status-dot" aria-hidden="true"></span>
        <span>{sourceLabel}</span>
        <span class="status-sep" aria-hidden="true">·</span>
        <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">Complete history on GitHub</a>
      </div>
    </div>
  </section>

  <section class="section releases-section" aria-labelledby="releases-heading">
    <div class="container releases-layout">
      <div class="releases-main">
        <div class="main-head">
          <h2 id="releases-heading">Stable releases</h2>
          <span class="count-label mono">{model.failed ? 'Unavailable' : stableCountLabel}</span>
        </div>

        {#if model.failed}
          <div class="data-notice" role="status">
            <Info size={18} strokeWidth={1.8} aria-hidden="true" />
            <div>
              <strong>Release data could not be read.</strong>
              <p>
                The bundled release manifest did not pass validation, so no release cards are rendered here. See
                <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">published releases on GitHub</a>
                or <a href={href('/download/#build-from-source')}>build from source</a>.
              </p>
            </div>
          </div>
        {:else if model.releases.length === 0}
          <div class="data-notice" role="status">
            <Info size={18} strokeWidth={1.8} aria-hidden="true" />
            <div>
              <strong>No published releases are listed in this data.</strong>
              <p>
                Check the
                <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">complete release history on GitHub</a>.
                You can still <a href={href('/download/#build-from-source')}>build from source</a>.
              </p>
            </div>
          </div>
        {:else if model.stable.length === 0}
          <div class="data-notice" role="status">
            <Info size={18} strokeWidth={1.8} aria-hidden="true" />
            <div>
              <strong>No stable release is listed.</strong>
              <p>
                Only pre-release entries are present below. They are not offered as the primary download. See
                <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">GitHub Releases</a>.
              </p>
            </div>
          </div>
        {:else}
          {#if model.truncated}
            <p class="truncated-note">
              This list is truncated to the most recent API page.
              <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">View the complete history on GitHub</a>.
            </p>
          {/if}

          <ol class="release-list">
            {#each model.stable as release (release.tag)}
              <li class="release-card" id={release.tag}>
                <div class="release-head">
                  <div class="release-title-wrap">
                    <h3>
                      <span class="release-tag mono">{release.tag}</span>
                      <span class="release-name">{release.name}</span>
                    </h3>
                    <p class="release-date">
                      Published <time datetime={release.publishedAt}>{formatDateLong(release.publishedAt)}</time>
                      <span class="stable-badge">Stable</span>
                    </p>
                  </div>
                  <a class="release-gh-link" href={release.htmlUrl} target="_blank" rel="noopener noreferrer">
                    Full release on GitHub
                    <ArrowUpRight size={15} strokeWidth={1.9} aria-hidden="true" />
                  </a>
                </div>

                <p class="release-summary">{release.summary}</p>

                <div class="asset-block">
                  <div class="asset-head">
                    <span class="asset-title">Assets</span>
                    <span class="asset-count mono">{release.assets.length} file{release.assets.length === 1 ? '' : 's'}</span>
                  </div>
                  {#if release.assets.length > 0}
                    <ul class="asset-list">
                      {#each release.assets as asset (asset.name)}
                        <li class="asset-row">
                          <div class="asset-info">
                            <code class="asset-name">{asset.name}</code>
                            <span class="asset-size mono">{formatBytes(asset.size)}</span>
                          </div>
                          <a class="btn btn-secondary btn-sm asset-download" href={asset.url} download={asset.name}>
                            <Download size={14} strokeWidth={1.9} aria-hidden="true" />
                            Download
                            <span class="sr-only">{asset.name}</span>
                          </a>
                        </li>
                      {/each}
                    </ul>
                  {:else}
                    <p class="asset-missing">
                      No validated assets were listed for this release. Check the GitHub release for files.
                    </p>
                  {/if}
                  {#if !release.checksums && release.assets.length > 0}
                    <p class="checksum-missing">
                      <Info size={14} strokeWidth={1.8} aria-hidden="true" />
                      <span>
                        No <code>SHA256SUMS</code> manifest was published with this release, so automated checksum
                        instructions are not offered. Verify artifacts from the GitHub release details.
                      </span>
                    </p>
                  {/if}
                </div>

                <div class="release-foot">
                  <a class="link-arrow" href={href('/download/')}>
                    Download and verify
                    <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
                  </a>
                  <a class="release-doc-link" href={`${repoMeta.repoUrl}/tree/${release.tag}/docs`} target="_blank" rel="noopener noreferrer">
                    Docs for {release.tag} on GitHub
                    <ArrowUpRight size={13} strokeWidth={1.9} aria-hidden="true" />
                  </a>
                </div>
              </li>
            {/each}
          </ol>
        {/if}

        {#if !model.failed && model.prereleases.length > 0}
          <section class="prerelease-section" aria-labelledby="prerelease-heading">
            <div class="main-head">
              <h2 id="prerelease-heading">Pre-releases</h2>
              <span class="count-label mono">{model.prereleases.length} pre-release{model.prereleases.length === 1 ? '' : 's'}</span>
            </div>
            <p class="prerelease-note">
              Pre-releases are not offered on the Download page and are not recommended for production use.
            </p>
            <ol class="release-list release-list--prerelease">
              {#each model.prereleases as release (release.tag)}
                <li class="release-card" id={release.tag}>
                  <div class="release-head">
                    <div class="release-title-wrap">
                      <h3>
                        <span class="release-tag mono">{release.tag}</span>
                        <span class="release-name">{release.name}</span>
                      </h3>
                      <p class="release-date">
                        Published <time datetime={release.publishedAt}>{formatDateLong(release.publishedAt)}</time>
                        <span class="prerelease-badge">Pre-release</span>
                      </p>
                    </div>
                    <a class="release-gh-link" href={release.htmlUrl} target="_blank" rel="noopener noreferrer">
                      Full release on GitHub
                      <ArrowUpRight size={15} strokeWidth={1.9} aria-hidden="true" />
                    </a>
                  </div>
                  <p class="release-summary">{release.summary}</p>
                  {#if release.assets.length > 0}
                    <ul class="asset-list">
                      {#each release.assets as asset (asset.name)}
                        <li class="asset-row">
                          <div class="asset-info">
                            <code class="asset-name">{asset.name}</code>
                            <span class="asset-size mono">{formatBytes(asset.size)}</span>
                          </div>
                          <a class="btn btn-secondary btn-sm asset-download" href={asset.url} download={asset.name}>
                            <Download size={14} strokeWidth={1.9} aria-hidden="true" />
                            Download
                            <span class="sr-only">{asset.name}</span>
                          </a>
                        </li>
                      {/each}
                    </ul>
                  {/if}
                </li>
              {/each}
            </ol>
          </section>
        {/if}
      </div>

      <aside class="releases-aside" aria-label="Release resources">
        {#if sourceAheadOfRelease}
          <div class="aside-card aside-card--dev">
            <h2><FileText size={16} strokeWidth={1.8} aria-hidden="true" /> Development</h2>
            <p>
              The source tree is at <strong>v{sourceVersion}</strong>, newer than the newest published stable
              release{model.latestStable ? ` (${model.latestStable.tag})` : ''}. A source version is not a released
              binary and is not offered for download.
            </p>
            <ul class="aside-links">
              <li><a class="link-arrow" href={href('/docs/release-notes-v2-0-0/')}>v{sourceVersion} release notes (prepared) <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
              <li><a class="link-arrow" href={repoMeta.links.changelog} target="_blank" rel="noopener noreferrer">CHANGELOG.md <ArrowUpRight size={13} strokeWidth={1.9} aria-hidden="true" /></a></li>
            </ul>
          </div>
        {/if}

        <div class="aside-card">
          <h2><ShieldCheck size={16} strokeWidth={1.8} aria-hidden="true" /> Verify before running</h2>
          <p>
            Every release page lists its own assets. Save the archive with <code>SHA256SUMS</code> and verify
            the selected file before extraction. The prepared 2.0.0 one-file installer and offline candidate
            commands are described on the Download page.
          </p>
          <ul class="aside-links">
            <li><a class="link-arrow" href={href('/download/#run-locally')}>Install and verification steps <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
            <li><a class="link-arrow" href={href('/docs/upgrading/')}>Upgrade guide <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
          </ul>
        </div>

        <div class="aside-card">
          <h2><Info size={16} strokeWidth={1.8} aria-hidden="true" /> Data source</h2>
          {#if model.source === 'snapshot'}
            <p>
              Release metadata on this build comes from a <strong>validated offline snapshot</strong> checked
              {formatDateLong(model.checkedAt)}. It is not a live GitHub check; confirm current assets on GitHub
              before relying on them for a new deployment.
            </p>
          {:else if model.source === 'live'}
            <p>
              Release metadata was fetched from the public GitHub Releases API at {model.checkedLabel}. Drafts
              are skipped; pre-releases are separated.
            </p>
          {:else}
            <p>The bundled release data could not be validated.</p>
          {/if}
          <ul class="aside-links">
            <li><a class="link-arrow" href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">GitHub Releases <ArrowUpRight size={13} strokeWidth={1.9} aria-hidden="true" /></a></li>
            <li><a class="link-arrow" href={href('/docs/releasing/')}>Release process guide <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
          </ul>
        </div>
      </aside>
    </div>
  </section>
</div>

<style>
  .releases-page {
    background: var(--bg);
  }

  .releases-hero {
    padding-top: clamp(36px, 4.6vw, 62px);
    padding-bottom: clamp(26px, 3.2vw, 42px);
    border-bottom: 1px solid var(--border);
  }

  .releases-hero h1 {
    margin-top: 16px;
    font-size: clamp(36px, 4.2vw, 54px);
    line-height: 1.06;
    letter-spacing: -0.038em;
  }

  .releases-lead {
    margin-top: 16px;
    max-width: 720px;
    color: var(--body);
    font-size: var(--lead);
    line-height: 1.58;
  }

  .source-status {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 18px;
    color: var(--secondary);
    font-size: 13px;
  }

  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--threshold);
  }

  .status-sep {
    color: var(--edge);
  }

  .source-status a {
    color: var(--secondary);
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .source-status a:hover {
    color: var(--accent-hover);
  }

  .releases-section {
    padding-top: clamp(28px, 3.4vw, 44px);
    padding-bottom: clamp(56px, 6vw, 92px);
  }

  .releases-layout {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 300px;
    gap: clamp(24px, 3.6vw, 48px);
    align-items: start;
  }

  .main-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
  }

  .main-head h2 {
    font-size: 24px;
    letter-spacing: -0.02em;
  }

  .count-label {
    color: var(--secondary);
    font-size: 11.5px;
    white-space: nowrap;
  }

  .data-notice {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 15px 16px;
    border: 1px solid var(--threshold-line);
    border-radius: 10px;
    background: var(--threshold-soft);
    color: var(--body);
    font-size: 14px;
    line-height: 1.6;
  }

  .data-notice :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .data-notice strong {
    display: block;
    color: var(--text);
  }

  .data-notice p {
    margin-top: 3px;
  }

  .data-notice a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .truncated-note {
    margin-bottom: 12px;
    color: var(--secondary);
    font-size: 13px;
  }

  .truncated-note a {
    color: var(--accent);
  }

  .release-list {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .release-card {
    padding: 20px;
    border: 1px solid var(--border);
    border-radius: var(--radius-panel);
    background: var(--panel);
    scroll-margin-top: 20px;
  }

  .release-card:target {
    border-color: rgba(110, 168, 255, 0.55);
    box-shadow: 0 0 0 1px rgba(110, 168, 255, 0.18);
  }

  .release-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px 20px;
    flex-wrap: wrap;
  }

  .release-head h3 {
    display: flex;
    align-items: center;
    gap: 9px;
    flex-wrap: wrap;
    font-size: 19px;
    letter-spacing: -0.018em;
  }

  .release-tag {
    padding: 2px 7px;
    border: 1px solid rgba(110, 168, 255, 0.4);
    border-radius: 6px;
    background: var(--selected);
    color: var(--accent-hover);
    font-family: var(--mono);
    font-size: 12.5px;
    font-weight: 500;
    letter-spacing: 0;
  }

  .release-name {
    color: var(--text);
    font-size: 18px;
    font-weight: 600;
  }

  .release-date {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 6px;
    color: var(--secondary);
    font-size: 13px;
  }

  .stable-badge,
  .prerelease-badge {
    display: inline-flex;
    align-items: center;
    padding: 1px 6px;
    border: 1px solid var(--border);
    border-radius: 5px;
    font-family: var(--mono);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .stable-badge {
    color: var(--allow);
    border-color: var(--allow-line);
    background: var(--allow-soft);
  }

  .prerelease-badge {
    color: var(--threshold);
    border-color: var(--threshold-line);
    background: var(--threshold-soft);
  }

  .release-gh-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 4px 2px;
    color: var(--accent);
    font-size: 13px;
    font-weight: 500;
    text-decoration: none;
  }

  .release-gh-link:hover {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .release-summary {
    margin-top: 11px;
    color: var(--body);
    font-size: 14px;
    line-height: 1.64;
    max-width: 760px;
  }

  .asset-block {
    margin-top: 15px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
    overflow: hidden;
  }

  .asset-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
  }

  .asset-title {
    color: var(--secondary);
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .asset-count {
    color: var(--secondary);
    font-size: 11px;
  }

  .asset-list {
    list-style: none;
  }

  .asset-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px 14px;
    flex-wrap: wrap;
    padding: 10px 12px;
  }

  .asset-row + .asset-row {
    border-top: 1px solid rgba(29, 42, 59, 0.72);
  }

  .asset-info {
    display: flex;
    align-items: baseline;
    gap: 8px 12px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .asset-name {
    color: var(--text);
    font-family: var(--mono);
    font-size: 12.5px;
    font-weight: 500;
    overflow-wrap: anywhere;
  }

  .asset-size {
    color: var(--secondary);
    font-size: 11.5px;
    white-space: nowrap;
  }

  .asset-download {
    min-height: 34px;
    padding: 0 10px;
    font-size: 12.5px;
  }

  .asset-missing {
    padding: 12px;
    color: var(--secondary);
    font-size: 13px;
  }

  .checksum-missing {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    padding: 9px 12px;
    border-top: 1px solid var(--border);
    color: var(--threshold);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .checksum-missing :global(svg) {
    flex: none;
    margin-top: 2px;
  }

  .checksum-missing code {
    font-family: var(--mono);
    font-size: 0.92em;
  }

  .release-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px 18px;
    flex-wrap: wrap;
    margin-top: 14px;
  }

  .release-foot .link-arrow {
    font-size: 13.5px;
  }

  .release-doc-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--secondary);
    font-size: 12.5px;
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .release-doc-link:hover {
    color: var(--accent-hover);
  }

  .prerelease-section {
    margin-top: 36px;
    padding-top: 28px;
    border-top: 1px solid var(--border);
  }

  .prerelease-note {
    margin-bottom: 12px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.6;
  }

  .release-list--prerelease .release-card {
    border-style: dashed;
    background: var(--strip);
  }

  .releases-aside {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .aside-card {
    padding: 16px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
  }

  .aside-card--dev {
    border-color: var(--threshold-line);
    background: linear-gradient(180deg, rgba(240, 185, 91, 0.08), var(--panel) 70%);
  }

  .aside-card h2 {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 14.5px;
    letter-spacing: -0.008em;
  }

  .aside-card h2 :global(svg) {
    color: var(--accent);
  }

  .aside-card--dev h2 :global(svg) {
    color: var(--threshold);
  }

  .aside-card p {
    margin-top: 8px;
    color: var(--body);
    font-size: 13px;
    line-height: 1.62;
  }

  .aside-card code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
  }

  .aside-links {
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 11px;
  }

  .aside-links .link-arrow {
    font-size: 13px;
    align-items: flex-start;
  }

  @media (max-width: 960px) {
    .releases-layout {
      grid-template-columns: minmax(0, 1fr);
    }

    .releases-aside {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 760px) {
    .releases-hero {
      padding-top: 28px;
      padding-bottom: 22px;
    }

    .releases-hero h1 {
      font-size: clamp(32px, 9vw, 42px);
    }

    .releases-lead {
      font-size: 16.5px;
    }

    .release-card {
      padding: 15px;
    }

    .asset-row {
      padding: 10px;
    }

    .asset-download {
      width: 100%;
      min-height: 40px;
    }

    .releases-aside {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
