<script lang="ts">
  import { ArrowRight, Check, Download, Info, ShieldCheck, Terminal } from '@lucide/svelte';
  import CodeSample from '#lib/components/CodeSample.svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { href } from '#lib/config/site';
  import {
    SOURCE_BUILD_COMMANDS,
    SOURCE_INSPECT_COMMAND
  } from '#lib/content/constants';
  import repoMeta from '#lib/content/generated/repo.json';
  import {
    ARCHITECTURES,
    buildVerifyCommands,
    formatBytes,
    formatDateLong,
    formatExactBytes,
    getBuildSelection,
    releaseModel,
    sourceAheadOfRelease,
    sourceVersion,
    type Arch
  } from '#lib/content/releases';

  let selectedArch = $state<Arch | null>(null);

  const release = releaseModel.latestStable;
  const installerPrepared = sourceAheadOfRelease;
  const installerTag = installerPrepared ? `v${sourceVersion}` : (release?.tag ?? `v${sourceVersion}`);
  const hasSignedManifest = Boolean(
    release?.assets.some((asset) => asset.name === 'manifest.json') &&
      release?.assets.some((asset) => asset.name === 'manifest.json.sig')
  );
  const OFFLINE_CANDIDATE_COMMAND = 'sudo bash ./install.sh --offline --binary ./axion';
  const OFFLINE_ARCHIVE_COMMAND = [
    'sudo bash ./install.sh --offline \\',
    `  --archive ./axion-v${sourceVersion}-linux-x86_64.tar.gz \\`,
    '  --manifest ./manifest.json --release-key ./release-key.pub'
  ].join('\n');
  const INSTALL_COMMAND = installerPrepared
    ? [
        `# Prepared for the ${installerTag} release. Run only after the release is published.`,
        'curl -fsSL -o install.sh \\',
        `  https://github.com/braydos-h/Axion/releases/download/${installerTag}/install.sh`,
        'sudo bash ./install.sh'
      ].join('\n')
    : [
        'curl -fsSL -o install.sh \\',
        `  https://github.com/braydos-h/Axion/releases/download/${installerTag}/install.sh`,
        'sudo bash ./install.sh'
      ].join('\n');
  const VERIFY_COMMAND = [
    '# Verify the downloaded script against the release checksum manifest:',
    `gh release download ${installerTag} --pattern install.sh --pattern SHA256SUMS`,
    'sha256sum --check --ignore-missing SHA256SUMS'
  ].join('\n');
  const MANIFEST_VERIFY_COMMAND = [
    'openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \\',
    '  -in manifest.json -sigfile manifest.json.sig'
  ].join('\n');

  const sourceLabel =
    releaseModel.source === 'live'
      ? `Live GitHub Releases data · fetched ${releaseModel.checkedLabel}`
      : releaseModel.source === 'snapshot'
        ? `Verified snapshot · checked ${formatDateLong(releaseModel.checkedAt)}`
        : 'Release data unavailable';

  const archDetails: Array<{ id: Arch; title: string; desc: string }> = [
    { id: 'x86_64', title: 'x86_64', desc: 'Intel and AMD 64-bit Linux (uname -m → x86_64)' },
    { id: 'aarch64', title: 'aarch64', desc: 'ARM 64-bit Linux (uname -m → aarch64 or arm64)' }
  ];

  const archOptions = $derived(
    archDetails.map((arch) => {
      const selection = getBuildSelection(release, arch.id);
      return {
        ...arch,
        archive: selection.archive,
        manifest: selection.manifest,
        available: Boolean(release && selection.archive)
      };
    })
  );

  const selected = $derived(selectedArch ? getBuildSelection(release, selectedArch) : null);
  const selectedCommands = $derived(
    release && selectedArch && selected?.archive
      ? buildVerifyCommands(release.tag, selectedArch, Boolean(selected.manifest))
      : null
  );
  const manifestMissing = $derived(Boolean(selected && selected.archive && !selected.manifest));
  const upgradeHref = href('/docs/upgrading/');
  const releaseCardHref = $derived(release ? href(`/releases/#${release.tag}`) : href('/releases/'));
</script>

<Seo
  title="Download Axion for Linux | Axion"
  description={installerPrepared
    ? `Install Axion with the prepared ${installerTag} one-file verified installer, test a local candidate offline with Quick Monitor, or download the latest published ${release?.tag ?? 'release'} archive.`
    : `Install Axion ${sourceVersion} with the one-file verified installer or download the latest published Linux x86_64 and aarch64 archives, with verification commands.`}
  path="/download/"
/>

<div class="download-page">
  <section class="download-hero">
    <div class="container">
      <p class="eyebrow">
        <span class="eyebrow-line" aria-hidden="true"></span>
        Download
      </p>
      <h1>Run Axion on Linux</h1>
      <p class="download-lead">
        {#if installerPrepared}
          Axion {sourceVersion} is prepared with a one-file verified installer, hardened root-only rollback
          snapshots and Quick Monitor defaults, but v{sourceVersion} is <strong>not yet published</strong>. The
          latest published release is {release?.tag ?? 'not listed'}: download its archive for your architecture
          below, or test a v{sourceVersion} local candidate offline. Source builds stay a separate, documented
          path.
        {:else}
          Axion {sourceVersion} is the latest published release, with a one-file verified installer, hardened
          root-only rollback snapshots, Quick Monitor defaults and an in-console update checker. Download the
          archive for your architecture below, or build from source. The one-file installer requires signed
          manifest assets; if a release is unsigned, use the verified archive and offline binary path below.
        {/if}
      </p>
      <div class="source-status">
        <span class="status-dot" aria-hidden="true"></span>
        <span>{sourceLabel}</span>
        <span class="status-sep" aria-hidden="true">·</span>
        <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">Check current assets on GitHub</a>
      </div>
    </div>
  </section>

  <section class="section installer-section" id="one-file-installer" aria-labelledby="installer-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="installer-heading">
          {installerPrepared
            ? `Axion ${sourceVersion} one-file installer (prepared, not published)`
            : `Axion ${sourceVersion} one-file installer`}
        </h2>
        <p>
          {#if installerPrepared}
            v{sourceVersion} is prepared in the source tree and docs, not published on GitHub. Do not run the
            v{sourceVersion} download URL as if it were live until the release page shows v{sourceVersion}.
            <code>install.sh</code> is a standalone release asset with embedded assets and the Ed25519 release
            public key; it verifies a signed manifest over the release archives before installing.
          {:else}
            {release?.tag ?? `v${sourceVersion}`} is the latest published release. <code>install.sh</code> is a
            standalone release asset with embedded assets and the Ed25519 release public key; it verifies a signed
            manifest over the release archives before installing when signed manifest assets are attached.
          {/if}
        </p>
      </div>

      <div class="installer-grid">
        <article class="installer-card">
          <h3>
            {installerPrepared
              ? `After v${sourceVersion} is published: download, verify and run one file`
              : 'Download, verify and run one file'}
          </h3>
          <p>
            The pinned installer resolves Linux x86_64 or aarch64, verifies the signed <code>manifest.json</code>
            records for the archives (version, architecture, filename, size, SHA-256), checks safe archive members
            and ELF metadata, then installs. The default first run is <strong>Quick Monitor</strong> (passive
            monitor, blocking off, loopback console, a generated token that is never printed, and tokens must be at
            least 12 characters). Installed binaries are mode 0755 with setuid/setgid/sticky bits stripped.
          </p>
          {#if installerPrepared || hasSignedManifest}
            <CodeSample
              code={INSTALL_COMMAND}
              lang="bash"
              label={installerPrepared ? 'prepared one-file install' : 'one-file install'}
              ariaDescription={installerPrepared
                ? `prepared one-file install command for ${installerTag}, only after publication`
                : `one-file install command for ${installerTag}`}
            />
            <p>
              Verify the downloaded script against the co-hosted release <code>SHA256SUMS</code>
              (integrity/transport only; fetch <code>install.sh</code> over a trusted channel or independently verify
              its digest). The signed manifest establishes release identity for the archives; verify it with the
              repository public key or let the installer check its embedded key:
            </p>
            <CodeSample
              code={VERIFY_COMMAND}
              lang="bash"
              label="verify installer checksum"
              ariaDescription="verify the downloaded installer against SHA256SUMS"
            />
            <CodeSample
              code={MANIFEST_VERIFY_COMMAND}
              lang="bash"
              label="verify signed manifest"
              ariaDescription="verify the signed release manifest with the public key"
            />
          {:else}
            <p class="installer-note">
              <strong>Unsigned release:</strong> {release?.tag ?? `v${sourceVersion}`} does not attach
              <code>manifest.json</code>/<code>manifest.json.sig</code> because the repository signing secret is not
              configured. The remote <code>install.sh</code> and <code>--archive</code> paths require those signed
              assets and will refuse. Download the checksummed archive above, verify it with
              <code>sha256sum --check --ignore-missing SHA256SUMS</code>, extract it, then install the local binary
              with <code>sudo ./install.sh --offline --binary ./axion</code> (see the offline card below).
            </p>
          {/if}
          <p class="installer-note">
            Quick Monitor writes <code>/etc/axion/axion.toml</code> (0640 root:axion) and a root-only
            <code>/etc/axion/axion.token</code> (0600). For a remote host, use the printed
            <code>ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 &lt;host&gt;</code> tunnel instead of exposing the
            dashboard. <code>--profile api-only</code> keeps the browser setup wizard; tokenless setup requires a
            direct loopback connection with loopback Host and no reverse-proxy forwarding headers, and a failed
            data-path start restores the previous config. Repeat runs offer status, update, repair, rollback and
            uninstall. Known-good snapshots live under root-only
            <code>/var/lib/axion-install-backups</code> (0700 root:root, outside the service-writable state
            directory), with symlink/ownership checks and refused symlink entries; failed health checks roll back
            automatically. Purge aborts if its root-only backup archive cannot be created.
          </p>
        </article>

        <article class="installer-card installer-card--offline">
          <h3>Test a local candidate now (offline, no network)</h3>
          <p>
            {#if installerPrepared}
              Use the exact offline command to exercise a local v{sourceVersion} binary or release archive before
              publication. No v{sourceVersion} URL is contacted:
            {:else}
              Use the exact offline command to exercise a local binary or release archive without contacting
              GitHub:
            {/if}
          </p>
          <CodeSample
            code={OFFLINE_CANDIDATE_COMMAND}
            lang="bash"
            label="offline local candidate"
            ariaDescription="offline local candidate install command"
          />
          <p>
            For a local archive verified against a signed manifest (release key or test key):
          </p>
          <CodeSample
            code={OFFLINE_ARCHIVE_COMMAND}
            lang="bash"
            label="offline signed archive"
            ariaDescription="offline signed archive install command"
          />
          <p class="installer-note">
            <code>--offline</code> never touches the network. For an explicit <code>--binary</code> the manifest
            signature does not apply, but ELF/architecture, <code>--version</code> and SHA-256 are still checked and
            logged. Add <code>--destdir DIR</code> for unprivileged staging without systemd, or
            <code>--yes</code>/<code>--dry-run</code> for automation/plan output.
          </p>
        </article>
      </div>
    </div>
  </section>

  <section class="section download-release-section" aria-labelledby="release-heading">
    <div class="container">
      {#if releaseModel.failed}
        <div class="notice notice--warn" role="status">
          <Info size={18} strokeWidth={1.8} aria-hidden="true" />
          <div>
            <strong>Release metadata could not be loaded.</strong>
            <p>
              No download buttons are shown because the bundled release data failed validation. Check
              <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">published releases on GitHub</a>
              or build from source below.
            </p>
          </div>
        </div>
      {:else if !release}
        <div class="notice notice--warn" role="status">
          <Info size={18} strokeWidth={1.8} aria-hidden="true" />
          <div>
            <strong>No published stable release is listed.</strong>
            <p>
              There is no stable release in the current data, so no binary download is offered here. Check
              <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">published releases on GitHub</a>
              or use the source build below.
            </p>
          </div>
        </div>
      {:else}
        <div class="release-banner">
          <div class="release-banner-main">
            <p class="release-kicker mono">
              {releaseModel.source === 'live' ? 'Latest stable release' : 'Published stable release'}
            </p>
            <h2 id="release-heading">
              <span class="release-name">{release.name}</span>
              <code class="release-tag">{release.tag}</code>
            </h2>
            <p class="release-meta">
              Published {formatDateLong(release.publishedAt)}
              <span aria-hidden="true">·</span>
              <a href={releaseCardHref}>Release details</a>
              <span aria-hidden="true">·</span>
              <a href={release.htmlUrl} target="_blank" rel="noopener noreferrer">Full notes on GitHub</a>
            </p>
            <p class="release-summary">{release.summary}</p>
          </div>
          {#if releaseModel.source === 'snapshot'}
            <p class="snapshot-note">
              This static site ships a validated offline snapshot. It is not a live check — confirm asset
              availability on GitHub before publishing or mirroring.
            </p>
          {/if}
        </div>

        {#if sourceAheadOfRelease}
          <div class="dev-callout">
            <Terminal size={17} strokeWidth={1.8} aria-hidden="true" />
            <p>
              <strong>Source tree: v{sourceVersion} is prepared but not yet published; the latest published release is {release.tag}.</strong>
              It has no published v{sourceVersion} binary yet, so every archive download below comes only from {release.tag} assets.
              The prepared v{sourceVersion} installer can be tested with the offline local-candidate command above. Read the
              <a href={href('/docs/release-notes-v2-3-0/')}>v2.3.0 release notes (prepared)</a> or
              <a href={repoMeta.links.changelog} target="_blank" rel="noopener noreferrer">CHANGELOG.md</a>.
            </p>
          </div>
        {/if}

        {#if releaseModel.source === 'live' && releaseModel.truncated}
          <p class="truncated-note">
            The release list was truncated by the API page size.
            <a href={repoMeta.links.releases} target="_blank" rel="noopener noreferrer">View the complete release history on GitHub</a>.
          </p>
        {/if}

        <div class="chooser-grid">
          <fieldset class="arch-fieldset">
            <legend>Choose your architecture</legend>
            <p class="arch-help">
              Run <code>uname -m</code> on the Linux machine that will run Axion. <code>x86_64</code> maps to
              x86_64; <code>aarch64</code> or <code>arm64</code> maps to aarch64. Nothing is inferred from this
              browser and no download starts until you choose and click.
            </p>
            <div class="arch-options">
              {#each archOptions as arch (arch.id)}
                <label class="arch-option" class:selected={selectedArch === arch.id} class:unavailable={!arch.available}>
                  <input
                    type="radio"
                    name="download-arch"
                    value={arch.id}
                    checked={selectedArch === arch.id}
                    disabled={!arch.available}
                    onchange={() => {
                      if (arch.available) selectedArch = arch.id;
                    }}
                  />
                  <span class="radio-dot" aria-hidden="true"></span>
                  <span class="arch-text">
                    <span class="arch-title">{arch.title}</span>
                    <span class="arch-desc">{arch.desc}</span>
                  </span>
                  <span class="arch-size mono">
                    {#if arch.available && arch.archive}
                      {formatBytes(arch.archive.size)}
                    {:else}
                      Not published
                    {/if}
                  </span>
                </label>
              {/each}
            </div>
            {#if archOptions.every((arch) => !arch.available)}
              <p class="arch-warning">
                This release does not publish a validated Linux archive for either architecture. Use the
                <a href={release.htmlUrl} target="_blank" rel="noopener noreferrer">release details on GitHub</a>
                or the source build below.
              </p>
            {/if}
          </fieldset>

          <div class="selection-panel" aria-live="polite">
            {#if !selectedArch || !selected || !selected.archive}
              <div class="selection-empty">
                <div class="selection-icon" aria-hidden="true">
                  <Download size={20} strokeWidth={1.8} />
                </div>
                <h3>Select an architecture</h3>
                <p>
                  Choose x86_64 or aarch64 to see the exact archive, its size, the checksum manifest and the
                  generated verification command.
                </p>
              </div>
            {:else if release}
              <div class="selection-ready">
                <div class="selection-head">
                  <span class="selection-kicker mono">Selected archive</span>
                  <span class="selection-size mono">{formatBytes(selected.archive.size)}{#if formatExactBytes(selected.archive.size)} · {formatExactBytes(selected.archive.size)}{/if}</span>
                </div>
                <code class="selected-file">{selected.archive.name}</code>
                <div class="selection-actions">
                  <a class="btn btn-primary" href={selected.archive.url} download={selected.archive.name}>
                    <Download size={16} strokeWidth={1.9} aria-hidden="true" />
                    Download {selectedArch} archive
                  </a>
                  {#if selected.manifest}
                    <a class="btn btn-secondary" href={selected.manifest.url} download="SHA256SUMS">
                      <Download size={16} strokeWidth={1.9} aria-hidden="true" />
                      SHA256SUMS
                    </a>
                  {/if}
                </div>
                {#if !selected.manifest}
                  <p class="selection-note selection-note--warn">
                    <Info size={15} strokeWidth={1.8} aria-hidden="true" />
                    <span>
                      SHA256SUMS was not published for this release, so automated checksum verification is
                      omitted below and only the archive is offered. See the
                      <a href={release.htmlUrl} target="_blank" rel="noopener noreferrer">release details on GitHub</a>
                      for any updated files.
                    </span>
                  </p>
                {:else}
                  <p class="selection-note">
                    <Check size={15} strokeWidth={2} aria-hidden="true" />
                    <span>
                      Save both files in the same clean directory. The manifest is checked against the selected
                      archive name before extraction.
                    </span>
                  </p>
                {/if}
              </div>
            {/if}
          </div>
        </div>
      {/if}
    </div>
  </section>

  <section class="section section--strip first-run-section" id="run-locally" aria-labelledby="first-run-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="first-run-heading">Published archive: verify, extract and start the demo</h2>
        <p>
          These steps use only the published release assets shown above (currently {release?.tag ?? 'the latest release'}). The extracted archive
          contains the <code>axion</code> binary at its top level, along with README, LICENSE, CHANGELOG, example
          configs, docs, scripts and packaging files.
        </p>
      </div>

      <div class="run-grid">
        <div class="run-steps">
          <div class="run-step">
            <span class="step-number mono">01</span>
            <div class="step-body">
              <h3>Save the chosen archive and manifest in a clean directory</h3>
              {#if selected && selected.archive && release}
                <p>
                  Put only <code>{selected.archive.name}</code>{#if selected.manifest} and
                  <code>SHA256SUMS</code>{/if} in an empty directory, then run the commands below from that directory. The
                  <code>awk</code> filter checks only the line for the chosen archive, so keeping the folder clean
                  makes it obvious which file is being verified.
                </p>
              {:else}
                <p>
                  Choose an x86_64 or aarch64 archive above first. The download buttons and the exact verification
                  command are generated from your selection using the verified release version, so nothing is
                  pre-filled or downloaded automatically.
                </p>
              {/if}
            </div>
          </div>

          {#if selected && selected.archive && selectedCommands && release}
            <div class="run-step">
              <span class="step-number mono">02</span>
              <div class="step-body">
                <h3>Verify the chosen archive, then extract and start the demo</h3>
                {#if selectedCommands.verified}
                  <p>
                    This command checks the selected archive against <code>SHA256SUMS</code>. The
                    <code>&amp;&amp;</code> chain stops before extraction if the check fails.
                  </p>
                  <CodeSample
                    code={selectedCommands.commands}
                    lang="bash"
                    label="verify and run"
                    ariaDescription="verify, extract and run the demo"
                  />
                  <p class="expected-line">
                    A successful check prints
                    <code class="ok-code">{selectedCommands.expectedCheckLine}</code>
                    before extraction. If it prints <code>FAILED</code>, the command stops, nothing is extracted
                    and you should delete both files and download them again from the release page.
                  </p>
                {:else}
                  <p>
                    No checksum manifest was published for this release, so automated verification is omitted and
                    the command starts at extraction. Confirm the archive came from the
                    <a href={release.htmlUrl} target="_blank" rel="noopener noreferrer">GitHub release page</a>.
                  </p>
                  <CodeSample
                    code={selectedCommands.commands}
                    lang="bash"
                    label="extract and run"
                    ariaDescription="extract and run the demo"
                  />
                {/if}
              </div>
            </div>
          {:else}
            <div class="run-step run-step--pending">
              <span class="step-number mono">02</span>
              <div class="step-body">
                <h3>Verify the chosen archive, then extract and start the demo</h3>
                <p>
                  After you select an architecture, the concrete archive name and manifest command appear here for
                  release {release?.tag ?? 'the selected release'}.
                </p>
              </div>
            </div>
          {/if}

          <div class="run-step">
            <span class="step-number mono">03</span>
            <div class="step-body">
              <h3>Open the local demo</h3>
              <p>
                The demo starts at <code>http://127.0.0.1:8787/</code> on the machine running Axion. Choose
                <strong>SOCKS5 Proxy Detection</strong> and look for a simulated <strong>DROP</strong>. The demo is
                monitor-only and needs no root, capture capability or firewall change. Stop the server with
                <kbd class="kbd">Ctrl</kbd>+<kbd class="kbd">C</kbd>.
              </p>
            </div>
          </div>

          <div class="run-step">
            <span class="step-number mono">04</span>
            <div class="step-body">
              <h3>Optional: inspect a bundled fixture from the source checkout</h3>
              <p>
                After stopping the demo, a source checkout can open a zero-privilege, read-only workbench for a
                committed fixture:
              </p>
              <CodeSample
                code={SOURCE_INSPECT_COMMAND}
                lang="bash"
                label="inspect fixture"
                ariaDescription="inspect a bundled fixture from the source checkout"
              />
              <p class="step-caveat">
                The binary archive and the source tree have different contents — the release archive does not
                include the repository’s <code>tests/fixtures/</code> directory.
              </p>
            </div>
          </div>
        </div>

        <aside class="run-aside">
          <div class="aside-card">
            <h3><ShieldCheck size={17} strokeWidth={1.8} aria-hidden="true" /> What the archive is</h3>
            <p>
              A release archive is built for Linux from the tagged commit. Each contains the single
              <code>axion</code> binary, license and changelog, example TOML configurations, the docs directory,
              scripts and packaging files. The self-hosted console is compiled into the binary — no Node.js
              runtime is needed.
            </p>
          </div>
          <div class="aside-card">
            <h3>Next steps</h3>
            <ul class="aside-links">
              <li><a class="link-arrow" href={href('/releases/')}>All releases and assets <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
              <li><a class="link-arrow" href={upgradeHref}>Upgrade guidance <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
              <li><a class="link-arrow" href={href('/docs/deployment/')}>Capabilities and NFQUEUE setup <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
              <li><a class="link-arrow" href={href('/docs/console/')}>Open the operator console guide <ArrowRight size={14} strokeWidth={1.9} aria-hidden="true" /></a></li>
            </ul>
          </div>
        </aside>
      </div>
    </div>
  </section>

  <section class="section source-build-section" id="build-from-source" aria-labelledby="source-heading">
    <div class="container">
      <div class="section-head">
        <h2 id="source-heading">Build from source</h2>
        <p>
          Requires Linux, Rust {repoMeta.rustVersion}+ and a C linker. Node.js is not needed to build the binary
          because the console bundle is committed in <code>src/api/web/</code>.
        </p>
      </div>
      <div class="source-grid">
        <div>
          <CodeSample
            code={SOURCE_BUILD_COMMANDS}
            lang="bash"
            label="build from source"
            ariaDescription="clone, build from source and start the demo"
          />
          <p class="source-note">
            <code>cargo build --release --locked</code> uses the pinned dependencies in <code>Cargo.lock</code>.
            Once the demo starts, open <code>http://127.0.0.1:8787/</code>, choose SOCKS5 Proxy Detection and stop
            with <kbd class="kbd">Ctrl</kbd>+<kbd class="kbd">C</kbd>.
          </p>
        </div>
        <div class="source-links">
          <a class="link-arrow" href={href('/docs/development/')}>
            Development guide
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
          <a class="link-arrow" href={href('/docs/releasing/')}>
            Release process
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
          <a class="link-arrow" href={repoMeta.links.contributing} target="_blank" rel="noopener noreferrer">
            Contribution guide
            <ArrowRight size={15} strokeWidth={1.9} aria-hidden="true" />
          </a>
          <p class="license-note">Axion is licensed under GPL-3.0-only.</p>
        </div>
      </div>
    </div>
  </section>
</div>

<style>
  .download-page {
    background: var(--bg);
  }

  .download-hero {
    padding-top: clamp(36px, 4.6vw, 62px);
    padding-bottom: clamp(26px, 3.2vw, 42px);
    border-bottom: 1px solid var(--border);
  }

  .download-hero h1 {
    margin-top: 16px;
    font-size: clamp(36px, 4.2vw, 54px);
    line-height: 1.06;
    letter-spacing: -0.038em;
  }

  .download-lead {
    margin-top: 16px;
    max-width: 760px;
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
    line-height: 1.5;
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

  .download-release-section {
    padding-top: clamp(28px, 3.4vw, 44px);
    padding-bottom: clamp(44px, 5vw, 72px);
  }

  .notice {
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

  .notice :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--threshold);
  }

  .notice strong {
    display: block;
    color: var(--text);
    font-weight: 600;
  }

  .notice p {
    margin-top: 3px;
  }

  .notice a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .release-banner {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px 32px;
    flex-wrap: wrap;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
  }

  .release-kicker {
    color: var(--secondary);
    font-size: 11px;
    font-weight: 500;
    letter-spacing: 0.11em;
    text-transform: uppercase;
  }

  .release-banner h2 {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 7px;
    font-size: clamp(24px, 2.7vw, 32px);
    letter-spacing: -0.025em;
  }

  .release-tag {
    padding: 2px 7px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--panel);
    color: var(--accent-hover);
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 500;
    letter-spacing: 0;
  }

  .release-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 8px;
    color: var(--secondary);
    font-size: 13px;
  }

  .release-meta a {
    color: var(--body);
    text-decoration: underline;
    text-decoration-color: var(--edge);
    text-underline-offset: 3px;
  }

  .release-meta a:hover {
    color: var(--accent-hover);
  }

  .release-summary {
    margin-top: 10px;
    max-width: 700px;
    color: var(--body);
    font-size: 14.5px;
    line-height: 1.62;
  }

  .snapshot-note {
    max-width: 330px;
    padding: 10px 12px;
    border: 1px dashed var(--edge);
    border-radius: 8px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.58;
  }

  .dev-callout {
    display: flex;
    align-items: flex-start;
    gap: 9px;
    margin-top: 16px;
    padding: 11px 13px;
    border: 1px solid var(--border);
    border-radius: 9px;
    background: var(--panel);
    color: var(--body);
    font-size: 13px;
    line-height: 1.6;
  }

  .dev-callout :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--accent);
  }

  .dev-callout strong {
    color: var(--text);
    font-weight: 600;
  }

  .dev-callout a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 3px;
  }

  .truncated-note {
    margin-top: 12px;
    color: var(--secondary);
    font-size: 13px;
  }

  .truncated-note a {
    color: var(--accent);
  }

  .installer-section {
    padding-block: clamp(34px, 4.2vw, 56px);
    border-bottom: 1px solid var(--border);
  }

  .installer-section .section-head p {
    max-width: 760px;
    color: var(--secondary);
    font-size: 14.5px;
    line-height: 1.62;
  }

  .installer-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.9fr);
    gap: 20px;
    align-items: start;
    margin-top: 20px;
  }

  .installer-card {
    padding: 18px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--panel);
  }

  .installer-card--offline {
    border-color: var(--allow-line);
    background: linear-gradient(180deg, var(--allow-soft), var(--panel) 45%);
  }

  .installer-card h3 {
    font-size: 16.5px;
    letter-spacing: -0.012em;
  }

  .installer-card p {
    margin-top: 9px;
    color: var(--body);
    font-size: 13.5px;
    line-height: 1.62;
  }

  .installer-card :global(.code-block) {
    margin-top: 12px;
  }

  .installer-card :global(.code-block pre) {
    font-size: 12px;
  }

  .installer-note {
    color: var(--secondary) !important;
    font-size: 12.5px !important;
  }

  .chooser-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.05fr) minmax(0, 0.95fr);
    gap: 20px;
    align-items: start;
    margin-top: 22px;
  }

  .arch-fieldset {
    margin: 0;
    padding: 0;
    border: 0;
    min-width: 0;
  }

  .arch-fieldset legend {
    padding: 0;
    color: var(--text);
    font-size: 17px;
    font-weight: 600;
    letter-spacing: -0.012em;
  }

  .arch-help {
    margin-top: 6px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.6;
  }

  .arch-help code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 4px;
  }

  .arch-options {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin-top: 14px;
  }

  .arch-option {
    position: relative;
    display: flex;
    align-items: center;
    gap: 11px;
    min-height: 66px;
    padding: 11px 13px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
    cursor: pointer;
    transition:
      border-color var(--motion-quick) var(--easing),
      background-color var(--motion-quick) var(--easing);
  }

  .arch-option:hover {
    border-color: var(--edge);
    background: var(--raised);
  }

  .arch-option.selected {
    border-color: var(--accent);
    background: var(--selected);
  }

  .arch-option.unavailable {
    cursor: not-allowed;
    opacity: 0.6;
    background: var(--strip);
  }

  .arch-option:focus-within {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .arch-option input {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    margin: 0;
    opacity: 0;
    cursor: inherit;
  }

  .radio-dot {
    position: relative;
    flex: none;
    width: 17px;
    height: 17px;
    border: 1.5px solid var(--edge);
    border-radius: 50%;
    background: var(--bg);
  }

  .arch-option.selected .radio-dot {
    border-color: var(--accent);
  }

  .arch-option.selected .radio-dot::after {
    content: '';
    position: absolute;
    inset: 3px;
    border-radius: 50%;
    background: var(--accent);
  }

  .arch-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .arch-title {
    color: var(--text);
    font-family: var(--mono);
    font-size: 14.5px;
    font-weight: 500;
    line-height: 1.35;
  }

  .arch-desc {
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.45;
  }

  .arch-size {
    flex: none;
    color: var(--secondary);
    font-size: 11.5px;
    white-space: nowrap;
  }

  .arch-warning {
    margin-top: 12px;
    color: var(--threshold);
    font-size: 13px;
    line-height: 1.58;
  }

  .arch-warning a {
    color: var(--accent-hover);
  }

  .selection-panel {
    min-width: 0;
    min-height: 212px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--panel);
    padding: 16px;
  }

  .selection-empty {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
    padding: 10px 4px;
  }

  .selection-icon {
    display: grid;
    place-items: center;
    width: 42px;
    height: 42px;
    margin-bottom: 4px;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--strip);
    color: var(--secondary);
  }

  .selection-empty h3 {
    font-size: 16px;
    letter-spacing: -0.01em;
  }

  .selection-empty p {
    max-width: 420px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.6;
  }

  .selection-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .selection-kicker {
    color: var(--secondary);
    font-size: 10.5px;
    font-weight: 500;
    letter-spacing: 0.1em;
    text-transform: uppercase;
  }

  .selection-size {
    color: var(--secondary);
    font-size: 11.5px;
  }

  .selected-file {
    display: block;
    margin-top: 7px;
    color: var(--text);
    font-family: var(--mono);
    font-size: 14px;
    font-weight: 500;
    line-height: 1.5;
    overflow-wrap: anywhere;
  }

  .selection-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 14px;
  }

  .selection-actions .btn {
    min-height: 42px;
    padding: 0 14px;
    font-size: 14px;
  }

  .selection-note {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    margin-top: 12px;
    color: var(--secondary);
    font-size: 12.5px;
    line-height: 1.55;
  }

  .selection-note :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--allow);
  }

  .selection-note--warn :global(svg) {
    color: var(--threshold);
  }

  .selection-note a {
    color: var(--accent-hover);
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .first-run-section {
    padding-block: clamp(48px, 5.6vw, 84px);
  }

  .first-run-section .section-head p {
    margin-top: 0;
    max-width: 520px;
    font-size: 14.5px;
    color: var(--secondary);
  }

  .first-run-section .section-head code,
  .run-steps code,
  .source-build-section code {
    font-family: var(--mono);
    font-size: 0.92em;
    color: var(--text);
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 1px 4px;
    overflow-wrap: anywhere;
  }

  .run-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.38fr) minmax(0, 0.62fr);
    gap: clamp(24px, 3.4vw, 44px);
    align-items: start;
  }

  .run-steps {
    display: flex;
    flex-direction: column;
    gap: 0;
  }

  .run-step {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    padding: 20px 0;
    border-top: 1px solid var(--border);
  }

  .run-step:first-child {
    padding-top: 0;
    border-top: 0;
  }

  .step-number {
    flex: none;
    width: 30px;
    padding-top: 3px;
    color: var(--accent);
    font-size: 11.5px;
    font-weight: 500;
    letter-spacing: 0.03em;
  }

  .step-body {
    min-width: 0;
    flex: 1;
  }

  .step-body h3 {
    font-size: 16px;
    letter-spacing: -0.012em;
    line-height: 1.35;
  }

  .step-body p {
    margin-top: 7px;
    color: var(--body);
    font-size: 14px;
    line-height: 1.64;
    max-width: 700px;
  }

  .step-body :global(.code-block) {
    margin-top: 12px;
  }

  .step-body :global(.code-block pre) {
    font-size: 12.5px;
  }

  .expected-line {
    font-size: 13px !important;
    color: var(--secondary) !important;
  }

  .ok-code {
    color: var(--allow) !important;
    border-color: var(--allow-line) !important;
    background: var(--allow-soft) !important;
  }

  .step-caveat {
    font-size: 12.5px !important;
    color: var(--secondary) !important;
  }

  .run-aside {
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

  .aside-card h3 {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 14.5px;
    letter-spacing: -0.008em;
  }

  .aside-card h3 :global(svg) {
    color: var(--accent);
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
    gap: 9px;
    margin-top: 10px;
  }

  .aside-links .link-arrow {
    font-size: 13.5px;
    align-items: flex-start;
  }

  .source-build-section {
    padding-block: clamp(48px, 5.4vw, 80px);
  }

  .source-build-section .section-head p {
    margin-top: 0;
    max-width: 540px;
    font-size: 14.5px;
  }

  .source-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.25fr) minmax(0, 0.75fr);
    gap: clamp(22px, 3.4vw, 44px);
    align-items: start;
  }

  .source-grid :global(.code-block pre) {
    font-size: 13px;
  }

  .source-note {
    margin-top: 12px;
    color: var(--secondary);
    font-size: 13px;
    line-height: 1.62;
  }

  .source-links {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 11px;
  }

  .source-links .link-arrow {
    font-size: 14px;
  }

  .license-note {
    margin-top: 4px;
    color: var(--secondary);
    font-size: 12.5px;
  }

  @media (max-width: 960px) {
    .chooser-grid,
    .installer-grid,
    .run-grid,
    .source-grid {
      grid-template-columns: minmax(0, 1fr);
    }

    .selection-panel {
      min-height: 0;
    }

    .run-aside {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }

  @media (max-width: 760px) {
    .download-hero {
      padding-top: 28px;
      padding-bottom: 22px;
    }

    .download-hero h1 {
      font-size: clamp(32px, 9vw, 42px);
    }

    .download-lead {
      font-size: 16.5px;
    }

    .download-release-section {
      padding-top: 22px;
      padding-bottom: 40px;
    }

    .release-banner {
      align-items: flex-start;
    }

    .snapshot-note {
      max-width: none;
    }

    .arch-option {
      flex-wrap: wrap;
    }

    .arch-size {
      padding-left: 28px;
    }

    .first-run-section,
    .source-build-section {
      padding-block: 44px;
    }

    .run-step {
      gap: 10px;
      padding: 16px 0;
    }

    .step-number {
      width: 24px;
    }

    .run-aside {
      grid-template-columns: minmax(0, 1fr);
    }

    .selection-actions .btn {
      width: 100%;
    }
  }
</style>
