# Releasing

Axion releases are cut from `main` with a signed/annotated-style tag matching
`Cargo.toml` (`vX.Y.Z`). The `publish` job requires successful `verify-tag`,
`checks` and `binaries` jobs; it verifies the staged archives, `install.sh` and
`SHA256SUMS`, validates the signing key against both trust anchors
(`packaging/release-key.pub` and the public key embedded in `install.sh`),
signs a multi-architecture `manifest.json` with the Ed25519 release key,
verifies signature/version/architecture/filename/size/SHA-256 for both
archives, runs the offline installer and installed-updater verification smoke
tests, requires both `manifest.json` and `manifest.json.sig` in the staged
asset set, and only then promotes the draft. Missing, malformed or mismatched
signing material fails the job before any draft exists; there is **no unsigned
publication branch**. The historical v2.3.0 release predates this requirement
and was published without manifest assets; v2.4.0 is the first release
published through the mandatory signed workflow, with both archives verified
against the committed trust anchors (Release workflow run 52706726832, assets
verified locally; evidence in `lab/reports/release-v2.4.0/`). The standalone
`install.sh` is published as a release asset and must work on its own in an
empty directory.
When `docs/RELEASE_NOTES_<tag>.md` exists the workflow uses it as the release
body; otherwise it falls back to GitHub's generated notes. The `v2.4.3` tag is
exempted by workflow conditions from the `checks` job, build/test steps and
non-essential smoke gates because it is an incomplete research snapshot; all
other tags require the full gates.

## One-file install (user-facing)

For offline installation, run `./install.sh --bundle axion-install.sh` in a checkout
on Linux or WSL. Copy the resulting file to the server and run
`sudo bash ./axion-install.sh`. The [installation guide](../README.md#install-axion)
covers the signed and local build paths.

The [quick start](../README.md#install-axion) shows the one-command install
from GitHub. To keep a local copy of the installer, download it separately.

```bash
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.4.3/install.sh
sudo bash ./install.sh
```

`install.sh` alone resolves the pinned release `v2.4.3` and
`linux-x86_64`/`linux-aarch64`, downloads
`axion-v<version>-linux-<arch>.tar.gz`, `manifest.json`, `manifest.json.sig`
and `SHA256SUMS`, verifies the Ed25519 signature of the manifest over the
archive records with the embedded release key (also in
`packaging/release-key.pub`), checks version, architecture, filename, size and
SHA-256 before extracting, validates archive members and the ELF binary, then
installs. **Signing status:** v2.4.0 and later require
`manifest.json`/`manifest.json.sig`; the historical v2.3.0 release was
published before this requirement without manifest assets. For an unsigned
historical archive, download it, verify it against `SHA256SUMS`, extract it and
install the local binary with `sudo ./install.sh --offline --binary ./axion`
(or build from source). The manifest covers the release **archives**; the
bootstrap `install.sh` digest is published in the same co-hosted
`SHA256SUMS`, which is integrity/transport only and not an independent release
identity. Fetch `install.sh` over a trusted channel (or independently verify
its digest) and verify the signed manifest for the archive. The default first run is
**Quick Monitor**: a real `mode = "monitor"` configuration on loopback
`127.0.0.1:8787`, a generated management token in `/etc/axion/axion.toml`
(0640 root:axion) and a root-only copy at `/etc/axion/axion.token` (0600),
blocking off, no nftables/NFQUEUE rules and no OS package changes.
`--profile api-only` keeps the browser setup path (`setup_wizard = true`,
`backend = "none"`).

### Offline candidate and archive testing

```bash
# Exact local binary test (no network; signature does not apply to an explicit
# local binary, but ELF/arch/--version/SHA-256 are still verified and logged):
sudo bash ./install.sh --offline --binary ./axion

# Local release archive with signed manifest (test key or release key):
sudo bash ./install.sh --offline \
  --archive ./axion-v2.4.3-linux-x86_64.tar.gz \
  --manifest ./manifest.json --release-key ./release-key.pub
```

`--offline` prevents downloads. It accepts a portable installer, `--binary FILE`,
`--archive FILE` (which requires a signed `manifest.json`/`.sig`), local
artifacts or a source build with cached Cargo dependencies. A live install
still contacts the local API to check readiness.
`--destdir DIR` stages files under a temporary root
without root or systemd, which is how CI exercises the installer on a real
release archive in a disposable directory.

### Verifying the bootstrap script and artifacts

`SHA256SUMS` covers both archives and `install.sh`:

```bash
gh release download v2.4.3 --pattern 'install.sh' --pattern 'SHA256SUMS'
sha256sum --check --ignore-missing SHA256SUMS
```

The checksum file is co-hosted beside the assets, so it detects corruption or
partial downloads but does not establish independent release identity. In
particular the bootstrap `install.sh` is not covered by the signed manifest
(which signs the archive records): fetch it over a trusted channel or verify
its digest against an independently obtained value. The signed manifest
establishes release identity for archives; verify it with the public key in the
repository (or embedded in `install.sh`):

```bash
openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
# or
bash scripts/release-manifest.sh verify --manifest manifest.json \
  --signature manifest.json.sig --public-key packaging/release-key.pub \
  --archive axion-v2.4.3-linux-x86_64.tar.gz --version 2.4.3
```

The installer refuses bad signatures, missing/incorrect version, architecture,
filename, size or SHA-256, unsafe archive members (absolute paths, `..`,
symlinks/hardlinks/devices) and non-ELF/wrong-ELF-machine binaries with a
non-zero exit before any system changes.

## Version locations

Update these together:

- `Cargo.toml` `[package] version`
- `Cargo.lock` (`axion` package entry; run `cargo update -p axion --precise ...`
  or edit after `cargo check --locked`)
- `web/package.json` `version` (and `web/package-lock.json` root version)
- `CHANGELOG.md` new section
- `docs/RELEASE_NOTES_vX.Y.Z.md` release notes (used as the GitHub release body
  by the release workflow when present; do not publish or push without explicit
  approval)
- Installer defaults `DEFAULT_RELEASE_VERSION`/`INSTALLER_VERSION` in
  `install.sh` and the version examples in its help/man page.
- Any docs that cite the version (normally only examples).

Axion's embedded console reports `CARGO_PKG_VERSION` at runtime, so the
version bump requires rebuilding `src/api/web` only if source files changed;
`build.rs` injects the commit hash as `AXION_GIT_COMMIT`.

## Release manifest and signing

`scripts/release-manifest.sh` creates, signs and verifies manifests:

```bash
# Create + sign (AXION_RELEASE_SIGNING_KEY = path to Ed25519 private key PEM):
AXION_RELEASE_SIGNING_KEY=/secure/axion-release-key.pem \
  bash scripts/release-manifest.sh create \
  --version 2.4.3 --arch x86_64 \
  --file dist/axion-v2.4.3-linux-x86_64.tar.gz \
  --extra-file aarch64=dist/axion-v2.4.3-linux-aarch64.tar.gz \
  --output dist/manifest.json \
  --git-commit "$(git rev-parse HEAD)"

# Verify with a public key:
bash scripts/release-manifest.sh verify \
  --manifest dist/manifest.json --signature dist/manifest.json.sig \
  --public-key packaging/release-key.pub \
  --archive dist/axion-v2.4.3-linux-x86_64.tar.gz --arch x86_64 --version 2.4.3

# Ephemeral test key pair OUTSIDE the repository:
bash scripts/release-manifest.sh keygen --out-dir /tmp/axion-test-key
```

Manifest schema (schema 1) has top-level `version`, `arch`, `file`, `size`,
`sha256`, `git_commit`, `created_utc`; optional `artifacts` entries describe
additional architectures in the same signed document. Signing runs:

```bash
openssl pkeyutl -sign -inkey "$AXION_RELEASE_SIGNING_KEY" -rawin \
  -in manifest.json -out manifest.json.sig
```

### Key protection and rotation

- Store the Ed25519 private key PEM only as the GitHub Actions repository secret
  `AXION_RELEASE_SIGNING_KEY` (and an offline encrypted backup). Never commit
  it, keep it out of build artifacts and never place it in the repository
  working tree: `scripts/release-manifest.sh` refuses to read a private key
  whose resolved path is inside the repository. `keygen` likewise refuses to
  write test keys inside the repository.
- **Maintainer provisioning requirement:** generate or retrieve the Ed25519
  private key PEM matching the committed trust anchors
  (`packaging/release-key.pub` and `EMBEDDED_RELEASE_PUBKEY_B64` in
  `install.sh`; both must be byte-identical to the derived public key), then
  store it only in GitHub Actions repository secret `AXION_RELEASE_SIGNING_KEY`:
  ```bash
  gh secret set AXION_RELEASE_SIGNING_KEY --repo braydos-h/Axion < /secure/axion-release-key.pem
  ```
  Push a matching `vX.Y.Z` tag to publish a signed release. v2.4.0 is the
  first release published through this mandatory signed workflow and its
  signature/assets were verified; offline tests use isolated throwaway
  keys/trust fixtures and a stubbed publisher
  (`scripts/test-release-workflow.sh`) and never modify the committed trust
  anchors.
- The signing secret is exposed only to the single `release-sign.sh` step via
  the step-scoped `AXION_RELEASE_SIGNING_KEY_PEM` environment variable. The
  script writes the PEM to a private temporary directory (`0700`, file `0600`)
  created under the runner temp dir, derives the public key, requires
  byte-identical matches to **both** `packaging/release-key.pub` and the key
  embedded in `install.sh`, signs the manifest, verifies both architectures,
  and deletes the private key/temp directory on every exit path with traps
  (`EXIT`/`INT`/`TERM`/`HUP`). Build code, artifact smoke tests and the
  publisher step never receive the secret. A missing/empty/malformed/mismatched
  `AXION_RELEASE_SIGNING_KEY` fails before any release draft is created.
- The same base64 public key is embedded in `install.sh` and committed as
  `packaging/release-key.pub`; change all three together when rotating keys.
- `scripts/release-publish.sh` re-verifies the manifest signature and both
  archives, verifies `SHA256SUMS` covers exactly `install.sh` and both
  archives, checks the staged `install.sh` embedded key, creates a draft with
  a stubbable `gh` binary, compares the exact staged asset set (including
  `manifest.json` and `manifest.json.sig`), re-checks digests, and only then
  promotes the draft. Any mismatch exits non-zero without promotion.
- The installer trusts only `--release-key FILE` or its embedded key; it never
  trusts a key file merely sitting beside an untrusted manifest.
- Rotation: generate a new Ed25519 key pair offline
  (`openssl genpkey -algorithm Ed25519 -out axion-release-key-YYYY.pem`,
  `openssl pkey -in ... -pubout -out packaging/release-key.pub`), update
  `packaging/release-key.pub`, the embedded key in `install.sh`, any docs, and
  the `AXION_RELEASE_SIGNING_KEY` secret in one reviewed change. Older release
  assets remain verifiable with the old public key, so retain old public keys
  in release notes/offline records; `install.sh` from a given release verifies
  that release's era key, so publish the new `install.sh` alongside the new
  key. Never rewrite a published tag; publish a patch release instead.
- The workflow signs only after CI/checks pass and all verification/smoke
  steps pass; it publishes a draft first, verifies exact asset names, then
  flips it public. No unsigned note or optional manifest branch exists.

## Release checklist

1. **Branch/PR:** merge all planned changes via PR; ensure `main` CI is green
   (including the `privileged` AF_PACKET + NFQUEUE job and installer job).
2. **Version bump PR:** bump versions, update `CHANGELOG.md`, `docs/UPGRADING.md`
   and installer/man version defaults. Run the full local checks.
3. **Local verification:**

   ```bash
   bash -n install.sh
   shellcheck install.sh
   for file in scripts/*.sh; do bash -n "$file"; shellcheck "$file"; done
   bash scripts/test-installer.sh
   bash scripts/test-release-workflow.sh
   cargo fmt --all -- --check
   cargo clippy --all-targets --locked -- -D warnings
   cargo test --locked
   node tests/web-ui.cjs
   (cd web && npm ci && npm run check && npm test && npm run build)
   git diff --exit-code -- src/api/web
   cargo bench --no-run --locked
   cargo build --release --locked
   bash scripts/smoke-test.sh target/release/axion
   target/release/axion --version
   target/release/axion doctor --json
   # Browser E2E for the embedded console (requires Playwright Chromium):
   bash scripts/console-e2e.sh target/release/axion
   # Validate every example config with the candidate binary (Linux/WSL):
   for cfg in config/*.toml; do
     target/release/axion --config "$cfg" config check || exit 1
   done
   ```

4. **Tag and push:**

   ```bash
   git tag -a v2.4.3 -m "Axion v2.4.3"
   git push origin v2.4.3
   ```

5. **Watch the Release workflow** (`.github/workflows/release.yml`):
   - `verify-tag` checks `vX.Y.Z` format and that `Cargo.toml` matches.
   - `checks` runs `.github/workflows/rust.yml`, including shellcheck over
     `install.sh` and `scripts/*.sh`, the embedded-console browser E2E
     (`scripts/console-e2e.sh` after Playwright Chromium install) and the
     privileged job with `AXION_REQUIRE_PRIVILEGED_TESTS=1`.
   - `binaries` calls `.github/workflows/build.yml`: the `installer` job runs
     `bash -n`, `scripts/test-installer.sh` and the empty-directory standalone
     check and uploads `install.sh` as artifact `axion-install-sh`; the matrix
     builds/tests x86_64 and aarch64, runs the smoke test, packages archives
     with the binary, README, LICENSE, CHANGELOG, configs, docs, scripts
     (including `release-manifest.sh`), `install.sh`, systemd unit, man page and
     `packaging/release-key.pub`.
   - `publish` downloads `axion-*` artifacts, writes `SHA256SUMS` for both
     archives and `install.sh`, smoke-tests the x86_64 archive, checks the
     aarch64 ELF metadata, requires the step-scoped signing secret and validates
     its derived public key against both trust anchors, creates and signs
     `manifest.json` (deleting the staged signing key immediately with trap
     cleanup and an always-cleanup workflow step), verifies both archives
     against key+manifest, runs the standalone installer offline against the
     release archive in a temp `--destdir` and compares hashes, verifies the log
     contains no token, checks the staged config/unit, then creates the draft
     release with the exact asset set `install.sh`, both archives,
     `SHA256SUMS`, `manifest.json` and `manifest.json.sig`. It uses
     `docs/RELEASE_NOTES_<tag>.md` when present (otherwise generated notes),
     diffs asset names and only then publishes; missing/malformed/mismatched
     signing material fails before any draft is created and there is no
     unsigned publication path.
6. **Post-release verification:**

   ```bash
   gh release view v2.4.3
   gh run list --workflow Release --limit 3
   mkdir -p /tmp/axion-release && cd /tmp/axion-release
   gh release download v2.4.3
   sha256sum --check SHA256SUMS
   bash scripts/release-manifest.sh verify --manifest manifest.json \
     --public-key /path/to/release-key.pub --version 2.4.3
   tar -xzf axion-v2.4.3-linux-x86_64.tar.gz
   ./axion --version
   ./axion config example >/dev/null
   ./axion inspect --pcap /path/to/fixture --json >/dev/null
   # One-file install smoke test on a disposable host:
   sudo bash ./install.sh --offline --binary ./axion --destdir /tmp/axion-smoke --yes
   ```

   Also verify the published `install.sh` alone in an empty directory and
   confirm the release notes/assets and README links point to the new tag.

## Installer flags reference

Keep this in sync with `install.sh --help`:

| Flag | Meaning |
|---|---|
| `--profile monitor\|api-only` | Quick Monitor generated config (default) or bootstrap browser setup (`api-only`/`bootstrap`) |
| `--interface IFACE` | Capture interface override for generated configs |
| `--bundle FILE` | Package local signed release archives or build this checkout into a self-contained installer. Pass install options on the destination host. |
| `--offline` | Skip downloads and require local artifacts or cached build dependencies |
| `--binary FILE` | Explicit local binary (ELF/arch/version/SHA-256 verified; no manifest signature) |
| `--archive FILE` | Local archive verified against signed manifest + trusted key |
| `--manifest FILE`, `--release-key FILE` | Local manifest/signature and Ed25519 public key override |
| `--version [VERSION]` | No argument: print installer info and exit. With VERSION: pin target release |
| `--destdir DIR`, `--prefix DIR` | Stage under DIR (no root/systemd) and/or custom install prefix |
| `--config FILE`, `--force-config` | Install supplied config; replace existing config with backup |
| `--yes`, `--non-interactive`, `--dry-run` | Automation consent (Quick Monitor defaults), no prompts, plan only |
| `--build`, `--no-build` | Source build via cargo vs prebuilt only |
| `--no-systemd`, `--no-enable`, `--start`, `--no-start` | Unit/service lifecycle controls |
| `--update`, `--repair`, `--rollback` | Update/reinstall, repair permissions/token/unit, restore known-good snapshot |
| `--status`, `--diagnostics` | Read-only status card and redacted diagnostics |
| `--uninstall [--purge]` | Remove binary/unit/man (keeps config/state/snapshots); purge removes config/state/installer snapshots/user with confirmation or `--yes` |

`AXION_VERSION` pins the target release like `--version VERSION`, `DESTDIR` and
`PREFIX` mirror the flags, and `NO_COLOR` disables ANSI colors.

## Pre-release smoke checks worth running manually

- `axion inspect --pcap FILE --serve` opens the read-only loopback console and
  `/api/v1/overview` returns the capture's flows.
- `axion demo` starts, runs a scenario in the demo console, and demo-only
  mutation routes return 403.
- Live VPS (disposable host with real systemd, root and network): run the
  standalone `install.sh`, accept Quick Monitor, confirm `systemctl status
  axion`, `/api/health`, `/api/v1/readiness/test` and `/api/v1/readiness`,
  configured/effective mode and that the unit grants only `CAP_NET_RAW`;
  repeat install; kill the service mid-upgrade to exercise rollback; verify
  `--rollback`; confirm `--uninstall` keeps config and `--uninstall --purge
  --yes` removes it. These paths need real systemd/ELF/API and are not covered
  by `scripts/test-installer.sh` on a non-Linux host.
- On the VPS confirm no nftables/NFQUEUE rules were installed by the installer
  (`nft list ruleset`) and no packages were installed.
- On a disposable VM/network namespace with nftables: install fail-open queue
  rules manually, confirm `axion doctor` reports capabilities, enforce a test
  DROP rule and confirm traffic is dropped while emergency disarm accepts it.
- Download both release archives and verify the aarch64 binary architecture
  (`file axion`) as well as checksums and manifest signature.

## Rollback

If a release is defective, prefer publishing a patch release over rewriting
published tags. On a host, `sudo bash ./install.sh --rollback` restores the
latest known-good installer snapshot (binary, config, unit, man page, state)
from root-only `/var/lib/axion-install-backups/` (`0700 root:root`, validated
non-symlink, outside the service-writable state directory) and restarts the
service; snapshots taken before an upgrade and confirmed-good are marked
`KNOWN_GOOD` and referenced by `latest-known-good`. Symlinked backup roots or
symlink entries inside snapshots are refused, including staged rollback.
Failed upgrade health checks auto-rollback. Because installer-managed files are
replaced atomically, local unit changes should use systemd drop-ins
(`systemctl edit axion`); the previous unit is also preserved in the backup
directory. Document upgrade and rollback notes in `CHANGELOG.md`.
