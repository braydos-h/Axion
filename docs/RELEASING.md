# Releasing

Axion releases are cut from `main` with a signed/annotated-style tag matching
`Cargo.toml` (`vX.Y.Z`). The release workflow verifies the tag, runs CI,
builds Linux x86_64 and aarch64 archives, smoke-tests the x86_64 archive,
publishes SHA-256 checksums and creates the GitHub release only after all
assets verify.

## Version locations

Update these together:

- `Cargo.toml` `[package] version`
- `Cargo.lock` (`axion` package entry; run `cargo update -p axion --precise ...`
  or edit after `cargo check --locked`)
- `web/package.json` `version` (and `web/package-lock.json` root version)
- `CHANGELOG.md` new section
- `docs/RELEASE_NOTES_vX.Y.Z.md` prepared release notes (do not publish or push
  without explicit approval)
- Any docs that cite the version (normally only examples; don't hardcode
  version numbers elsewhere).

Axion's embedded console reports `CARGO_PKG_VERSION` at runtime, so the
version bump requires rebuilding `src/api/web` only if source files changed;
`build.rs` injects the commit hash as `AXION_GIT_COMMIT`.

## Release checklist

1. **Branch/PR:** merge all planned changes via PR; ensure `main` CI is green
   (including the `privileged` AF_PACKET + NFQUEUE job).
2. **Version bump PR (or part of release prep):** bump versions, update
   `CHANGELOG.md` and `docs/UPGRADING.md` if behaviour/config changed. Run the
   full local checks.
3. **Local verification:**

   ```bash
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
   ```

4. **Tag and push:**

   ```bash
   git tag -a v1.2.0 -m "Axion v1.2.0"
   git push origin v1.2.0
   ```

5. **Watch the Release workflow:** `.github/workflows/release.yml`:
   - `verify-tag` checks `vX.Y.Z` format and that `Cargo.toml` matches.
   - `checks` runs `.github/workflows/rust.yml` (format, clippy, tests,
     console checks, smoke, privileged tests).
   - `binaries` builds x86_64 and aarch64 release archives named
     `axion-vX.Y.Z-linux-{arch}.tar.gz` containing the binary, README,
     LICENSE, CHANGELOG, configs, docs (including screenshots), `install.sh`,
     systemd unit and man page, then uploads artifacts.
   - `publish` verifies both archives exist, writes `SHA256SUMS`, smoke-tests
     the x86_64 archive, creates a draft GitHub release, verifies asset names
     and flips it public only after the asset check passes.
6. **Post-release verification:**

   ```bash
   gh release view v1.2.0
   gh run list --workflow Release --limit 3
   mkdir -p /tmp/axion-release && cd /tmp/axion-release
   gh release download v1.2.0
   sha256sum --check SHA256SUMS
   tar -xzf axion-v1.2.0-linux-x86_64.tar.gz
   ./axion --version
   ./axion config example >/dev/null
   ./axion inspect --pcap /path/to/fixture --json >/dev/null
   ```

   Check the release notes/assets on GitHub and confirm the README badges and
   documentation links point to the new tag.

## Pre-release smoke checks worth running manually

- `axion inspect --pcap FILE --serve` opens the read-only loopback console and
  `/api/v1/overview` returns the capture's flows.
- `axion demo` starts, runs a scenario in the demo console, and demo-only
  mutation routes return 403.
- `axion start` with no token serves the console read-only; with a token the
  browser login + CSRF flow can apply a simulated policy and backup is listed.
- On a disposable VM/network namespace with nftables: install fail-open queue
  rules, confirm `axion doctor` reports capabilities, enforce a test DROP rule
  and confirm traffic is dropped while emergency disarm accepts it.
- Download both release archives and verify the aarch64 binary architecture
  (`file axion`) as well as checksums.

## Rollback

If a release is defective, prefer publishing a patch release over rewriting
published tags. If a release asset is wrong and unreleased, delete the draft
release and tag, fix, and re-run. Because packages are static binaries with no
automatic update mechanism, document upgrade steps in `CHANGELOG.md`.
