# Agent instructions

## Releases

For every new version release (`vX.Y.Z`), build and attach the installer assets
before considering the release complete:

1. Bump the version consistently in `Cargo.toml`, `Cargo.lock`,
   `fuzz/Cargo.lock`, `install.sh` (`INSTALLER_VERSION`), `web/package.json`,
   `web/package-lock.json`, and `CHANGELOG.md`.
2. Tag the release commit with an annotated tag `vX.Y.Z` and push the tag.
3. Run the `Build binaries` workflow against the release tag:
   `gh workflow run build.yml --ref vX.Y.Z`.
4. Wait for the run to succeed, then download the artifacts:
   `axion-install-sh`, `axion-linux-x86_64`, and `axion-linux-aarch64`.
5. Create `SHA256SUMS` for `install.sh`,
   `axion-vX.Y.Z-linux-x86_64.tar.gz`, and
   `axion-vX.Y.Z-linux-aarch64.tar.gz`.
6. Upload all four files to the GitHub release:
   `gh release upload vX.Y.Z install.sh \
   axion-vX.Y.Z-linux-x86_64.tar.gz axion-vX.Y.Z-linux-aarch64.tar.gz \
   SHA256SUMS --clobber`.
7. Verify the release lists all assets and update the README Quick install
   command to point at the new version when the installer supports it.

Do not publish a release without its installer assets.
