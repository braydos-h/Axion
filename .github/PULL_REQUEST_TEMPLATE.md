## Summary

<!-- What changed and why? Link related issues. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features --locked -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `node tests/web-ui.cjs`
- [ ] `(cd web && npm ci && npm run check && npm test && npm run build)` and committed `src/api/web/` bundle (no diff)
- [ ] `bash scripts/smoke-test.sh target/release/axion`
- [ ] `bash scripts/test-installer.sh`
- [ ] Privileged capture tests if touching capture (`sudo -E cargo test --test live_capture -- --ignored`)
- [ ] Docs updated (`README.md`, `docs/`, `CHANGELOG.md` where applicable)

## Notes

- Detection changes: describe what is observable, confidence/scoring impact and limitations (never claim decryption of opaque traffic). Axion is label-only: rule actions are `allow`, `log` and `monitor`.
- API/config changes: describe auth, tokenless read-only behavior, validation and compatibility notes; do not add enforcement/blocking or removed features.
- UI changes: include a screenshot/recording and confirm read-only mode works.
- Security: confirm no secrets, real captures or personal traffic data are included.
