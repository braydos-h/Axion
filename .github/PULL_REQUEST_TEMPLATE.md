## Summary

<!-- What changed and why? Link related issues. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `node tests/web-ui.cjs`
- [ ] `(cd web && npm ci && npm run check && npm test && npm run build)` and committed `src/api/web/` bundle (no diff)
- [ ] `bash scripts/smoke-test.sh target/release/axion`
- [ ] Privileged tests if touching capture/NFQUEUE (`sudo -E cargo test --test live_capture -- --ignored` / `--test enforcement`)
- [ ] Docs updated (`README.md`, `docs/`, `CHANGELOG.md` where applicable)

## Notes

- Detection changes: describe what is observable, confidence/scoring impact and limitations (never claim decryption of opaque traffic).
- API/config changes: describe auth, read-only/demo behavior, validation and migration notes.
- UI changes: include a screenshot/recording and confirm read-only mode works.
- Security: confirm no secrets, real captures or personal traffic data are included.
