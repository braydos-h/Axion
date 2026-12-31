# Development

## Prerequisites

- Linux (live AF_PACKET capture targets Linux; offline inspection and the
  console work on platforms supported by the crate, but CI targets Ubuntu
  24.04).
- Rust 1.95+ (`rustfmt` and `clippy` components), a C linker.
- Node.js 22.12+ and npm for the Svelte console in `web/` (not required to
  build the Rust binary because `src/api/web/` is committed).
- Optional: root/`libpcap` runtime for privileged capture tests; `python3` and
  `shellcheck` for script/differential checks; nightly + `cargo-fuzz` for
  parser fuzzing.

## Repository layout

```text
src/            Rust library + CLI (see docs/ARCHITECTURE.md)
web/            Svelte 5 + TypeScript + Vite console source
src/api/web/    committed production console bundle (rust-embed; generated)
tests/          integration tests, fixtures, differential test helper and static console check
benches/        Criterion packet and reassembly benchmarks (packet/reassembly only)
config/         example TOML configs (embedded via include_str!)
docs/           operator, API, architecture, deployment, detection and research docs
scripts/        fixture generator, smoke test, installer test, differential helper
packaging/      systemd unit and man page
fuzz/           separate cargo-fuzz workspace
install.sh      standalone passive detection-only installer
.github/        CI, build workflow, templates, Dependabot
```

There is no public site, developer lab, demo runtime, firewall/enforcement,
WireGuard ingress, integrations, traffic-history, updater or release-signing
tooling in this tree.

## Common commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
(cd web && npm ci && npm run check && npm test && npm run build)
git diff --exit-code -- src/api/web
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
bash -n install.sh
shellcheck install.sh
for file in scripts/*.sh; do bash -n "$file"; shellcheck "$file"; done
bash scripts/test-installer.sh
```

Installer development: `install.sh` installs Axion from local artifacts or a
Cargo build. The optional OpenTunnel setup can download its CLI separately.
Test the default passive installation without touching the host:

```bash
bash ./install.sh --offline --binary target/release/axion \
  --interface lo --destdir /tmp/axion-stage --yes
bash ./install.sh --destdir /tmp/axion-stage --status
```

Never commit real tokens or production captures. Generated Quick Monitor
tokens are created at install time; `--destdir` staging uses throwaway paths.

### Frontend

```bash
cd web
npm ci
npm run check      # svelte-check (TypeScript + Svelte)
npm test           # vitest unit tests
npm run build      # writes ../src/api/web - commit the result with source changes
```

`npm run dev` starts Vite on `:5173` and proxies `/api` to `127.0.0.1:8787`.
Use `axion inspect --pcap ... --serve` or an API-only `axion start` as the
backend while developing.

Important: `src/api/web/` is deterministic. Do not edit it by hand; edit
`web/src/` and run `npm run build`. CI rebuilds the bundle and fails if the
committed `src/api/web/` differs. `node tests/web-ui.cjs` additionally checks the
bundle/source markers, removed-feature guardrails and CSP/no-external-asset
constraints.

### Fixtures

Fixtures are generated deterministically by:

```bash
python3 scripts/make-fixtures.py
```

They are committed under `tests/fixtures/` and embedded in the binary for PCAP
Lab and offline inspection.

## Running locally

```bash
# Offline console workbench (no privileges, no capture)
cargo run -- inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# API-only monitor (no capture backend; good for UI/API work)
cat > /tmp/axion-dev.toml <<'EOF'
[general]
log_level = "info"
[capture]
backend = "none"
interface = "lo"
[api]
enabled = true
bind = "127.0.0.1:8787"
token = "dev-token-0123456789"
EOF
cargo run -- --config /tmp/axion-dev.toml start
```

Optional live passive capture (Linux, root or `CAP_NET_RAW`):

```bash
cat > /tmp/axion-live.toml <<'EOF'
[capture]
backend = "auto"
interface = "lo"
EOF
sudo cargo run -- --config /tmp/axion-live.toml start
```

Capture is passive and label-only; validate configs with
`cargo run -- --config FILE config check`. See [DEPLOYMENT.md](DEPLOYMENT.md)
for service operations.

### Privileged tests

```bash
sudo -E cargo test --test live_capture --locked -- --ignored --nocapture

# Strict mode: a skip fails instead of silently passing (CI sets this):
sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 \
  cargo test --test live_capture --locked -- --ignored --nocapture
```

`live_capture` exercises AF_PACKET and (when present) libpcap passive capture on
loopback and skips cleanly when capabilities/kernel support are unavailable
unless `AXION_REQUIRE_PRIVILEGED_TESTS=1`. On Windows, run the strict suite in
WSL2 Ubuntu with `libpcap-dev` installed. There are no enforcement,
WireGuard, integration, demo or history test suites.

### Benchmarks and fuzzing

```bash
cargo bench --bench packet
cargo bench --bench reassembly
```

Criterion HTML reports go to `target/criterion/`. Only the `packet` and
`reassembly` benchmark targets exist.

The separate fuzz workspace uses libFuzzer/AddressSanitizer:

```bash
python3 fuzz/seed.py
for target in frames application capture reassembly; do
  cargo +nightly-2026-12-24 fuzz run --dev "$target" -- \
    -max_total_time=10 -timeout=5 -rss_limit_mb=1024 -max_len=65536
done
```

See [TESTING.md](TESTING.md) for test layers, differential compatibility and
fixtures.

## Code conventions

- Keep the packet hot path allocation-light and bounded; new parser loops need
  explicit byte/iteration caps and truncation tests.
- Any new config field must be added to `Config`/validation, `config/*.toml`,
  `docs/RULES.md` and serialized config tests as appropriate. Removed sections/
  keys must stay rejected; `deny_unknown_fields` is intentional.
- Findings must carry per-finding confidence/limitation/evidence and never
  borrow confidence from an unrelated finding.
- Actions are label-only (`allow`, `log`, `monitor`). Do not add packet effects,
  blocking actions, modes or firewall integration; Axion is detection-only.
- Any new API mutation must validate input and return the shared `ApiError`
  shape, be audited when it changes runtime/config state, respect tokenless
  read-only behavior, and have unauthenticated/read-only tests.
- UI changes should keep the console usable without a management token
  (read-only) and with screen readers/keyboard navigation; charts need text
  alternatives.
- Keep secrets out of logs, diagnostics and error strings. `api.token` is
  redacted in config/diagnostics responses and must be at least 12 characters.
- Document limitations honestly; never claim decryption of encrypted payloads.

## Debugging

- `axion doctor [--json]` checks capabilities, interfaces, libpcap, config
  writability, auth and state directory without changing anything (exits
  non-zero on failures). `axion readiness [--json]` checks actual readiness/
  traffic/window/state.
- `axion inspect --pcap FILE --jsonl` streams finalized flow-instance records;
  `--json` prints the full report; `--packet-jsonl` prints decoded per-frame
  metadata.
- The console **System** screen exposes the bounded log ring, audit trail,
  small-VPS profile and a redacted diagnostics bundle.
- Run with `-v`/`-vv` or `RUST_LOG=debug` for verbose tracing.
- `axion status --json`, `curl /api/v1/overview`, `GET /api/v1/readiness`,
  `POST /api/v1/readiness/test`, and `curl -N /api/v1/stream` are useful for
  inspecting live state.
- Offline workbench diagnostics: start
  `axion inspect --pcap ... --serve`, then use Flows/Decision Trace, Policies
  TOML validation and Packet Explorer.

## Contribution workflow

See [CONTRIBUTING.md](../CONTRIBUTING.md). Keep pull requests focused, include
tests and docs, and make sure the full local check list plus the console build
reproducibility check pass before requesting review.
