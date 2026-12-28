# Development

## Prerequisites

- Linux (AF_PACKET/NFQUEUE paths target Linux; offline inspection and the
  console work on any platform supported by the crate, but CI targets Ubuntu
  24.04).
- Rust 1.95+ (`rustfmt` and `clippy` components).
- Node.js 22.12+ and npm for the Svelte console in `web/` (not required to build
  the Rust binary because `src/api/web/` is committed).
- Optional for privileged tests: root, nftables and `libpcap` runtime.

## Repository layout

```text
install.sh      standalone verified installer + system install (also builds from source with --build)
src/            Rust library + binary (see docs/ARCHITECTURE.md)
web/            Svelte 5 + TypeScript + Vite console source
src/api/web/    committed production console bundle (rust-embed)
tests/          integration tests, fixtures and static console checks
config/         example TOML configs (embedded via include_str!)
docs/           operator, API, architecture, deployment and release docs
scripts/        fixture generator, smoke test, nftables helper, release manifest tests
packaging/      systemd unit, man page, release public key
lab/            developer-only two-VPS isolated real-traffic lab (not installed)
site/           independent SvelteKit public website source/tests/data
.github/        CI, release workflow, templates, Dependabot
```

## Common commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
node tests/web-ui.cjs
cargo bench --no-run --locked
cargo build --release --locked
bash scripts/smoke-test.sh target/release/axion
bash -n install.sh
bash scripts/test-installer.sh
```

Installer development: `install.sh` is standalone with embedded config/unit/man/
public key. Test local changes offline without touching the host with
`bash ./install.sh --offline --binary target/release/axion --destdir /tmp/axion-stage --yes`
and the negative/staging cases in `scripts/test-installer.sh`. Never commit a
release private key; test keys are generated outside the repository by
`scripts/release-manifest.sh keygen --out-dir /tmp/...`. The prepared x86_64
artifact is cross-built with `cargo-zigbuild` targeting glibc 2.28.

### Public site

```bash
cd site
npm ci
npm run check
npm test
npm run build
npm run check:links
npm run test:e2e   # requires Playwright Chromium; skip/report if unavailable
npm run prepare:content   # regenerates guide HTML/search/repo metadata from ../docs
```

`site/data/release.snapshot.json` stays the last published release (currently
v1.0.0) while source docs/metadata report 2.0.0 prepared/unpublished. Do not
claim a release is published in generated data or tests without a real release.

### Frontend

```bash
cd web
npm ci
npm run check      # svelte-check (TypeScript + Svelte)
npm test           # vitest unit tests
npm run build      # writes ../src/api/web — commit the result with source changes
```

`npm run dev` starts Vite on `:5173` and proxies `/api` to `127.0.0.1:8787`.
Use `axion demo`, `axion inspect --pcap ... --serve`, or an API-only
`axion start` as the backend while developing.

Important: `src/api/web/` is deterministic. Do not edit it by hand; edit
`web/src/` and run `npm run build`. CI rebuilds the bundle and fails if the
committed `src/api/web/` differs.

### Fixtures

Fixtures are generated deterministically by:

```bash
python3 scripts/make-fixtures.py
```

They are committed under `tests/fixtures/` and embedded in the binary for
Demo Lab, PCAP Lab and policy simulation.

## Running locally

```bash
# Offline console workbench (no privileges, no firewall)
cargo run -- inspect --pcap tests/fixtures/proxy_socks5.pcap --serve

# Isolated demo server (no privileges)
cargo run -- demo

# API-only monitor (no capture backend; good for UI/API work)
cat > /tmp/axion-dev.toml <<'EOF'
[general]
mode = "monitor"
[capture]
backend = "none"
interface = "lo"
[api]
enabled = true
bind = "127.0.0.1:8787"
token = "dev-token"
EOF
cargo run -- --config /tmp/axion-dev.toml start
```

Do not run enforcement on a host you need to keep reachable without an
out-of-band console and tested nftables bypass rules. See
[docs/DEPLOYMENT.md](DEPLOYMENT.md).

### Privileged tests

```bash
sudo -E cargo test --test live_capture --locked -- --ignored --nocapture
sudo -E cargo test --test enforcement --locked -- --ignored --nocapture
```

Integration tests use a local loopback mock Pi-hole HTTP server
(`src/integrations/test_support.rs`); CI does not require a real Pi-hole or
external network. `live_capture` exercises AF_PACKET, libpcap (when present)
and NFQUEUE bind/unbind on loopback. `enforcement` installs a uniquely named nftables table
that queues two loopback TCP ports, verifies an allowed handshake completes
through NFQUEUE ACCEPT and a blocked SYN is dropped, checks counters and removes
the table in a guard. Both skip cleanly when the kernel or capabilities are
unavailable.

Kernel WireGuard operations need root/CAP_NET_ADMIN and a `wireguard` module;
they are not part of the unprivileged suite. Unit tests cover key derivation,
netlink encoding/parsing, persistence, peer allocation and config validation,
but do a manual end-to-end tunnel check (client handshake + captured inner
packets) before deploying changes to `src/wireguard/`.

## Code conventions

- Keep the packet hot path allocation-light and bounded; new parser loops need
  explicit byte/iteration caps and truncation tests.
- Any new config field must be added to `Config`/validation, `config/*.toml`,
  `docs/RULES.md`, and serialized config tests as appropriate.
- External integrations are optional, bounded and read-only by default; never
  couple them into packet parsing, flow locks or NFQUEUE verdicts. Mock any
  external service locally in tests and never commit real credentials.
- Any new API mutation must:
  - validate input and return the shared `ApiError` shape;
  - be audited when it changes runtime/config state;
  - respect read-only and demo-only middleware (handled centrally by path);
  - have tests for unauthenticated/read-only/demo behaviour.
- UI changes should keep the console usable without a management token
  (read-only) and with screen readers/keyboard navigation; charts need text
  alternatives.
- Keep secrets out of logs, diagnostics and error strings. `api.token` is
  redacted in config/diagnostics responses; webhook secrets are never returned.
- Document limitations honestly; never claim decryption of encrypted payloads.

## Debugging

- `axion doctor [--json]` checks capabilities, interfaces, nftables and queue
  bindings without changing anything (exits non-zero on failures).
  `axion readiness [--json]` checks actual readiness/traffic/restart-pending.
- `axion inspect --pcap FILE --jsonl` streams finalized flow-instance records;
  `--json` prints the full report.
- The console **System** screen exposes the bounded log ring, audit trail,
  backups, small-VPS profile and a redacted diagnostics bundle.
- Run with `-v`/`-vv` or `RUST_LOG=debug` for verbose tracing.
- `axion status --json`, `curl /api/v1/overview`, `GET /api/v1/readiness`,
  `POST /api/v1/readiness/test`, and `curl -N /api/v1/stream` are useful for
  inspecting live state.
- For enforcement, preview/test the Axion-owned helper
  (`scripts/install-nfqueue.sh --preview`, `--status`, `--rollback`), verify
  `nft list table inet axion_dpi`, `cat /proc/net/netfilter/nfnetlink_queue`,
  and `metrics.enforcement_errors`. Note that `firewall.fail_open` (kernel
  queue-full flag) and nftables `bypass` (no listener) are distinct mechanisms.
  Use timed arming (`--arm-timeout`/`--confirm`) on hosts you cannot reach
  out-of-band.
- Real-traffic lab (developer-only, two VPSs): see
  `docs/TESTING.md#developer-only-real-traffic-lab` and
  `lab/run.ps1`/`lab/run.py`; reports under `lab/reports/`. Never run it as
  part of a normal install or expose its temporary listeners publicly.

## Contribution workflow

See [CONTRIBUTING.md](../CONTRIBUTING.md). Keep pull requests focused, include
tests and docs, and make sure the full local check list plus the console build
reproducibility check pass before requesting review.
