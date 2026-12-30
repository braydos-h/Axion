# Axion v2.4.0 - Managed Gateway, Traffic History, Devices and Multi-Queue NFQUEUE

Release notes for Axion v2.4.0: opt-in managed gateway, traffic history,
passive device inventory, multi-queue NFQUEUE and mandatory signed releases.

## Highlights

- **Opt-in managed gateway (`[gateway]`)**: typed WAN/LAN/Guest/IoT/VPN/custom
  zones with live Linux interface discovery, separate host input/output
  policy, validated zone policies, ordered allow/drop/reject rules, groups,
  counters, rate limits and bounded log chains. The deterministic nftables
  compiler emits explicit hook order DNAT (-100) -> filter (0) -> DPI queue
  (10) -> SNAT (100), so firewall denials cannot be overridden by DPI allows
  or fail-open verdicts.
- **IPv4 NAT and port forwarding**: masquerade, explicit SNAT, TCP/UDP DNAT,
  port ranges, source scoping, generated forward authorization, hairpin NAT
  and conflict/range/management validation. IPv6 filtering and routing remain
  independent; IPv6 NAT is explicitly unsupported. Shared conntrack state is
  never flushed and changes apply to fresh flows.
- **Narrow privileged helper and full recovery**: the default passive service
  keeps only `CAP_NET_RAW`; the optional `axion-gateway-helper.service` owns
  typed validated operations over a root-only socket. Preview/diff, lock and
  revision check, `nft -c -f` validation, durable snapshots/journal, a detached
  watchdog, single-batch apply, fresh-connection single-use token confirmation,
  automatic/manual rollback, drift/foreign-table refusal, startup recovery,
  simulated-reboot last-known-good reapply, local emergency recovery and
  restore-last-good are covered by live namespace tests. Unrelated nftables
  tables are preserved and the global ruleset is never flushed.
- **Opt-in SQLite traffic history (`[history]`)**: bundled SQLite 3.55.0
  with runtime verification of the >=3.51.3 WAL-reset fix, bounded WAL and
  batching writer, nonblocking bounded finalization handoff, explicit metadata
  allowlist (hostname retention opt-in), migrations, indexed filters,
  deterministic cursor pagination, finalized-only daily totals, age/disk
  retention, purge and bounded loss/failure metrics.
- **Opt-in passive device inventory (`[devices]`)**: evidence from flows,
  zone/interface context, local Linux neighbor entries and Pi-hole hints only
  (no active scanning). Stable IDs, MAC grouping across IPv4/IPv6 privacy
  addresses, randomized-MAC flags, separate routed/no-L2 clients, suspension
  of ambiguous IP reuse or late-L2 bindings with visible reasons, persisted
  names/groups/undo and explicitly armed scoped policies merged into gateway
  apply+confirm.
- **Multi-queue NFQUEUE**: validated contiguous `firewall.queue_count` (1-64,
  default 1), bound slots/budget checks, one socket and ordered worker per
  queue, bind-all-before-activate with unwind, coordinated transitions and
  rollback, per-queue health/stats/drops/errors/latency histograms and
  independent nftables bypass, kernel fail-open and parser-error policies.
  Single-queue defaults are unchanged.
- **Live conntrack view portability**: the read-only gateway connection view
  reads `/proc/net/nf_conntrack` when available and falls back to a bounded
  read-only ctnetlink dump on kernels built without
  `CONFIG_NF_CONNTRACK_PROCFS`.
- **Verified signed releases mandatory**: the release workflow requires
  successful tag validation, CI and both architecture builds; signing material
  is scoped to one step, must match both committed trust anchors, and signs a
  manifest that verifies both Linux archives. The staged asset set must include
  `install.sh`, both archives, `SHA256SUMS`, `manifest.json` and
  `manifest.json.sig` before promotion; there is no unsigned publication path.

## Verification and compatibility

- Existing configurations, CLI/API clients, Quick Monitor, passive capture,
  offline PCAP inspection, WireGuard, standalone NFQUEUE and emergency disarm
  remain compatible. Gateway, history and device collection are opt-in and
  disabled by default; new console pages ship in the embedded Svelte UI.
- Validation in this release cycle includes the full Rust suite (360 library
  tests plus integration/CLI/detection/flow/replay tests), isolated-netns
  privileged capture/enforcement tests, **133/133** live gateway/recovery/NAT/
  history/devices/multi-queue lab checks on WSL and both Linux 7.0 remote
  x86_64 hosts, installer/release-workflow tests, console browser E2E and a
  reproducible live inline NFQUEUE benchmark matrix with zero queue drops or
  enforcement errors and all correctness checks passing. See
  [docs/GATEWAY.md](docs/GATEWAY.md), [docs/HISTORY.md](docs/HISTORY.md),
  [docs/DEVICES.md](docs/DEVICES.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
  and `lab/reports/gateway-verification.md`.

## Install and verify

The v2.4.0 release publishes `install.sh`, both Linux archives
(`axion-v2.4.0-linux-x86_64.tar.gz`, `axion-v2.4.0-linux-aarch64.tar.gz`),
`SHA256SUMS`, `manifest.json` and `manifest.json.sig`. Verify the manifest
signature with the committed public key before extracting an archive:

```bash
VERSION=2.4.0
ARCH=x86_64   # or aarch64

curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/axion-v${VERSION}-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/manifest.json"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/manifest.json.sig"
curl -fLO "https://github.com/braydos-h/Axion/releases/download/v${VERSION}/SHA256SUMS"

openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "axion-v${VERSION}-linux-${ARCH}.tar.gz"
sudo ./install.sh --offline --archive "./axion-v${VERSION}-linux-${ARCH}.tar.gz" \
  --manifest ./manifest.json --release-key ./packaging/release-key.pub --version "${VERSION}"
```

`SHA256SUMS` covers both archives and `install.sh` and provides
integrity/transport checking; the signed manifest establishes release identity
for the archives. The bootstrap `install.sh` is published in the same
co-hosted `SHA256SUMS` and should be fetched over a trusted channel or verified
independently. Quick Monitor remains the default first run on
`http://127.0.0.1:8787/` with blocking off and no host firewall changes; use
`sudo axion gateway-helper --emergency-recover` for local gateway recovery.
