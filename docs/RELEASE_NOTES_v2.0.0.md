# Axion v2.0.0 - Verified Install, Structured Evidence and Real-Traffic Lab

**Release status:** prepared, not published. No v2.0.0 tag, push or GitHub
release was created for this snapshot. The latest published release remains
v1.0.0. The one-file command and release URLs for v2.0.0 must not be treated as
live until the GitHub release is published.

## Highlights

- **One-file verified installer**: `install.sh` is a standalone release asset
  with embedded assets and the Ed25519 release public key. It resolves the
  pinned `v2.0.0` release for `linux-x86_64`/`linux-aarch64`, verifies the
  signed manifest, version, architecture, filename, size, SHA-256, safe archive
  members and ELF metadata, then installs. No Git clone, Rust toolchain, Node.js,
  TOML editing or interface name is needed.
- **Security and installer hardening**: installer snapshots live outside the
  service-writable state directory in root-only
  `/var/lib/axion-install-backups` (`0700 root:root`) with strict
  non-symlink/ownership checks and validated snapshot directories; installed
  binaries are always mode `0755 root:root` (never inherit setuid/setgid/
  sticky or group/world write bits); root files stage in root-owned parents;
  fresh-install failure cleanup removes newly created config/state dirs and
  user/group; purge archives (including installer snapshots) and refuses to
  delete if its root-only backup archive cannot be created; the nftables helper
  uses root-only `/var/lib/axion-nft` and exempts only destination management
  ports. Management tokens require at least 12 characters; tokenless first-boot
  setup requires a direct loopback TCP peer, explicit loopback Host and no
  reverse-proxy forwarding headers, and restores the previous config on
  data-path failure. Webhook URLs reject userinfo/fragments and sanitize
  hosts/errors; random IDs use OS CSPRNG (`getrandom`) and fail closed; audit
  rotates in-process above 10 MiB; `/api/v1/session` gets Host validation;
  release workflow deletes the staged signing key immediately after signing.
- **Quick Monitor by default**: fresh installs detect the host, explain and
  confirm one recommended passive monitor setup, choose a usable interface, bind
  the console privately to loopback, generate a token stored only in
  `/etc/axion/axion.toml` (`0640 root:axion`) plus `/etc/axion/axion.token`
  (`0600 root:root`), never print the token, and show the exact SSH forwarding
  command. Blocking stays off; no nftables, NFQUEUE rules or OS packages are
  installed. Browser setup remains available through `--profile api-only`.
- **Honest readiness**: `GET /api/v1/readiness`, `POST /api/v1/readiness/test`
  and `axion readiness [--json] [--allow-waiting]` distinguish setup pending,
  waiting for traffic, monitoring, inline dry run, enforcing, API-only,
  degraded, stopped and error. A live HTTP endpoint or `doctor` exit code alone
  is never treated as readiness. Status/overview report configured, effective
  and restart-pending mode. A harmless bounded UDP visibility probe reports
  whether packets actually reached the engine. Readiness/diagnostics also expose
  `host_memory` and an advisory `small_vps_profile` derived from
  `/proc/meminfo` (recommended vs configured flow/reassembly/queue/event/history
  limits, 64 KiB reassembly, 16 KiB flow working-set estimate, worst-case
  reassembly bound and `memory_budget_exceeded`), warning when configured
  worst-case exceeds available memory without ever auto-writing config.
  `finalized_dropped`, `events_dropped`, `fragment_drops` and `flow_reuses`
  counters are exposed, and an NFQUEUE verdict-loop exit revokes enforcement
  capability, falls back to monitor and reports readiness `error` with
  "NFQUEUE verdict loop stopped unexpectedly".
- **Structured findings from a shared protocol registry**: findings carry
  stable protocol ID, family, category, observed layer, direction, handshake
  stage, evidence strength, per-finding confidence/score, reason codes,
  limitation, first-seen time, auto-action eligibility and evidence. They flow
  through flows, events, webhooks, Decision Trace, simulation and APIs. Rule
  matching is finding-scoped; legacy rules without protocol/category selectors
  keep documented flow-level semantics. Incomplete/truncated HTTP CONNECT
  header blocks are never auto-action eligible (only complete header block +
  valid authority).
- **Safer automatic action, rule expiry and endpoint policies**: built-in
  auto-block needs a positive, `auto_action_eligible` direct proxy finding;
  weak/correlated findings cannot borrow confidence and threshold `0` without
  evidence does not block. Rules accept optional `expires_ms` (Unix ms):
  expired rules are skipped with a Decision Trace "rule expired" step, enabling
  temporary ALLOW exceptions, with Rule editor datetime input and time-limited/
  expired badges. `[[endpoint_policies]]` and `/api/v1/endpoint-policies`
  explicitly deny enrolled destinations with scope/source/owner/expiry/reason,
  audited enrollment/rollback and no protocol-detection credit; deleting an
  endpoint policy or restoring a config backup remains the one-click rollback
  path.
- **Bounded classification, capture and replay**:
  - Reanalysis is capped at `MAX_INSPECT_BYTES` (64 KiB) per direction with
    bounded runs for incomplete/short handshakes (including final one-byte
    terminators and short second flights); tight handshake limits stay bounded.
  - TCP reassembly caps pending out-of-order segments at 64 per direction as
    well as bytes and marks truncation; fragment expiry scans throttle to
    `timeout / 4` and dropped fragments are counted. UDP keeps a bounded
    16-datagram length window and flattened prefix without duplicating payload
    bytes.
  - Flow capacity eviction batches down to a 90% low watermark under an
    eviction lock and never removes flows touched since the scan; GC re-checks
    freshness/terminated state; tuple-reuse check/reset is atomic and wired to
    `flow_reuses`/expiration counters.
  - Capture uses non-blocking queue sends (full queue drops/counts immediately;
    fast shutdown) and samples kernel AF_PACKET `PACKET_STATISTICS`/libpcap
    `pcap_stats` drops into `capture_drops` about once per second.
  - SOCKS4/4a/5 validation and stages; HTTP/1 authority/CONNECT/407/redirect/
    absolute-form stages with query/credential redaction; TLS multi-record/
    segment pairing, offered vs negotiated version, GREASE/ALPN/ECH/PSK/HRR;
    bounded QUIC Initial metadata reassembly; structural recognizers for
    WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and ESP.
  - Fail-closed NFQUEUE (`firewall.fail_open = false`) drops
    parser-malformed/unsupported L3 payloads and records enforcement errors;
    fail-open accepts them. Management-port bypass is flow-direction aware:
    only the server/destination management port plus bypass CIDRs is exempt, so
    a client-chosen source port 22/8787 cannot bypass rules/NFQUEUE.
  - Capture-timestamp replay clock (missing inherits previous; backwards
    clamped monotonic; identical allowed) is also enabled for runtime
    `capture.pcap_file` replay with a single ordered worker (stopping resets
    it); finalized flow records on close/timeout/eviction/tuple reuse/EOF,
    `inspect --jsonl` streaming records, and inspect/PCAP Lab reports cap both
    `flows` and `flow_records` by limit (PCAP jobs 2,000; pcapng ≤64 interface
    blocks; job detail shares `Arc<InspectReport>`; `pcap_job` simulation
    truncates to limit; `finalized_total`/`finalized_dropped` exposed).
  - AF_PACKET `recvmmsg` batching and multi-datagram DNS retained; telemetry
    adds `finalized_dropped`, `events_dropped`, `fragment_drops` and existing
    counters.
- **Console improvements**: Quick Monitor/Advanced setup with accessible
  switches/result heading/sign-in retry, Overview first-screen three answer
  cards ("Am I seeing traffic?", "What was detected?", "What would happen if I
  enabled blocking?") with immediate/focused visibility result, structured
  findings/Decision Trace timeline with Handshake stage timeline/strongest
  evidence, time-limited rule editing, raw TOML apply confirmation with a
  dedicated arming button, policy preview grouping/collateral with dirty-draft
  safeguards, Endpoint policies panel, Detection quality import for the real
  two-VPS lab summary schema plus local false-positive feedback JSON export,
  flow/detection time/confidence/blocked filters, PCAP Lab ARIA tabs, System
  small-VPS recommended-vs-configured profile, light/dark WCAG AA contrast and
  mobile sidebar/command-palette focus handling.
- **Real-traffic developer lab**: `lab/run.ps1`/`lab/run.py` two-VPS isolated
  network-namespace runner with real gost 3.3.3, Xray 26.3.27, sing-box 1.14.11,
  Caddy 2.11.9 and curl/Python clients. It evaluates passive protocols, the
  linked installer-generator REALITY+Vision deployment, known dedicated
  endpoint policy separately (no protocol credit), trusted endpoint context,
  and isolated NFQUEUE enforcement with dry-run/armed/same-port benign/disarm/
  nft rollback. It is developer-only and never installed by `install.sh`.
- **Enforcement helper and testing**: `scripts/install-nfqueue.sh` owns only a
  named `inet axion*` table, previews/validates atomic changes, snapshots and
  rolls back exactly, queues both directions and all forwarded TCP/UDP by
  default, protects loopback and destination management ports, detects
  conflicting/modified tables, supports timed arming with a detached watchdog
  and confirmation token (never printed by `--status`). Its root-only state
  defaults to `/var/lib/axion-nft` with symlink/ownership/hash validation.
  Testing adds browser console E2E (`scripts/console-e2e.sh`,
  `tests/console-e2e.mjs`), shellcheck in CI, and strict
  `AXION_REQUIRE_PRIVILEGED_TESTS=1` failure-on-skip mode.

## Install and verify (v2.0.0 is prepared, not yet published)

After the v2.0.0 release is published, the one-file flow is:

```bash
curl -fsSL -o install.sh \
  https://github.com/braydos-h/Axion/releases/download/v2.0.0/install.sh
# Verify the script against the release checksum manifest:
gh release download v2.0.0 --pattern install.sh --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo bash ./install.sh
```

The signed `manifest.json` establishes release identity for the archives and
covers their version, architecture, filename, size and SHA-256; checksums only
cover integrity/transport. The bootstrap `install.sh` digest is published in
the same co-hosted `SHA256SUMS`, which a tampered co-host could also replace,
so fetch `install.sh` over a trusted channel (or independently verify its
digest); verify the signed archive manifest with the public key in the
repository or embedded in `install.sh`:

```bash
openssl pkeyutl -verify -pubin -inkey packaging/release-key.pub -rawin \
  -in manifest.json -sigfile manifest.json.sig
```

Before publication, test the local candidate without network access:

```bash
sudo bash ./install.sh --offline --binary ./axion
# or with a signed local archive:
sudo bash ./install.sh --offline \
  --archive ./axion-v2.0.0-linux-x86_64.tar.gz \
  --manifest ./manifest.json --release-key ./release-key.pub
```

Quick Monitor runs on `http://127.0.0.1:8787/` (or the next free loopback port
shown by the installer). From a workstation, forward it over SSH, for example
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>`. Read the generated token with
`sudo cat /etc/axion/axion.token`; it is never printed by the installer. Repair,
update, rollback, diagnostics and uninstall are available on repeat runs:
`--status`, `--diagnostics`, `--update`, `--repair`, `--rollback`,
`--uninstall [--purge]`. Known-good snapshots live under root-only
`/var/lib/axion-install-backups` (`0700 root:root`, outside the service-writable
state directory, symlinks refused); failed health checks roll back
automatically.
The packaged unit uses `ExecStart=... start` with no forced `--mode monitor`,
grants only `CAP_NET_RAW` for passive monitor, and adds `CAP_NET_ADMIN` only for
enforce/WireGuard configurations.

## Configuration and API additions

Time-limited rules use optional `expires_ms` (Unix milliseconds); expired rules
are skipped and Decision Trace shows "rule expired". Example temporary ALLOW
exception:

```toml
[[rules]]
name = "temporary-allow-partner"
priority = 1
action = "allow"
expires_ms = 1798502400000
[rules.match]
sni = ["*.partner.example"]
```

New optional endpoint policies:

```toml
[[endpoint_policies]]
id = "lab-dedicated-endpoint"
description = "Explicitly enrolled endpoint (no protocol-detection credit)"
enabled = true
action = "drop"              # drop | reject
dst_cidrs = ["198.51.100.40/32"]
dst_ports = [443]            # empty = all ports
src_cidrs = ["192.0.2.0/24"]  # empty = any client
source = "operator"
owner = "network-team"
scope = "lab-only"
created_ms = 1798416000000
expires_ms = 1798502400000   # optional absolute epoch ms
reason = "Reviewed dedicated endpoint enrollment"
```

New/changed endpoints:

- `GET /api/v1/readiness` - authenticated when a token is configured; reports
  version, ready, state, configured/effective/dry-run mode, restart-pending,
  interface/backend/capture source, capture/enforcement state, last packet,
  packets/bytes, loss/truncation/budget counters (including `finalized_dropped`,
  `events_dropped`, `fragment_drops`, `flow_reuses`), `host_memory`, advisory
  `small_vps_profile`, observed scope, console URL, SSH forwarding command,
  warnings, checks (including `memory_budget`), limitations and next action.
- `POST /api/v1/readiness/test` - harmless bounded UDP visibility probe;
  returns `traversed`, packet/byte delta, datagrams sent, interface,
  destination, loopback flag, socket-bound flag, guided check, note/error/hint.
- `GET /api/v1/endpoint-policies` - policies plus computed
  `active`/`expired`/`disabled` state, `now_ms` and semantics.
- `POST /api/v1/endpoint-policies` - create/enroll a policy (409 on duplicate
  id).
- `PUT /api/v1/endpoint-policies/{id}` - update matching path/body id.
- `DELETE /api/v1/endpoint-policies/{id}` - remove/rollback; audited as
  `endpoint_policy.rollback`.
- `GET /api/v1/enforcement/impact` - windowed retained-flow estimate
  (`window_ms`, `sampled_flows`, `would_drop`, `by_rule`,
  `heuristic_generation`, caveat) used by the Overview answer card.
- Flow/event/Decision Trace/simulation/webhook payloads include structured
  findings fields and action transitions; catalog advertises the protocol
  registry, finding fields and match semantics. Metrics add
  `parser_truncations`, `reassembly_truncations`, `flow_expirations`,
  `ambiguities`, `budget_exhaustions`, `finalized_flows`, `finalized_dropped`,
  `events_dropped`, `fragment_drops`, `flow_reuses` and `last_packet_ms`.
- `/api/v1/session` now validates `Host` like other API routes (only
  `/api/health` and static assets exempt); configured/setup tokens must be at
  least 12 characters. Alert webhook URLs reject userinfo/fragments, host
  display is host[:port] only, and transport errors redact URLs/query tokens.
- PCAP Lab reports bound `flows` and `flow_records` by the requested limit
  (jobs 2,000; pcapng ≤64 interface blocks; shared `Arc` detail; simulation
  truncation; `finalized_total`/`finalized_dropped`).
- `axion doctor` exits non-zero on failed checks; `axion readiness` exits 2
  when not ready; `axion inspect --jsonl` streams finalized flow-instance
  records.

## Compatibility and safety

- Existing configs, legacy `/api/*`, `/api/v1/*` consumers and CLI flags remain
  compatible; new sections/fields are optional and default off. `setup_wizard`
  remains available for the explicit browser-setup profile.
- Existing `install.sh` flags are retained; the default fresh-install profile
  is now Quick Monitor (`--profile monitor`), not the bootstrap config. Existing
  configs are preserved, and legacy `mode = "enforce"` configs are not started
  or restarted without explicit `--start`/`--yes`/confirmation.
- Behaviour changes to review: `api.token` values shorter than 12 characters
  are rejected by validation (generate a long random token); engine management
  bypass exempts only the server/destination management TCP port, not a client
  source port 22/8787; tokenless first-boot setup requires a direct loopback
  connection (loopback Host, no forwarding headers); known-good snapshots moved
  out of the service-writable state directory to root-only
  `/var/lib/axion-install-backups`.
- Secret handling: installer tokens live only in restricted config files and a
  root-only copy; proxy authentication values, SOCKS user IDs, VLESS
  identifiers, Trojan secrets, cookies, authorization headers, full URL queries
  and raw payloads are not persisted in ordinary logs/reports/exports. Webhook
  URLs reject embedded userinfo/fragments and sanitize displayed hosts/errors.
  Random IDs come from the OS CSPRNG and fail closed. The release workflow's
  staged signing key is deleted immediately after signing and in an
  always-cleanup step.
- The prepared Linux x86_64 artifact was built in WSL with Rust 1.101 and
  `cargo-zigbuild` targeting glibc 2.28 for Ubuntu 24.04 compatibility. Native
  x86_64/aarch64 release CI is preserved.

## Verification scope and honest gaps

Verification covers Rust formatting/Clippy/unit/integration/CLI tests, the
25-case exact synthetic fixture suite, deterministic replay, installer
standalone/offline staging and negative verification tests (backup path outside
state dir, setuid stripping, symlink rollback refusal), frontend
typecheck/unit/bundle reproducibility, embedded console checks, smoke tests,
shellcheck over `install.sh` and `scripts/*.sh`, embedded-console browser E2E
(`scripts/console-e2e.sh [binary]` with Playwright), strict privileged tests
(`AXION_REQUIRE_PRIVILEGED_TESTS=1` fails on skip), example-config validation
with the candidate Linux binary, and the public-site
checks/tests/build/link/e2e checks. The two-VPS lab records P0 passive protocol
coverage, VLESS+REALITY+Vision passive abstentions, separate endpoint-policy
enforcement/collateral/rollback, isolated NFQUEUE dry-run/armed/same-port
benign/disarm/nft rollback, and explicit blocked/unsupported P1/P2 families in
`lab/scenarios.json`, `lab/coverage.md` and `lab/reports/`. In the final
candidate full run both VPSs reached the requested bounded target counts (100
P0 sessions per direct-proxy family and 3,000 benign sessions) with zero
flagged regressions and clean cleanup; baseline v1.2.0 comparison is over the
common scenario set (33 scenarios) with candidate-only expanded scenarios
reported separately. This controlled two-VPS lab is not an Internet-wide
accuracy claim; blocked/unsupported/partial P1/P2 families remain explicit gaps.
See `docs/TESTING.md` and the sanitized lab reports for exact counts, hashes and
remaining failures.
