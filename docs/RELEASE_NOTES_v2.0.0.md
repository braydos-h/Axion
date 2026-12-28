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
  whether packets actually reached the engine.
- **Structured findings from a shared protocol registry**: findings carry
  stable protocol ID, family, category, observed layer, direction, handshake
  stage, evidence strength, per-finding confidence/score, reason codes,
  limitation, first-seen time, auto-action eligibility and evidence. They flow
  through flows, events, webhooks, Decision Trace, simulation and APIs. Rule
  matching is finding-scoped; legacy rules without protocol/category selectors
  keep documented flow-level semantics.
- **Safer automatic action and endpoint policies**: built-in auto-block needs a
  positive, `auto_action_eligible` direct proxy finding; weak/correlated
  findings cannot borrow confidence and threshold `0` without evidence does not
  block. `[[endpoint_policies]]` and `/api/v1/endpoint-policies` explicitly deny
  enrolled destinations with scope/source/owner/expiry/reason, audited
  enrollment/rollback and no protocol-detection credit.
- **Bounded incremental classification**: split/short second flights and
  one-byte terminators are re-evaluated within bounded prefixes; SOCKS4/4a/5
  validation and stages; HTTP/1 authority/CONNECT/407/redirect/absolute-form
  stages with query/credential redaction; TLS multi-record/segment pairing,
  offered vs negotiated version, GREASE/ALPN/ECH/PSK/HelloRetryRequest;
  bounded QUIC Initial metadata reassembly; 16-datagram UDP windows; structural
  recognizers for WireGuard, OpenVPN, IKEv2/NAT-T, DTLS, SSH and ESP.
- **Deterministic replay and finalized flow records**: capture timestamps drive
  all time-dependent replay decisions (missing/backwards/identical defined);
  `inspect --jsonl` streams one record per finalized flow instance on close,
  timeout, eviction, tuple reuse or EOF. New telemetry counters expose parser/
  reassembly truncations, flow expirations, ambiguities, budget exhaustions,
  finalized flows, flow reuse and last packet time.
- **Console improvements**: Quick Monitor/Advanced setup, visibility check and
  warnings on Overview, structured findings/Decision Trace timeline with "Why
  allowed?"/"Why blocked?", policy preview grouping/collateral and Endpoint
  policies panel, Detection quality local JSON import and local false-positive
  feedback review, and a System small-VPS profile.
- **Real-traffic developer lab**: `lab/run.ps1`/`lab/run.py` two-VPS isolated
  network-namespace runner with real gost 3.3.3, Xray 26.3.27, sing-box 1.14.11,
  Caddy 2.11.9 and curl/Python clients. It evaluates passive protocols, the
  linked installer-generator REALITY+Vision deployment, known dedicated
  endpoint policy separately (no protocol credit), trusted endpoint context,
  and isolated NFQUEUE enforcement with dry-run/armed/same-port benign/disarm/
  nft rollback. It is developer-only and never installed by `install.sh`.
- **Enforcement helper**: `scripts/install-nfqueue.sh` now owns only a named
  `inet axion*` table, previews/validates atomic changes, snapshots and rolls
  back exactly, queues both directions and all forwarded TCP/UDP by default,
  protects management ports/loopback, detects conflicting/modified tables and
  supports timed arming with a detached watchdog and confirmation token.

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

The signed `manifest.json` establishes release identity; checksums only cover
integrity/transport. Verify with the public key in the repository or embedded
in `install.sh`:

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
`--uninstall [--purge]`. Known-good snapshots live under
`/var/lib/axion/install-backups`; failed health checks roll back automatically.
The packaged unit uses `ExecStart=... start` with no forced `--mode monitor`,
grants only `CAP_NET_RAW` for passive monitor, and adds `CAP_NET_ADMIN` only for
enforce/WireGuard configurations.

## Configuration and API additions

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
  packets/bytes, loss/truncation/budget counters, observed scope, console URL,
  SSH forwarding command, warnings, checks, limitations and next action.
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
- Flow/event/Decision Trace/simulation/webhook payloads include structured
  findings fields and action transitions; catalog advertises the protocol
  registry, finding fields and match semantics. Metrics add
  `parser_truncations`, `reassembly_truncations`, `flow_expirations`,
  `ambiguities`, `budget_exhaustions`, `finalized_flows`, `flow_reuses` and
  `last_packet_ms`.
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
- Secret handling: installer tokens live only in restricted config files and a
  root-only copy; proxy authentication values, SOCKS user IDs, VLESS
  identifiers, Trojan secrets, cookies, authorization headers, full URL queries
  and raw payloads are not persisted in ordinary logs/reports/exports.
- The prepared Linux x86_64 artifact was built in WSL with Rust 1.101 and
  `cargo-zigbuild` targeting glibc 2.28 for Ubuntu 24.04 compatibility. Native
  x86_64/aarch64 release CI is preserved.

## Verification scope and honest gaps

Verification covers Rust formatting/Clippy/unit/integration/CLI tests, the
25-case exact synthetic fixture suite, deterministic replay, installer
standalone/offline staging and negative verification tests, frontend
typecheck/unit/bundle reproducibility, embedded console checks, smoke tests and
the public-site checks/tests/build/link check. The two-VPS lab records P0
passive protocol coverage, VLESS+REALITY+Vision passive abstentions, separate
endpoint-policy enforcement/collateral/rollback, isolated NFQUEUE dry-run/
armed/same-port benign/disarm/nft rollback, and explicit blocked/unsupported
P1/P2 families in `lab/scenarios.json` and `lab/reports/`. Bounded lab sample
sizes are below the full evaluation targets and are not an Internet-wide
accuracy claim. See `docs/TESTING.md` and the sanitized lab reports for exact
counts and remaining failures.
