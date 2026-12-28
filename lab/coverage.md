# Axion 2.0 real-traffic lab coverage

This document records what the two-VPS isolated lab actually exercised, what was
explicitly blocked or unsupported, and what a future run still needs. It is
written from the scenario manifest (`lab/scenarios.json`), the harness
(`lab/vps_lab.py`, `lab/run.py`) and the sanitized reports under `lab/reports/`.
It is not an Internet-wide accuracy claim.

## Topology and safeguards

- Two owner-authorized hosts: `vps` (Ubuntu 26.04, x86_64, ~956 MiB RAM) and
  `oracle` (Ubuntu 24.04.5, x86_64, ~952 MiB RAM; existing production
  `xray.service` on 443 left untouched).
- Each host runs isolated network namespaces: client (`10.250.1.2`) -> gateway
  (Axion monitor or NFQUEUE inline) -> proxy/server/origin (`10.250.2.2/.3`,
  plus UDP and IPv6 origin listeners). Nothing is installed on the host route or
  firewall tables; an nft table only exists inside the gateway namespace and is
  rolled back/deleted before cleanup.
- Axion observes the client-facing gateway veth. Encrypted payloads are never
  decrypted; only observable metadata and decoded handshakes are classified.
- The **cross-host private peer link remains blocked**: no pinned WireGuard
  tools were staged and vps->oracle arbitrary UDP was unreachable, while the
  existing oracle xray service had to remain untouched. Each host therefore
  runs the full client/gateway/server/origin topology on-host with roles
  checked independently. Next step: stage pinned wireguard-tools or
  wireguard-go, establish a dedicated peer link, and repeat a cross-host run.
- Pinned lab tools (`lab/tools.json`): Xray 26.3.27, sing-box 1.14.11,
  Caddy 2.11.9, gost 3.3.3, curl/Python clients, and the installer-generator
  reference revision
  `25cda283bf0cb64d14fb015ecc5b30f823d53fa3` (SHA-256
  `8ea6ae2c302025865cdbee431617d9f46468d40a07b40929250c7f1c708fd684`).
  Tools are verified against hashes/manifest before use.
- Every run cleans up processes, namespaces, nft state and per-run directories
  and verifies host routes, host nft tables, ssh and pre-existing xray service
  state. Sanitized derived results are copied to `lab/reports/<run-id>/`; raw
  credentials/captures are not committed.

## Executed evidence

| Run | Binary / version | Nodes | Suite / scope | Result |
|---|---|---|---|---|
| `axion2-baseline-full-20261228T235338Z` | baseline v1.2.0 sha256 `1082fe29684250118c18499c2700ded875bfd723de52ef4e7694773ee1d4525e` | vps + oracle | full passive matrix, `--baseline-settle-ms 800` (v1.2.0 lacks `MSG_WAITFORONE`), 3,724 cases/host | completed, cleanup ok on both; enforcement/endpoint-policy/readiness/export APIs absent (`unsupported_baseline`) |
| `axion2-smoke-expanded-20261229T014901Z` | candidate v2.0.0 sha256 `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d` | vps + oracle | expanded smoke (new SOCKS/HTTP/TLS/encrypted-proxy scenarios), 43 cases/host | completed, cleanup ok on both, 0 regressions, TP=16 FP=0 TN=24 FN=0/host; all new real transfers and controls verified |
| `axion2-full-expanded-20261229T015359Z` | candidate v2.0.0 sha256 `b9760fe82eacab01cd78f384b6d6f2ac6ffbbd7f7841e8b066973cbd2288521d` | vps + oracle | full matrix, requested targets met on both hosts: 100 P0 sessions/family + 3,000 benign/host + expanded scenarios; 3,743 cases/host | completed, cleanup ok on both, 0 flagged regressions, TP=416 FP=0 TN=3324 FN=0/host, expected direct-proxy blocks 100/family/host (`auto_blocked_expected`), unintended blocks 0 |
| `axion2-full-expanded-20261229T015359Z` compare | candidate vs baseline | both | scenario-name intersection (33 common scenarios; 20 candidate-only expanded scenarios / 40 cases reported separately) | baseline aggregate TP=811 FP=0 TN=6628 FN=3 vs candidate TP=814 FP=0 TN=6628 FN=0; no regressions; HTTP forward/control improvements |

Full raw per-host results live under `lab/runs/<run-id>/`; sanitized
`report.md`, `summary.json` and `cases.jsonl` are copied to
`lab/reports/<run-id>/`. The final report must be read with its comparison
scope note: scenarios present in both runs are compared; newly added candidate
scenarios are reported separately rather than counted as baseline improvements.
The full extension targets were met on both hosts in the final candidate run
(100 sessions per direct-P0 family, 3,000 benign sessions = 3,700 batch cases
plus 43 smoke/expanded scenario cases per host). This is a bounded controlled
matrix, not exhaustive or Internet-wide coverage; P1/P2 blocked/unsupported
families remain explicit gaps. Expected direct-proxy auto-block decisions are
reported as `auto_blocked_expected`; `unintended_block` counts only allow-expected
controls/abstentions and was 0 in the final run.

## Console/browser and privileged evidence

These are separate from the VPS lab:

- `scripts/console-e2e.sh [binary]` starts real loopback Axion daemons and drives
  `tests/console-e2e.mjs` with Playwright Chromium: first-boot setup wizard and
  API-only bootstrap, token validation/recovery, raw-config confirmation and
  enforcement-arming warning, command-palette focus trap, route error/Retry,
  flows/Decision Trace focus trap/Escape, policy preview/collateral/read-only,
  Detection Quality lab-summary import, keyboard shortcut, light/dark WCAG AA
  contrast, and 390 px mobile navigation/drawer/layout. Latest run: 47 checks
  passed on the candidate release binary in WSL Linux.
- `sudo -E env AXION_REQUIRE_PRIVILEGED_TESTS=1 cargo test --test live_capture
  --locked -- --ignored --nocapture` and the same for `enforcement` proved real
  AF_PACKET/libpcap/NFQUEUE capture and allow/drop verdicts (3/3 and 1/1 passed
  in WSL; strict mode fails instead of skipping).
- Rust unit/integration tests, Clippy `-D warnings`, fmt check, native release
  smoke test, benchmark compile, installer shellcheck and `scripts/test-installer.sh`
  (93 checks) are reported in `docs/AXION_2_PROGRESS.md`.

## Supported P0 real-traffic matrix

All of the following use real pinned client/server processes and verify
transfers against the controlled origin (where applicable), with paired
benign/refusal/truncation controls. Exact family/status fields are in
`lab/scenarios.json`.

| Family | Real variants exercised | Expected evidence and limits |
|---|---|---|
| SOCKS4 | CONNECT IPv4 with empty and nonempty userid, SOCKS4a hostname, refusal, unterminated-userid control | `socks4` request/stage; only complete request auto-action eligible; userid not retained; incomplete/refused controls do not auto-block |
| SOCKS5 | no-auth, split flights, auth success/failure, method refusal, IPv4/IPv6/domain targets, CONNECT, BIND refusals on gost and xray, UDP ASSOCIATE + real UDP echo datagrams via xray | `socks5` greeting/request/reply stages and `socks5-udp` DATAGRAM shape; complete CONNECT/BIND/UDP ASSOCIATE request eligible, isolated UDP shape not eligible; no credentials stored; no BIND data-path claim (servers refuse) |
| HTTP forward proxy | absolute-form GET/POST, persistent two-request connection, 407 challenge + authenticated retry, closed-upstream refusal, ordinary origin absolute-form | low-confidence `http-forward` + `http1`; never auto-blocked; query strings and `Proxy-Authorization` credentials stripped/redacted |
| HTTP CONNECT | HTTPS origin through cleartext proxy, bracketed IPv6 authority, nonstandard port, 2xx, 407, refusal/closed port, incomplete headers control, ordinary HTTP | `http-connect` stages; complete request eligible, incomplete header block never eligible; inner TLS only where visible; no inner protocol claim for opaque CONNECT |
| HTTPS proxy | TLS-to-proxy HTTP forward and tunneled CONNECT | outer TLS metadata only; inner HTTP/CONNECT not claimed; no default block on TLS alone |
| VLESS | plaintext reference, VLESS over TLS (abstain), installer-compatible VLESS+REALITY+XTLS Vision via xray and sing-box, alternate REALITY scenario, paired TLS controls | plaintext VLESS header deterministic; encrypted VLESS/REALITY transfers verified at client/origin but passive classification honestly abstains (outer TLS only; weak `reality-suspected` heuristic allowed as labelled weak evidence) |
| Encrypted P1 proxies (added) | Trojan over TLS, Shadowsocks AEAD TCP via xray with lab CA verification | real client transfer + origin proof; outer TLS only for Trojan, opaque TCP for Shadowsocks; no inner protocol claim, no auto-block, `expected_protocol_present` abstains where appropriate. Encrypted flows may carry weak non-blocking hints (`reality-suspected` on TLS or high-entropy `vmess-suspected` on opaque TCP); these are labelled weak heuristics, never auto-action eligible |
| Baseline controls | direct HTTP/1.1, HTTPS/TLS 1.3, TLS 1.2, same-SNI TLS control, DNS UDP, curl, large download, HTTP/2, streaming/idle; 1,500 HTTP + 750 HTTPS + 750 DNS benign sessions per host in full extension | `http1`/`tls`/`dns` findings; zero unintended default drops; browser-controlled P0 sessions (Chromium/Firefox) remain blocked on minimal shared VPSs |

### Enforcement and endpoint-policy evidence (candidate only)

On each VPS, inside the isolated gateway namespace the candidate run proves:
dry-run evaluation, arming NFQUEUE through the root-only helper state, actual
kernel drop verdict for a complete direct proxy request, same-port benign
control still passing, emergency disarm recovery, exact nftables rollback and
cleanup. Known-dedicated endpoint policy is evaluated separately (pre-policy
transfer, deny preventing transfer, same-endpoint benign collateral,
`no_protocol_detection_credit`, delete/rollback recovery) and never counted as
passive protocol detection. Trusted endpoint context is also separate
(correlated authorized client events plus an explicit missing-data
control/abstention). These APIs are absent in baseline v1.2.0 and are recorded
as `unsupported_baseline` there.

## Bounded full-extension and metrics

The full suite repeats each direct P0 family and diverse benign controls under
an explicit per-host target and safety budget (one heavy scenario at a time,
per-run timeouts, memory/CPU watch, no host-wide capture). `summary.json`
records actual `full_extension` counts versus the requested targets,
`targets_met`, and any shortfall rather than hiding it. In the final full run
the requested targets were met on both hosts (100/session per P0 family, 3,000
benign = 1,500 HTTP + 750 HTTPS + 750 DNS). The report also includes
all-request curl latency percentiles (includes failed/refused/blocked sessions
and is not pure network RTT), per-request extension latency, process RSS/VmHWM/
CPU samples and engine counters; final-run Axion RSS was ~11–39 MiB (VmHWM
~36–39 MiB) on the ~1 GiB VPSs and curl p50 ~14–18 ms / p95 ~25–53 ms / p99
~4 s including the intentional endpoint-policy timeout. These are
small-shared-VPS observations, not line-rate benchmarks.

## Explicitly blocked / unsupported / not yet covered

| Area | Status | Reason / next step |
|---|---|---|
| Cross-host private peer link | blocked | no pinned WireGuard tools and vps->oracle arbitrary UDP unreachable; stage pinned wireguard-go/tools and run a dedicated peer link |
| Browser-controlled P0 clients (Chromium/Firefox) on VPS | blocked | minimal shared VPSs have no browser runtimes; local Playwright console E2E is separate and does not replace browser traffic generation |
| WireGuard / OpenVPN / IPsec | blocked / unsupported parser-only | no pinned real client/server peers staged; add isolated netns peers and data-path controls |
| SOCKS5 BIND data path | blocked | pinned gost and xray servers do not implement BIND data paths; only refusals are tested |
| VMess / VMess WS/gRPC | blocked | no real VMess peer/config staged; parser/fixture coverage only |
| SSH sessions | blocked | avoid touching host sshd; fixture/metadata parser tests only; stage isolated sshd later |
| Modern web variants | partial | HTTP/2 and TLS 1.2/1.3 via Caddy/curl exercised; WebSocket/gRPC/QUIC/DoT/DoH/ECH real peers not all staged |
| QUIC proxies/VPNs (Hysteria2/TUIC/MASQUE) | unsupported | not implemented/staged; requires pinned lab implementations and UDP isolation |
| Additional VPN/privacy tools (OpenConnect/SSTP/L2TP/SoftEther/mesh/Tor) | unsupported | requires extra binaries/accounts/hardware; no claims made |
| Plaintext Shadowsocks reference / Trojan plaintext | partial | parser fixtures exist in Rust tests; real VPS encrypted Trojan/Shadowsocks exercised, no plaintext server variant in current lab |
| LE/REALITY `reality-suspected` heuristic precision | weak indicator by design | behaves as a weak obfuscation hint only; passive REALITY inner identification remains abstained |

No raw captures, credentials or private configs are retained in sanitized
reports. See `docs/TESTING.md` for commands and `docs/AXION_2_PROGRESS.md` for
the complete verification ledger and handover notes.
