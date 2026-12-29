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
| `20261229T105010Z-d37ce7` | candidate 2.1 sha256 `e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33` | vps + oracle | expanded smoke: real VMess/VLESS/Shadowsocks variants (sequential pairs), Shadowsocks UDP, benign WebSocket/streaming/high-entropy HTTP+HTTPS/UDP, isolated SSH/SFTP, UDP endpoint policy, calibration/held-out metrics; 66 cases/host | completed, cleanup ok on both, 0 regressions, TP=16 FP=0 TN=47 FN=0/host; calibration 33 (TP=7 FP=0 TN=25 FN=0), held-out 33 (TP=9 FP=0 TN=22 FN=0); all new transfers/controls verified, opaque streams never attributed to VMess/Shadowsocks and never auto-blocked; RSS 10.8–12.0 MiB |
| `20261229T105436Z-1ebde4` | candidate 2.1 sha256 `e9f46c01c8ee95cb5bf2cf373775a105800447f86d2d1809a408f6ed6087bc33` | vps + oracle | full extension (targets 20/P0-family, 200 benign/host): 406 cases/host including all new variants/controls; calibration and held-out cohorts reported separately | completed, cleanup ok on both, 0 regressions, targets met; TP=96 FP=0 TN=307 FN=0/host, FPR=0, abstention=4.7%, precision/recall=1.0; calibration 203 (TP=47 FP=0 TN=155 FN=0), held-out 203 (TP=49 FP=0 TN=152 FN=0); time-to-detection mean ~2.0–2.3 ms; UDP endpoint policy counters blocked_flows=1/matched_flows=1/would_block_flows=0; RSS ~10–12 MiB, VmHWM max ~15 MiB; curl p50 ~15–19 ms / p95 ~4 s including intentional blocked/endpoint timeout sessions |
| `20261229T110858Z-5e958f` | final binary 2.1 sha256 `347d87c859638db20e6a1e8269147dbc03487555fb77a22cec49efba64979583` | vps + oracle | final-build smoke verification: 66 cases/host including all variants/controls | completed, cleanup ok on both, 0 regressions, TP=16 FP=0 TN=47 FN=0/host; calibration 33 (TP=7 FP=0 TN=25 FN=0), held-out 33 (TP=9 FP=0 TN=22 FN=0); all variants/controls/enforcement checks passed |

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
| VLESS | plaintext reference, segmented/out-of-order plaintext reassembly, VLESS over TLS (abstain), installer-compatible VLESS+REALITY+XTLS Vision via xray and sing-box, alternate REALITY scenario, VLESS over WebSocket/gRPC/XHTTP (cleartext transport metadata only), paired TLS controls | plaintext VLESS header deterministic; encrypted VLESS/REALITY transfers verified at client/origin but passive classification honestly abstains (outer TLS/transport metadata only; weak `reality-suspected` heuristic allowed as labelled weak evidence; no plaintext VLESS claim for WS/gRPC/XHTTP) |
| VMess | AEAD over TCP, TLS, WebSocket (cleartext) and gRPC (cleartext) via pinned xray pairs | real client+origin transfers verified; direct opaque TCP raises only weak `opaque-encrypted-stream` (0.12–0.22, protocol-neutral), TLS/WS/gRPC variants show outer transport metadata only; never `vmess-suspected`, never deterministic, never auto-blocked |
| Shadowsocks / Trojan | Trojan over TLS; Shadowsocks AEAD-2017 AES-128-GCM/AES-256-GCM/ChaCha20-IETF-Poly1305 TCP+UDP, AEAD-2022 AES-128/256-GCM TCP+UDP, WS/TLS wrappers via pinned xray pairs + UDP echo origin | real client+origin transfers verified; outer TLS/WS metadata only for wrappers, weak `opaque-encrypted-stream` for direct opaque TCP/UDP where sample warrants, no inner protocol claim, no `shadowsocks-suspected`, no auto-block, `expected_protocol_present` abstains where appropriate. Weak non-blocking hints (`reality-suspected`, `opaque-encrypted-stream`) are never auto-action eligible |
| Baseline controls | direct HTTP/1.1, HTTPS/TLS 1.3, TLS 1.2, same-SNI TLS control, DNS UDP, curl, large download, HTTP/2, legitimate cleartext WebSocket echo, streaming, high-entropy HTTP/HTTPS downloads, legitimate high-entropy UDP, isolated SSH exec + SFTP upload/download; large benign batches in full extension | `http1`/`tls`/`http2`/`websocket`/`dns`/`ssh` findings; zero unintended default drops; high-entropy benign HTTP/HTTPS recognized as `http1`/`tls` (no opaque proxy attribution), high-entropy UDP may raise weak `opaque-encrypted-stream` without blocking; browser-controlled Chrome/Firefox sessions remain blocked on minimal shared VPSs |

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
| Browser-controlled Chrome/Firefox traffic | blocked | minimal shared VPS hosts have no browser runtimes; local Playwright console E2E is separate and does not replace browser traffic generation |
| Modern web variants | partial | HTTP/2, TLS 1.2/1.3, WebSocket cleartext echo and gRPC transport metadata exercised with real peers; QUIC/DoT/DoH/ECH real peers not staged |
| Multi-session calibration cohorts | partial | smoke run reports 33 calibration + 33 held-out sessions per host; larger full-extension batches are reported separately and the classifier is never trained on either cohort |
| QUIC proxies/VPNs (Hysteria2/TUIC/MASQUE) | unsupported | not implemented/staged; requires pinned lab implementations and UDP isolation |
| Additional VPN/privacy tools (OpenConnect/SSTP/L2TP/SoftEther/mesh/Tor) | unsupported | requires extra binaries/accounts/hardware; no claims made |
| Plaintext Shadowsocks reference / Trojan plaintext | partial | parser fixtures exist in Rust tests; real VPS encrypted Trojan/Shadowsocks exercised, no plaintext server variant in current lab |
| LE/REALITY `reality-suspected` heuristic precision | weak indicator by design | behaves as a weak obfuscation hint only; passive REALITY inner identification remains abstained |

No raw captures, credentials or private configs are retained in sanitized
reports. See `docs/TESTING.md` for commands and `docs/AXION_2_PROGRESS.md` for
the complete verification ledger and handover notes.
