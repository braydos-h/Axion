# Operator console

The Axion 2.0 console is a self-contained Svelte 5 application compiled into the
`axion` binary. It is served from the same listener as the management API - no
Node.js runtime, CDN, telemetry service or external asset is needed at
deployment time.

![Overview](assets/console-overview.png)

## Opening the console

Fresh installs default to **Quick Monitor**: `install.sh` writes a passive
monitor config, generated token and loopback bind, starts the service and
prints the status card. Open `http://127.0.0.1:8787/` on the host, or forward
it from your workstation with the printed command, for example
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>` (use another local port such
as `18887` if 8787 is busy locally). Do not bind the console publicly to fix
connectivity.

```bash
# Quick Monitor token (root-only copy; never printed by the installer):
sudo cat /etc/axion/axion.token

# Manual passive monitor on eth0 (needs CAP_NET_RAW / root):
sudo axion --config /etc/axion/axion.toml start --interface eth0 --mode monitor

# No privileges: replay any pcap/pcapng in a read-only local workbench:
axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve
# Open the printed loopback URL

# No privileges: watch the real pipeline process embedded fixtures:
axion demo
# Open http://127.0.0.1:8787/
```

### Read-only by default (without a token)

If `api.token` is not configured (or `--profile api-only` bootstrap before the
wizard completes), Axion serves the console in **read-only** mode. Status,
flows, detections, diagnostics, exports, config validation, lint and draft
policy **simulation** work locally without writing anything, while every
state-changing request (mode switches, rule/policy apply, endpoint policy CRUD,
capture/queue controls, alert changes) is rejected by the server. The console
shows a persistent banner so the state is never ambiguous. Quick Monitor
configures a generated management token automatically.

To unlock management manually, generate a long random token and restart Axion:

```bash
openssl rand -hex 32
```

```toml
[api]
bind = "127.0.0.1:8787"
token = "paste-the-generated-token"
```

The browser login exchanges the token once for an `HttpOnly;
SameSite=Strict` session cookie and a CSRF token. The management token is
never written to browser storage. Session login is rate limited; all mutating
requests require the CSRF header and a matching Host/Origin. See
[API.md](API.md#authentication-and-safety-model).

`axion inspect --serve` is always a read-only, loopback-only workbench even if
the loaded config has a token. `axion demo` is a demo-only runtime: production
controls are disabled and only isolated fixture replay is exposed. The same
guards apply to WireGuard: tokenless servers show the WireGuard page read-only
(and refuse to serve client configs, which contain private keys), while
`inspect --serve` and `axion demo` force WireGuard disabled entirely.

## First-boot setup

Fresh `install.sh` runs default to **Quick Monitor**, writing a complete
passive monitor configuration (`general.mode = "monitor"`, `dry_run = false`,
`capture.backend = "auto"`, selected interface, generated token,
`general.setup_wizard = false`). Returning users see status and
update/repair/rollback/diagnostics/uninstall choices instead. The browser
wizard is used by the explicit `--profile api-only` (alias `bootstrap`)
profile, which installs `config/axion.bootstrap.toml`
(`general.setup_wizard = true`, `capture.backend = "none"`): the console/API
listen on `127.0.0.1:8787` and capture is disabled until setup is applied.
Opening the console shows a full-screen wizard before normal navigation:

1. **Welcome** - what will be configured and detected host facts.
2. **Quick Monitor** - recommended one-click passive monitor preset with the
   selected interface and reason, dashboard/loopback access, disk footprint and
   explicit "blocking off". This fixes the earlier setup bug that could inherit
   `backend = "none"` into a real monitor config; generated monitor configs use
   `backend = "auto"`, and an intentional existing `backend = "none"` is preserved.
3. **Advanced** - Traffic (capture interface from interfaces Axion can see,
   backend `auto`/`af_packet`/`libpcap`/none with an explicit API-only choice,
   promiscuous mode), Access & mode (passive monitor or inline enforcement only
   when NFQUEUE/CAP_NET_ADMIN are available, optional dry-run, generated
   management token shown once, bind address), Optional services (WireGuard
   ingress public endpoint/NAT and Pi-hole DNS visibility) and Review.
4. **Apply and start** writes validated TOML atomically, starts the selected
   data path and shows an honest **status/readiness card** rather than
   redirecting on a merely live API.

The status card shows version, configured/effective mode, interface/backend,
capture source, last packet, observed scope, console URL/SSH forwarding
command, next action, readiness state/checks, warnings and limitations. It
offers a **visibility check** that sends a bounded harmless UDP probe and
explains recovery when no packets reach the engine. A running HTTP endpoint or
saved config alone is shown as "Configuration saved - checking readiness", not
as ready. Setup cancellation changes nothing.

The setup mutation is the one deliberate exception to tokenless read-only mode:
it is accepted only from loopback, only while `setup_wizard` is true, and still
passes Host/Origin checks. A management token configured by the wizard takes
effect immediately and the browser is signed in. Console bind changes apply
after the next Axion restart. After setup the wizard never appears again
(unless `setup_wizard` is set back to true in the config). For Quick Monitor
deployments the token lives only in `/etc/axion/axion.toml` (`0640 root:axion`)
and root-only `/etc/axion/axion.token` (`0600 root:root`); it is never printed,
logged, placed in URLs or passed on command lines.

## Screens

### Overview

Live sensor identity, throughput/PPS history, active flows, decisions,
enforcement status, protocol distribution, top destinations, recent detections
and recent flows. Overview also surfaces configured/effective/restart-pending
mode, a **visibility check and warnings** card (capture path/interface/observed
scope/gateway/backend/source, packets/last packet, drops/errors/saturation,
readiness checks, next action, "What would happen if I enabled blocking?" and
limitations), and the small-VPS pressure warning when drops/truncations or
budget exhaustion occur. Every number is measured or derived from the running
engine; the console labels simulated actions when enforcement is not active.

### Flows and Decision Trace

Search and filter by IP, port, SNI/host, DNS, protocol, category, action,
blocked state, confidence range and time. Click any flow to open the Decision
Trace drawer:

![Decision Trace](assets/console-decision-trace.png)

The drawer shows:

- structured finding cards: protocol ID, family, category, observed layer,
  direction, handshake stage, evidence strength, per-finding confidence/score,
  reason codes, first-seen time, auto-action eligibility badge, evidence lines
  and limitation;
- a Decision Trace timeline of action transitions and handshake stages, plus
  the exact rule/precedence decision (global allowlist -> blocklist -> ALLOW
  rules -> endpoint policies -> remaining rules -> built-in auto policy ->
  default action) with reasons for each step;
- matched endpoint policy provenance (`endpoint:<id>`, `endpoint_policy`,
  scope/owner/source and no-protocol-detection-credit note) when applicable;
- "Why allowed?" and "Why blocked?" framing/wording for the current action;
- whether the verdict was enforced, would-be, dry-run or simulated;
- observed metadata, category scores, packet-size histogram, timestamps and
  byte counters;
- an explicit **what this does not prove** list, so an encrypted flow is never
  presented as inspected payload.

Copy JSON or print the drawer for case notes; the drawer also offers local
"Flag false positive (local)" feedback (pending review, never sent to the
server). Filters and selected flows are shareable through the hash URL.

### Detections

![Detections](assets/console-detections.png)

Triage detection events with filters/facets for action, protocol, category and
matched rule, confidence/blocked filters, shareable detail drawer links, CSV/
JSONL export, structured finding details and links back to the originating
flow. Events include the real matched rule/protocol/confidence and evidence.

Two local-only quality workflows are built in:

- **Detection quality** - import a sanitized summary JSON (for example a lab
  `summary.json`) from the local file picker. The page shows baseline vs
  candidate counts (TP/FP/TN/FN, sessions/flows, precision/recall/F1 with
  "insufficient data" for empty denominators), per-family rows, misses and
  false alarms, warnings, and explicit data-source labels (synthetic/demo/lab/
  live/unrecognised). It never uploads the file or contacts the network; small
  summaries are regression evidence, not Internet-wide accuracy.
- **Local false-positive feedback** - flag events/flows as false positives
  (browser local storage only), review status as pending/confirmed/dismissed,
  add notes or remove entries. Confirming only changes the local note; it never
  changes server policy, model, or ground truth.

### Policies

![Policies](assets/console-policies.png)

Policy Studio is a draft-based workflow:

1. Edit rules, default action, global allow/block CIDRs, `allow_overrides` and
   thresholds. The draft is compared against the active policy. Rule matching
   is finding-scoped when protocol/category selectors are present (the UI
   explains legacy flow-level semantics for rules without selectors).
2. **Lint** flags disabled rules, catch-all rules, shadowed matchers, allow
   override interactions and duplicates.
3. **Simulate / preview** evaluates the draft in isolation against retained
   flows, an embedded sample capture or a completed PCAP Lab job. It shows
   current vs draft action/rule per flow, the full candidate trace, grouped
   affected services and likely collateral impact without writing anything.
4. **Apply draft** validates, compiles, backs up the previous config file and
   swaps the policy atomically with optimistic concurrency. Invalid drafts are
   rejected and the active policy stays in place.

The same page includes an **Endpoint policies** panel for explicit, time-bound
denies of enrolled endpoints. Enroll/update/disable/delete policies with id,
description, action (`drop`/`reject`), destination CIDRs/ports, optional source
CIDRs, source/owner/scope, optional expiry and reason. The panel states that
these policies deny an enrolled endpoint, appear in Decision Trace as
`endpoint:<id>` with source `endpoint_policy`, earn **no protocol-detection
credit**, respect explicit allow precedence (when `allow_overrides` is on), and
are audited on enrollment and rollback. Deletion is immediate config rollback
with backup/audit.

### Integrations

Optional read-only Pi-hole v6 integration page (hidden from demo-only
navigation; demo simulated data appears in Demo Lab):

- connection status, transport/TLS state, version, last success/failure/
  recovery, backoff/consecutive failures, poll/session counters, bounded cache
  usage and diagnostics;
- connection configuration form (enable, URL, interval, timeout, max cached
  queries, password/application password with clear option) that writes
  validated config atomically and applies at runtime; requires authenticated
  operator access (token mode), with explicit read-only notice otherwise;
- authenticated **Test connection** and **Sync now** controls;
- DNS KPIs, query history stacked chart, allowed vs blocked breakdown, top
  queried/blocked domains, query types, active clients, upstream stats and a
  filterable/paginated query history table;
- DNS-to-flow correlation list with confirmed/inferred badges, confidence,
  evidence/caveat details and a persistent note that correlation never triggers
  blocking;
- failure and recovery notices; all simulated demo data is marked `DEMO DATA`
  and `SIMULATED`.

### Overview, Flows and Detections extensions

- **Overview** adds a compact Pi-hole integration panel (connection state,
  total/blocked/allowed, active clients, top queried domains, last sync,
  failure/recovery notices) and links to Integrations.
- **Flows** adds a DNS correlation column (domain + confirmed/inferred badge);
  the Flow Decision Trace drawer adds a full DNS correlation evidence section
  with Pi-hole query time/status, resolved IPs, client/timing, evidence,
  caveats and explicit “supporting evidence only / never triggers blocking”
  note.
- **Detections** adds a DNS correlation column and a correlation evidence
  section in the detection detail drawer.

### Capture & Enforcement

Shows the host capability preflight (`axion doctor` checks), discovered
interfaces, passive capture controls, NFQUEUE binding state, queue counters and
the enforcement ladder:

1. Validate host capabilities and interface.
2. Observe traffic in monitor mode.
3. Enable dry-run (policy evaluated, packets accepted).
4. Enable enforce mode behind an explicit confirmation dialog.

An **Emergency disarm** action switches to monitor mode and enables dry-run.
Axion never installs the NFQUEUE rules for you; the screen shows the expected
queue rule and points to `scripts/install-nfqueue.sh`. See
[DEPLOYMENT.md](DEPLOYMENT.md). When WireGuard ingress is running with
`capture_traffic = true`, the screen shows the tunnel interface as the capture
source plus a WireGuard ingress notice; see [WIREGUARD.md](WIREGUARD.md).

### WireGuard

Optional kernel WireGuard ingress: generate client configs from the Axion web UI
and route client traffic into the DPI pipeline. The page shows prerequisites,
running state, server public key, client endpoint resolution, NAT interface and
per-peer handshake/transfer stats:

- **Configuration** form (enable/interface/address/port/endpoint/DNS/MTU/NAT/
  capture traffic/keepalive) saved as a validated atomic TOML write with backup;
  runtime changes restart the tunnel unless you opt out.
- **Start / Stop / Restart** lifecycle controls (mutations require
  authenticated management access).
- **Add peer** (name, optional IPv4) returns a ready-to-use client config once;
  copy/download it from the peer list or the config modal. Downloading a client
  config later requires an authenticated management session because it contains
  the peer's private key.
- **Remove peer** from the kernel peer list and persisted state.

See [WIREGUARD.md](WIREGUARD.md) for prerequisites, configuration, keys,
capture behaviour, NAT and troubleshooting. `axion inspect --serve` and
`axion demo` force WireGuard disabled.

### PCAP Lab

Upload a pcap/pcapng (≤64 MiB, streamed to an owner-only temp file) or replay
one of the embedded samples through an isolated monitor-only engine. Jobs are
bounded, cancellable, deletable and expire after one hour. Results include
flows, detections and decision metadata without touching live capture,
enforcement or policy.

### Alerts

In-app alert inbox with configurable rules (actions, categories, protocols,
matched rule names, minimum confidence and cooldowns), acknowledge/ack-all and
an optional webhook destination with HMAC-SHA256 signing. Webhooks are strictly
opt-in; alert matching runs on a bounded background worker so packet processing
never waits on disk or network I/O.

### System

- **Configuration**: raw TOML editor with validation, optimistic concurrency,
  secret redaction placeholder and restart-required reporting; previous files
  are backed up.
- **Logs**: bounded in-process structured log ring with level filter.
- **Audit trail**: management mutations with actor, target, summary, result
  and remote address; persisted to `audit.jsonl` when a state directory exists.
- **Backups**: list and restore configuration backups (owner-only files).
- **Small-VPS profile & memory pressure**: derives flow table utilization,
  reassembly budget upper bound, active/memory usage and saturation from live
  metrics/config; shows warnings and repair advice when capture/queue drops,
  truncations, budget exhaustion or errors degrade visibility instead of
  silently losing data. Readiness/degraded states link here.
- **About & diagnostics**: build metadata and a one-click redacted support
  bundle (token, password and webhook secrets excluded; event metadata may still
  be sensitive). The bundle includes non-secret WireGuard state (public keys,
  interface, NAT, peer stats) but never private keys. Setup/readiness
  diagnostics report configured/effective/restart-pending mode without secrets.

### Demo Lab

![Demo Lab](assets/console-demo-lab.png)

Available in normal `axion start` and `axion demo`. Learn how the real pipeline
classifies embedded fixtures without root or capture privileges. Drop/reject
decisions are explicitly labelled **simulated**; no packet is altered. Demo Lab
is hidden automatically when the server has no demo manager (for example
`inspect --serve`).

### Reference

Live protocol registry and finding fields (`protocol`, `family`, `category`,
`observed_layer`, `direction`, `handshake_stage`, `evidence_strength`,
`confidence`, `score`, `reason_codes`, `limitation`, `time_first_seen_ms`,
`auto_action_eligible`, `evidence`), match semantics (finding-scoped,
legacy flow-level, endpoint policies), detection matrix, honest limitations,
rule fields, shortcuts and safe inspection guidance.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl/⌘ K` | Open command palette (navigate screens or run actions). |
| `?` | Open Reference. |
| `Esc` | Close modal, drawer or palette. |
| Row click | Open Flow/Detection detail with shareable URL. |

## Frontend development

The source lives in `web/` (Svelte 5 + TypeScript + Vite) and builds into
`src/api/web/`, which is embedded into the Rust binary via `rust-embed`. The
built bundle is committed so a normal `cargo build` remains Node-free.

```bash
cd web
npm ci
npm run dev      # Vite dev server on 5173, proxies /api to 127.0.0.1:8787
npm run check    # svelte-check
npm test         # vitest unit tests
npm run build    # regenerate ../src/api/web
```

Run a local backend for the dev server with `axion inspect --pcap ... --serve`
or `axion demo` (or `axion start`), then open
<http://127.0.0.1:5173/>.

CI typechecks, runs unit tests and rebuilds the bundle to verify that
`src/api/web/` matches `web/src/`. `tests/web-ui.cjs` additionally checks the
committed bundle for expected markers, CSP/no-external-asset constraints and API
route coverage.

## Design notes

- Self-hosted IBM Plex Sans/Mono font subsets (no external font requests).
- Semantic dark/light design tokens, persisted theme preference.
- Responsive sidebar/table layouts; reduced-motion-friendly transitions.
- No external CDNs, hosted assets or new frontend dependencies were introduced
  for the v1.2 Integrations page or v2.0 setup/readiness/quality panels.
- The console never prints/persists management tokens, proxy credentials,
  SOCKS user IDs, VLESS identifiers, Trojan secrets, cookies, auth headers,
  full URL queries or raw payloads; Detection Quality imports stay local.
- Charts are accessible SVG with labels, tooltips and a table data fallback.
- All API requests are same-origin, credentials included, `no-store`, and go
  through one typed client that attaches the CSRF header when needed.
