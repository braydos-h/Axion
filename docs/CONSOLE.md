# Operator console

The Axion 1.2 console is a self-contained Svelte 5 application compiled into the
`axion` binary. It is served from the same listener as the management API — no
Node.js runtime, CDN, telemetry service or external asset is needed at
deployment time.

![Overview](assets/console-overview.png)

## Opening the console

```bash
# Passive monitor on eth0 (needs CAP_NET_RAW / root)
sudo axion --config /etc/axion/axion.toml start --interface eth0 --mode monitor
# Open http://127.0.0.1:8787/

# No privileges: replay any pcap/pcapng in a read-only local workbench
axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve
# Open the printed loopback URL

# No privileges: watch the real pipeline process embedded fixtures
axion demo
# Open http://127.0.0.1:8787/
```

### Read-only by default

If `api.token` is not configured, Axion starts the console in **read-only**
mode. Status, flows, detections, diagnostics, exports, config validation, lint
and draft policy **simulation** work locally without writing anything, while
every state-changing request (mode switches, rule/policy apply, capture/queue
controls, alert changes) is rejected by the server. The console shows a
persistent banner so the state is never ambiguous.

To unlock management, generate a long random token and restart Axion:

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

A fresh installation from `install.sh` starts with a minimal bootstrap
configuration (`config/axion.bootstrap.toml`): the console/API listen on
`127.0.0.1:8787`, capture is disabled and `general.setup_wizard = true`. Opening
the console shows a full-screen wizard before the normal navigation:

1. **Welcome** — what will be configured and the detected host facts.
2. **Traffic** — capture interface (from the interfaces Axion can see), backend
   (`auto`, `af_packet`, `libpcap` or none) and promiscuous mode.
3. **Access & mode** — passive monitor or inline enforcement (only offered when
   NFQUEUE/CAP_NET_ADMIN are available), optional dry-run, a generated
   management token (copy it; it is shown only here), and the console bind
   address.
4. **Optional services** — WireGuard ingress (public endpoint, NAT) and Pi-hole
   DNS visibility.
5. **Review** — a summary; **Apply and start** writes the validated TOML,
   starts the selected data path and marks setup complete.

The setup mutation is the one deliberate exception to tokenless read-only mode:
it is accepted only from loopback, only while `setup_wizard` is true, and still
passes Host/Origin checks. A management token configured by the wizard takes
effect immediately and the browser is signed in. Console bind changes apply
after the next Axion restart. After setup the wizard never appears again
(unless `setup_wizard` is set back to true in the config).

## Screens

### Overview

Live sensor identity, throughput/PPS history, active flows, decisions,
enforcement status, protocol distribution, top destinations, recent detections
and recent flows. Every number is measured or derived from the running engine;
the console labels simulated actions when enforcement is not active.

### Flows and Decision Trace

Search and filter by IP, port, SNI/host, DNS, protocol, category, action,
blocked state, confidence range and time. Click any flow to open the Decision
Trace drawer:

![Decision Trace](assets/console-decision-trace.png)

The drawer shows:

- the exact rule/precedence decision (global allowlist → blocklist → rules →
  built-in auto policy → default action) with reasons for each step;
- whether the verdict was enforced, would-be, dry-run or simulated;
- observed evidence, protocol metadata, category scores, packet-size histogram,
  timestamps and byte counters;
- an explicit **what this does not prove** list, so an encrypted flow is never
  presented as inspected payload.

Copy JSON or print the drawer for case notes. Filters and selected flows are
shareable through the hash URL.

### Detections

![Detections](assets/console-detections.png)

Triage detection events with filters/facets for action, protocol, category and
matched rule, confidence/blocked filters, shareable detail drawer links, CSV/
JSONL export and links back to the originating flow. Events include the real
matched rule and evidence.

### Policies

![Policies](assets/console-policies.png)

Policy Studio is a draft-based workflow:

1. Edit rules, default action, global allow/block CIDRs, `allow_overrides` and
   thresholds. The draft is compared against the active policy.
2. **Lint** flags disabled rules, catch-all rules, shadowed matchers, allow
   override interactions and duplicates.
3. **Simulate** evaluates the draft in isolation against retained flows, an
   embedded sample capture or a completed PCAP Lab job. It shows current vs
   draft action/rule per flow and the full candidate trace — without writing
   anything.
4. **Apply draft** validates, compiles, backs up the previous config file and
   swaps the policy atomically with optimistic concurrency. Invalid drafts are
   rejected and the active policy stays in place.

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
- **About & diagnostics**: build metadata and a one-click redacted support
  bundle (token and webhook secrets excluded; event metadata may still be
  sensitive). The bundle includes non-secret WireGuard state (public keys,
  interface, NAT, peer stats) but never private keys.

### Demo Lab

![Demo Lab](assets/console-demo-lab.png)

Available in normal `axion start` and `axion demo`. Learn how the real pipeline
classifies embedded fixtures without root or capture privileges. Drop/reject
decisions are explicitly labelled **simulated**; no packet is altered. Demo Lab
is hidden automatically when the server has no demo manager (for example
`inspect --serve`).

### Reference

Detection matrix, honest limitations, rule fields, shortcuts and safe
inspection guidance.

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
  for the v1.2 Integrations page or charts.
- Charts are accessible SVG with labels, tooltips and a table data fallback.
- All API requests are same-origin, credentials included, `no-store`, and go
  through one typed client that attaches the CSRF header when needed.
