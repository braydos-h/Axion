# Operator console

The Axion console is a self-contained Svelte 5 application compiled into the
`axion` binary. It is served from the same listener as the management API — no
Node.js runtime, CDN, telemetry service or external asset is needed at
deployment time. It is a **detection-only** console: rules are label-only and
capture is passive.

![Overview](assets/console-overview.png)

## Display preferences

Use **Display** in the top bar to choose **Compact**, **Standard** or
**Advanced**. Compact prioritizes operational summaries; Standard shows common
inspection details; Advanced expands additional evidence by default. Use
**Expand all** and **Collapse all** for the current view, or focus an individual
section heading and press Enter or Space. Readiness, critical warnings, capture
errors and uncertainty stay visible.

Use **Columns** in Overview, Flows, Detections and PCAP Lab to choose optional
columns. Flow details group summary, findings, transport, application metadata,
TLS/QUIC fingerprints, Decision Trace, advanced parser details and structured
evidence. Layout preferences stay in browser storage without packet contents.
**Reset layout defaults** restores Standard mode and defaults.

## Opening the console

Fresh installs default to **Quick Monitor**: `install.sh` writes a passive
config, generated token and loopback bind, starts the service and prints the
status card. Open `http://127.0.0.1:8787/` on the host, or forward it from your
workstation with the printed command, for example
`ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 <host>` (use another local port such as
`18887` if 8787 is busy locally). Do not bind the console publicly to fix
connectivity.

```bash
# Quick Monitor token (root-only copy; never printed by the installer):
sudo cat /etc/axion/axion.token

# Manual passive capture on eth0 (needs CAP_NET_RAW / root; never blocks traffic):
sudo axion --config /etc/axion/axion.toml start --interface eth0

# No privileges: replay any pcap/pcapng in a read-only local workbench:
axion inspect --pcap tests/fixtures/proxy_socks5.pcap --serve
# Open the printed loopback URL
```

### Read-only by default (without a token)

If `api.token` is not configured (or `--profile api-only` bootstrap before the
wizard completes), Axion serves the console in **read-only** mode. Status,
flows, detections, diagnostics, exports, config validation, lint and draft
policy **simulation** work locally without writing anything, while every
state-changing request (rule/policy apply, config apply/backup restore, capture
start/stop/configure) is rejected by the server. The console shows a persistent
banner so the state is never ambiguous. Quick Monitor configures a generated
management token automatically.

To unlock management manually, generate a long random token (validation rejects
tokens shorter than 12 characters; the setup wizard enforces the same minimum)
and restart Axion:

```bash
openssl rand -hex 32
```

```toml
[api]
bind = "127.0.0.1:8787"
token = "replace-with-a-long-random-token"
```

The browser login exchanges the token once for an `HttpOnly; SameSite=Strict`
session cookie and a CSRF token. The management token is never written to
browser storage. Session login is rate limited; all mutating requests require
the CSRF header and matching Host/Origin. See
[API.md](API.md#authentication-and-safety-model).

`axion inspect --serve` is always a read-only, loopback-only workbench even if
the loaded config has a token: the token is cleared, capture is already
finished, and mutations are rejected.

## First-boot setup

Fresh `install.sh` runs default to **Quick Monitor**, writing a complete passive
configuration (`capture.backend = "auto"`, selected interface, loopback API,
generated token, `general.setup_wizard = false`). The browser wizard is used by
the explicit `--profile api-only` (alias `bootstrap`) profile, which installs
`config/axion.bootstrap.toml` (`general.setup_wizard = true`,
`capture.backend = "none"`): the console/API listen on `127.0.0.1:8787` and
capture is disabled until setup is applied. Opening the console shows a
full-screen wizard before normal navigation:

1. **Welcome** — what will be configured and detected host facts.
2. **Traffic** — interface, backend (`auto`/`af_packet`/`libpcap`/`none`, with
   explicit API-only choice) and promiscuous mode.
3. **Access** — management token (shown once, minimum 12 characters) and API
   bind address.
4. **Review** — apply and start the selected passive capture path.

The setup request accepts only `interface`, `backend`, `promiscuous`, `api_bind`
and `api_token`. There are no mode, dry-run, WireGuard or Pi-hole options. The
result card shows version, interface/backend, capture source, last packet,
observed scope, console URL/SSH forward command, next action, readiness
state/checks, warnings and limitations. It offers a **visibility check** that
sends a bounded harmless UDP probe and explains recovery when no packets reach
the engine. A running HTTP endpoint or saved config alone is shown as
"Configuration saved — checking readiness", not as ready. If automatic sign-in
after setup fails, the card offers a **Sign in with this token** retry button.
Setup cancellation changes nothing; if starting the selected data path fails,
the previous configuration is restored before the error is returned.

The setup mutation is the one deliberate exception to tokenless read-only mode:
it is accepted only from a **direct loopback connection**, only while
`setup_wizard` is true. The TCP peer must be loopback, the request must carry an
explicit loopback `Host` header (`localhost`, `127.0.0.0/8` or `::1`), and it
must not include reverse-proxy forwarding headers (`Forwarded`,
`X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`,
`X-Client-IP`, `CF-Connecting-IP`, `True-Client-IP`). A local reverse proxy that
forwards an allowed external `Host` or adds forwarding headers is rejected even
though the TCP peer is `127.0.0.1`. A management token configured by the wizard
must be at least 12 characters and takes effect immediately; the browser is
signed in. Console bind changes apply after the next Axion restart. After setup
the wizard never appears again (unless `setup_wizard` is set back to true).

## Pages

### Overview

The first screen answers two operational questions as cards:

1. **Am I seeing traffic?** — readiness state, packets total, last-packet age,
   capture interface/source and a link to Capture scope, plus a warning when a
   non-loopback interface is selected.
2. **What was detected?** — top protocols plus recent detections with flow
   number, label, target, action (`allow`/`log`/`monitor`) and confidence; each
   detection opens the flow Decision Trace.

A persistent status banner shows traffic state, live CPU, RSS, uptime, capture
worker/source and the monitor threshold. Charts show live rate history from the
bounded in-memory telemetry window. Every number is measured or derived from the
running engine; actions are labels, never packet effects.

### Flows and Decision Trace

Search and filter by IP, port, SNI/host, DNS, protocol, category, action,
confidence range (min/max) and time window (`since`/`until` datetime-local
inputs converted to `since_ms`/`until_ms`). Requests are generation-sequenced so
a slower earlier response cannot overwrite a newer filter result. Click any flow
to open the Decision Trace drawer:

![Decision Trace](assets/console-decision-trace.png)

The drawer shows:

- structured finding cards: protocol ID, family, category, observed layer,
  direction, handshake stage, evidence strength, per-finding confidence/score,
  reason codes, first-seen time, `auto_action_eligible` metadata badge, evidence
  lines and limitation;
- a Decision Trace timeline of action transitions and a **Handshake stage
  timeline** ordered by first-seen time showing direction, handshake stage,
  observed layer, confidence, evidence excerpts, limitation, an "action
  eligible" badge when applicable and a **strongest evidence** badge for the
  finding that best supports the decision;
- the exact rule/precedence step order: global allowlist -> ALLOW rules (when
  `allow_overrides`) -> remaining rules -> built-in monitor
  (`builtin:monitor-suspicion`) -> default allow, with reasons for each step.
  Expired rules appear as skipped with a "rule expired" reason; see
  [RULES.md](RULES.md#time-limited-rules);
- observed metadata, category scores, packet-size histogram, timestamps and
  byte counters;
- an explicit **what this does not prove** list, so an encrypted flow is never
  presented as inspected payload.

Copy JSON or print the drawer for case notes; the drawer also offers local
"Flag false positive (local)" feedback (pending review, never sent to the
server). Filters and selected flows are shareable through the hash URL. The
drawer traps keyboard focus while open and returns focus on Escape/close.

### Detections

![Detections](assets/console-detections.png)

Triage detection events with filters/facets for action, protocol, category and
matched rule, confidence range (min/max), time window (`since`/`until`), local
shareable detail links, CSV/JSONL export, structured finding details and links
back to the originating flow. List requests use generation sequencing to avoid
stale responses. Events include the real matched rule/protocol/confidence and
evidence (`builtin_monitor` and `default_allow` reason codes included).

The detail drawer renders only the separately fetched `detailEvent` record. If
that fetch fails it shows a retryable inline error with a **Retry** button
rather than silently reusing a list row; if the event is no longer retained it
shows an explicit empty-buffer message. Empty states suggest PCAP Lab or
observing captured traffic.

Local false-positive feedback lets you flag events/flows (browser local storage
only), review status as pending/confirmed/dismissed, add notes or remove
entries, and **Export JSON** the local feedback list (including
`local_only: true`). Confirming only changes the local note; it never changes
server policy, model or ground truth.

### Detection Accuracy

The **Detection Accuracy** page imports supported local evaluation reports
(browser-lab `browser-summary.json` or a historic laboratory summary). Import
and analysis happen locally in operator browser memory. Files over 64 MiB,
malformed reports, duplicate session IDs, inconsistent totals and invalid
confidence values are rejected. The page separates eligible independently
verified outer-protocol observations from excluded/partial observations and
reports binary policy-decision previews separately; actual live enforcement is
not measured. JSON and CSV exports contain aggregate counters only. Up to ten
reports can be compared only when run IDs, versions, dataset origin/cohort and
eligible composition constraints match. See
[DETECTION-ACCURACY.md](DETECTION-ACCURACY.md) for metrics, Wilson intervals
and limitations.

### Visibility

The **Visibility** page reads `/api/v1/flows` and `/api/v1/catalog`, computing a
snapshot in the browser from at most 1,000 most recently observed retained flow
instances. It summarizes encryption observation (deterministic parser findings
only), evidence strength, protocol family, zone/insufficiency groupings,
`auto_action_eligible` metadata counts and abstention reasons. Snapshots are
operational categorization of a sampled window, not accuracy measurements or
historical evidence. See [VISIBILITY.md](VISIBILITY.md).

### Policies

![Policies](assets/console-policies.png)

Policy Studio is a draft-based workflow for **label-only** rules:

1. Edit rules (including optional local **Expires at** converted to
   `expires_ms`), allowed actions (`allow`, `log`, `monitor`), global allowlist
   CIDRs, `allow_overrides` and thresholds (`monitor_confidence`,
   `detection_enabled`). There is no default-action, blocklist or auto-block
   threshold setting. The draft is compared against the active policy. Rule
   matching is finding-scoped when protocol/category selectors are present (the
   UI explains legacy flow-level semantics for rules without selectors). Rules
   with `expires_ms` show a **time-limited** or **expired** badge; expired rules
   are skipped with a Decision Trace "rule expired" step.
2. **Lint** flags disabled rules, catch-all rules, shadowed matchers, allow
   override interactions and duplicates.
3. **Simulate / preview** evaluates the draft in isolation against retained
   flows, an embedded sample capture or a completed PCAP Lab job. It shows
   current vs draft action/rule per flow, the full candidate trace, grouped
   affected services and likely collateral impact without writing anything.
   A stale simulation detects changes to the draft **or** to the selected
   source/sample/job, and lists larger affected sets with a notice that only the
   first 60 rows are shown while grouped impact covers all of them.
4. **Apply draft** validates, compiles, backs up the previous config file and
   swaps the policy atomically with optimistic concurrency. Invalid drafts are
   rejected and the active policy stays in place; the apply modal shows any
   inline apply error instead of closing silently. Every successful config
   mutation refreshes the backup list. **Refresh** asks before discarding a
   dirty draft, and a `beforeunload` guard warns on navigation with unsaved
   changes.

The page includes a **V2Ray / Xray / Shadowsocks detection status** panel that
distinguishes detected protocol (deterministic decoded handshake), suspected
encrypted traffic (weak ambiguous `opaque-encrypted-stream`) and unsupported
variants. It renders the live `proxy_coverage` matrix from `/api/v1/catalog`
(VMess AEAD TCP/TLS/WS/gRPC, VLESS/TLS/REALITY/XTLS/WS/gRPC/XHTTP, Trojan-TLS;
Shadowsocks AEAD-2017/2022 TCP/UDP/plugins) with deterministic, suspected and
unsupported columns. There are no endpoint policies, enforcement status, drop/
reject actions or blocked-flow counters.

### Capture

The Capture page is monitor-only: host preflight checks (`axion doctor`),
discovered interfaces, passive capture state/source/worker count, queue drops,
backend/interface/promiscuous controls, start/stop/restart and configuration
apply. Changes write validated TOML and restart capture if it was running. The
page explains that Axion never edits firewall rules and never blocks traffic.
There is no NFQUEUE queue attachment, dry-run, enforce mode, emergency disarm or
nftables helper.

### PCAP Lab

Upload a pcap/pcapng (<=64 MiB, streamed to an owner-only temp file) or replay
one of the embedded samples through an isolated label-only engine. Jobs are
bounded, cancellable, deletable and expire after one hour. Results include
flows, detections and decision metadata without touching live capture or policy.
Reports are capped at 2,000 flows / requested limit (including `flow_records`)
and pcapng files are limited to 64 interface blocks. The results tabs implement
the ARIA tab pattern (`tablist`/`tab`/`tabpanel`, roving `tabindex`, Left/Right
arrow keys); when read-only, the dropzone is `aria-disabled` and not
keyboard-focusable for upload.

**Packet Explorer** is a tab for a newly completed analysis: a bounded
capture-order metadata timeline (first 1,000 packets), decoded/redacted header
field projections, play/pause/step, search/sort and conservative TCP
reassembly/sequence observations. It never stores or displays raw payload
bytes. See [PACKET-EXPLORER.md](PACKET-EXPLORER.md).

### Reference

Live protocol registry and finding fields (`protocol`, `family`, `category`,
`observed_layer`, `direction`, `handshake_stage`, `evidence_strength`,
`confidence`, `score`, `reason_codes`, `limitation`, `time_first_seen_ms`,
`auto_action_eligible`, `evidence`), match semantics (finding-scoped and legacy
flow-level), detection matrix, honest limitations, rule fields, shortcuts and
safe inspection guidance. There is no endpoint-policy or demo reference.

### System

- **Configuration**: raw TOML editor with validation, optimistic concurrency,
  token redaction placeholder and restart-required reporting; previous files
  are backed up. **Apply configuration** opens a confirmation modal listing the
  changed sections and security/data-path warnings instead of applying on one
  click. Apply failures appear inline in the modal. Capture, API, telemetry and
  engine-limit changes report as restart-required; policy/rules/thresholds/
  detection toggles hot-apply.
- **Logs**: bounded in-process structured log ring with level filter; secrets
  redacted before storage.
- **Audit trail**: management mutations with actor, target, summary, result and
  remote address; persisted to `audit.jsonl` when a state directory exists
  (rotated at startup and in-process when the active file exceeds 10 MiB).
- **Backups**: list and restore configuration backups (owner-only files;
  backups can contain secrets).
- **About & diagnostics**: build metadata and a one-click redacted support
  bundle (token excluded; event metadata may still be sensitive). The bundle
  includes host memory/small-VPS profile, preflight checks, logs and audit.
  Setup/readiness diagnostics report capture readiness without secrets.
- **Small-VPS profile & memory pressure**: host available/total memory,
  recommended vs configured `max_flows`, `max_reassembly_bytes` (64 KiB
  recommendation, 16 KiB estimated flow working set, worst-case
  `max_flows x max_reassembly_bytes x 2`), `queue_capacity`, `event_capacity`
  and `history_seconds` (rate history window), plus flow-table utilization, RSS,
  saturation and degraded-visibility warnings. The profile is advisory only and
  never written to config automatically.

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl/? K` | Open command palette (navigate screens or run actions). |
| `?` | Open Reference. |
| `Esc` | Close modal, drawer, palette or the mobile sidebar (returning focus). |
| Row click | Open Flow/Detection detail with shareable URL. |

The command palette traps Tab focus inside the dialog, restores focus to the
previously focused control on close and shows a visible focus ring. On mobile
viewports the sidebar uses `visibility: hidden`/removal semantics when closed
(not just off-screen), exposes `aria-expanded`/`aria-controls`, moves focus to
the first navigation item on open and returns focus to the menu button on
Escape. Light and dark theme tokens meet WCAG AA contrast (4.5:1 for normal
text), and the live status header distinguishes SSE "Live" from HTTP fallback
"Polling" instead of labelling polling as connected.

## Accessibility and interaction notes

- Setup switches have accessible names, a visible focus outline and a 44x26 px
  target; choices expose `aria-pressed`; the result heading matches the
  readiness state; failed post-setup auto-sign-in can be retried.
- Policies warns before Refresh discards a dirty draft, guards
  navigation/unload with a `beforeunload` prompt, shows an inline apply error in
  the confirmation modal, refreshes backups after every config mutation, detects
  stale simulation when source/sample/job changes, and notes when only the first
  60 simulation rows are rendered.
- Flows and Detections offer confidence-range and since/until time filters with
  local datetime inputs converted to `since_ms`/`until_ms`; list responses are
  generation-sequenced.
- PCAP Lab uses full tab ARIA and Left/Right arrow navigation; its read-only
  dropzone is `aria-disabled` and skipped in tab order.
- Detections exposes local false-positive feedback **Export JSON**; Decision
  Trace includes the Handshake stage timeline with direction, stage,
  confidence, evidence, limitation and the strongest-evidence badge.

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
or an API-only `axion start` (config with `capture.backend = "none"`), then open
<http://127.0.0.1:5173/>.

CI typechecks, runs unit tests and rebuilds the bundle to verify that
`src/api/web/` matches `web/src/`.

## Design notes

- Self-hosted IBM Plex Sans/Mono font subsets (no external font requests).
- Semantic dark/light design tokens, persisted theme preference.
- Responsive sidebar/table layouts; reduced-motion-friendly transitions.
- No external CDNs or hosted assets.
- The console never prints/persists management tokens, proxy credentials, SOCKS
  user IDs, VLESS identifiers, Trojan secrets, cookies, auth headers, full URL
  queries or raw payloads; imports stay local.
- Charts are accessible SVG with labels, tooltips and a table data fallback.
- All API requests are same-origin, credentials included, `no-store`, and go
  through one typed client that attaches the CSRF header when needed.

## Research and transparency views

Detection Accuracy imports supported reports locally and evaluates eligible
independently labelled outer-protocol observations separately from simulated
policy previews. Visibility describes at most 1,000 retained flow snapshots and
uses the live registry; PCAP Lab provides bounded metadata-only packet playback.
See [DETECTION-ACCURACY.md](DETECTION-ACCURACY.md),
[VISIBILITY.md](VISIBILITY.md) and [PACKET-EXPLORER.md](PACKET-EXPLORER.md).
