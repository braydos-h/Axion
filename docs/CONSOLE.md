# Operator console

The Axion 2.0 console is a self-contained Svelte 5 application compiled into the
`axion` binary. It is served from the same listener as the management API - no
Node.js runtime, CDN, telemetry service or external asset is needed at
deployment time.

![Overview](assets/console-overview.png)

## Display preferences

Use **Display** in the top bar to choose **Compact**, **Standard**, or
**Advanced**. Compact prioritizes operational summaries. Standard shows common
inspection details, and Advanced expands additional evidence by default. Use
**Expand all** and **Collapse all** for the current view, or focus an individual
section heading and press Enter or Space. Readiness and enforcement status,
critical warnings, capture errors and uncertainty stay visible.

Use **Columns** in Overview, Flows, Detections and PCAP Lab to choose which
optional columns to show. Flow details group the summary, findings, transport,
application metadata, TLS and QUIC fingerprints, Decision Trace, advanced
parser details and raw structured evidence. The console keeps the display
mode and layout choices in browser storage without storing packet contents
with them. **Reset layout defaults** restores Standard mode and the default
sections and columns.

In **Detections → Detection quality → Parser compatibility**, import the
`compatibility.json` produced by the offline differential runner. Imports
are limited to 2 MiB each, and the current page keeps the six latest imports
for regression review. The report shows corpus
provenance, reference versions, per-field outcomes and comparison history
separately from the labelled detection results. **Export feedback counts**
downloads aggregate pending, confirmed and dismissed counts for use with the
passive soak sampler.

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

To unlock management manually, generate a long random token (configuration
validation rejects tokens shorter than 12 characters; the setup wizard enforces
the same minimum) and restart Axion:

```bash
openssl rand -hex 32
```

```toml
[api]
bind = "127.0.0.1:8787"
token = "replace-with-a-long-random-token"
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
command, next action, readiness state/checks, warnings and limitations. Its
result heading matches the actual readiness state ("Axion is enforcing policy.",
"Axion is evaluating policy in dry-run.", "Configuration saved — visibility
degraded.", "Axion is running API-only (no traffic inspected).", or
"Axion is monitoring.") rather than a generic success message. It offers a
**visibility check** that sends a bounded harmless UDP probe and explains
recovery when no packets reach the engine. A running HTTP endpoint or saved
config alone is shown as "Configuration saved - checking readiness", not as
ready. If automatic sign-in after setup fails, the card offers a **Sign in with
this token** retry button. Setup cancellation changes nothing; if starting the
selected data path fails, the previous configuration is restored before the
error is returned so a failed wizard attempt does not leave a half-applied
config.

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
the wizard never appears again (unless `setup_wizard` is set back to true in
the config). For Quick Monitor deployments the token lives only in
`/etc/axion/axion.toml` (`0640 root:axion`) and root-only
`/etc/axion/axion.token` (`0600 root:root`); it is never printed, logged, placed
in URLs or passed on command lines. The wizard's optional service switches use
accessible names, visible keyboard focus and a 44×26 px target; mode choices
expose `aria-pressed`.

## Screens

### Overview

The first screen answers three operational questions as cards before the
detailed dashboard:

1. **Am I seeing traffic?** - readiness state, packets total, last-packet age
   and capture interface/source, with a link to Capture scope and a "host not
   forwarding" warning when applicable.
2. **What was detected?** - top protocols plus recent detections with flow
   number, label, target, action and confidence; each detection opens the flow
   Decision Trace.
3. **What would happen if I enabled blocking?** - a windowed estimate from
   `GET /api/v1/enforcement/impact` (`would_drop` of `sampled_flows` retained
   flows over the 5-minute window, caveat, and a note when heuristic-only flows
   would not auto-block without an explicit rule), plus the current effective
   mode. The caveat says this is a windowed estimate over currently retained
   flows, not a guarantee, and early packets/fragments may already pass before
   classification. Links open Policies preview and Capture & Enforcement.

The **visibility check and warnings** panel follows immediately below those
cards. Running the harmless UDP probe places its result directly under the
panel header (not below the fold), scrolls it into view and moves focus to it
(respecting reduced motion). The panel also surfaces configured/effective/
restart-pending mode, capture path/observed scope/gateway/backend/source,
packets/last packet, drops/errors/saturation counters, readiness checks, next
action, "What would happen if I enabled blocking?" summary and limitations.
Every number is measured or derived from the running engine; the console labels
simulated actions when enforcement is not active.

### Flows and Decision Trace

Search and filter by IP, port, SNI/host, DNS, protocol, category, action,
blocked state, confidence range (min/max) and time window (`since`/`until`
datetime-local inputs converted to `since_ms`/`until_ms` in the query).
Requests are generation-sequenced so a slower earlier response cannot overwrite
a newer filter result. Click any flow to open the Decision Trace drawer:

![Decision Trace](assets/console-decision-trace.png)

The drawer shows:

- structured finding cards: protocol ID, family, category, observed layer,
  direction, handshake stage, evidence strength, per-finding confidence/score,
  reason codes, first-seen time, auto-action eligibility badge, evidence lines
  and limitation;
- a Decision Trace timeline of action transitions and a **Handshake stage
  timeline** ordered by first-seen time showing direction, handshake stage,
  observed layer, confidence, evidence excerpts, finding limitation, an
  "action eligible" badge when applicable and a **strongest evidence** badge for
  the finding that best supports the decision, plus the exact rule/precedence
  decision (global allowlist -> blocklist -> ALLOW rules -> endpoint policies
  -> remaining rules -> built-in auto policy -> default action) with reasons
  for each step. Expired rules appear as skipped with a "rule expired" reason;
  rule expiry is covered in [RULES.md](RULES.md#time-limited-rules-and-temporary-allow-exceptions);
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
server). Filters and selected flows are shareable through the hash URL. The
drawer traps keyboard focus while open and returns focus on Escape/close.

### Detections

![Detections](assets/console-detections.png)

Triage detection events with filters/facets for action, protocol, category and
matched rule, confidence range (min/max), blocked filter, time window
(`since`/`until` datetime-local inputs converted to `since_ms`/`until_ms`),
shareable detail drawer links, CSV/JSONL export, structured finding details and
links back to the originating flow. List requests use generation sequencing to
avoid stale responses. Events include the real matched rule/protocol/confidence
and evidence.

The detail drawer renders only the separately fetched `detailEvent` record. If
that fetch fails it shows a retryable inline error with a **Retry** button
rather than silently reusing a list row; if the event is no longer retained it
shows an explicit empty-buffer message. Empty states avoid pointing at Demo Lab
when demo mode is disabled (for example `inspect --serve` or demo-disabled
deployments) and instead suggest PCAP Lab or observing captured traffic.

Two local-only quality workflows are built in:

- **Detection quality** - import a sanitized summary JSON (for example a lab
  `summary.json`) from the local file picker. In addition to the generic
  baseline/candidate schema, the importer parses the real Axion two-VPS lab
  summary schema: it aggregates
  `hosts.<host>.evaluations.binary_default_block` (`tp`/`fp`/`tn`/`fn`) across
  hosts, summarizes `hosts.<host>.evaluations.families` (`total`,
  `expected_protocol_present`, `client_success`, `origin_success`,
  `unintended_block` as per-family notes rather than a confusion matrix), reads
  `baseline_comparison.confusion.baseline`/`candidate` and
  `baseline_comparison.families.<family>.baseline`, and maps `regressions` to
  misses and false alarms (`unintended_auto_block`, `false_positive`,
  `false_alarm` kinds become false alarms; other kinds become misses). It
  warns that the result is a controlled Axion two-VPS lab sample, not
  Internet-wide accuracy, and infers source `lab` when no source field is
  present. The page shows baseline vs candidate counts (TP/FP/TN/FN,
  sessions/flows, precision/recall/F1 with "insufficient data" for empty
  denominators), per-family rows, misses and false alarms, warnings, and
  explicit data-source labels (synthetic/demo/lab/live/unrecognised). It never
  uploads the file or contacts the network; small summaries are regression
  evidence, not Internet-wide accuracy.
- **Local false-positive feedback** - flag events/flows as false positives
  (browser local storage only), review status as pending/confirmed/dismissed,
  add notes or remove entries, and **Export JSON** the local feedback list
  (including `local_only: true`). Confirming only changes the local note; it
  never changes server policy, model, or ground truth.

### Policies

![Policies](assets/console-policies.png)

Policy Studio is a draft-based workflow:

1. Edit rules (including an optional local **Expires at** datetime field,
   converted to `expires_ms`), default action (`allow`, `monitor`, `log`,
   `drop` or `reject`), global allow/block CIDRs, `allow_overrides` and
   thresholds. The draft is compared against the active policy. Rule matching
   is finding-scoped when protocol/category selectors are present (the UI
   explains legacy flow-level semantics for rules without selectors). Rules
   with `expires_ms` show a **time-limited** or **expired** badge and the
   expiry time; expired rules are skipped with a Decision Trace "rule expired"
   step. This is useful for a temporary ALLOW exception. Expiry is passive;
   one-click rollback remains deleting an endpoint policy or restoring a config
   backup.
2. **Lint** flags disabled rules, catch-all rules, shadowed matchers, allow
   override interactions and duplicates.
3. **Simulate / preview** evaluates the draft in isolation against retained
   flows, an embedded sample capture or a completed PCAP Lab job. It shows
   current vs draft action/rule per flow, the full candidate trace, grouped
   affected services and likely collateral impact without writing anything.
   A stale simulation detects changes to the draft **or** to the selected
   source/sample/job, and lists larger affected sets with a notice that only
   the first 60 rows are shown while grouped impact covers all of them.
4. **Apply draft** validates, compiles, backs up the previous config file and
   swaps the policy atomically with optimistic concurrency. Invalid drafts are
   rejected and the active policy stays in place; the apply modal shows any
   inline apply error instead of closing silently. Every successful config
   mutation refreshes the backup list. **Refresh** asks before discarding a
   dirty draft, and a `beforeunload` guard warns on navigation with unsaved
   changes.

The same page includes a **V2Ray / Xray / Shadowsocks detection & enforcement
status** panel that clearly distinguishes detected protocol (deterministic
decoded handshake), suspected encrypted traffic (weak ambiguous
`opaque-encrypted-stream`, never auto-blocked), operator-enrolled endpoint
(explicit policy, no protocol credit), actual enforced drops
(`blocked_flows` / enforcement armed) and simulated or dry-run drops
(`would_block_flows`). It renders the live `proxy_coverage` matrix from
`/api/v1/catalog` (V2Ray/Xray VMess, VLESS/TLS/REALITY/XTLS/WS/gRPC/XHTTP,
Trojan-TLS; Shadowsocks AEAD-2017/2022 TCP/UDP/plugins) with deterministic,
suspected, endpoint-policy and unsupported columns, plus current monitor/dry-run/
enforcement mode and a local false-positive review link.

The **Endpoint policies** panel provides an integrated enrollment workflow for
known V2Ray/Xray and Shadowsocks endpoints:

- presets for V2Ray/Xray and Shadowsocks prefill description/scope/ports and
  TCP/UDP transport selection; nothing is written until enrollment;
- form fields: id, description, `drop`/`reject`, destination CIDRs (IPv4/IPv6),
  destination ports, TCP/UDP transport checkboxes (empty = any, backwards
  compatible), optional source CIDRs, provenance (`source`/`owner`/`scope`),
  reason, and optional relative expiry converted to `expires_ms`;
- **Preview on retained flows** runs the real simulator with candidate
  `endpoint_policies` and displays action changes, collateral flows, per-flow
  transport/findings/confidence and current vs candidate decisions before
  saving;
- the table shows state, transport scope, matched flows, packet hits,
  **actual enforced drops** (`blocked_flows`), **simulated / dry-run**
  (`would_block_flows`), last hit, owner/scope/provenance and immediate
  **Rollback** (delete) plus **Rollback backup**;
- **Audit history** lists endpoint-policy enrollment/update/rollback and config
  apply entries with actor/target/summary and links to the full System audit
  trail; actions refresh backups, audit, status and policies immediately.

These policies deny an enrolled endpoint, appear in Decision Trace as
`endpoint:<id>` with source `endpoint_policy`, earn **no protocol-detection
credit**, respect explicit allow precedence (global allowlist and ALLOW rules
when `allow_overrides` is on), and never create protocol findings. Simulation
detail in Policy Studio shows structured findings, confidence, evidence and
limitations, and offers a local-only false-positive flag stored in browser
storage (never uploaded). **Apply draft** remains validated, compiled, backed
up and atomic; **Refresh** asks before discarding unsaved changes and a
`beforeunload` guard warns on navigation with unsaved changes. Time-limited
rules use `expires_ms` in the Rule editor; endpoint policies have their own
expiry and rollback.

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
  unsaved edits disable **Test connection**, mark any previous test result as
  stale with "settings changed since the last test", and saving clears the
  test result;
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
enforcement or policy. Reports are capped at 2,000 flows / requested limit
(including `flow_records`) and pcapng files are limited to 64 interface blocks.
The results tabs implement the ARIA tab pattern (`tablist`/`tab`/`tabpanel`,
roving `tabindex`, Left/Right arrow keys); when read-only, the dropzone is
`aria-disabled` and not keyboard-focusable for upload.

### Alerts

In-app alert inbox with configurable rules (actions, categories, protocols,
matched rule names, minimum confidence and cooldowns), acknowledge/ack-all and
an optional webhook destination with HMAC-SHA256 signing. Webhooks are strictly
opt-in; alert matching runs on a bounded background worker so packet processing
never waits on disk or network I/O. Webhook URLs reject embedded credentials
(`user:pass@`) and fragments; use the signing secret field for HMAC signing.
The UI displays only the webhook host[:port], and delivery errors are sanitized
so URL path/query tokens are not shown or stored.

### Updates

**Updates** (in the Operate sidebar group) checks GitHub Releases for a newer
stable release and can install it from the console. The page shows the running
version, build commit, platform, last check, opt-in automatic check interval,
release notes, release link and updater-helper status.

- Periodic checks are **off by default** (`[updates] auto_check = false`,
  `check_interval_hours = 24`). **Check for updates** makes one explicit request
  to the fixed `api.github.com/repos/braydos-h/Axion/releases/latest` endpoint
  and sends only Axion's version in the User-Agent. Demo and inspect runtimes
  never make update calls.
- Only newer stable `vX.Y.Z` releases with the target-architecture archive,
  `manifest.json`, `manifest.json.sig` and `SHA256SUMS` are eligible. Releases
  without a signed manifest are shown as manual-only with the reason.
- **Install vX.Y.Z** is available for a signed-in operator when the root updater
  helper is installed. The confirmation dialog explains that the updater
  downloads and verifies the release, backs it up, installs, restarts Axion and
  automatically restores the previous version if health checks fail.
  Configurations with `mode = "enforce"` (or active enforcement) show a danger
  warning and require an explicit acknowledgment that the restart briefly
  interrupts capture/enforcement and restores the configured mode.
- Progress advances through download, signature/checksum verification, backup,
  install, restart and health check. During the restart the API connection is
  expected to drop; the page shows "Restarting Axion…" and reconnects with
  bounded backoff. On success it shows the new version and a **Reload console**
  button (so the browser loads the new embedded frontend). On failure it shows
  whether the update failed or was rolled back, a sanitized error, and the
  `journalctl -u axion-updater` command.
- A queued request waits for the systemd path unit to start the helper. If the
  helper does not pick it up within 15 seconds the page shows a warning to check
  `systemctl status axion-updater.path`; requests expire after 10 minutes.
- Read-only sessions can view the cached status but cannot check or install.
  When the updater helper is unavailable (for example a manual or non-systemd
  install), the page shows the reason and the equivalent CLI command:
  `sudo bash ./install.sh --update --version X.Y.Z`.
- Every check and apply request is audited (`updates.check`, `updates.apply`).
  The terminal helper outcome is recorded once after the restarted daemon reads
  the root-owned helper state.

### System

- **Configuration**: raw TOML editor with validation, optimistic concurrency,
  secret redaction placeholder and restart-required reporting; previous files
  are backed up. **Apply configuration** opens a confirmation modal listing the
  changed sections and security/data-path warnings instead of applying on one
  click. If the draft sets `mode = "enforce"` with `dry_run = false` (arming
  enforcement), the modal shows a danger warning and a dedicated **Confirm and
  arm enforcement** button pointing operators to **Capture & Enforcement** for
  impact preview, timed rollback and emergency disarm. Apply failures appear
  inline in the modal.
- **Logs**: bounded in-process structured log ring with level filter.
- **Audit trail**: management mutations with actor, target, summary, result
  and remote address; persisted to `audit.jsonl` when a state directory exists
  (rotated at startup and in-process when the active file exceeds 10 MiB).
- **Backups**: list and restore configuration backups (owner-only files).
- **Small-VPS profile & memory pressure**: the backend derives advisory
  recommendations from host memory (`/proc/meminfo` available memory) and
  returns `host_memory` and `small_vps_profile` in readiness/diagnostics. The
  page shows host available/total memory and recommended vs configured
  `max_flows`, `max_reassembly_bytes` (64 KiB recommendation, 16 KiB estimated
  flow working set, worst-case `max_flows × max_reassembly_bytes × 2`),
  `queue_capacity`, `event_capacity` and `history_seconds`, plus a warning
  when configured worst-case reassembly exceeds available host memory. It
  also shows live flow-table utilization, RSS, saturation and degraded-
  visibility warnings. The profile is advisory only and is never written back
  to the config automatically.
- **About & diagnostics**: build metadata and a one-click redacted support
  bundle (token, password and webhook secrets excluded; event metadata may still
  be sensitive). The bundle includes host memory/small-VPS profile, non-secret
  WireGuard state (public keys, interface, NAT, peer stats) but never private
  keys. Setup/readiness diagnostics report configured/effective/restart-pending
  mode without secrets.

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
| `Esc` | Close modal, drawer, palette or the mobile sidebar (returning focus). |
| Row click | Open Flow/Detection detail with shareable URL. |

The command palette traps Tab focus inside the dialog, restores focus to the
previously focused control on close, and shows a visible focus ring. On mobile
viewports the sidebar uses `visibility: hidden`/removal semantics when closed
(not just off-screen), exposes `aria-expanded`/`aria-controls`, moves focus to
the first navigation item on open and returns focus to the menu button on
Escape. Light and dark theme tokens for muted/faint text, accents, status
colours and the demo badge meet WCAG AA contrast (4.5:1 for normal text), and
the live status header distinguishes SSE "Live" from HTTP fallback "Polling"
instead of labelling polling as connected.

## Accessibility and interaction notes

- Setup switches have accessible names, a visible focus outline and a 44×26 px
  target; mode choices expose `aria-pressed`; the result heading matches the
  readiness state; failed post-setup auto-sign-in can be retried.
- Policies warns before Refresh discards a dirty draft, guards
  navigation/unload with a `beforeunload` prompt, shows an inline apply error in
  the confirmation modal, refreshes backups after every config mutation, detects
  stale simulation when source/sample/job changes, and notes when only the first
  60 simulation rows are rendered.
- Flows and Detections offer blocked, maximum-confidence and since/until time
  filters with local datetime inputs converted to `since_ms`/`until_ms`; list
  responses are generation-sequenced.
- PCAP Lab uses full tab ARIA and Left/Right arrow navigation; its read-only
  dropzone is `aria-disabled` and skipped in tab order.
- Integrations disables Pi-hole **Test connection** (and labels any result
  stale) while the form is dirty, clearing the result on save.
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

## Gateway, History and Devices pages

- **Gateway:** status cards (configured/effective/helper/pending/drift),
  interfaces/zones with unresolved/unassigned reporting, forwarding readiness,
  management access preview, DPI queue plan, blockers/warnings, Preview/diff
  (compiled script + management effect), guarded Apply transaction with
  countdown and one-time confirmation token, Confirm (fresh management
  connection required), Rollback/Restore last-known-good, per-rule counters and
  filtered live conntrack table. Read-only visitors see status/preview/counters
  but mutating buttons require authentication. Emergency local recovery command
  is shown for out-of-band rescue.
- **Traffic History:** disabled notice when opt-in is off; writer/availability,
  SQLite version/mode, backlog/loss/write-failure and disk cards; filters
  (time, device, address, source/destination, port, protocol, rule, verdict,
  blocked, traffic source, zone/interface), cursor paging with Load next page,
  totals, daily totals table, retention controls and two-step purge (all or
  before cutoff) with authentication required for mutations.
- **Devices:** opt-in disabled notice; status/zone/group/search filters and
  counts; device table (name/ID, status, confidence, zone, addresses/MACs,
  active flows, finalized traffic, policy); detail panel with observation
  evidence, randomized-MAC flag, suspension reason, hostnames, link to filtered
  Traffic History (`#/history?device=<id>`), rename/group/scoped-policy editor,
  undo button, preview rule text and explicit Arm/Disarm button (disabled until
  the gateway is active/confirmed; arming still requires the next Gateway
  preview/apply+confirm).
