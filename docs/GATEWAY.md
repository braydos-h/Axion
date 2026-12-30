# Managed gateway: zones, stateful firewall, NAT and recovery

The gateway is **opt-in** (`[gateway] enabled = true`). Passive Quick Monitor,
pcap inspection, the demo, standalone NFQUEUE enforcement, WireGuard ingress
and emergency disarm continue to work unchanged when it is disabled. All new
configuration defaults preserve previous behavior.

> **Scope.** Gateway filtering is IPv4/IPv6 using nftables/conntrack. NAT is
> **IPv4 only**: SNAT, masquerade, DNAT/port forwarding and hairpin NAT are
> compiled only for IPv4; IPv6 filtering and routing remain independent and no
> IPv6 NAT is generated or claimed. No DHCP/DNS server, routing suite or DPI
> rewrite is included.

## Components

- **Typed configuration** (`[gateway]` in `config/axion.example.toml`):
  zones, interface bindings, host input/output policy, zone-pair policies,
  address/port groups, ordered firewall rules, IPv4 NAT, optional DPI queue
  chain and confirmation window.
- **Deterministic compiler** (`src/gateway/compiler.rs`): pure input →
  nftables script + stable rule metadata (`comment "axion:<id>"`) + preview,
  diff, management-access effect, blockers and queue plan. It never invokes
  commands.
- **Privileged helper** (`axion gateway-helper --serve`): root-owned Unix
  socket (`/run/axion-gateway/control.sock`, `root:axion` mode `0660`) and
  root-only state (`/var/lib/axion-gateway`, `0700`). It accepts only typed,
  validated operations (`status`, `preview`, `apply`, `confirm`, `rollback`,
  `restore_last_good`, `startup`, `counters`, `connections`); never shell
  commands, raw rules or caller-selected root paths.
- **Runtime/API/console**: `Runtime` coordinates helper operations, NFQUEUE
  worker binding/draining and readiness; `/api/v1/gateway*` exposes status,
  preview, apply, confirm, rollback, restore-last-good, counters and live
  connections; the console Gateway page provides the same controls.

The default service unit (`packaging/axion.service`) remains passive with
`CAP_NET_RAW` only. Enable the separate helper unit
`packaging/axion-gateway-helper.service` only when using the gateway:

```bash
sudo install -m 0644 packaging/axion-gateway-helper.service \
  /etc/systemd/system/axion-gateway-helper.service
sudo systemctl daemon-reload
sudo systemctl enable --now axion-gateway-helper.service
```

The helper needs `/usr/local/bin/axion`, `nft` and the `axion` group for socket
access. `KillMode=process` keeps the detached rollback watchdog alive if the
helper service is stopped during a pending transaction. If the helper is
unavailable, gateway apply is refused, readiness fails and passive Axion
operation continues; no privileged fallback runs in the service process.

## Interfaces and zones

Built-in zones are `wan`, `lan`, `guest`, `iot` and `vpn`; named custom zones
are supported by adding to `[[gateway.zones]]`. Interfaces are assigned
explicitly with `[[gateway.interfaces]]` (`name`, `zone`, optional declared
`addresses`, `wireguard = true` for tunnel devices). An interface's role is
**never** inferred from its name:

- Unassigned live interfaces are shown in the API/UI and receive **no zone
  privileges**; forwarding defaults to drop and host input to drop.
- Configured bindings whose interface is absent (unknown, unplugged, renamed
  or not yet created) are shown as `unresolved_bindings`, block apply and make
  forwarding readiness false.
- Rules compile against interface **names** (`iifname`/`oifname` sets), so a
  replug with the same name resumes matching automatically. A renamed
  interface leaves the old binding unresolved and the new interface unassigned
  until the operator updates configuration.
- Duplicate/ambiguous assignments (same interface twice, unknown zone refs)
  are refused by validation. Overlapping networks across different zones
  (declared or live, excluding link-local/loopback scopes) are refused as
  ambiguous rather than merged.
- WireGuard interfaces configured in `[wireguard]` or bound with
  `wireguard = true` can be placed in the `vpn` zone. VPN scope is controlled
  by explicit zone policies (for example `vpn -> lan allow`, default
  `vpn -> wan drop`).
- Live link state (`operstate`/carrier), addresses, MTU and membership are
  reported from Linux. IPv4 and IPv6 addresses are both shown.

### Address/port groups and rules

`[gateway.groups.addresses]` and `[gateway.groups.ports]` name CIDR/IP sets and
port/range sets referenced as `@name` in rules and NAT. Firewall rules have a
stable explicit `id`, `priority` (ascending), `action` (`allow`, `drop`,
`reject`), `direction` (`input`, `output`, `forward`), interface/zone/source/
destination selectors, protocol, source/destination ports, conntrack states
(`new`, `established`, `related`, `invalid`, `untracked`), counter, bounded log
and optional rate limit (`rate_per_second`, `burst`, `over`).

- Reject compiles to kernel reject semantics (`reject`, `reject with tcp
  reset`, or ICMP/icmpx types), distinct from NFQUEUE's ACCEPT/DROP verdicts.
  Standalone DPI/NFQUEUE rules remain drop-emulation (`reject_emulation =
  "drop"`).
- Bounded logging uses a per-rule helper chain with `limit rate 20/second
  burst 40 packets` before `log prefix "axion-gw <id> "`, so logging cannot
  flood kernel logs and does not alter rule matching.
- Rate-limited rules compile a primary `limit rate ... burst ... packets`
  rule plus an over-limit companion using the configured `over` action.
- Counters are attached to compiled rules; `GET /api/v1/gateway/counters`
  parses `nft -j` output by `axion:<id>` comment and merges zero rows for
  configured rules. Variant rules (IPv4/IPv6, protocol expansion, over-limit)
  aggregate under the stable base ID.

### Host policy and management access

Host input/output policy is separate from zone forwarding. Defaults:

- Host input default `drop`; output default `allow`; loopback allowed.
- Management TCP ports (`firewall.bypass_tcp_ports`, default `[22, 8787]`) are
  explicitly allowed from `gateway.host.management_zones` (default `lan`,
  `vpn`) before user rules, and configured `firewall.bypass_cidrs` are
  allowed. Loopback is always allowed when `allow_loopback = true`.
- Guest/IoT/WAN are not management zones by default. The preview reports the
  management rules and effect; the console/API show management reachability.
- Required IPv6 neighbor discovery (`nd-neighbor-solicit/advert`,
  `nd-router-solicit/advert`) and path-MTU messages (IPv4 ICMP destination
  unreachable/time exceeded; IPv6 Packet Too Big/errors) are allowed on host
  input and forwarded ICMP PMTU messages are allowed on forward.
- Invalid conntrack state is dropped before user rules; established/related
  return traffic is accepted after explicit rules and before default zone
  policies, so explicit rules can still drop established flows while normal
  replies work.
- Default inter-zone policy is **drop**. Explicit `[[gateway.zone_policies]]`
  entries authorize zone pairs. WAN, Guest and IoT therefore remain isolated
  unless configured otherwise; an unassigned interface never inherits LAN
  trust.

## nftables hook order and DPI integration

The compiler creates one owned table (`inet axion_gateway` by default; must
start with `axion` and cannot reuse `axion_dpi`/`axion_wireguard`).

| Hook | Type | Priority | Role |
|---|---|---:|---|
| `prerouting` | nat | -100 (`dstnat`) | IPv4 DNAT / port forwarding |
| `input` | filter | 0 (`filter`) | host input policy |
| `forward` | filter | 0 (`filter`) | ordered rules, port-forward authorization, zone policies, default drop |
| `output` | filter | 0 (`filter`) | host output policy |
| `dpi_forward`/`dpi_input`/`dpi_output` | filter | 10 (`filter + 10`) | optional NFQUEUE statements |
| `postrouting` | nat | 100 (`srcnat`) | IPv4 masquerade/SNAT/hairpin |

Order is therefore **DNAT → filtering → DPI queue → SNAT**. nftables semantics
specify that an `accept` in one base chain resumes at the next base chain;
filtering is never placed after a queue in the same chain. Consequently:

- firewall drops/rejects happen before DPI and a DPI accept can never override a
  firewall denial;
- an established-flow shortcut in the filter chain does not skip the later DPI
  base chain, so required later DPI inspection still occurs;
- the DPI chain only contains queue statements (and counter/comment), never
  mandatory filtering.

Queue integration uses `queue num <start>-<end>` (normal nftables range hash;
the current IPv4 kernel hash uses the ordered address pair and protocol, so
changing only TCP ports can keep a flow on one queue). All queue sockets are
bound before queue rules activate. `gateway.dpi.nft_bypass` adds the nftables
`bypass` flag (no listener → accept). This is independent of:

1. **Kernel queue fail-open** (`firewall.fail_open` → `NFQA_CFG_F_FAIL_OPEN`)
   for queue full/listener failure;
2. **Axion parser-error policy** (`firewall.parser_fail_open`, unset inherits
   `fail_open`) for malformed/unsupported L3 payloads.

Every recoverable NFQUEUE packet ID receives a verdict on its originating
queue, including missing/malformed payloads. If the legacy standalone
`inet axion_dpi` queue table is present when enabling gateway DPI, preview/apply
refuses with a duplicate-queueing blocker; remove the legacy helper table
first.

## IPv4 NAT and port forwarding

Configured under `[gateway.nat]` with `enabled = true`. Entries:

- `[[gateway.nat.masquerade]]` — source CIDRs (optional), `out_interface` or
  `out_zone`.
- `[[gateway.nat.snat]]` — required IPv4 `source_cidrs`, outbound interface or
  zone, and unicast `to_address`.
- `[[gateway.nat.port_forwards]]` — `protocol` tcp/udp, external interface or
  zone, optional `external_address`, external port/range, IPv4
  `internal_address`, internal port/range (defaults to external; lengths must
  match), optional source CIDR scope, and `hairpin`.

Validation refuses overlapping external listeners (same interface/zone,
protocol, address specificity and overlapping ports), management-port
conflicts, invalid/non-unicast/loopback targets, mismatched range lengths,
unknown zones, and IPv6 addresses (explicit IPv4-only error). Port forwarding
also requires the internal target to lie inside a resolved zone network
(otherwise it is a blocker).

Each enabled port forward generates:

1. a DNAT rule in `prerouting` matching the external interface(s), optional
   public address, protocol/port range and source scope, with counter;
2. for `hairpin = true`, an additional DNAT rule for internal-zone ingress and
   a hairpin masquerade rule in `postrouting` scoped to the target zone's
   IPv4 networks, translated endpoint/service and DNAT status (so external
   DNAT clients keep their source address while hairpin clients are
   masqueraded);
3. an authorization rule in `forward` matching DNAT status (`ct status dnat`),
   the original public mapping (`ct original ip daddr` / `ct original
   proto-dst` when available), the translated internal destination/service
   and the configured source scope (plus a separate internal-ingress rule for
   hairpin). This authorizes only the intended source scope, public mapping,
   translated endpoint and service.

NAT is applied as a single nftables batch with the rest of the table; shared
conntrack state is never flushed. Existing accepted flows remain translated;
new flows use the new mapping. For changes, use fresh flows in tests. DNAT only
affects the first packet of a connection and later packets follow conntrack.

## Transactional apply, confirmation and recovery

State directory `/var/lib/axion-gateway` (`0700 root:root`) contains a
non-blocking `lock`, `pending.json` (journal, token **hash only**),
`last_good.json`, `meta.json`, `managed/` effective/pending specs, snapshots
and a bounded `journal.log` (no tokens/secrets).

Sequence for `apply`:

1. **Preview/diff** (UI/API/helper): compile typed spec, run `nft -c -f`,
   report blockers, warnings, diff vs effective, management preview, conntrack
   impact (existing sessions are never flushed; explicit established-state
   rules can affect them) and queue plan.
2. **Lock + revision check**: non-blocking exclusive lock refuses concurrent
   apply (`busy`); `base_revision` must equal active helper revision
   (`stale_revision` otherwise); any pending transaction blocks new apply
   (`pending_exists`).
3. **Foreign/drift refusal**: an existing owned table must match the stored
   normalized structural hash (ignores counter values). A table that exists
   without ownership state is a `foreign_table`; external modification is
   `drift_detected`. Apply refuses both; restore-last-good repairs drift.
4. **Validation**: compiler blockers plus `nft -c -f -` syntax validation.
5. **Durable snapshot + journal**: exact owned table listing/hash (or absence),
   forwarding sysctl values, previous spec; atomic private writes with fsync.
   Also records queue settings and managed config snapshots.
6. **Independent watchdog**: a detached `setsid` child (`gateway-helper
   --watchdog`), spawned before disruptive changes and required to write its
   PID/ready file. It ignores SIGHUP, polls the pending journal and at the
   deadline acquires the lock and restores the snapshot even if the helper
   daemon died or SSH disconnected.
7. **Apply**: optional managed forwarding sysctls (`manage_forwarding` opt-in,
   restoring previous values on rollback; note Linux changing IPv4 `ip_forward`
   resets other IPv4 settings, so operator-provisioned forwarding is preferred
   and default), then one nftables batch (`delete` old owned table if table name
   changed + full typed script). Any failure restores the snapshot/sysctls and
   clears pending.
8. **Verify**: live `nft list table` must contain all compiled chains and rule
   comment markers; expected structural hash persisted. Verification failure
   rolls back.
9. **Explicit confirmation**: returns a 256-bit random single-use token once
   over the local socket (never logged/persisted in plaintext; state stores its
   SHA-256 hash). Confirmation from the API additionally verifies a **fresh
   new TCP management connection** to the API `/api/health` listener (an
   existing connection or HTTP health alone is insufficient). Helper confirm
   requires revision match, deadline not passed, constant-time token hash match
   and no drift; otherwise it refuses. On success the pending journal is
   removed, last-known-good and managed effective state are updated atomically,
   and any later use of the token fails (`no_pending`).
10. **Timeout/manual rollback**: the watchdog or operator restores the exact
    pre-transaction owned table/sysctls and clears pending. Manual rollback of
    a confirmed revision restores the previous confirmed record when available
    (one-step history); otherwise it repairs to latest last-known-good.

**Startup recovery:** Axion calls helper `startup` before enabling gateway
path/workers. If a pending journal exists (interrupted apply, crash or reboot),
the helper restores the snapshot and clears pending first. If the configured
gateway spec semantically matches a confirmed last-known-good record, the
helper re-applies its stored script when the table is missing (for example
after reboot, since nftables is not persistent) and verifies the structural
hash; existing matching tables are left active and drifted tables are
reported, not overwritten. If configuration differs from last-good, the helper
does not silently apply the old policy—an explicit new preview+apply+confirm
is required.

**Local emergency recovery (no API/daemon):**

```bash
sudo axion gateway-helper --state-dir /var/lib/axion-gateway --emergency-recover
sudo axion gateway-helper --state-dir /var/lib/axion-gateway --restore-last-good
sudo axion gateway-helper --state-dir /var/lib/axion-gateway --status
```

Emergency recovery touches only tables/sysctls recorded as Axion-owned; it
never flushes the global ruleset and never touches unrelated tables. If no
recorded owned state exists it refuses rather than deleting an unknown table.

**API/CLI:**

```bash
axion gateway status
axion gateway preview
axion gateway apply --base-revision N --timeout-seconds 120
AXION_CONFIRMATION_TOKEN=... axion gateway confirm --revision R
axion gateway rollback
axion gateway restore-last-good
axion gateway counters
axion gateway connections --src 192.168.10.0 --limit 100
```

The apply response/CLI prints the single-use confirmation token once. Store it
only in memory/short-lived environment; do not put it in logs or command-line
arguments where avoidable (`AXION_CONFIRMATION_TOKEN` avoids argv exposure).

## API summary

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/gateway` (`/status`) | configured/effective/pending, helper/readiness, zones, management preview, queue plan, warnings/blockers |
| `POST /api/v1/gateway/preview` | candidate spec JSON (`{\"spec\":...}`) or `config_toml`, or current config; returns preview/diff/blockers and `nft -c` validation result (read-only, allowed without token) |
| `POST /api/v1/gateway/apply` | `{base_revision, timeout_seconds?}` for current configured gateway; arms pending + watchdog, returns revision/expiry/token once |
| `POST /api/v1/gateway/confirm` | `{revision, token}`; performs fresh management connection check then confirms |
| `POST /api/v1/gateway/rollback` | manual rollback of pending or last confirmed transition |
| `POST /api/v1/gateway/restore-last-good` | repair drift / restore latest confirmed state |
| `GET /api/v1/gateway/counters` | per-rule nftables counters merged with compiled metadata |
| `GET /api/v1/gateway/connections` | read-only bounded conntrack view with `src/dst/port/protocol/state/limit` filters; reads `/proc/net/nf_conntrack` when available and falls back to a bounded read-only ctnetlink dump when a kernel is built without `CONFIG_NF_CONNTRACK_PROCFS`; shared conntrack state is never flushed |

Errors use `{error, code, details}`; helper failures map to 409/422/503 with
the helper code in details. All mutating endpoints require the management
token/browser session and are audit-logged (confirmation tokens are never
included).

The live connection view reads `/proc/net/nf_conntrack` (or legacy
`/proc/net/ip_conntrack`) when procfs conntrack export is enabled. On kernels
built without `CONFIG_NF_CONNTRACK_PROCFS` (verified on both Linux 7.0 test
hosts), the root helper performs a bounded, read-only `NETLINK_NETFILTER`
ctnetlink dump (`NFNL_SUBSYS_CTNETLINK`/`IPCTNL_MSG_CT_GET`, `AF_UNSPEC`),
maps IPv4/IPv6 tuples, TCP state, timeout, mark, zone and counters, and never
deletes or flushes shared conntrack entries.

## Configuration migration

Existing configurations need no changes. To adopt the gateway:

1. Add explicit `[[gateway.interfaces]]` zone bindings, zone policies and
   ordered rules (start from the disabled sample in `config/axion.example.toml`).
2. Keep `manage_forwarding = false` and provision forwarding yourself unless
   you explicitly want the helper to snapshot/manage `ip_forward`/IPv6
   forwarding.
3. Optionally enable `[gateway.nat]` (IPv4 only), `[gateway.dpi]`, `[history]`
   and `[devices]` (all opt-in).
4. Install/enable `axion-gateway-helper.service`, restart/reload Axion, use
   **Preview → Apply → Confirm** with an out-of-band rescue path available.
5. Keep the management token out of logs; in an emergency use
   `axion gateway-helper --emergency-recover` locally or `axion gateway
   rollback` via API.
