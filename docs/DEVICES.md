# Passive device inventory

Device inventory is **opt-in** (`[devices] enabled = true`). Collection is
usable in passive mode; it never performs active scanning. When disabled the
API reports disabled and no evidence is retained.

## Evidence sources

- Finalized flows from the existing passive capture/DPI pipeline and NFQUEUE
  (client endpoint, direction/bytes, interface/zone context, `traffic_source`).
- Local Linux kernel neighbor entries only (`ip -j neigh show` for IPv4 and
  IPv6, with `/proc/net/arp` fallback). Neighbor refresh is rate-limited by
  `devices.neighbor_refresh_seconds`; no probes or network scans are sent.
- Flow-observed hostnames from SNI/DNS metadata are shown only if present in
  the in-memory flow context; no raw payloads are stored.
- Optional Pi-hole correlation hints from the existing read-only Pi-hole
  client cache (`client_name`/query domain), applied as display-only hostnames
  to a **unique** matching device IP; they never change identity or policy.
- Operator edits are persisted in `$state_dir/devices.json` (schema 1,
  atomic owner-only file) along with bounded observations so armed policy
  bindings survive restart.

## Identity rules (no silent merging)

Stable internal IDs are derived from a context anchor (`zone:...` or
`iface:...` when unassigned) plus either a neighbor MAC (`mac:<addr>`) or an
IP-only anchor (`ip:<addr>`), truncated SHA-256 `dev-<12hex>`.

- **Multiple addresses per device:** multiple IPv4/IPv6 addresses with the same
  MAC in the same zone/interface context group into one device.
- **IPv6 privacy addresses:** temporary IPv6 addresses with the same visible
  MAC group together. Locally administered/randomized MACs (IEEE local bit) are
  flagged `mac_randomized`; devices are never merged based on IP alone.
- **IPv4 reuse / MAC change:** when an IP is later observed with a different
  MAC, the previous device binding is **suspended** with a visible reason
  (`IP ... was reused by a different MAC ...`); operator name/group/policy stay
  with the previous device and are never transferred to the new occupant.
- **Late L2 evidence:** when a MAC becomes visible for an IP previously only
  seen at L3, the IP-only device is suspended with a reason instead of silently
  merging into the MAC device; policy is not transferred.
- **Routed clients / missing L2:** client IPs not present in the local neighbor
  table (routed downstream clients, incomplete entries) remain separate
  IP-only devices with lower confidence; a router's MAC or IP is never used to
  identify downstream devices.
- **Stale neighbors:** neighbor states REACHABLE/PERMANENT are online evidence;
  STALE/FAILED/old-neighbor-only entries report `stale`; incomplete/missing L2
  with no flow reports `unknown`; suspended ambiguous bindings report
  `suspended`.
- **Overlapping address spaces:** context includes zone/interface so the same
  IP in different zones remains distinct.
- Ambiguous device bindings are excluded from policy rule generation until
  reviewed.

## Views, edits and scoped policy

The console Devices page and API (`GET /api/v1/devices`, `GET
/api/v1/devices/{id}`) show stable ID, name, group, MACs/IPs, zone/interface,
evidence sources, confidence (`high`/`medium`/`low`), first/last seen,
online/stale/unknown/suspended status, neighbor state, active flow counts,
finalized upload/download totals and blocked events, hostnames, scoped policy
and a link to filtered traffic history (`#/history?device=<id>`).

Traffic totals count finalized flow instances exactly once (upload =
device→peer, download = peer→device); active flow counters are shown separately
and not added to finalized totals. Day/second snapshots are not double-counted.

Operator actions (`PUT /api/v1/devices/{id}`): rename (max 64 chars), group
(max 48 safe chars), assign/clear a scoped forward policy (`allow`, `drop`,
`reject`). Every edit returns a preview including the generated rule shape
(`device-<action>-<id>`, priority 10, source zone + current non-suspended IP
CIDRs) and is recorded in a bounded 16-entry undo history persisted across
restarts; `POST /api/v1/devices/{id}/undo` restores the previous edit.
`POST /api/v1/devices/{id}/policy/arm` (`{armed: true|false}`) explicitly arms
or disarms the policy. Arming is rejected unless the managed gateway is
active/confirmed and the device is not suspended; passive mode never enforces
device policies. Armed, non-suspended rules are merged into the next gateway
preview/apply+confirm transaction (the API response makes clear that gateway
apply+confirm is still required); successful arming is audited.

CLI: `axion devices list|show|edit|arm|undo` mirrors the API. Mutations require
authentication; list/detail reads work in read-only mode.
