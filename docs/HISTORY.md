# Traffic history persistence

Traffic history is **opt-in** (`[history] enabled = true`). When disabled the
packet path, in-memory flow views, PCAP inspection and exports behave exactly
as before.

## Storage and handoff

- Finalized flow instances hand off to history through a bounded
  `crossbeam_channel` using **nonblocking** `try_send` at the single
  finalization point (`FlowTable::record_final`, called once for timeout,
  capacity eviction, tuple reuse and shutdown/EOF). The engine never copies or
  drains the bounded 65,536-record deque per record and never performs SQLite
  I/O or blocking sends on a worker thread.
- One named writer thread (`axion-history`) owns the SQLite connection, batches
  inserts, runs migrations, retention, purges, checkpoints and exposes
  bounded loss/backlog metrics.
- Database file lives on local Linux storage as a simple filename under the
  service state directory (`history.path`, default `traffic-history.sqlite3`,
  mode `0600`); absolute paths, traversal and symlinks are refused.
- Bundled SQLite is **3.55.0** (via rusqlite/libsqlite3-sys bundled), verified
  at runtime with `SELECT sqlite_version()`; the service refuses to run on
  SQLite older than **3.51.3** (the WAL-reset fix), exposing the linked
  version and `sqlite_version_ok` in status. WAL mode is required and
  verified; `synchronous=NORMAL`, bounded `wal_autocheckpoint` (1000 pages),
  `journal_size_limit=4 MiB`, passive checkpoint after batches/reads timeouts,
  truncate checkpoints on idle (30 s), retention/purge and graceful shutdown.
  Readers open short-lived connections with `busy_timeout` and `query_only=ON`;
  reader lifetime is bounded to the API call.

## Persisted allowlist and provenance

Only an explicit projection is stored (`HistoryRecord`):

- identity/order: `run_id` (per daemon run), `flow_instance_id`, `started_ms`,
  `ended_ms`, `duration_ms`, finalization reason;
- endpoints/transport: client/server IP and port, protocol, direction label;
- counters: upload (client→server) and download (server→client) bytes and
  packets;
- policy result: verdict/action, blocked flag, matched rule, primary
  protocol and detected protocol IDs;
- context: interface, zone and `traffic_source` (`live`, `replay`, `synthetic`);
- optional hostname: only when `history.retain_hostnames = true` (SNI first,
  else first DNS name). Disabled by default; no raw payloads, credentials,
  tokens, evidence arrays, finding objects or full URLs are ever persisted.

Synthetic/demo, replay/offline and live traffic are tagged separately via
`traffic_source`; existing tests and API consumers can confirm synthetic and
replay data are not mixed with live data.

## Schema, migrations and indexes

Schema version is tracked with `PRAGMA user_version` and a `schema_migrations`
table (migration 1 creates `flows` and indexes; migration 2 removes the retired
`device_id` column and its index). Migrations run in a transaction; a database
with a newer schema version is refused instead of being modified. Indexes cover
time ordering `(ended_ms DESC, run_id, flow_instance_id)`, start time,
source/destination addresses, ports, protocol, matched rule, verdict/blocked
and traffic source. `auto_vacuum =
INCREMENTAL` is selected before schema creation so retention/purge can shrink
the database file; `VACUUM` is used when incremental vacuum leaves disk over
the configured cap.

## Retention, disk limits and purge

- `history.max_age_days` (1–3650) deletes rows older than the age cutoff.
- `history.max_bytes_mb` (1–1,048,576) bounds database + WAL bytes. After each
  batch, age retention runs and disk size is checked; when over cap, oldest
  rows are deleted in bounded batches (10%, min 1, max 5,000 rows), incremental
  vacuum runs and WAL is checkpointed; if still over cap one `VACUUM` is tried.
  A batch that cannot fit is rejected/counted (`dropped_disk_limit`) rather
  than growing disk without bound.
- `history.channel_capacity` (64–1,000,000) and `history.batch_size` (1–4096)
  bound memory; full channel counts `dropped_queue_full`.
- Runtime retention overrides are available via
  `POST /api/v1/history/retention` (`max_age_days`, `max_bytes_mb`), persisted
  atomically in `$state_dir/history-retention.json` and applied on restart;
  config `[history]` remains the baseline. Purge (`POST /api/v1/history/purge`
  with `all=true` or `before_ms`) and CLI `axion history purge` delete records
  and checkpoint/VACUUM as appropriate.
- Failure handling: an unavailable/read-only/corrupt database or write error
  increments `write_failures`, records `last_error`, keeps the writer thread
  alive with bounded reopen attempts and drains/counts records
  (`dropped_db_unavailable`) so verdict processing is uninterrupted and memory
  stays bounded. Graceful shutdown stops accepting records, drains the channel
  and flushes within the timeout, then checkpoints WAL.

## Daily totals definition

Daily totals are computed **only from finalized flow records**, bucketed by
their `ended_ms` UTC day, once per flow instance. Active flow snapshots are
never added separately and snapshots are never counted as independent traffic.
A long-lived flow that spans multiple days contributes once, to the day it
finalizes (its `ended_ms`). Upload is client→server, download server→client.

## Durability and loss window

WAL + `synchronous=NORMAL` means a crash can lose at most the last in-flight
batch (bounded by batch size/channel capacity); `last_successful_flush_ms`,
`queue_depth`, `dropped_*` and `write_failures` are exposed in
`GET /api/v1/history/stats` and the console. Graceful shutdown flushes queued
records within the timeout. The history service reports configured/effective
availability rather than pretending writes succeeded when storage fails.

## API and CLI

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/history` | filters `from_ms`, `to_ms`, `address`, `src`, `dst`, `port`, `protocol`, `rule`, `verdict`, `blocked`, `traffic_source`, `zone`, `interface`, `limit`, `cursor`; deterministic keyset cursor order `ended_ms DESC, run_id ASC, flow_instance_id ASC`; returns page, totals and definitions |
| `GET /api/v1/history/stats` | availability, SQLite version/mode, backlog, drops/loss, write failures, flush/checkpoint times, disk/db/wal bytes, record counts, retention |
| `GET /api/v1/history/daily` | daily upload/download/flows totals and definition |
| `POST /api/v1/history/purge` | `{all: true}` or `{before_ms}`; audited |
| `POST /api/v1/history/retention` | update persisted retention overrides; audited |

CLI mirrors these: `axion history query [filters] [--cursor] [--limit]`,
`axion history stats`, `axion history daily`, `axion history purge`,
`axion history retention --max-age-days N --max-bytes-mb M`. The console
Traffic History page provides filters, cursor paging, totals, daily table,
retention controls and two-step purge confirmation (read-only mode can query;
mutations require authentication).
