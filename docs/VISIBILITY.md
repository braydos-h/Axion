# Visibility dashboard

The Visibility page reads `/api/v1/flows` and `/api/v1/catalog` with the existing authentication and browser protections. It computes a snapshot on the client; no new traffic retention, packet-worker work, or endpoint is introduced. It samples at most 1,000 most recently observed currently retained flow instances, and reports the API total separately. Flow bytes are cumulative for these instances, not lifetime sensor bytes. Refresh replaces the snapshot. The page also shows the existing sensor-wide byte counter and active/finalized flow counters separately; their scopes differ from the sampled flow rows.

## Aggregation and interpretation

Each flow ID contributes once to totals. Evidence-strength counts overlap when a flow has multiple types of findings; repeated findings never count as multiple flows. Automatic-action eligibility requires a positive deterministic proxy finding with the engine's eligibility flag; it is not a decision or enforcement. Endpoint policy counts use the `endpoint:` matched-rule prefix and are therefore limited to cases represented that way. The current view does not infer enforcement from a policy verdict.

Encryption observations use deterministic parser findings only. TLS, TLS in CONNECT, QUIC and applicable supported transport identifiers count as an observed encrypted layer; recognized plaintext HTTP, DNS and direct proxy identifiers count as a plaintext layer. Both produce mixed. No recognized deterministic layer produces unknown. Plaintext observation does not prove all traffic in the flow is plaintext; encrypted-layer identification does not identify encrypted application contents. A structural or weak finding alone never establishes encryption. The current identification count includes deterministic and structural observations; weak-only flows are insufficient. This is an operational categorization, not measured accuracy.

The observability matrix is populated by the shared registry, and its flow counts count matching sampled instances. The flow drawer uses the existing decision trace. Family and evidence charts count each sampled flow once per distinct label; categories may overlap. Zone and insufficient-evidence groupings provide selectable drilldown. The classification rules are conservative approximations of observed layers rather than a complete encryption-state detector. API data and retention remain governed by the existing configuration.

The optional history panel reads existing history APIs. Its zone breakdown summarizes only the most recent 1,000 finalized records, with an explicit notice if more are available. Its 30-day table uses the existing database daily totals, which assign each finalized instance to its UTC end date and do not include active flows. Persisted instance identity is the combination of run ID and flow ID. Missing zone information remains `Not recorded`. Historical finding strengths and encryption states were not retained and are not inferred from recorded protocol names. History being disabled or unavailable is displayed explicitly. These totals are separate from the live snapshot and are not summed with it.

The current dashboard does not yet implement historical encryption, classification coverage, or unknown-traffic trends because the evidence was not recorded. The snapshot is not a replacement for complete historical aggregation or independent labels.

## Console screenshot

![Visibility at 1366 × 768](assets/visibility-v25-1366x768.png)

The screenshot uses a synthetic fixture. A [1920 × 1080 view](assets/visibility-v25-1920x1080.png) is also available.

The Snapshot trends panel records at most 60 in-memory samples while the page is open, refreshed every 30 seconds unless live updates are paused. It reports unknown encryption, deterministic-or-structural observation and observed encrypted layers against each snapshot’s own sampled-flow denominator. Snapshots overlap and are not additional independent flows. They do not reconstruct older historical evidence and are discarded when the page is closed.

## Current console screenshot

![Visibility with a synthetic fixture at 1366 × 768](assets/visibility-synthetic-1366x768.png)

A [1920 × 1080 view](assets/visibility-synthetic-1920x1080.png) is also available.
