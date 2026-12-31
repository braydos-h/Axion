# Benchmarks

Axion ships two Criterion benchmark targets under `benches/`:

- `packet`: parser, protocol classifier, opaque-stream analyzer, engine
  existing-flow and rule-lookup costs.
- `reassembly`: in-order and out-of-order TCP reassembly and priority rule
  matching.

There is no inline/packet-intercept benchmark or traffic-forwarding benchmark in
this detection-only tree.

```bash
cargo bench --bench packet
cargo bench --bench reassembly
# Quick short-sample runs while iterating:
cargo bench --bench packet -- --quick
cargo bench --bench reassembly -- --quick
```

Criterion writes HTML reports under `target/criterion/`. Benchmarks measure
CPU-only parser/classifier/reassembly/rule costs on synthetic data, not line
rate, memory limits, kernel capture or real traffic mixes.

## Benchmark inventory

| Target | Benchmark | What it measures |
|---|---|---|
| `packet` | `parse_ethernet_ipv4_tcp_tls` | Ethernet/IPv4/TCP parse of a TLS ClientHello frame |
| `packet` | `tls_client_hello` | TLS ClientHello parse (SNI, ALPN, JA3/JA3S/JA4 metadata) |
| `packet` | `http_request` | HTTP/1 request header parse/redaction |
| `packet` | `socks5_request` | SOCKS5 request parse/validation |
| `packet` | `dns_query` | DNS query parse |
| `packet` | `opaque_stream_analyze_4096_tcp` | Worst-case bounded 4096-byte opaque-stream sample (both directions) |
| `packet` | `opaque_stream_small_prefix_tcp` | Small 256-byte single-direction opaque-stream prefix |
| `packet` | `engine_packet_existing_flow` | End-to-end engine processing of a packet on an existing flow |
| `reassembly` | `tcp_reassembly_in_order_64x1460` | In-order 64-segment TCP reassembly |
| `reassembly` | `tcp_reassembly_out_of_order_64x1460` | Out-of-order 64-segment TCP reassembly |
| `reassembly` | `rules_10_priority_match` | Rule evaluation with 10 priority-ordered rules |

## Historical CPU-only observations

These short Criterion observations were recorded on Linux 6.8 x86_64 with a
release benchmark profile and `--quick` samples. They are illustrative only;
rerun on your hardware, CPU frequency and load.

| Benchmark | Approximate time |
|---|---:|
| `parse_ethernet_ipv4_tcp_tls` | 28 ns |
| `tls_client_hello` | 2.1 µs |
| `http_request` | 380 ns |
| `socks5_request` | 106 ns |
| `dns_query` | 176 ns |
| `opaque_stream_analyze_4096_tcp` | 3.9 µs |
| `opaque_stream_small_prefix_tcp` | 0.71 µs |
| `engine_packet_existing_flow` | 289 ns |
| `tcp_reassembly_in_order_64x1460` | 3.15 µs |
| `tcp_reassembly_out_of_order_64x1460` | 13.0 µs |
| `rules_10_priority_match` | 140 ns |

Do not derive end-to-end throughput or line-rate claims from these numbers:
they exclude kernel capture, scheduling, contention, reassembly/analysis mixes
and real traffic. Re-run benchmarks on the target host for deployment-specific
measurements and report build flags, CPU, kernel and sample configuration with
any result.

## Methodology

- Use the release benchmark profile; close unrelated CPU-heavy processes.
- Report median plus spread or criterion statistics; quick-mode samples vary.
- Keep test inputs synthetic and payload-free; never use production captures.
- Treat parser/classifier costs separately from capture and API overhead.
- For fixture-based replay timing use `axion inspect --pcap FILE --json` and
  report the capture characteristics, limits and hardware; do not present it as
  live capture throughput.
