# Inline NFQUEUE benchmark

- kernel: `7.0.0-14-generic` (x86_64), logical CPUs: 1
- settings: `{"count": 500, "repeats": 3, "rtt_samples": 20, "tcp_bytes_per_conn": 50000, "queues": [1], "scenarios": ["udp_small_one", "udp_small_many", "udp_large_one", "udp_rtt", "tcp_one", "tcp_many"], "latency_definition": "udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)"}`
- latency: udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)

| Config | Scenario | pps (median [min–max]) | Mbps | RTT/worker p50/p95/p99 µs | CPU % | peak RSS KiB | drops q/enf | queues | correct |
|---|---|---|---|---|---|---|---|---|---|
| baseline | udp_small_one | 3100.4 [3094.2–3233.3] | 1.59 | n/a | 0.0 | 9288 | 0/0 | [] | True |
| baseline | udp_small_many | 3094.9 [494.1–3095.6] | 1.58 | n/a | 0.0 | 9460 | 0/0 | [] | True |
| baseline | udp_large_one | 1588.7 [1578.9–1634.8] | 15.25 | n/a | 0.0 | 9572 | 0/0 | [] | True |
| baseline | udp_rtt | - | - | rtt:20.4/44.5/108.9 (n/a) | 0.0 | 9588 | 0/0 | [] | True |
| baseline | tcp_one | 12500000.0 [12500000.0–12500000.0] | 400.00 | n/a | 0.0 | 9880 | 0/0 | [] | True |
| baseline | tcp_many | 12071463.1 [10780508.8–34770514.6] | 386.29 | n/a | 0.0 | 10912 | 0/0 | [] | True |
| new-1q-history-off | udp_small_one | 2926.1 [2916.1–2926.6] | 1.50 | w:25/50/100 | 11.5 | 12568 | 0/0 | [1500] | True |
| new-1q-history-off | udp_small_many | 2954.0 [2941.9–2957.4] | 1.51 | w:25/50/100 | 5.8 | 12904 | 0/0 | [1500] | True |
| new-1q-history-off | udp_large_one | 1556.5 [1489.0–1561.0] | 14.94 | w:25/50/100 | 0.0 | 13332 | 0/0 | [750] | True |
| new-1q-history-off | udp_rtt | - | - | rtt:32.4/65.7/135.2 (w:25/50/100) | 0.0 | 13416 | 0/0 | [120] | True |
| new-1q-history-off | tcp_one | 5432420.7 [4740235.1–5932605.6] | 173.84 | w:25/50/100 | 0.0 | 13584 | 0/0 | [171] | True |
| new-1q-history-off | tcp_many | 5811250.6 [4739336.5–6140997.3] | 185.96 | w:25/100/250 | 6.0 | 14652 | 0/0 | [709] | True |
| new-1q-history-on | udp_small_one | 3152.7 [2927.1–3154.2] | 1.61 | w:25/25/100 | 6.2 | 16072 | 0/0 | [1500] | True |
| new-1q-history-on | udp_small_many | 2958.1 [2945.7–2959.3] | 1.51 | w:25/50/100 | 5.9 | 16408 | 0/0 | [1500] | True |
| new-1q-history-on | udp_large_one | 1555.9 [1555.6–1558.4] | 14.94 | w:25/50/100 | 6.2 | 16808 | 0/0 | [750] | True |
| new-1q-history-on | udp_rtt | - | - | rtt:32.0/69.0/136.1 (w:25/50/100) | 0.0 | 16896 | 0/0 | [120] | True |
| new-1q-history-on | tcp_one | 12500000.0 [12500000.0–12500000.0] | 400.00 | w:25/50/100 | 0.0 | 17076 | 0/0 | [170] | True |
| new-1q-history-on | tcp_many | 5569789.5 [4641232.7–14273479.9] | 178.23 | w:25/50/100 | 11.7 | 18108 | 0/0 | [690] | True |
