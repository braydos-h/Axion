# Inline NFQUEUE benchmark

- kernel: `7.0.0-1021-oracle` (x86_64), logical CPUs: 2
- settings: `{"count": 1000, "repeats": 3, "rtt_samples": 30, "tcp_bytes_per_conn": 80000, "queues": [1, 2], "scenarios": ["udp_small_one", "udp_small_many", "udp_large_one", "udp_rtt", "tcp_one", "tcp_many"], "latency_definition": "udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)"}`
- latency: udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)

| Config | Scenario | pps (median [min–max]) | Mbps | RTT/worker p50/p95/p99 µs | CPU % | peak RSS KiB | drops q/enf | queues | correct |
|---|---|---|---|---|---|---|---|---|---|
| baseline | udp_small_one | 6246.8 [1053.9–6269.5] | 3.20 | n/a | 2.1 | 8968 | 0/0 | [] | True |
| baseline | udp_small_many | 6244.4 [1019.9–6245.4] | 3.20 | n/a | 6.1 | 9128 | 0/0 | [] | True |
| baseline | udp_large_one | 3187.3 [3161.8–3189.4] | 30.60 | n/a | 0.0 | 9212 | 0/0 | [] | True |
| baseline | udp_rtt | - | - | rtt:89.1/183.1/220.5 (n/a) | 0.0 | 9292 | 0/0 | [] | True |
| baseline | tcp_one | 10178117.0 [9082652.1–11204481.8] | 325.70 | n/a | 0.0 | 9620 | 0/0 | [] | True |
| baseline | tcp_many | 11423675.6 [11360409.0–12642225.0] | 365.56 | n/a | 6.2 | 10632 | 0/0 | [] | True |
| new-1q-history-off | udp_small_one | 5443.3 [5420.7–5443.4] | 2.79 | w:25/50/100 | 21.3 | 12096 | 0/0 | [3000] | True |
| new-1q-history-off | udp_small_many | 5383.7 [5348.2–5394.8] | 2.76 | w:25/50/100 | 21.1 | 12568 | 0/0 | [3000] | True |
| new-1q-history-off | udp_large_one | 509.8 [493.8–3099.3] | 4.89 | w:25/50/100 | 2.1 | 13032 | 0/0 | [1500] | True |
| new-1q-history-off | udp_rtt | - | - | rtt:152.6/222.0/290.0 (w:25/50/100) | 117.7 | 13128 | 0/0 | [180] | True |
| new-1q-history-off | tcp_one | 5205622.1 [4991265.3–5324813.6] | 166.58 | w:25/50/100 | 0.0 | 13396 | 0/0 | [274] | True |
| new-1q-history-off | tcp_many | 5358338.9 [5121638.9–5674161.3] | 171.47 | w:25/50/100 | 5.9 | 14552 | 0/0 | [1092] | True |
| new-2q-history-off | udp_small_one | 5442.2 [5430.7–5443.0] | 2.79 | w:25/50/100 | 21.3 | 11668 | 0/0 | [3000, 0] | True |
| new-2q-history-off | udp_small_many | 5460.7 [5456.7–5500.0] | 2.80 | w:25/50/100 | 21.4 | 12308 | 0/0 | [750, 2250] | True |
| new-2q-history-off | udp_large_one | 3088.5 [503.3–3095.6] | 29.65 | w:25/50/100 | 2.1 | 12772 | 0/0 | [1500, 0] | True |
| new-2q-history-off | udp_rtt | - | - | rtt:152.5/261.0/309.3 (w:25/50/100) | 90.1 | 12868 | 0/0 | [180, 0] | True |
| new-2q-history-off | tcp_one | 5272871.1 [5181347.2–7990411.5] | 168.73 | w:25/50/100 | 6.2 | 13176 | 0/0 | [0, 268] | True |
| new-2q-history-off | tcp_many | 6245121.0 [6116675.6–6371455.9] | 199.84 | w:25/50/100 | 11.9 | 14284 | 0/0 | [832, 254] | True |
| new-1q-history-on | udp_small_one | 5433.2 [5421.4–5441.3] | 2.78 | w:25/50/100 | 21.3 | 15568 | 0/0 | [3000] | True |
| new-1q-history-on | udp_small_many | 5387.7 [5070.6–5390.9] | 2.76 | w:25/50/100 | 21.1 | 16124 | 0/0 | [3000] | True |
| new-1q-history-on | udp_large_one | 3086.7 [3084.4–3095.4] | 29.63 | w:25/50/100 | 12.1 | 16576 | 0/0 | [1500] | True |
| new-1q-history-on | udp_rtt | - | - | rtt:153.3/216.0/306.1 (w:25/50/100) | 0.0 | 16656 | 0/0 | [180] | True |
| new-1q-history-on | tcp_one | 5292405.4 [5221932.1–5349023.8] | 169.36 | w:25/50/100 | 0.0 | 16928 | 0/0 | [272] | True |
| new-1q-history-on | tcp_many | 5130507.3 [5130507.3–5341880.3] | 164.18 | w:25/50/100 | 11.6 | 17992 | 0/0 | [1101] | True |
| new-2q-history-on | udp_small_one | 5429.7 [5370.1–5438.2] | 2.78 | w:25/50/100 | 21.3 | 15948 | 0/0 | [3000, 0] | True |
| new-2q-history-on | udp_small_many | 5478.0 [5477.1–5501.9] | 2.80 | w:25/50/100 | 21.5 | 16488 | 0/0 | [750, 2250] | True |
| new-2q-history-on | udp_large_one | 3097.8 [3096.6–3109.8] | 29.74 | w:25/50/100 | 6.1 | 16964 | 0/0 | [1500, 0] | True |
| new-2q-history-on | udp_rtt | - | - | rtt:154.7/207.5/300.9 (w:25/50/100) | 0.0 | 17044 | 0/0 | [180, 0] | True |
| new-2q-history-on | tcp_one | 6889424.7 [5201560.5–7990411.5] | 220.46 | w:25/50/100 | 0.0 | 17364 | 0/0 | [0, 273] | True |
| new-2q-history-on | tcp_many | 6954102.9 [5695977.2–8433480.9] | 222.53 | w:25/50/100 | 11.8 | 18536 | 0/0 | [797, 248] | True |
