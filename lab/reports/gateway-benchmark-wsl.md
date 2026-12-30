# Inline NFQUEUE benchmark

- kernel: `6.18.58.1-microsoft-standard-WSL2` (x86_64), logical CPUs: 16
- settings: `{"count": 3000, "repeats": 3, "rtt_samples": 80, "tcp_bytes_per_conn": 250000, "queues": [1, 2, 4], "scenarios": ["udp_small_one", "udp_small_many", "udp_large_one", "udp_rtt", "tcp_one", "tcp_many"], "latency_definition": "udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)"}`
- latency: udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)

| Config | Scenario | pps (median [min–max]) | Mbps | RTT/worker p50/p95/p99 µs | CPU % | peak RSS KiB | drops q/enf | queues | correct |
|---|---|---|---|---|---|---|---|---|---|
| baseline | udp_small_one | 2689.8 [2319.7–2824.8] | 1.38 | n/a | 7.9 | 8940 | 0/0 | [] | True |
| baseline | udp_small_many | 13519.4 [2908.5–14255.0] | 6.92 | n/a | 27.2 | 9152 | 0/0 | [] | True |
| baseline | udp_large_one | 1280.6 [1158.5–1336.7] | 12.29 | n/a | 5.0 | 9304 | 0/0 | [] | True |
| baseline | udp_rtt | - | - | rtt:713.7/991.6/1123.9 (n/a) | 46.7 | 9328 | 0/0 | [] | True |
| baseline | tcp_one | 4578754.6 [1661527.0–6331037.3] | 146.52 | n/a | 11.5 | 10240 | 0/0 | [] | True |
| baseline | tcp_many | 5144456.3 [2978637.2–5881799.4] | 164.62 | n/a | 24.0 | 13308 | 0/0 | [] | True |
| new-1q-history-off | udp_small_one | 9720.0 [9165.7–9813.4] | 4.98 | w:25/100/250 | 50.5 | 13400 | 0/0 | [8678] | True |
| new-1q-history-off | udp_small_many | 7603.3 [7219.1–9065.6] | 3.89 | w:50/100/250 | 57.1 | 14344 | 0/0 | [8729] | True |
| new-1q-history-off | udp_large_one | 6573.4 [1511.2–6933.9] | 63.11 | w:50/100/250 | 30.8 | 14916 | 0/0 | [4500] | True |
| new-1q-history-off | udp_rtt | - | - | rtt:829.7/1078.1/1420.5 (w:50/100/250) | 54.9 | 15004 | 0/0 | [480] | True |
| new-1q-history-off | tcp_one | 3291725.9 [3265242.2–3618782.9] | 105.34 | w:50/100/250 | 11.0 | 15900 | 0/0 | [784] | True |
| new-1q-history-off | tcp_many | 3733962.6 [2759077.4–4275843.2] | 119.49 | w:50/100/250 | 30.1 | 19200 | 0/0 | [3165] | True |
| new-2q-history-off | udp_small_one | 9303.3 [8929.0–9935.3] | 4.76 | n/a | 48.2 | 13212 | 0/0 | [0, 8644] | True |
| new-2q-history-off | udp_small_many | 9251.2 [9239.9–9513.4] | 4.74 | w:100/250/500 | 86.0 | 14400 | 0/0 | [3375, 5625] | True |
| new-2q-history-off | udp_large_one | 6646.7 [6498.0–6765.4] | 63.81 | w:100/250/500 | 30.2 | 14976 | 0/0 | [0, 4500] | True |
| new-2q-history-off | udp_rtt | - | - | rtt:694.5/1030.2/2179.9 (w:100/250/500) | 56.6 | 15060 | 0/0 | [0, 480] | True |
| new-2q-history-off | tcp_one | 2864607.2 [2659800.8–3380205.5] | 91.67 | w:100/250/500 | 15.9 | 15948 | 0/0 | [830, 0] | True |
| new-2q-history-off | tcp_many | 4565209.5 [4086302.7–5930635.3] | 146.09 | w:100/250/500 | 39.9 | 19412 | 0/0 | [1659, 1601] | True |
| new-4q-history-off | udp_small_one | 9397.0 [8919.3–9430.4] | 4.81 | n/a | 51.9 | 13400 | 0/0 | [0, 0, 0, 8855] | True |
| new-4q-history-off | udp_small_many | 10841.0 [9891.1–11141.1] | 5.55 | w:100/250/500 | 115.0 | 14548 | 0/0 | [2250, 1125, 3375, 2250] | True |
| new-4q-history-off | udp_large_one | 6756.5 [1479.9–6891.3] | 64.86 | w:100/250/500 | 26.4 | 15240 | 0/0 | [0, 0, 0, 4500] | True |
| new-4q-history-off | udp_rtt | - | - | rtt:777.9/1109.0/2025.8 (w:100/250/500) | 56.0 | 15332 | 0/0 | [0, 0, 0, 480] | True |
| new-4q-history-off | tcp_one | 2561895.4 [2305507.4–3335112.1] | 81.98 | w:100/250/500 | 15.9 | 16248 | 0/0 | [0, 814, 0, 0] | True |
| new-4q-history-off | tcp_many | 6507874.5 [4702784.0–9458590.3] | 208.25 | w:100/250/500 | 44.0 | 19704 | 0/0 | [774, 867, 0, 1588] | True |
| new-1q-history-on | udp_small_one | 9612.9 [9218.6–10075.8] | 4.92 | w:25/100/250 | 45.5 | 17148 | 0/0 | [8794] | True |
| new-1q-history-on | udp_small_many | 7297.8 [7237.5–7319.5] | 3.74 | w:50/250/250 | 59.6 | 18156 | 0/0 | [8765] | True |
| new-1q-history-on | udp_large_one | 6610.8 [1401.2–6676.2] | 63.46 | w:50/100/250 | 30.0 | 18708 | 0/0 | [4500] | True |
| new-1q-history-on | udp_rtt | - | - | rtt:821.5/1053.9/1624.7 (w:50/100/250) | 53.9 | 18804 | 0/0 | [480] | True |
| new-1q-history-on | tcp_one | 2652013.4 [1648946.0–2935788.4] | 84.86 | w:50/250/250 | 15.9 | 19724 | 0/0 | [811] | True |
| new-1q-history-on | tcp_many | 3514246.8 [3142124.6–3633351.3] | 112.46 | w:50/100/250 | 33.8 | 23220 | 0/0 | [3262] | True |
| new-2q-history-on | udp_small_one | 2790.8 [2540.1–10562.9] | 1.43 | n/a | 14.0 | 17132 | 0/0 | [0, 8901] | True |
| new-2q-history-on | udp_small_many | 9054.3 [8614.8–9097.1] | 4.64 | w:100/250/500 | 87.9 | 18220 | 0/0 | [3375, 5625] | True |
| new-2q-history-on | udp_large_one | 6368.3 [6360.2–6511.0] | 61.14 | w:100/250/500 | 29.5 | 18816 | 0/0 | [0, 4500] | True |
| new-2q-history-on | udp_rtt | - | - | rtt:788.3/999.5/1566.5 (w:100/250/500) | 55.0 | 18904 | 0/0 | [0, 480] | True |
| new-2q-history-on | tcp_one | 3289993.2 [3266266.0–3359312.0] | 105.28 | w:100/250/500 | 10.9 | 19780 | 0/0 | [760, 0] | True |
| new-2q-history-on | tcp_many | 5850827.3 [4735745.4–5871990.6] | 187.23 | w:100/250/500 | 39.7 | 23564 | 0/0 | [1705, 1669] | True |
| new-4q-history-on | udp_small_one | 9567.1 [8949.6–9631.0] | 4.90 | n/a | 49.2 | 17308 | 0/0 | [0, 0, 0, 8782] | True |
| new-4q-history-on | udp_small_many | 11205.1 [2804.9–11687.2] | 5.74 | w:100/250/500 | 109.1 | 18500 | 0/0 | [2250, 1125, 3375, 2250] | True |
| new-4q-history-on | udp_large_one | 6715.4 [1287.1–6837.9] | 64.47 | w:100/250/500 | 30.0 | 19100 | 0/0 | [0, 0, 0, 4500] | True |
| new-4q-history-on | udp_rtt | - | - | rtt:733.0/1000.1/1118.4 (w:100/250/500) | 59.5 | 19268 | 0/0 | [0, 0, 0, 480] | True |
| new-4q-history-on | tcp_one | 3075938.8 [2429543.2–3200041.0] | 98.43 | w:100/250/500 | 16.2 | 20168 | 0/0 | [0, 853, 0, 0] | True |
| new-4q-history-on | tcp_many | 6684134.5 [5326855.9–6704030.5] | 213.89 | w:100/250/500 | 44.4 | 23648 | 0/0 | [815, 844, 0, 1577] | True |
