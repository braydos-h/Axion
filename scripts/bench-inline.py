#!/usr/bin/env python3
"""Reproducible inline NFQUEUE benchmark harness.

Compares an unchanged baseline Axion binary against a new binary with one,
two and four contiguous NFQUEUE queues (where CPU permits), with traffic
history off/on, in isolated Linux network namespaces.

The harness builds NO code itself: build axion release and the std-only
traffic helper first:
  cargo build --release --locked
  cargo build --release --example inline_bench --locked
  sudo python3 scripts/bench-inline.py \
      --axion target/release/axion \
      --baseline lab/artifacts/axion-baseline \
      --helper target/release/examples/inline_bench \
      --queues 1,2,4 --json-out bench.json --markdown-out bench.md

Latency definition:
  - udp_rtt p50/p95/p99: sender application RTT from UDP sendto() to receiving
    the echoed payload (includes both forward queue traversals through Axion
    NFQUEUE, destination echo and scheduler/kernel overhead).
  - worker p50/p95/p99: new binary's per-queue user-space latency histogram
    (engine process_l3_frame call, cumulative snapshot after the run).

All namespaces, processes and temporary files created by this script are
cleaned up and verified; the host network namespace/firewall is untouched.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

API_PORT = 8899
QUEUE_START = 8300
API_TOKEN = "bench-token-123456"


class Bench:
    def __init__(self, axion, baseline, helper, queues, count, repeats, rtt_samples, tcp_bytes):
        self.axion = pathlib.Path(axion).resolve()
        self.baseline = pathlib.Path(baseline).resolve() if baseline else None
        self.helper = pathlib.Path(helper).resolve()
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="axion-inlinebench-"))
        os.chmod(self.work, 0o700)
        self.ns_prefix = f"axb{os.getpid()}"
        self.ns = {name: f"{self.ns_prefix}{name}" for name in ["gw", "src", "dst"]}
        self.queues = queues
        self.count = count
        self.repeats = repeats
        self.rtt_samples = rtt_samples
        self.tcp_bytes = tcp_bytes
        self.procs = []
        self.axion_proc = None
        self.echo_proc = None
        self.http_script = self.work / "http_get.py"
        self.http_script.write_text(
            r"""
import http.client, sys, json
host, port, path, token = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
try:
    conn = http.client.HTTPConnection(host, port, timeout=4)
    headers = {"Accept": "application/json", "Host": "%s:%d" % (host, port)}
    if token: headers["X-Axion-Token"] = token
    conn.request("GET", path, headers=headers)
    r = conn.getresponse(); body = r.read().decode("utf-8", "replace"); conn.close()
    print(json.dumps({"status": r.status, "json": json.loads(body) if body.strip().startswith("{") else body}))
except Exception as e:
    print(json.dumps({"status": 0, "error": str(e)}))
"""
        )

    def run(self, args, timeout=30, input_text=None):
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=input_text)

    def check(self, args, timeout=30, input_text=None):
        r = self.run(args, timeout, input_text)
        if r.returncode != 0:
            raise RuntimeError(f"command failed: {' '.join(map(str,args))}\n{r.stdout}\n{r.stderr}")
        return r

    def ns_run(self, ns, args, timeout=30):
        return self.run(["ip", "netns", "exec", self.ns[ns], *args], timeout)

    def ns_check(self, ns, args, timeout=30):
        r = self.ns_run(ns, args, timeout)
        if r.returncode != 0:
            raise RuntimeError(f"ns {ns} failed: {' '.join(map(str,args))}\n{r.stdout}\n{r.stderr}")
        return r

    def setup(self):
        for name in self.ns.values():
            self.check(["ip", "netns", "add", name])
        self.ns_check("gw", ["ip", "link", "set", "lo", "up"])
        for peer, gw_if, gw_ip, peer_ip in [
            ("src", "lan0", "10.77.1.1/24", "10.77.1.2/24"),
            ("dst", "wan0", "10.77.2.1/24", "10.77.2.2/24"),
        ]:
            tmp = f"p{peer}"
            self.check(["ip", "link", "add", gw_if, "type", "veth", "peer", "name", tmp])
            self.check(["ip", "link", "set", tmp, "netns", self.ns[peer]])
            self.check(["ip", "link", "set", gw_if, "netns", self.ns["gw"]])
            self.ns_check("gw", ["ip", "link", "set", gw_if, "up"])
            self.ns_check("gw", ["ip", "addr", "add", gw_ip, "dev", gw_if])
            self.ns_check(peer, ["ip", "link", "set", "lo", "up"])
            self.ns_check(peer, ["ip", "link", "set", tmp, "name", "eth0"])
            self.ns_check(peer, ["ip", "link", "set", "eth0", "up"])
            self.ns_check(peer, ["ip", "addr", "add", peer_ip, "dev", "eth0"])
        self.ns_check("src", ["ip", "route", "add", "default", "via", "10.77.1.1"])
        self.ns_check("dst", ["ip", "route", "add", "default", "via", "10.77.2.1"])
        for i in range(8):
            self.ns_check("src", ["ip", "addr", "add", f"10.77.1.{10+i}/24", "dev", "eth0"])
        self.ns_check("gw", ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])

    def write_config(self, binary_is_baseline, queue_count, history_on):
        cfg = f"""# inline benchmark configuration
[general]
mode = "monitor"
dry_run = false
log_level = "warn"
max_flows = 100000
worker_threads = 0
[telemetry]
sample_interval_ms = 1000
history_seconds = 30
[capture]
backend = "none"
interface = "lo"
[api]
enabled = true
bind = "127.0.0.1:{API_PORT}"
token = "{API_TOKEN}"
[firewall]
queue_num = {QUEUE_START}
"""
        if not binary_is_baseline:
            cfg += f"queue_count = {queue_count}\n"
        cfg += """queue_max_len = 2048
batch_size = 64
fail_open = true
bypass_tcp_ports = [22, 8787]
bypass_cidrs = ["127.0.0.0/8", "::1/128"]
reject_emulation = "drop"
[detection]
enabled = true
enable_tls_fingerprint = true
"""
        # The baseline binary rejects unknown keys; only new configs get history.
        if history_on and not binary_is_baseline:
            cfg += """[history]
enabled = true
path = "traffic-history.sqlite3"
max_age_days = 30
max_bytes_mb = 128
channel_capacity = 4096
batch_size = 256
retain_hostnames = false
"""
        path = self.work / f"config-{int(binary_is_baseline)}-{queue_count}-{int(history_on)}.toml"
        path.write_text(cfg)
        return path

    def http(self, path):
        r = self.ns_run(
            "gw",
            ["python3", str(self.http_script), "127.0.0.1", str(API_PORT), path, API_TOKEN],
            timeout=8,
        )
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            return {"status": 0, "error": (r.stdout + r.stderr)[:300]}

    def start_config(self, label, binary, queue_count, history_on, is_baseline):
        self.stop_axion()
        cfg = self.write_config(is_baseline, queue_count, history_on)
        state = self.work / f"state-{label}"
        state.mkdir(mode=0o700, exist_ok=True)
        log = open(self.work / f"axion-{label}.log", "ab")
        env = os.environ.copy()
        cmd = [
            "ip", "netns", "exec", self.ns["gw"], str(binary),
            "--config", str(cfg), "start", "--inline", "--mode", "monitor",
            "--state-dir", str(state),
        ]
        self.axion_proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        self.procs.append(self.axion_proc)
        deadline = time.time() + 12
        while time.time() < deadline:
            if self.axion_proc.poll() is not None:
                raise RuntimeError(f"axion {label} exited: {(self.work/f'axion-{label}.log').read_text(errors='replace')[-1500:]}")
            res = self.http("/api/health")
            if res.get("status") == 200:
                break
            time.sleep(0.15)
        else:
            raise RuntimeError(f"axion {label} API did not start")
        # Wait for queue sockets to bind in the gateway namespace.
        expected = set(range(QUEUE_START, QUEUE_START + queue_count))
        while time.time() < deadline:
            r = self.ns_run("gw", ["cat", "/proc/net/netfilter/nfnetlink_queue"])
            bound = set()
            for line in r.stdout.splitlines():
                parts = line.split()
                if parts and parts[0].isdigit():
                    bound.add(int(parts[0]))
            if expected.issubset(bound):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"queues {expected} not bound for {label}")
        # Install forward queue rules once Axion listeners are bound.
        qrange = f"{QUEUE_START}" if queue_count == 1 else f"{QUEUE_START}-{QUEUE_START+queue_count-1}"
        script = f"""add table inet axion_bench
add chain inet axion_bench forward {{ type filter hook forward priority 0; policy accept; }}
add rule inet axion_bench forward ip saddr 10.77.1.0/24 ip daddr 10.77.2.2 meta l4proto {{ udp, tcp }} queue num {qrange} comment "bench-out"
add rule inet axion_bench forward ip saddr 10.77.2.2 ip daddr 10.77.1.0/24 meta l4proto {{ udp, tcp }} queue num {qrange} comment "bench-in"
"""
        self.ns_check("gw", ["nft", "-f", "-"], timeout=10) if False else None
        r = subprocess.run(
            ["ip", "netns", "exec", self.ns["gw"], "nft", "-f", "-"],
            input=script, capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"nft install failed: {r.stderr}")
        self.axion_proc_label = label
        # Start persistent UDP echo server in dst.
        self.echo_proc = subprocess.Popen(
            ["ip", "netns", "exec", self.ns["dst"], str(self.helper), "udp-echo", "--bind", "0.0.0.0", "--port", "9000"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        line = self.echo_proc.stdout.readline().decode(errors="replace")
        if "READY" not in line:
            raise RuntimeError("udp echo did not start")
        time.sleep(0.1)

    def stop_axion(self):
        if self.echo_proc:
            try:
                self.echo_proc.terminate(); self.echo_proc.wait(timeout=2)
            except Exception:
                self.echo_proc.kill()
            self.echo_proc = None
        if self.axion_proc:
            try:
                self.axion_proc.terminate(); self.axion_proc.wait(timeout=4)
            except Exception:
                self.axion_proc.kill()
            self.axion_proc = None
        r = self.ns_run("gw", ["nft", "delete", "table", "inet", "axion_bench"])
        time.sleep(0.15)

    def proc_ticks(self):
        if not self.axion_proc:
            return 0
        try:
            stat = pathlib.Path(f"/proc/{self.axion_proc.pid}/stat").read_text()
            after = stat.rsplit(")", 1)[1].split()
            return int(after[11]) + int(after[12])
        except Exception:
            return 0

    def proc_rss(self):
        if not self.axion_proc:
            return (0, 0)
        rss = peak = 0
        try:
            for line in pathlib.Path(f"/proc/{self.axion_proc.pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    peak = int(line.split()[1])
        except Exception:
            pass
        return (rss, peak)

    def axion_metrics(self):
        res = self.http("/api/status")
        if res.get("status") == 200 and isinstance(res.get("json"), dict):
            return res["json"].get("metrics", {}) or {}
        return {}

    def queue_snapshot(self):
        res = self.http("/api/v1/enforcement")
        if res.get("status") == 200 and isinstance(res.get("json"), dict):
            state = res["json"].get("state") or {}
            return state.get("queues") or []
        return []

    def run_sink_scenario(self, kind, sources, size=64, count=None, tcp_bytes=None):
        count = count or self.count
        ticks_before = self.proc_ticks()
        metrics_before = self.axion_metrics()
        queues_before = self.queue_snapshot()
        t0 = time.time()
        sink_args = [str(self.helper), kind]
        if kind == "udp-sink":
            sink_args += ["--bind", "0.0.0.0", "--port", "9001", "--count", str(count)]
        else:
            sink_args += ["--bind", "0.0.0.0", "--port", "9010", "--conns", str(len(sources.split(",")))]
        sink = subprocess.Popen(
            ["ip", "netns", "exec", self.ns["dst"], *sink_args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        time.sleep(0.15)
        if kind == "udp-sink":
            send_args = [
                "udp-send", "--dst", "10.77.2.2", "--port", "9001",
                "--count", str(count), "--size", str(size), "--sources", sources,
            ]
        else:
            send_args = [
                "tcp-send", "--dst", "10.77.2.2", "--port", "9010",
                "--conns", str(len(sources.split(","))),
                "--bytes", str(tcp_bytes or self.tcp_bytes), "--sources", sources,
            ]
        sender = self.ns_run("src", [str(self.helper), *send_args], timeout=30)
        try:
            out, err = sink.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            sink.kill(); out, err = sink.communicate()
        wall = max(0.001, time.time() - t0)
        ticks_after = self.proc_ticks()
        metrics_after = self.axion_metrics()
        queues_after = self.queue_snapshot()
        rss, peak = self.proc_rss()
        try:
            sink_res = json.loads(out.strip().splitlines()[-1]) if out.strip() else {"error": err[:200]}
        except Exception:
            sink_res = {"error": out[:200] + err[:200]}
        try:
            send_res = json.loads(sender.stdout.strip().splitlines()[-1]) if sender.stdout.strip() else {"error": sender.stderr[:200]}
        except Exception:
            send_res = {"error": sender.stdout[:200] + sender.stderr[:200]}
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        cpu_pct = max(0.0, (ticks_after - ticks_before) / hz / wall * 100.0)
        drops = {}
        for key in ["queue_drops", "enforcement_errors", "dropped_packets", "capture_drops"]:
            drops[key] = max(0, int(metrics_after.get(key, 0) or 0) - int(metrics_before.get(key, 0) or 0))
        queue_delta = []
        for idx, q in enumerate(queues_after):
            before = queues_before[idx].get("received", 0) if idx < len(queues_before) else 0
            queue_delta.append(max(0, int(q.get("received", 0)) - int(before)))
        worker_latency = (queues_after[0].get("latency", {}) if queues_after else {}) or None
        if kind == "udp-sink":
            received = int(sink_res.get("received", 0))
            dur = max(0.001, float(sink_res.get("duration_ms", 0)) / 1000.0)
            bytes_total = int(sink_res.get("bytes", 0))
            pps = received / dur
            mbps = bytes_total * 8 / 1_000_000 / dur
            correctness = int(sink_res.get("corrupt", 0)) == 0 and int(send_res.get("sent", 0)) > 0
            return {
                "kind": "udp", "received": received, "sent": int(send_res.get("sent", 0)),
                "bytes": bytes_total, "duration_ms": sink_res.get("duration_ms"),
                "pps": pps, "mbps": mbps, "cpu_percent": cpu_pct,
                "rss_kb": rss, "peak_rss_kb": peak, "drops": drops,
                "queue_received_delta": queue_delta, "worker_latency": worker_latency,
                "correct": correctness,
                "sink": sink_res, "sender": send_res,
            }
        else:
            bytes_total = int(sink_res.get("bytes", 0))
            words = int(sink_res.get("words", 0))
            dur = max(0.001, float(sink_res.get("duration_ms", 0)) / 1000.0)
            mbps = bytes_total * 8 / 1_000_000 / dur
            pps = words / dur
            correctness = int(sink_res.get("mismatches", 0)) == 0 and bytes_total > 0 and int(send_res.get("sent_bytes", 0)) == bytes_total
            return {
                "kind": "tcp", "bytes": bytes_total, "words": words,
                "duration_ms": sink_res.get("duration_ms"),
                "pps": pps, "mbps": mbps, "cpu_percent": cpu_pct,
                "rss_kb": rss, "peak_rss_kb": peak, "drops": drops,
                "queue_received_delta": queue_delta, "worker_latency": worker_latency,
                "correct": correctness,
                "sink": sink_res, "sender": send_res,
            }

    def run_rtt_scenario(self, sources, size=64):
        ticks_before = self.proc_ticks()
        metrics_before = self.axion_metrics()
        queues_before = self.queue_snapshot()
        t0 = time.time()
        r = self.ns_run(
            "src",
            [str(self.helper), "udp-rtt", "--dst", "10.77.2.2", "--port", "9000",
             "--samples", str(self.rtt_samples), "--size", str(size), "--sources", sources],
            timeout=40,
        )
        wall = max(0.001, time.time() - t0)
        ticks_after = self.proc_ticks()
        metrics_after = self.axion_metrics()
        queues_after = self.queue_snapshot()
        rss, peak = self.proc_rss()
        try:
            res = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception:
            res = {"error": r.stdout[:200] + r.stderr[:200]}
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        cpu_pct = max(0.0, (ticks_after - ticks_before) / hz / wall * 100.0)
        queue_delta = []
        for idx, q in enumerate(queues_after):
            before = queues_before[idx].get("received", 0) if idx < len(queues_before) else 0
            queue_delta.append(max(0, int(q.get("received", 0)) - int(before)))
        lat = queues_after[0].get("latency", {}) if queues_after else {}
        drops = {}
        for key in ["queue_drops", "enforcement_errors", "dropped_packets", "capture_drops"]:
            drops[key] = max(0, int(metrics_after.get(key, 0) or 0) - int(metrics_before.get(key, 0) or 0))
        return {
            "kind": "rtt", "samples": res.get("completed", 0),
            "p50_us": res.get("p50_us"), "p95_us": res.get("p95_us"), "p99_us": res.get("p99_us"),
            "max_us": res.get("max_us"), "mean_us": res.get("mean_us"),
            "timeouts": res.get("timeouts"), "mismatches": res.get("mismatches"),
            "cpu_percent": cpu_pct, "rss_kb": rss, "peak_rss_kb": peak,
            "drops": drops, "queue_received_delta": queue_delta,
            "worker_latency": lat,
            "correct": int(res.get("mismatches", 1)) == 0 and int(res.get("timeouts", 0)) == 0 and int(res.get("completed", 0)) > 0,
        }

    def cleanup(self):
        errors = []
        self.stop_axion()
        for p in self.procs:
            try:
                if p.poll() is None:
                    p.kill()
                p.wait(timeout=2)
            except Exception:
                pass
        for name in self.ns.values():
            r = self.run(["ip", "netns", "del", name], timeout=10)
            if r.returncode != 0 and "No such file" not in r.stderr:
                errors.append(f"delete {name}: {r.stderr.strip()}")
        listing = self.run(["ip", "netns", "list"], timeout=10).stdout
        for name in self.ns.values():
            if name in listing:
                errors.append(f"namespace remains: {name}")
        try:
            shutil.rmtree(self.work)
        except Exception as e:
            errors.append(f"work dir: {e}")
        return errors


def median_spread(values):
    vals = [v for v in values if isinstance(v, (int, float))]
    if not vals:
        return None
    return {
        "median": statistics.median(vals),
        "min": min(vals),
        "max": max(vals),
        "spread": max(vals) - min(vals),
        "runs": vals,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--axion", required=True)
    ap.add_argument("--baseline", required=True)
    ap.add_argument("--helper", required=True)
    ap.add_argument("--queues", default="1,2,4")
    ap.add_argument("--count", type=int, default=2500)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--rtt-samples", type=int, default=120)
    ap.add_argument("--tcp-bytes", type=int, default=300000)
    ap.add_argument("--scenarios", default="udp_small_one,udp_small_many,udp_large_one,udp_rtt,tcp_one,tcp_many")
    ap.add_argument("--json-out", required=True)
    ap.add_argument("--markdown-out")
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root for isolated network namespaces", file=sys.stderr)
        return 2
    queues = [int(q.strip()) for q in args.queues.split(",") if q.strip()]
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    bench = Bench(args.axion, args.baseline, args.helper, queues, args.count, args.repeats, args.rtt_samples, args.tcp_bytes)
    output = {
        "axion": str(bench.axion),
        "baseline": str(bench.baseline),
        "helper": str(bench.helper),
        "kernel": os.uname().release,
        "machine": os.uname().machine,
        "cpus": os.cpu_count(),
        "settings": {
            "count": args.count, "repeats": args.repeats,
            "rtt_samples": args.rtt_samples, "tcp_bytes_per_conn": args.tcp_bytes,
            "queues": queues, "scenarios": scenarios,
            "latency_definition": "udp_rtt: sender application UDP sendto->echo recv RTT; worker_latency: Axion NFQUEUE worker engine processing histogram (cumulative snapshot after run)",
        },
        "configs": {},
    }
    exit_code = 0
    cleanup_errors = []
    try:
        bench.setup()
        config_plan = [("baseline", bench.baseline, 1, False, True)]
        for q in queues:
            config_plan.append((f"new-{q}q-history-off", bench.axion, q, False, False))
        for q in queues:
            config_plan.append((f"new-{q}q-history-on", bench.axion, q, True, False))
        for label, binary, qcount, history_on, is_baseline in config_plan:
            print(f"=== config {label} (queues={qcount}, history={history_on}) ===", flush=True)
            bench.start_config(label, binary, qcount, history_on, is_baseline)
            cfg_result = {"queues": qcount, "history": history_on, "baseline_binary": is_baseline, "scenarios": {}}
            for scenario in scenarios:
                runs = []
                # Warm-up (not recorded) then measured repeats.
                for rep in range(bench.repeats + 1):
                    if scenario == "udp_small_one":
                        res = bench.run_sink_scenario("udp-sink", "10.77.1.2", 64, bench.count, None)
                    elif scenario == "udp_small_many":
                        res = bench.run_sink_scenario("udp-sink", ",".join(f"10.77.1.{10+i}" for i in range(8)), 64, bench.count, None)
                    elif scenario == "udp_large_one":
                        res = bench.run_sink_scenario("udp-sink", "10.77.1.2", 1200, max(100, bench.count // 2), None)
                    elif scenario == "udp_rtt":
                        res = bench.run_rtt_scenario("10.77.1.2", 64)
                    elif scenario == "tcp_one":
                        res = bench.run_sink_scenario("tcp-sink", "10.77.1.2", 0, None, bench.tcp_bytes)
                    elif scenario == "tcp_many":
                        res = bench.run_sink_scenario("tcp-sink", "10.77.1.10,10.77.1.11,10.77.1.12,10.77.1.13", 0, None, bench.tcp_bytes)
                    else:
                        continue
                    if rep > 0:
                        runs.append(res)
                if not runs:
                    continue
                entry = {"runs": runs}
                for metric in ["pps", "mbps", "cpu_percent", "peak_rss_kb", "p50_us", "p95_us", "p99_us", "mean_us"]:
                    summary = median_spread([r.get(metric) for r in runs])
                    if summary:
                        entry[metric] = summary
                entry["correct_all"] = all(r.get("correct", False) for r in runs)
                entry["drops_total"] = {
                    k: sum(int(r.get("drops", {}).get(k, 0)) for r in runs)
                    for k in ["queue_drops", "enforcement_errors", "dropped_packets", "capture_drops"]
                }
                max_len = max((len(r.get("queue_received_delta") or []) for r in runs), default=0)
                entry["queue_received_delta"] = [
                    sum(((r.get("queue_received_delta") or [])[i] if i < len(r.get("queue_received_delta") or []) else 0) for r in runs)
                    for i in range(max_len)
                ]
                # Cumulative worker latency snapshot from the last run (new binary).
                entry["worker_latency"] = runs[-1].get("worker_latency")
                entry["median_queues_received"] = runs[-1].get("queue_received_delta")
                cfg_result["scenarios"][scenario] = entry
                pps = entry.get("pps", {}).get("median") if isinstance(entry.get("pps"), dict) else None
                lat = entry.get("p50_us", {}).get("median") if isinstance(entry.get("p50_us"), dict) else None
                print(
                    f"  {scenario}: pps={pps if pps is None else round(pps,1)} "
                    f"mbps={round(entry.get('mbps',{}).get('median',0),2) if isinstance(entry.get('mbps'),dict) else 0} "
                    f"lat_p50_us={lat if lat is None else round(lat,1)} cpu={round(entry.get('cpu_percent',{}).get('median',0),1)} "
                    f"rss_peak_kb={entry.get('peak_rss_kb',{}).get('median',0)} correct={entry['correct_all']} "
                    f"queues={entry['queue_received_delta']}",
                    flush=True,
                )
                if not entry["correct_all"]:
                    exit_code = 4
            output["configs"][label] = cfg_result
    except Exception as exc:
        import traceback
        traceback.print_exc()
        output["error"] = str(exc)
        exit_code = 2
    finally:
        cleanup_errors = bench.cleanup()
        output["cleanup_errors"] = cleanup_errors
        if cleanup_errors and exit_code == 0:
            exit_code = 3
    pathlib.Path(args.json_out).write_text(json.dumps(output, indent=2))
    if args.markdown_out:
        lines = [
            "# Inline NFQUEUE benchmark",
            "",
            f"- kernel: `{output['kernel']}` ({output['machine']}), logical CPUs: {output['cpus']}",
            f"- settings: `{json.dumps(output['settings'])}`",
            f"- latency: {output['settings']['latency_definition']}",
            "",
            "| Config | Scenario | pps (median [min–max]) | Mbps | RTT/worker p50/p95/p99 µs | CPU % | peak RSS KiB | drops q/enf | queues | correct |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for label, cfg in output["configs"].items():
            for scenario, entry in cfg["scenarios"].items():
                pps = entry.get("pps", {})
                mbps = entry.get("mbps", {})
                p50 = entry.get("p50_us", {})
                p95 = entry.get("p95_us", {})
                p99 = entry.get("p99_us", {})
                worker = entry.get("worker_latency") or {}
                worker_p50 = worker.get("p50_us")
                worker_p95 = worker.get("p95_us")
                worker_p99 = worker.get("p99_us")
                if worker_p50 is not None:
                    worker_text = f"w:{worker_p50}/{worker_p95}/{worker_p99}"
                else:
                    worker_text = "n/a"
                if p50:
                    lat = f"rtt:{p50.get('median',0):.1f}/{p95.get('median',0):.1f}/{p99.get('median',0):.1f} ({worker_text})"
                else:
                    lat = worker_text
                pps_text = f"{pps.get('median',0):.1f} [{pps.get('min',0):.1f}–{pps.get('max',0):.1f}]" if pps else "-"
                mbps_text = f"{mbps.get('median',0):.2f}" if mbps else "-"
                cpu_text = f"{entry.get('cpu_percent',{}).get('median',0):.1f}" if entry.get("cpu_percent") else "-"
                rss_text = f"{entry.get('peak_rss_kb',{}).get('median',0):.0f}" if entry.get("peak_rss_kb") else "-"
                drops = entry.get("drops_total", {})
                drops_text = f"{drops.get('queue_drops',0)}/{drops.get('enforcement_errors',0)}"
                lines.append(
                    f"| {label} | {scenario} | {pps_text} | {mbps_text} | {lat} | {cpu_text} | {rss_text} | {drops_text} | {entry.get('queue_received_delta')} | {entry.get('correct_all')} |"
                )
        pathlib.Path(args.markdown_out).write_text("\n".join(lines) + "\n")
    print(f"wrote {args.json_out}" + (f" and {args.markdown_out}" if args.markdown_out else ""), flush=True)
    if cleanup_errors:
        print("cleanup errors: " + "; ".join(cleanup_errors), file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
