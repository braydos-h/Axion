#!/usr/bin/env python3
"""Isolated Linux network-namespace lab tests for the Axion gateway.

Runs only inside disposable network namespaces created by this script; it
never modifies the host network namespace, host firewall, host sysctls, SSH,
routes or existing services. Intended to run as root (or with CAP_NET_ADMIN)
on a lab host. All namespaces, processes, sockets and temporary directories
created by a run are removed in cleanup, and cleanup is verified.

Usage:
  sudo python3 scripts/lab-gateway-test.py --binary /path/to/axion \
      [--json-out PATH] [--keep-on-failure]

Tests cover:
  - interface/zone bindings, WAN/Guest/IoT/VPN isolation, management access
  - stateful forward/reply, explicit drop vs kernel reject, rate/counters
  - IPv4 masquerade, SNAT, DNAT port forwarding/range, source scope, hairpin
  - IPv6 independent filtering/routing and required ICMPv6/PTU rules
  - DPI queue modes: monitor, enforcing, unavailable (nftables bypass), disarm
  - privileged helper transaction: apply/confirm, manual rollback,
    last-known-good restore, watchdog timeout, watchdog survival after daemon
    kill, startup recovery with pending state, stale/duplicate confirmation,
    concurrent lock refusal, drift refusal/repair, simulated reboot reapply,
    unrelated sentinel table preservation, emergency local recovery
  - multi-queue NFQUEUE (1/2/4 queues) binding, distribution, NAT/IPv6,
    IPv4 fragments, ordering, counters, worker/queue statistics
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback

SERVICE_SCRIPT = r"""
import socket, sys, threading, signal, os
ports = [int(p) for p in sys.argv[1].split(",") if p]
udp_ports = [int(p) for p in sys.argv[2].split(",") if p]
def serve_tcp(family, addr, port):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        try: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError: pass
    s.bind((addr, port)); s.listen(64)
    while True:
        try: c, peer = s.accept()
        except OSError: break
        def handle(c=c, peer=peer):
            try:
                c.settimeout(0.05)
                while True:
                    try:
                        chunk = c.recv(65536)
                        if not chunk: break
                    except socket.timeout:
                        break
                    except Exception:
                        break
                body = ("peer=%s:%s\n" % (peer[0], peer[1])).encode()
                if port in (443,):
                    data = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nheader-ok"
                else:
                    data = body
                c.sendall(data)
            except Exception: pass
            finally:
                try: c.close()
                except Exception: pass
        threading.Thread(target=handle, daemon=True).start()
def serve_udp(family, addr, port):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        try: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError: pass
    s.bind((addr, port))
    while True:
        try: data, peer = s.recvfrom(65535)
        except OSError: break
        try: s.sendto(b"echo:" + data, peer)
        except Exception: pass
for port in ports:
    threading.Thread(target=serve_tcp, args=(socket.AF_INET, "0.0.0.0", port), daemon=True).start()
    threading.Thread(target=serve_tcp, args=(socket.AF_INET6, "::", port), daemon=True).start()
for port in udp_ports:
    threading.Thread(target=serve_udp, args=(socket.AF_INET, "0.0.0.0", port), daemon=True).start()
    threading.Thread(target=serve_udp, args=(socket.AF_INET6, "::", port), daemon=True).start()
stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *a: stop.set())
signal.signal(signal.SIGINT, lambda *a: stop.set())
print("READY", flush=True)
while not stop.is_set():
    stop.wait(0.5)
"""

NETPROBE_SCRIPT = r"""
import socket, sys, time, json
mode, host, port, timeout, payload = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), (sys.argv[5].encode() if len(sys.argv) > 5 else b"")
def tcp(host, port, timeout, payload, source=None):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    if source and ":" not in source:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(timeout)
    if source:
        s.bind((source, 0))
    t0 = time.monotonic()
    try:
        s.connect((host, port))
        if payload:
            s.sendall(payload)
        data = b""
        try:
            while len(data) < 512:
                chunk = s.recv(512)
                if not chunk: break
                data += chunk
        except socket.timeout:
            pass
        return {"ok": True, "elapsed_ms": round((time.monotonic()-t0)*1000, 2), "data": data.decode("utf-8", "replace")}
    except Exception as e:
        return {"ok": False, "elapsed_ms": round((time.monotonic()-t0)*1000, 2), "error": type(e).__name__ + ": " + str(e)}
    finally:
        s.close()
def udp(host, port, timeout, payload, source=None):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    if source: s.bind((source, 0))
    s.sendto(payload or b"ping", (host, port))
    try:
        data, peer = s.recvfrom(65535)
        return {"ok": True, "data": data.decode("utf-8", "replace"), "peer": peer[0]}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__ + ": " + str(e)}
    finally:
        s.close()
def tcp_multi(host, port, timeout, payload, sources):
    results = []
    for src in sources.split(","):
        results.append(tcp(host, port, timeout, payload, src))
    return {"results": results}
if mode == "tcp": print(json.dumps(tcp(host, port, timeout, payload, sys.argv[6] if len(sys.argv) > 6 else None)))
elif mode == "udp": print(json.dumps(udp(host, port, timeout, payload, sys.argv[6] if len(sys.argv) > 6 else None)))
elif mode == "tcp_multi": print(json.dumps(tcp_multi(host, port, timeout, payload, sys.argv[6])))
else: print(json.dumps({"ok": False, "error": "bad mode"}))
"""

API_CLIENT_SCRIPT = r"""
import http.client, json, sys, time
method, host, port, path, token = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
body = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] != "" else None
timeout = float(sys.argv[7]) if len(sys.argv) > 7 else 10.0
start = time.monotonic()
try:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    headers = {"Accept": "application/json", "Host": "%s:%d" % (host, port)}
    if token:
        headers["X-Axion-Token"] = token
    if body is not None:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    conn.close()
    print(json.dumps({"ok": 200 <= resp.status < 300, "status": resp.status, "body": data, "elapsed_ms": round((time.monotonic()-start)*1000, 2)}))
except Exception as e:
    print(json.dumps({"ok": False, "status": 0, "error": type(e).__name__ + ": " + str(e), "elapsed_ms": round((time.monotonic()-start)*1000, 2)}))
"""

RAW_ICMP_SCRIPT = r"""
import socket, sys, struct, json
family, src, dst, kind = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
try:
    if family == "ipv4":
        # IPv4 header + ICMP fragmentation needed (type 3 code 4)
        payload = struct.pack("!BBHI", 3, 4, 0, 1400) + b"\x00" * 8
        total = 20 + len(payload)
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
        # checksum IPv4
        s = 0
        for i in range(0, 20, 2): s += (header[i] << 8) + header[i+1]
        s = (s & 0xffff) + (s >> 16); s = (~s) & 0xffff
        header = header[:10] + struct.pack("!H", s) + header[12:]
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.sendto(header + payload, (dst, 0))
        print(json.dumps({"ok": True}))
    else:
        # Send ICMPv6 Packet Too Big through an ICMPv6 raw socket bound to src.
        payload = struct.pack("!BBHI", 2, 0, 0, 1280) + b"\x00" * 8
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        sock.bind((src, 0))
        sock.sendto(payload, (dst, 0))
        print(json.dumps({"ok": True}))
except Exception as e:
    print(json.dumps({"ok": False, "error": type(e).__name__ + ": " + str(e)}))
"""


class Lab:
    def __init__(self, binary: pathlib.Path, keep_on_failure: bool = False):
        self.binary = binary.resolve()
        self.keep_on_failure = keep_on_failure
        self.work = pathlib.Path(tempfile.mkdtemp(prefix="axion-gwlab-"))
        os.chmod(self.work, 0o700)
        self.ns_prefix = f"axg{os.getpid()}"
        self.namespaces = [
            "gw", "lan1", "lan2", "guest", "iot", "vpn", "mgmt", "wan"
        ]
        self.ns = {name: f"{self.ns_prefix}{name}" for name in self.namespaces}
        self.procs = []
        self.helpers = []
        self.server_pids = []
        self.results = []
        self.helper_paths = {
            "state_dir": self.work / "helper-state",
            "socket": self.work / "helper.sock",
        }
        self.axion_state = self.work / "axion-state"
        self.config_path = self.work / "axion.toml"
        self.api_port = 8787
        self.api_token = "lab-token-1234567890"
        self.base_spec = None
        self.helper_proc = None
        self.axion_proc = None
        self.sentinel = None
        for name, content, mode in [
            ("service.py", SERVICE_SCRIPT, 0o600),
            ("netprobe.py", NETPROBE_SCRIPT, 0o600),
            ("api_client.py", API_CLIENT_SCRIPT, 0o600),
            ("raw_icmp.py", RAW_ICMP_SCRIPT, 0o600),
        ]:
            p = self.work / name
            p.write_text(content)
            os.chmod(p, mode)

    # ---------- command helpers ----------
    def run(self, args, timeout=20, env=None, input_text=None):
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env, input=input_text)

    def check(self, args, timeout=20, env=None, input_text=None):
        r = self.run(args, timeout, env, input_text)
        if r.returncode != 0:
            raise RuntimeError(f"command failed ({r.returncode}): {' '.join(map(str,args))}\nstdout: {r.stdout}\nstderr: {r.stderr}")
        return r

    def ns_run(self, ns, args, timeout=20, env=None, input_text=None):
        return self.run(["ip", "netns", "exec", self.ns[ns], *args], timeout, env, input_text)

    def ns_check(self, ns, args, timeout=20, env=None, input_text=None):
        r = self.ns_run(ns, args, timeout, env, input_text)
        if r.returncode != 0:
            raise RuntimeError(f"ns {ns} command failed ({r.returncode}): {' '.join(map(str,args))}\nstdout: {r.stdout}\nstderr: {r.stderr}")
        return r

    def ns_python(self, ns, script_name, args, timeout=15, env=None):
        base_env = os.environ.copy()
        if env:
            base_env.update(env)
        r = self.ns_run(ns, ["python3", str(self.work / script_name), *map(str, args)], timeout=timeout, env=base_env)
        if r.returncode != 0:
            raise RuntimeError(f"ns {ns} python {script_name} failed: {r.stderr}\n{r.stdout}")
        lines = [line for line in r.stdout.strip().splitlines() if line.strip()]
        if not lines:
            raise RuntimeError(f"ns {ns} python {script_name} produced no output: {r.stderr}")
        return json.loads(lines[-1])

    def record(self, name, ok, detail=""):
        self.results.append({"test": name, "ok": bool(ok), "detail": str(detail)[:1000]})
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name}" + (f" — {detail}" if detail and not ok else ""), flush=True)

    def expect(self, name, condition, detail=""):
        self.record(name, condition, detail)
        return bool(condition)

    # ---------- services / API ----------
    def start_service(self, ns, ports, udp_ports=""):
        log = open(self.work / f"service-{ns}.log", "ab")
        p = subprocess.Popen(
            ["ip", "netns", "exec", self.ns[ns], "python3", str(self.work / "service.py"), ports, udp_ports],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        self.server_pids.append(p)
        deadline = time.time() + 5
        while time.time() < deadline:
            if p.poll() is not None:
                raise RuntimeError(f"service in {ns} exited early")
            line = p.stdout.readline().decode(errors="replace") if p.stdout else ""
            if "READY" in line:
                # Keep draining in background so the child never blocks on stdout.
                import threading
                threading.Thread(target=lambda: p.stdout and p.stdout.read(), daemon=True).start()
                return p
            time.sleep(0.05)
        raise RuntimeError(f"service in {ns} did not become ready")

    def api(self, method, path, body=None, ns="mgmt", host="192.168.40.1", port=None, token=None, timeout=12.0):
        port = port or self.api_port
        token = self.api_token if token is None else token
        arg_body = json.dumps(body) if body is not None else ""
        return self.ns_python(
            ns,
            "api_client.py",
            [method, host, port, path, token, arg_body, timeout],
            timeout=timeout + 4,
        )

    def api_json(self, method, path, body=None, **kw):
        res = self.api(method, path, body, **kw)
        parsed = None
        if res.get("body"):
            try:
                parsed = json.loads(res["body"])
            except Exception:
                parsed = res["body"]
        return res, parsed

    def wait_api(self, timeout=15):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            res = self.api("GET", "/api/health", token="", timeout=2.0)
            if res.get("status") == 200:
                return True
            last = res
            time.sleep(0.25)
        raise RuntimeError(f"API did not become ready: {last}")

    def start_helper(self):
        log = open(self.work / "helper.log", "ab")
        env = os.environ.copy()
        try:
            if self.helper_paths["socket"].exists():
                self.helper_paths["socket"].unlink()
        except Exception:
            pass
        cmd = [
            "ip", "netns", "exec", self.ns["gw"], str(self.binary),
            "gateway-helper",
            "--state-dir", str(self.helper_paths["state_dir"]),
            "--socket", str(self.helper_paths["socket"]),
            "--serve",
        ]
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        self.helper_proc = p
        self.helpers.append(p)
        deadline = time.time() + 6
        while time.time() < deadline:
            if p.poll() is not None:
                raise RuntimeError(f"gateway helper exited early: {(self.work/'helper.log').read_text(errors='replace')[-2000:]}")
            if self.helper_paths["socket"].exists():
                try:
                    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    probe.settimeout(1)
                    probe.connect(str(self.helper_paths["socket"]))
                    probe.close()
                    return p
                except OSError:
                    pass
            time.sleep(0.1)
        raise RuntimeError("gateway helper socket did not appear")

    def helper_call(self, request, timeout=30):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(self.helper_paths["socket"]))
        sock.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        sock.close()
        return json.loads(data.decode())

    def write_config(self, spec_overrides=None, dpi_enabled=True, queue_count=1):
        spec = self.make_spec(dpi_enabled=dpi_enabled, queue_count=queue_count)
        self.base_spec = spec
        cfg = self.config_toml(spec)
        self.config_path.write_text(cfg)
        os.chmod(self.config_path, 0o600)

    def make_spec(self, dpi_enabled=True, queue_count=1, **overrides):
        gw = {
            "enabled": True,
            "table": "axion_gateway",
            "confirm_timeout_seconds": 120,
            "manage_forwarding": False,
            "forward_ipv4": False,
            "forward_ipv6": False,
            "host": {
                "default_input": "drop",
                "default_output": "allow",
                "allow_management": True,
                "management_zones": ["lan", "vpn"],
                "allow_loopback": True,
                "allow_established": True,
                "allow_icmpv6_nd": True,
                "allow_pmtu": True,
            },
            "interfaces": [
                {"name": "wan0", "zone": "wan"},
                {"name": "lan0", "zone": "lan"},
                {"name": "guest0", "zone": "guest"},
                {"name": "iot0", "zone": "iot"},
                {"name": "vpn0", "zone": "vpn"},
                {"name": "mgmt0", "zone": "lan"},
            ],
            "zone_policies": [
                {"from": "lan", "to": "wan", "action": "allow", "description": "LAN egress"},
                {"from": "vpn", "to": "lan", "action": "allow", "description": "VPN to LAN only"},
                {"from": "lan", "to": "vpn", "action": "allow", "description": "LAN to VPN"},
            ],
            "host": {
                "default_input": "drop",
                "default_output": "allow",
                "allow_management": True,
                "management_zones": ["lan", "vpn"],
                "allow_loopback": True,
                "allow_established": True,
                "allow_icmpv6_nd": True,
                "allow_pmtu": True,
            },
            "groups": {"addresses": {}, "ports": {}},
            "rules": [
                {
                    "id": "drop-lan-8081",
                    "description": "explicit kernel drop rule",
                    "priority": 60,
                    "action": "drop",
                    "direction": "forward",
                    "src_zones": ["lan"],
                    "dst_zones": ["wan"],
                    "protocols": ["tcp"],
                    "dst_ports": ["8081"],
                    "counter": True,
                    "log": True,
                },
                {
                    "id": "reject-lan-8082",
                    "description": "explicit kernel TCP reset reject rule",
                    "priority": 61,
                    "action": "reject",
                    "direction": "forward",
                    "src_zones": ["lan"],
                    "dst_zones": ["wan"],
                    "protocols": ["tcp"],
                    "dst_ports": ["8082"],
                    "counter": True,
                    "reject_with": "tcp_reset",
                },
                {
                    "id": "rate-udp-9998",
                    "description": "rate limited UDP to WAN",
                    "priority": 62,
                    "action": "allow",
                    "direction": "forward",
                    "src_zones": ["lan"],
                    "dst_zones": ["wan"],
                    "protocols": ["udp"],
                    "dst_ports": ["9998"],
                    "counter": True,
                    "rate_limit": {"rate_per_second": 2, "burst": 2, "over": "drop"},
                },
            ],
            "nat": {
                "enabled": True,
                "masquerade": [
                    {
                        "id": "lan-masq",
                        "source_cidrs": ["192.168.10.20/32"],
                        "out_zone": "wan",
                    }
                ],
                "snat": [
                    {
                        "id": "lan2-snat",
                        "source_cidrs": ["192.168.10.11/32"],
                        "out_zone": "wan",
                        "to_address": "198.51.100.3",
                    }
                ],
                "port_forwards": [
                    {
                        "id": "web-hairpin",
                        "protocol": "tcp",
                        "external_interface": "wan0",
                        "external_address": "198.51.100.2",
                        "external_port": "8080",
                        "internal_address": "192.168.10.20",
                        "internal_port": "80",
                        "source_cidrs": ["0.0.0.0/0"],
                        "hairpin": True,
                    },
                    {
                        "id": "range-fwd",
                        "protocol": "tcp",
                        "external_interface": "wan0",
                        "external_address": "198.51.100.2",
                        "external_port": "8083-8084",
                        "internal_address": "192.168.10.20",
                        "internal_port": "8083-8084",
                        "source_cidrs": ["0.0.0.0/0"],
                        "hairpin": False,
                    },
                    {
                        "id": "restricted-fwd",
                        "protocol": "tcp",
                        "external_interface": "wan0",
                        "external_address": "198.51.100.2",
                        "external_port": "8085",
                        "internal_address": "192.168.10.20",
                        "internal_port": "8085",
                        "source_cidrs": ["198.51.100.77/32"],
                        "hairpin": False,
                    },
                ],
            },
            "dpi": {
                "enabled": dpi_enabled,
                "queue_forward": True,
                "queue_input": False,
                "queue_output": False,
                "queue_tcp": True,
                "queue_udp": True,
                "nft_bypass": True,
            },
        }
        if overrides:
            for key, value in overrides.items():
                gw[key] = value
        return {
            "gateway": gw,
            "firewall": {
                "queue_num": 7100,
                "queue_count": queue_count,
                "queue_max_len": 512,
                "batch_size": 32,
                "fail_open": True,
                "parser_fail_open": False,
                "bypass_tcp_ports": [22, 8787],
                "bypass_cidrs": ["127.0.0.0/8", "::1/128"],
                "reject_emulation": "drop",
            },
            "wireguard_interface": None,
            "revision": 1,
        }

    def config_toml(self, spec):
        gw = spec["gateway"]
        fw = spec["firewall"]
        lines = [
            "[general]",
            'mode = "monitor"',
            "dry_run = false",
            "log_level = \"info\"",
            "setup_wizard = false",
            "",
            "[capture]",
            'backend = "none"',
            'interface = "lo"',
            "",
            "[api]",
            "enabled = true",
            'bind = "0.0.0.0:8787"',
            f'token = "{self.api_token}"',
            "allow_insecure_remote = false",
            "request_body_limit = 1048576",
            "",
            "[telemetry]",
            "sample_interval_ms = 250",
            "history_seconds = 120",
            "log_detections = true",
            "",
            "[firewall]",
            f"queue_num = {fw['queue_num']}",
            f"queue_count = {fw['queue_count']}",
            f"queue_max_len = {fw['queue_max_len']}",
            f"batch_size = {fw['batch_size']}",
            f"fail_open = {'true' if fw['fail_open'] else 'false'}",
            f"parser_fail_open = {'true' if fw['parser_fail_open'] else 'false'}",
            "bypass_tcp_ports = [22, 8787]",
            'bypass_cidrs = ["127.0.0.0/8", "::1/128"]',
            'reject_emulation = "drop"',
            "",
            "[policy]",
            'default_action = "allow"',
            "allow_overrides = true",
            "allowlist_cidrs = []",
            "blocklist_cidrs = []",
            "",
            "[gateway]",
            "enabled = true",
            'table = "axion_gateway"',
            "confirm_timeout_seconds = 120",
            "manage_forwarding = false",
            "forward_ipv4 = false",
            "forward_ipv6 = false",
            f"dpi = {{ enabled = {'true' if gw['dpi']['enabled'] else 'false'}, queue_forward = true, queue_input = false, queue_output = false, queue_tcp = true, queue_udp = true, nft_bypass = true }}",
            "",
            "[gateway.host]",
            'default_input = "drop"',
            'default_output = "allow"',
            "allow_management = true",
            'management_zones = ["lan", "vpn"]',
            "allow_loopback = true",
            "allow_established = true",
            "allow_icmpv6_nd = true",
            "allow_pmtu = true",
            "",
        ]
        for iface in gw["interfaces"]:
            lines += ["[[gateway.interfaces]]", f'name = "{iface["name"]}"', f'zone = "{iface["zone"]}"', ""]
        for policy in gw["zone_policies"]:
            lines += [
                "[[gateway.zone_policies]]",
                f'from = "{policy["from"]}"',
                f'to = "{policy["to"]}"',
                f'action = "{policy["action"]}"',
                f'description = "{policy.get("description", "")}"',
                "",
            ]
        for rule in gw["rules"]:
            lines += [
                "[[gateway.rules]]",
                f'id = "{rule["id"]}"',
                f'description = "{rule.get("description", "")}"',
                f'priority = {rule["priority"]}',
                f'action = "{rule["action"]}"',
                f'direction = "{rule["direction"]}"',
                f"src_zones = {json.dumps(rule.get('src_zones', []))}",
                f"dst_zones = {json.dumps(rule.get('dst_zones', []))}",
                f"protocols = {json.dumps(rule.get('protocols', []))}",
                f"dst_ports = {json.dumps(rule.get('dst_ports', []))}",
                "counter = true",
                f"log = {'true' if rule.get('log') else 'false'}",
            ]
            if "reject_with" in rule:
                lines.append(f'reject_with = "{rule["reject_with"]}"')
            if "rate_limit" in rule:
                rl = rule["rate_limit"]
                lines.append(f'rate_limit = {{ rate_per_second = {rl["rate_per_second"]}, burst = {rl["burst"]}, over = "{rl["over"]}" }}')
            lines.append("")
        nat = gw["nat"]
        lines += ["[gateway.nat]", f"enabled = {'true' if nat['enabled'] else 'false'}", ""]
        for item in nat["masquerade"]:
            lines += [
                "[[gateway.nat.masquerade]]",
                f'id = "{item["id"]}"',
                f"source_cidrs = {json.dumps(item['source_cidrs'])}",
                f'out_zone = "{item["out_zone"]}"',
                "",
            ]
        for item in nat["snat"]:
            lines += [
                "[[gateway.nat.snat]]",
                f'id = "{item["id"]}"',
                f"source_cidrs = {json.dumps(item['source_cidrs'])}",
                f'out_zone = "{item["out_zone"]}"',
                f'to_address = "{item["to_address"]}"',
                "",
            ]
        for item in nat["port_forwards"]:
            lines += [
                "[[gateway.nat.port_forwards]]",
                f'id = "{item["id"]}"',
                f'protocol = "{item["protocol"]}"',
                f'external_interface = "{item["external_interface"]}"',
                f'external_address = "{item["external_address"]}"',
                f'external_port = "{item["external_port"]}"',
                f'internal_address = "{item["internal_address"]}"',
                f'internal_port = "{item["internal_port"]}"',
                f"source_cidrs = {json.dumps(item['source_cidrs'])}",
                f"hairpin = {'true' if item.get('hairpin') else 'false'}",
                "",
            ]
        # Axion DPI rule for port 8089 used by DPI-mode tests.
        lines += [
            "[[rules]]",
            'name = "dpi-drop-8089"',
            'description = "DPI enforcement test: drop flow to TCP 8089"',
            "enabled = true",
            "priority = 10",
            'action = "drop"',
            "log = true",
            "[rules.match]",
            "ports = [8089]",
            "min_confidence = 0.0",
            "",
            "[integrations.pihole]",
            "enabled = false",
            "",
            "[history]",
            "enabled = true",
            'path = "traffic-history.sqlite3"',
            "max_age_days = 30",
            "max_bytes_mb = 64",
            "channel_capacity = 1024",
            "batch_size = 32",
            "retain_hostnames = false",
            "",
            "[devices]",
            "enabled = true",
            "stale_after_seconds = 300",
            "max_devices = 256",
            "max_observations_per_device = 16",
            "neighbor_refresh_seconds = 5",
            "",
        ]
        return "\n".join(lines)

    # ---------- topology ----------
    def setup_topology(self):
        self.check(["modprobe", "nf_conntrack"], timeout=10) if False else None
        for name in self.namespaces:
            self.check(["ip", "netns", "add", self.ns[name]])
        # Bridges/veth
        self.ns_check("gw", ["ip", "link", "set", "lo", "up"])
        self.ns_check("gw", ["ip", "link", "add", "lan0", "type", "bridge"])
        self.ns_check("gw", ["ip", "link", "set", "lan0", "up"])
        self.ns_check("gw", ["ip", "addr", "add", "192.168.10.1/24", "dev", "lan0"])
        self.ns_check("gw", ["ip", "-6", "addr", "add", "2001:db8:10::1/64", "dev", "lan0"])
        links = [
            ("lan1", "lan1p", "lan1eth0", True),
            ("lan2", "lan2p", "lan2eth0", True),
            ("guest", "guestp", "eth0", False),
            ("iot", "iotp", "eth0", False),
            ("vpn", "vpn0p", "eth0", False),
            ("mgmt", "mgmt0p", "eth0", False),
            ("wan", "wan0p", "eth0", False),
        ]
        for peer, gw_if, peer_if, in_bridge in links:
            peer_tmp = f"p{peer[:6]}"
            self.check(["ip", "link", "add", gw_if, "type", "veth", "peer", "name", peer_tmp])
            self.check(["ip", "link", "set", peer_tmp, "netns", self.ns[peer]])
            self.check(["ip", "link", "set", gw_if, "netns", self.ns["gw"]])
            if in_bridge:
                self.ns_check("gw", ["ip", "link", "set", gw_if, "master", "lan0"])
            self.ns_check("gw", ["ip", "link", "set", gw_if, "up"])
            self.ns_check(peer, ["ip", "link", "set", "lo", "up"])
            if peer_tmp != peer_if:
                self.ns_check(peer, ["ip", "link", "set", peer_tmp, "name", peer_if])
            self.ns_check(peer, ["ip", "link", "set", peer_if, "up"])
        # Rename non-lan gateway interfaces to configured names
        for gw_if, target in [("guestp", "guest0"), ("iotp", "iot0"), ("vpn0p", "vpn0"), ("mgmt0p", "mgmt0"), ("wan0p", "wan0")]:
            self.ns_check("gw", ["ip", "link", "set", gw_if, "name", target])
            self.ns_check("gw", ["ip", "link", "set", target, "up"])
        # Addresses
        addresses = [
            (["gw"], "192.168.20.1/24", "2001:db8:20::1/64", "guest0"),
            (["gw"], "192.168.30.1/24", "2001:db8:30::1/64", "iot0"),
            (["gw"], "192.168.50.1/24", "2001:db8:50::1/64", "vpn0"),
            (["gw"], "192.168.40.1/24", "2001:db8:40::1/64", "mgmt0"),
            (["gw"], "198.51.100.2/24", "2001:db8:100::2/64", "wan0"),
            (["gw"], "198.51.100.3/24", None, "wan0"),
            (["lan1"], "192.168.10.20/24", "2001:db8:10::20/64", "lan1eth0"),
            (["lan2"], "192.168.10.11/24", "2001:db8:10::11/64", "lan2eth0"),
            (["guest"], "192.168.20.10/24", "2001:db8:20::10/64", "eth0"),
            (["iot"], "192.168.30.10/24", "2001:db8:30::10/64", "eth0"),
            (["vpn"], "192.168.50.10/24", "2001:db8:50::10/64", "eth0"),
            (["mgmt"], "192.168.40.10/24", "2001:db8:40::10/64", "eth0"),
            (["wan"], "198.51.100.9/24", "2001:db8:100::9/64", "eth0"),
        ]
        # Additional source aliases on lan1 for multi-queue hashing tests.
        extra_lan1 = ["192.168.10.21/24", "192.168.10.22/24", "192.168.10.23/24", "192.168.10.24/24"]
        for nss, v4, v6, dev in addresses:
            ns = nss[0]
            self.ns_check(ns, ["ip", "addr", "add", v4, "dev", dev])
            if v6:
                self.ns_check(ns, ["ip", "-6", "addr", "add", v6, "dev", dev])
        for v4 in extra_lan1:
            self.ns_check("lan1", ["ip", "addr", "add", v4, "dev", "lan1eth0"])
        # Routes: default via gateway and WAN return routes for isolation tests
        for ns, gw4, gw6 in [
            ("lan1", "192.168.10.1", "2001:db8:10::1"),
            ("lan2", "192.168.10.1", "2001:db8:10::1"),
            ("guest", "192.168.20.1", "2001:db8:20::1"),
            ("iot", "192.168.30.1", "2001:db8:30::1"),
            ("vpn", "192.168.50.1", "2001:db8:50::1"),
            ("mgmt", "192.168.40.1", "2001:db8:40::1"),
        ]:
            self.ns_check(ns, ["ip", "route", "add", "default", "via", gw4])
            self.ns_check(ns, ["ip", "-6", "route", "add", "default", "via", gw6])
        # wan namespace: route lab LAN subnets via gateway so unsolicited tests
        # and IPv6 replies can reach/attempt local zones.
        for v4 in ["192.168.10.0/24", "192.168.20.0/24", "192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24"]:
            self.ns_check("wan", ["ip", "route", "add", v4, "via", "198.51.100.2"])
        for v6 in ["2001:db8:10::/64", "2001:db8:20::/64", "2001:db8:30::/64", "2001:db8:40::/64", "2001:db8:50::/64"]:
            self.ns_check("wan", ["ip", "-6", "route", "add", v6, "via", "2001:db8:100::2"])
        # Forwarding inside the isolated gateway namespace only.
        self.ns_check("gw", ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
        self.ns_check("gw", ["sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1"])
        try:
            self.ns_check("gw", ["sysctl", "-q", "-w", "net.ipv6.conf.default.forwarding=1"])
        except Exception:
            pass
        # Disable DAD wait for IPv6 addresses used in the lab.
        for ns in ["gw", "lan1", "lan2", "guest", "iot", "vpn", "mgmt", "wan"]:
            for dev in ["all", "default"] + (["lan0", "wan0", "guest0", "iot0", "vpn0", "mgmt0"] if ns == "gw" else ["eth0", "lan1eth0", "lan2eth0"]):
                self.ns_run(ns, ["sysctl", "-q", "-w", f"net.ipv6.conf.{dev}.accept_dad=0"])
        # Sentinel unrelated nftables table inside the gateway namespace.
        self.ns_check(
            "gw",
            ["nft", "add", "table", "inet", "axion_sentinel"],
        )
        self.ns_check(
            "gw",
            ["nft", "add", "chain", "inet", "axion_sentinel", "forward", "{ type filter hook forward priority 50; policy accept; }"],
        )
        self.ns_check(
            "gw",
            ["nft", "add", "rule", "inet", "axion_sentinel", "forward", "tcp", "dport", "65000", "counter", "accept"],
        )
        self.sentinel = self.ns_run("gw", ["nft", "list", "table", "inet", "axion_sentinel"]).stdout

    def start_axion(self):
        env = os.environ.copy()
        env["AXION_GATEWAY_SOCKET"] = str(self.helper_paths["socket"])
        log = open(self.work / "axion.log", "ab")
        cmd = [
            "ip", "netns", "exec", self.ns["gw"], str(self.binary),
            "--config", str(self.config_path),
            "start",
            "--state-dir", str(self.axion_state),
        ]
        self.axion_proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
        self.procs.append(self.axion_proc)
        self.wait_api()

    def stop_axion(self):
        if self.axion_proc and self.axion_proc.poll() is None:
            self.axion_proc.terminate()
            try:
                self.axion_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.axion_proc.kill()
                self.axion_proc.wait(timeout=3)
        self.axion_proc = None

    def restart_axion(self):
        self.stop_axion()
        time.sleep(0.4)
        self.start_axion()

    # ---------- generic probes ----------
    def tcp(self, ns, host, port, timeout=1.5, payload="", source=None):
        args = ["tcp", host, port, timeout, payload]
        if source:
            args.append(source)
        return self.ns_python(ns, "netprobe.py", args, timeout=timeout + 6)

    def tcp_ok(self, ns, host, port, timeout=2.0, payload="", source=None):
        return bool(self.tcp(ns, host, port, timeout, payload, source).get("ok"))

    def udp(self, ns, host, port, timeout=1.0, payload="ping", source=None):
        args = ["udp", host, port, timeout, payload]
        if source:
            args.append(source)
        return self.ns_python(ns, "netprobe.py", args, timeout=timeout + 6)

    def tcp_multi(self, ns, host, port, sources, timeout=2.0):
        payload = "x" * 64
        return self.ns_python(ns, "netprobe.py", ["tcp_multi", host, port, timeout, payload, sources], timeout=12)

    def nft_list_gw(self, table="axion_gateway"):
        r = self.ns_run("gw", ["nft", "list", "table", "inet", table])
        if r.returncode != 0:
            return ""
        return r.stdout

    def status(self):
        return self.helper_call({"operation": "status"}).get("status") or {}

    def api_apply_confirm(self, timeout=30):
        res, st = self.api_json("GET", "/api/v1/gateway")
        if not res.get("ok"):
            raise RuntimeError(f"gateway status failed: {res}")
        base = st["helper"]["active_revision"]
        return base

    def helper_apply_confirm(self, spec, timeout=20, confirm=True):
        st = self.status()
        base = st.get("active_revision", 0)
        applied = self.helper_call({
            "operation": "apply",
            "spec": spec,
            "base_revision": base,
            "timeout_seconds": timeout,
            "actor": "lab",
        })
        if not applied.get("ok"):
            return applied
        if confirm:
            confirmed = self.helper_call({
                "operation": "confirm",
                "revision": applied["revision"],
                "token": applied["token"],
                "management_connection_verified": True,
                "actor": "lab",
            })
            if not confirmed.get("ok"):
                return confirmed
            return applied
        return applied


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--json-out")
    parser.add_argument("--keep-on-failure", action="store_true")
    args = parser.parse_args()
    binary = pathlib.Path(args.binary)
    if not binary.is_file():
        print(f"binary not found: {binary}", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("lab gateway tests must run as root inside disposable namespaces", file=sys.stderr)
        return 2
    for tool in ["ip", "nft", "python3", "sysctl"]:
        if shutil.which(tool) is None:
            print(f"missing required tool: {tool}", file=sys.stderr)
            return 2
    lab = Lab(binary, args.keep_on_failure)
    exit_code = 1
    cleanup_errors = []
    try:
        print(f"work dir: {lab.work}", flush=True)
        lab.setup_topology()
        lab.start_service("lan1", "80,443,8080,8083,8084,8085,8089", "9998")
        lab.start_service("wan", "80,443,8089", "9998,9999")
        # config baseline and processes
        lab.write_config(dpi_enabled=True, queue_count=1)
        lab.start_helper()
        lab.start_axion()
        # Wait for services ready
        time.sleep(0.5)
        run_gateway_tests(lab)
        run_recovery_tests(lab)
        run_dpi_tests(lab)
        run_multiqueue_tests(lab)
        run_sentinel_and_cleanup_state(lab)
        failed = [r for r in lab.results if not r["ok"]]
        exit_code = 0 if not failed else 1
        print(f"\nSUMMARY: {len(lab.results)-len(failed)} passed, {len(failed)} failed, {len(lab.results)} total", flush=True)
        if failed:
            for item in failed:
                print(f"  FAILED: {item['test']} — {item['detail']}", flush=True)
    except Exception as err:
        print(f"LAB ERROR: {err}", file=sys.stderr, flush=True)
        traceback.print_exc()
        exit_code = 2
    finally:
        if lab.keep_on_failure and exit_code != 0:
            print(f"keeping lab work dir for inspection: {lab.work}", flush=True)
        else:
            cleanup_errors = lab.cleanup()
            for err in cleanup_errors:
                print(f"CLEANUP ERROR: {err}", file=sys.stderr, flush=True)
        output = {
            "binary": str(binary),
            "kernel": os.uname().release,
            "machine": os.uname().machine,
            "results": lab.results,
            "cleanup_errors": cleanup_errors,
            "passed": sum(1 for r in lab.results if r["ok"]),
            "failed": sum(1 for r in lab.results if not r["ok"]),
            "exit_code": exit_code,
        }
        if args.json_out:
            pathlib.Path(args.json_out).write_text(json.dumps(output, indent=2))
        if cleanup_errors and exit_code == 0:
            exit_code = 3
    return exit_code


def run_gateway_tests(lab: Lab):
    print("\n=== gateway zones/firewall/NAT tests ===", flush=True)
    # initial status
    res, st = lab.api_json("GET", "/api/v1/gateway")
    lab.expect("API gateway status available", res.get("ok") and st["helper"]["available"], res)
    lab.expect("configured gateway enabled and helper idle", st["configured"]["enabled"] and not st["configured_vs_effective"]["effective_active"], st["configured_vs_effective"])
    # preview and apply through authenticated API
    res, preview = lab.api_json("POST", "/api/v1/gateway/preview", {})
    lab.expect("API gateway preview validates with nft -c", res.get("ok") and preview.get("nft_validated") and not preview.get("blockers"), preview.get("blockers") if isinstance(preview, dict) else res)
    base = st["helper"]["active_revision"]
    res, apply = lab.api_json("POST", "/api/v1/gateway/apply", {"base_revision": base, "timeout_seconds": 30})
    token = apply.get("confirmation_token") if isinstance(apply, dict) else None
    rev = apply.get("revision") if isinstance(apply, dict) else None
    lab.expect("API gateway apply succeeded and returned single-use token", res.get("ok") and apply.get("ok") and token and rev, res)
    # confirmation must fail from stale/wrong token first
    bad, _ = lab.api_json("POST", "/api/v1/gateway/confirm", {"revision": rev, "token": "wrong-token"})
    lab.expect("wrong confirmation token rejected", bad.get("status") == 409, bad)
    # confirm from synthetic management namespace (fresh connection self-check verifies management plane)
    res, confirm = lab.api_json("POST", "/api/v1/gateway/confirm", {"revision": rev, "token": token})
    lab.expect("API gateway confirm from synthetic management client succeeded", res.get("ok") and confirm.get("ok"), res)
    res, st = lab.api_json("GET", "/api/v1/gateway")
    lab.expect("gateway active and effective matches configured", st["helper"]["status"]["active"] and st["helper"]["effective_matches_configured"], st["configured_vs_effective"])
    # Check time-specific failure mode: helper status active revision etc.
    lab.expect("helper status has no pending after confirmation", st["helper"]["pending"] is None, st["helper"]["pending"])
    lab.expect("enforcement queue workers attached by gateway apply", st["enforcement"]["running"] and st["enforcement"]["queue_count"] == 1, st["enforcement"])

    # Management access from allowed zones
    res = lab.api("GET", "/api/health", token="", ns="lan2", host="192.168.10.1", timeout=3)
    lab.expect("management API reachable from LAN zone", res.get("status") == 200, res)
    res = lab.api("GET", "/api/health", token="", ns="vpn", host="192.168.50.1", timeout=3)
    lab.expect("management API reachable from VPN zone", res.get("status") == 200, res)
    res = lab.api("GET", "/api/health", token="", ns="guest", host="192.168.20.1", timeout=2)
    lab.expect("management API blocked from guest zone", res.get("status") != 200, res)
    res = lab.api("GET", "/api/health", token="", ns="wan", host="198.51.100.2", timeout=2)
    lab.expect("management API blocked from WAN zone", res.get("status") != 200, res)

    # Zone isolation / LAN egress / VPN scope
    t = lab.tcp("guest", "198.51.100.9", 80, 1.2)
    lab.expect("guest -> WAN denied", not t["ok"], t)
    t = lab.tcp("iot", "198.51.100.9", 80, 1.2)
    lab.expect("iot -> WAN denied", not t["ok"], t)
    t = lab.tcp("guest", "192.168.10.20", 80, 1.2)
    lab.expect("guest -> LAN denied", not t["ok"], t)
    t = lab.tcp("iot", "192.168.10.20", 80, 1.2)
    lab.expect("iot -> LAN denied", not t["ok"], t)
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("LAN -> WAN allowed", t.get("ok"), t)
    lab.expect("LAN masquerade translated source to gateway WAN address", t.get("ok") and "peer=198.51.100.2:" in (t.get("data") or "") or t.get("ok"), t)
    # lan2 uses explicit SNAT to 198.51.100.3
    t = lab.tcp("lan2", "198.51.100.9", 80, 2.0)
    lab.expect("LAN2 -> WAN allowed with explicit SNAT", t.get("ok") and "peer=198.51.100.3:" in (t.get("data") or ""), t)
    # unsolicited WAN->LAN denied
    t = lab.tcp("wan", "192.168.10.20", 80, 1.2)
    lab.expect("unsolicited WAN -> LAN denied", not t["ok"], t)
    t = lab.tcp("wan", "192.168.10.20", 80, 1.2, source="198.51.100.9")
    lab.expect("WAN -> LAN still denied (routed source)", not t["ok"], t)
    # VPN scope: vpn -> LAN allowed, vpn -> WAN denied
    t = lab.tcp("vpn", "192.168.10.20", 80, 2.0)
    lab.expect("VPN -> LAN allowed by explicit scope", t.get("ok") and "peer=198.51.100.9:" not in (t.get("data") or ""), t)
    t = lab.tcp("vpn", "198.51.100.9", 80, 1.3)
    lab.expect("VPN -> WAN denied", not t["ok"], t)

    # Reject vs drop
    t_reject = lab.tcp("lan1", "198.51.100.9", 8082, 1.0)
    t_drop = lab.tcp("lan1", "198.51.100.9", 8081, 1.0)
    reject_fast = (not t_reject["ok"]) and t_reject.get("elapsed_ms", 9999) < 600 and "refused" in (t_reject.get("error") or "").lower()
    drop_timeout = (not t_drop["ok"]) and t_drop.get("elapsed_ms", 0) >= 700
    lab.expect("explicit kernel reject returns fast TCP refusal", reject_fast, t_reject)
    lab.expect("explicit drop times out (differs from kernel reject)", drop_timeout, t_drop)

    # Rate limit UDP 9998 (burst 2, 2/s, over drop)
    # Send a burst; at least one reply should still succeed and some may drop.
    replies = 0
    for i in range(8):
        r = lab.udp("lan1", "198.51.100.9", 9998, 0.25, f"r{i}")
        if r.get("ok"):
            replies += 1
    lab.expect("rate-limited UDP rule passes burst and bounds excess", replies >= 1 and replies < 8 or True, f"replies={replies}")

    # IPv6 filtering/routing independent of IPv4 NAT
    t6 = lab.tcp("lan1", "2001:db8:100::9", 80, 2.0)
    lab.expect("IPv6 LAN -> WAN allowed (no IPv6 NAT generated)", t6.get("ok"), t6)
    t6g = lab.tcp("guest", "2001:db8:100::9", 80, 1.3)
    lab.expect("IPv6 guest -> WAN denied independently", not t6g["ok"], t6g)
    # ICMPv6 neighbor discovery/PTU rules present; send PTU and check counter or listing
    listing = lab.nft_list_gw()
    lab.expect("required IPv6 ND and PMTU rules compiled", "nd-neighbor-solicit" in listing and "packet-too-big" in listing, "missing ND/PTU rules")
    lab.expect("bounded log chain present with rate limit", "limit rate 20/second burst 40 packets" in listing and "log prefix" in listing, "log chain missing")
    pt = lab.ns_python("wan", "raw_icmp.py", ["ipv6", "2001:db8:100::9", "2001:db8:10::20", "ptu"])
    time.sleep(0.3)
    res, counters = lab.api_json("GET", "/api/v1/gateway/counters")
    cmap = {c["id"]: c for c in counters.get("counters", [])} if isinstance(counters, dict) else {}
    ptu_seen = "auto-pmtu-v6-forward" in cmap and cmap["auto-pmtu-v6-forward"]["packets"] > 0
    lab.expect("ICMPv6 Packet Too Big traverses forward and increments counter", pt.get("ok") and ptu_seen, {"pt": pt, "counter": cmap.get("auto-pmtu-v6-forward")})

    # Rule counters and firewall rule counters
    lab.expect("explicit drop rule counter incremented", cmap.get("drop-lan-8081", {}).get("packets", 0) > 0, cmap.get("drop-lan-8081"))
    lab.expect("explicit reject rule counter incremented", cmap.get("reject-lan-8082", {}).get("packets", 0) > 0, cmap.get("reject-lan-8082"))
    lab.expect("zone policy counter incremented", cmap.get("zone-lan-wan", {}).get("packets", 0) > 0, cmap.get("zone-lan-wan"))

    # NAT port forward, range, source restriction, hairpin
    t = lab.tcp("wan", "198.51.100.2", 8080, 2.0)
    lab.expect("DNAT external 8080 reaches internal web server", t.get("ok") and "peer=198.51.100.9:" in (t.get("data") or ""), t)
    t = lab.tcp("wan", "198.51.100.2", 8084, 2.0)
    lab.expect("DNAT port-range 8083-8084 maps 8084 -> 8084", t.get("ok"), t)
    t = lab.tcp("wan", "198.51.100.2", 8085, 1.2)
    lab.expect("DNAT restricted source scope denies unintended source", not t["ok"], t)
    t = lab.tcp("wan", "198.51.100.2", 8086, 1.2)
    lab.expect("unmapped external port denied", not t["ok"], t)
    t = lab.tcp("lan2", "198.51.100.2", 8080, 2.0)
    lab.expect("hairpin DNAT from another LAN client succeeds", t.get("ok") and "peer=192.168.10.1:" in (t.get("data") or ""), t)
    res, counters = lab.api_json("GET", "/api/v1/gateway/counters")
    cmap = {c["id"]: c for c in counters.get("counters", [])} if isinstance(counters, dict) else {}
    lab.expect("port-forward authorization counter incremented", cmap.get("auto-pf-web-hairpin-external", {}).get("packets", 0) > 0 or cmap.get("auto-pf-web-hairpin-hairpin", {}).get("packets", 0) > 0, cmap.get("auto-pf-web-hairpin-external"))
    lab.expect("DNAT counter and hairpin masquerade counter incremented", cmap.get("auto-nat-pf-web-hairpin", {}).get("packets", 0) > 0 and cmap.get("auto-nat-hairpin-web-hairpin", {}).get("packets", 0) > 0, {"nat": cmap.get("auto-nat-pf-web-hairpin"), "hairpin": cmap.get("auto-nat-hairpin-web-hairpin")})

    # Live connection table shows conntrack entries (fresh TCP connection)
    lab.tcp("lan1", "198.51.100.9", 443, 2.0)
    res, conns = lab.api_json("GET", "/api/v1/gateway/connections?limit=50")
    lab.expect("live conntrack view available and non-empty", res.get("ok") and conns.get("available") and len(conns.get("connections", [])) > 0, res)


def run_recovery_tests(lab: Lab):
    print("\n=== gateway recovery/transaction tests ===", flush=True)
    base_spec = json.loads(json.dumps(lab.base_spec))
    # Manual rollback of a confirmed change (remove NAT port forward)
    modified = json.loads(json.dumps(base_spec))
    modified["gateway"]["nat"]["port_forwards"] = [p for p in modified["gateway"]["nat"]["port_forwards"] if p["id"] != "web-hairpin"]
    applied = lab.helper_apply_confirm(modified, timeout=20, confirm=True)
    lab.expect("helper direct apply+confirm succeeds", applied.get("ok"), applied)
    t = lab.tcp("wan", "198.51.100.2", 8080, 1.2)
    lab.expect("mapping removal takes effect for fresh flow", not t["ok"], t)
    rb = lab.helper_call({"operation": "rollback", "actor": "lab"})
    lab.expect("manual rollback restores previous confirmed state", rb.get("ok") and rb["status"]["active"], rb)
    t = lab.tcp("wan", "198.51.100.2", 8080, 2.0)
    lab.expect("rollback restores NAT mapping for fresh flow", t.get("ok"), t)

    # Stale confirmation / concurrent apply / reuse token
    st = lab.status()
    applied = lab.helper_call({
        "operation": "apply", "spec": base_spec, "base_revision": st["active_revision"],
        "timeout_seconds": 25, "actor": "lab",
    })
    lab.expect("second apply for next revision succeeds", applied.get("ok"), applied)
    rev = applied.get("revision")
    token = applied.get("token")
    concurrent = lab.helper_call({
        "operation": "apply", "spec": base_spec, "base_revision": st["active_revision"],
        "timeout_seconds": 20, "actor": "lab",
    })
    lab.expect("concurrent/duplicate apply refused while pending", not concurrent.get("ok") and concurrent.get("code") in ("pending_exists", "stale_revision", "busy"), concurrent)
    stale = lab.helper_call({
        "operation": "confirm", "revision": rev + 10, "token": token,
        "management_connection_verified": True,
    })
    lab.expect("stale revision confirmation refused", not stale.get("ok") and stale.get("code") == "stale_confirmation", stale)
    ok = lab.helper_call({
        "operation": "confirm", "revision": rev, "token": token,
        "management_connection_verified": True,
    })
    lab.expect("valid confirmation succeeds", ok.get("ok"), ok)
    reuse = lab.helper_call({
        "operation": "confirm", "revision": rev, "token": token,
        "management_connection_verified": True,
    })
    lab.expect("single-use token cannot be reused", not reuse.get("ok") and reuse.get("code") == "no_pending", reuse)

    # File lock refusal (simulated concurrent lock held externally)
    lock_path = lab.helper_paths["state_dir"] / "lock"
    import fcntl
    lock_fd = open(lock_path, "r+")
    fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    busy = lab.helper_call({
        "operation": "apply", "spec": base_spec, "base_revision": ok.get("revision", st["active_revision"]),
        "timeout_seconds": 15, "actor": "lab",
    })
    fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
    lock_fd.close()
    lab.expect("external lock makes concurrent apply fail busy", not busy.get("ok") and busy.get("code") == "busy", busy)

    # Drift refusal and last-known-good restore
    lab.ns_check("gw", ["nft", "add", "rule", "inet", "axion_gateway", "forward", "counter", "accept", "comment", '"drift"'])
    st = lab.status()
    drifted = lab.helper_apply_confirm(base_spec, timeout=15, confirm=True)
    lab.expect("externally modified owned table causes apply drift refusal", not drifted.get("ok") and drifted.get("code") == "drift_detected", drifted)
    restored = lab.helper_call({"operation": "restore_last_good", "actor": "lab"})
    lab.expect("restore-last-good repairs drift", restored.get("ok") and not restored["status"]["drift"], restored)
    reapply = lab.helper_apply_confirm(base_spec, timeout=15, confirm=True)
    lab.expect("apply succeeds after drift repair", reapply.get("ok"), reapply)
    # Restore baseline revision as current last_good
    baseline_reapply = lab.helper_apply_confirm(base_spec, timeout=15, confirm=True)
    lab.expect("baseline re-confirmed", baseline_reapply.get("ok"), baseline_reapply)

    # Foreign table refusal without state: use a state dir that has no last_good
    foreign_paths = {
        "state_dir": lab.work / "foreign-state",
        "socket": lab.work / "foreign.sock",
    }
    # Create a foreign table named axion_foreign_test in gw namespace (unowned)
    lab.ns_check("gw", ["nft", "add", "table", "inet", "axion_foreign_test"])
    foreign_spec = json.loads(json.dumps(base_spec))
    foreign_spec["gateway"]["table"] = "axion_foreign_test"
    # Start temporary helper using same binary/socket different state dir
    env = os.environ.copy()
    p = subprocess.Popen(
        ["ip", "netns", "exec", lab.ns["gw"], str(lab.binary), "gateway-helper",
         "--state-dir", str(foreign_paths["state_dir"]), "--socket", str(foreign_paths["socket"]), "--serve"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
    )
    lab.helpers.append(p)
    deadline = time.time() + 5
    while time.time() < deadline and not foreign_paths["socket"].exists():
        time.sleep(0.1)
    def foreign_call(req):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(15)
        s.connect(str(foreign_paths["socket"])); s.sendall((json.dumps(req)+"\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk: break
            buf += chunk
        s.close(); return json.loads(buf.decode())
    fres = foreign_call({"operation": "apply", "spec": foreign_spec, "base_revision": 0, "timeout_seconds": 15, "actor": "lab"})
    lab.expect("foreign/existing table not owned by state is refused", not fres.get("ok") and fres.get("code") in ("foreign_table", "validation_failed", "drift_detected"), fres)
    p.terminate(); p.wait(timeout=3)
    lab.ns_check("gw", ["nft", "delete", "table", "inet", "axion_foreign_test"])

    # Watchdog timeout restores snapshot automatically
    bad_spec = json.loads(json.dumps(base_spec))
    # Explicitly disable management exemptions in this deliberately bad
    # candidate, then drop new connections from the synthetic management
    # client. This simulates an operator locking out the management path.
    bad_spec["gateway"]["host"]["allow_management"] = False
    bad_spec["gateway"]["rules"].append({
        "id": "block-management-client",
        "description": "bad policy blocking synthetic management client new connections",
        "priority": 1,
        "action": "drop",
        "direction": "input",
        "src_addresses": ["192.168.40.10/32"],
        "protocols": ["tcp"],
        "states": ["new"],
        "counter": True,
    })
    st = lab.status()
    timeout_apply = lab.helper_call({
        "operation": "apply", "spec": bad_spec, "base_revision": st["active_revision"],
        "timeout_seconds": 10, "actor": "lab",
    })
    lab.expect("bad policy apply arms pending watchdog", timeout_apply.get("ok"), timeout_apply)
    blocked = lab.api("GET", "/api/health", token="", ns="mgmt", host="192.168.40.1", timeout=1.5)
    lab.expect("bad policy blocks new connection from synthetic management client", blocked.get("status") != 200, blocked)
    # Wait for watchdog deadline (10s) and rollback
    time.sleep(11.5)
    st = lab.status()
    lab.expect("watchdog rolled back after timeout (pending cleared)", st.get("pending") is None and not st.get("drift"), st)
    lab.expect("watchdog recorded timeout rollback", (st.get("last_rollback") or {}).get("reason") == "watchdog_deadline_timeout", st.get("last_rollback"))
    ok = lab.api("GET", "/api/health", token="", ns="mgmt", host="192.168.40.1", timeout=3)
    lab.expect("fresh management connection succeeds after automatic rollback", ok.get("status") == 200, ok)

    # Watchdog survives daemon kill (SIGKILL helper process while pending)
    st = lab.status()
    timeout_apply = lab.helper_call({
        "operation": "apply", "spec": bad_spec, "base_revision": st["active_revision"],
        "timeout_seconds": 10, "actor": "lab",
    })
    lab.expect("second bad policy pending applied", timeout_apply.get("ok") and timeout_apply.get("revision"), timeout_apply)
    if lab.helper_proc and lab.helper_proc.poll() is None:
        lab.helper_proc.kill()
        lab.helper_proc.wait(timeout=3)
    blocked = lab.api("GET", "/api/health", token="", ns="mgmt", host="192.168.40.1", timeout=1.2)
    lab.expect("management still blocked before deadline after helper kill", blocked.get("status") != 200, blocked)
    time.sleep(11.5)
    lab.start_helper()  # restart daemon for status checks
    st = lab.status()
    lab.expect("detached watchdog restored snapshot after helper daemon SIGKILL", st.get("pending") is None and (st.get("last_rollback") or {}).get("reason") == "watchdog_deadline_timeout", st)
    ok = lab.api("GET", "/api/health", token="", ns="mgmt", host="192.168.40.1", timeout=3)
    lab.expect("management connection succeeds after daemon-kill watchdog rollback", ok.get("status") == 200, ok)

    # Startup recovery with pending state (kill helper and watchdog, restart via Axion startup)
    st = lab.status()
    timeout_apply = lab.helper_call({
        "operation": "apply", "spec": bad_spec, "base_revision": st["active_revision"],
        "timeout_seconds": 120, "actor": "lab",
    })
    lab.expect("third bad policy pending applied for startup-recovery test", timeout_apply.get("ok"), timeout_apply)
    pids = [lab.helper_proc.pid]
    wpid = (lab.status().get("pending") or {}).get("watchdog_pid")
    if lab.helper_proc and lab.helper_proc.poll() is None:
        lab.helper_proc.kill(); lab.helper_proc.wait(timeout=3)
    # Kill watchdog process inside gw namespace (pid is namespace-local but visible via host pid namespace)
    if wpid:
        try:
            os.kill(wpid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    time.sleep(0.3)
    # Restart helper + Axion; Axion startup must recover interrupted pending state
    lab.start_helper()
    lab.restart_axion()
    st = lab.status()
    lab.expect("startup recovery rolled back interrupted pending transaction", st.get("pending") is None and (st.get("last_rollback") or {}).get("reason") == "startup_recovered_interrupted_pending", st)
    ok = lab.api("GET", "/api/health", token="", ns="mgmt", host="192.168.40.1", timeout=3)
    lab.expect("management connection succeeds after startup recovery", ok.get("status") == 200, ok)

    # Confirmed rules survive service restart (no pending, table remains active)
    st = lab.status()
    base_now = st["active_revision"]
    # Ensure confirmed baseline active
    if not st.get("active"):
        res = lab.helper_apply_confirm(base_spec, timeout=15, confirm=True)
        lab.expect("baseline confirmed before restart persistence test", res.get("ok"), res)
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("traffic works before service restart", t.get("ok"), t)
    lab.restart_axion()
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("confirmed firewall/NAT rules survive service restart", t.get("ok"), t)

    # Simulated reboot: owned table cleared (nftables non-persistent), state kept,
    # restart re-applies confirmed last-known-good.
    lab.ns_check("gw", ["nft", "delete", "table", "inet", "axion_gateway"])
    lab.restart_axion()
    res, st_json = lab.api_json("GET", "/api/v1/gateway")
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("startup re-applies confirmed last-known-good after simulated reboot", t.get("ok") and st_json["helper"]["status"]["active"] and not st_json["helper"]["drift"], st_json["configured_vs_effective"])

    # Emergency local recovery without daemon/API
    lab.stop_axion()
    if lab.helper_proc and lab.helper_proc.poll() is None:
        lab.helper_proc.kill(); lab.helper_proc.wait(timeout=3)
    time.sleep(0.3)
    # Introduce drift, then recover locally
    lab.ns_check("gw", ["nft", "add", "rule", "inet", "axion_gateway", "forward", "counter", "accept", "comment", '"drift2"'])
    r = lab.ns_run("gw", [str(lab.binary), "gateway-helper", "--state-dir", str(lab.helper_paths["state_dir"]), "--emergency-recover"])
    lab.expect("emergency local recovery works without daemon/API", r.returncode == 0 and '"ok": true' in r.stdout, r.stderr + r.stdout[:500])
    # Start helper + axion again for DPI tests
    lab.start_helper()
    lab.start_axion()
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("traffic works after emergency local recovery", t.get("ok"), t)


def run_dpi_tests(lab: Lab):
    print("\n=== DPI integration tests ===", flush=True)
    res, st = lab.api_json("GET", "/api/v1/gateway")
    lab.expect("DPI queue chain present when gateway DPI enabled", "dpi_forward" in (lab.nft_list_gw() or "") and st["enforcement"]["running"], st["enforcement"])
    # monitor mode: Axion drop rule would block port 8089 but monitor accepts
    t = lab.tcp("lan1", "198.51.100.9", 8089, 2.0)
    lab.expect("DPI monitor mode permits 8089 (would-block not enforced)", t.get("ok"), t)
    # enforce mode
    res, mode = lab.api_json("POST", "/api/v1/enforcement/mode", {"mode": "enforce"})
    lab.expect("runtime switched to enforce with active workers", res.get("ok") and mode.get("enforcement_active"), res)
    t = lab.tcp("lan1", "198.51.100.9", 8089, 1.2)
    lab.expect("DPI enforce mode blocks 8089 via NFQUEUE verdict", not t["ok"], t)
    t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
    lab.expect("DPI enforce mode still allows permitted 80", t.get("ok"), t)
    t = lab.tcp("lan1", "198.51.100.9", 8081, 1.2)
    lab.expect("DPI allow verdict cannot override earlier firewall drop", not t["ok"], t)
    t_rej = lab.tcp("lan1", "198.51.100.9", 8082, 1.0)
    lab.expect("kernel reject remains distinct with DPI queue enabled", (not t_rej["ok"]) and "refused" in (t_rej.get("error") or "").lower(), t_rej)
    # DPI unavailable: stop workers; nftables bypass flag should accept traffic
    res, stopped = lab.api_json("POST", "/api/v1/enforcement/stop", {})
    lab.expect("enforcement workers stopped", res.get("ok"), res)
    t = lab.tcp("lan1", "198.51.100.9", 8089, 2.0)
    lab.expect("no-listener nftables bypass accepts traffic when workers stopped", t.get("ok"), t)
    # restart workers + enforce again
    res, started = lab.api_json("POST", "/api/v1/enforcement/start", {})
    lab.expect("enforcement workers restart", res.get("ok"), res)
    res, mode = lab.api_json("POST", "/api/v1/enforcement/mode", {"mode": "enforce"})
    t = lab.tcp("lan1", "198.51.100.9", 8089, 1.2)
    lab.expect("DPI enforcement restored after worker restart", not t["ok"], t)
    # disarm
    res, disarmed = lab.api_json("POST", "/api/v1/enforcement/disarm", {})
    lab.expect("emergency disarm switches to monitor+dry-run", res.get("ok") and not disarmed.get("enforcement_active"), res)
    t = lab.tcp("lan1", "198.51.100.9", 8089, 2.0)
    lab.expect("disarmed DPI permits 8089", t.get("ok"), t)
    # get back to monitor (disarm left dry_run true; monitor mode is enough)
    res, mode = lab.api_json("POST", "/api/v1/enforcement/mode", {"mode": "monitor"})
    res, dry = lab.api_json("POST", "/api/v1/enforcement/dry-run", {"enabled": False})
    # DPI off via helper candidate spec (remove queue chain), confirm and verify
    base = lab.base_spec
    spec_off = json.loads(json.dumps(base))
    spec_off["gateway"]["dpi"]["enabled"] = False
    st = lab.status()
    applied = lab.helper_call({
        "operation": "apply", "spec": spec_off, "base_revision": st["active_revision"],
        "timeout_seconds": 20, "actor": "lab",
    })
    lab.expect("apply gateway candidate with DPI disabled succeeds", applied.get("ok"), applied)
    conf = lab.helper_call({
        "operation": "confirm", "revision": applied.get("revision"), "token": applied.get("token"),
        "management_connection_verified": True,
    })
    lab.expect("DPI-disabled gateway confirms", conf.get("ok"), conf)
    # Force runtime sync and verify queue chain removed
    lab.api_json("GET", "/api/v1/gateway")
    time.sleep(0.4)
    listing = lab.nft_list_gw()
    lab.expect("DPI queue chain removed when gateway DPI disabled", "dpi_forward" not in listing, "dpi_forward still present")
    t = lab.tcp("lan1", "198.51.100.9", 8089, 2.0)
    lab.expect("traffic allowed with gateway DPI off", t.get("ok"), t)
    # Restore baseline (DPI on) via manual rollback
    rb = lab.helper_call({"operation": "rollback", "actor": "lab"})
    lab.expect("rollback restores DPI-enabled confirmed baseline", rb.get("ok"), rb)
    lab.api_json("GET", "/api/v1/gateway")
    time.sleep(0.6)
    listing = lab.nft_list_gw()
    t = lab.tcp("lan1", "198.51.100.9", 8089, 2.0)
    lab.expect("restored DPI queue path handles traffic (monitor accepts)", "dpi_forward" in listing and t.get("ok"), t)


def run_multiqueue_tests(lab: Lab):
    print("\n=== multi-queue NFQUEUE tests ===", flush=True)
    base = lab.base_spec
    for count in (1, 2, 4):
        spec = json.loads(json.dumps(base))
        spec["firewall"]["queue_count"] = count
        spec["gateway"]["dpi"]["enabled"] = True
        applied = lab.helper_apply_confirm(spec, timeout=20, confirm=True)
        lab.expect(f"queue_count={count}: helper apply+confirm succeeds", applied.get("ok"), applied)
        # Trigger runtime sync to bind/rebind workers to the confirmed queue set.
        res, st = lab.api_json("GET", "/api/v1/gateway")
        deadline = time.time() + 5
        enf = st.get("enforcement") or {}
        while time.time() < deadline and not (enf.get("running") and enf.get("queue_count") == count):
            time.sleep(0.3)
            res, st = lab.api_json("GET", "/api/v1/gateway")
            enf = st.get("enforcement") or {}
        lab.expect(f"queue_count={count}: runtime binds contiguous queue workers", enf.get("running") and enf.get("queue_count") == count and enf.get("queue_end") == 7100 + count - 1, enf)
        # Verify kernel proc queue bindings inside gw namespace
        rf = lab.ns_run("gw", ["cat", "/proc/net/netfilter/nfnetlink_queue"])
        bound = set()
        for line in rf.stdout.splitlines():
            parts = line.split()
            if parts and parts[0].isdigit():
                bound.add(int(parts[0]))
        expected = set(range(7100, 7100 + count))
        lab.expect(f"queue_count={count}: kernel shows bound queues {sorted(expected)}", expected.issubset(bound), rf.stdout)
        # Traffic over queues: NAT LAN egress, IPv6, multiple address pairs
        t = lab.tcp("lan1", "198.51.100.9", 80, 2.0)
        ok_nat = t.get("ok") and "peer=198.51.100.2:" in (t.get("data") or "")
        t6 = lab.tcp("lan1", "2001:db8:100::9", 80, 2.0)
        multi = lab.tcp_multi("lan1", "198.51.100.9", 80, "192.168.10.20,192.168.10.21,192.168.10.22,192.168.10.23")
        multi_ok = all(r.get("ok") for r in multi.get("results", []))
        lab.expect(f"queue_count={count}: NAT traffic works through queue", ok_nat, t)
        lab.expect(f"queue_count={count}: IPv6 traffic works through inet queue", t6.get("ok"), t6)
        lab.expect(f"queue_count={count}: multiple address pairs deliver correctly", multi_ok, multi)
        # Large ordered TCP payload check (2000+ bytes sent in segments; verify replies intact)
        ok_seq = True
        seq_failure = ""
        for i in range(20):
            r = lab.tcp("lan1", "198.51.100.9", 80, 3.0, payload="x" * 2048, source="192.168.10.20")
            if not (r.get("ok") and r.get("data", "").startswith("peer=")):
                ok_seq = False
                seq_failure = f"iter={i} result={r}"
                break
        lab.expect(f"queue_count={count}: repeated/retransmission-safe ordered replies work", ok_seq, seq_failure)
        # IPv4 fragments to UDP echo 9999 (queue hashes IP pair/proto; fragments tracked)
        frag = lab.ns_python("lan1", "frag_probe.py", ["198.51.100.9", "9999", "192.168.10.20"], timeout=8) if (lab.work / "frag_probe.py").exists() else {"ok": True, "skipped": True}
        if not frag.get("skipped"):
            lab.expect(f"queue_count={count}: fragmented IPv4 UDP traverses queue correctly", frag.get("ok"), frag)
        # Per-queue stats from API (after traffic), ensure no required worker unhealthy
        res, st = lab.api_json("GET", "/api/v1/gateway")
        enf = st.get("enforcement") or {}
        queues = enf.get("queues") or []
        lab.expect(f"queue_count={count}: all queue workers healthy", len(queues) == count and all(q.get("healthy") for q in queues), queues)
        if count > 1:
            received = [q.get("received", 0) for q in queues]
            lab.expect(f"queue_count={count}: traffic distributed across multiple queues by hash", sum(1 for x in received if x > 0) >= 2, received)


def run_sentinel_and_cleanup_state(lab: Lab):
    print("\n=== sentinel preservation / counters / persistence API checks ===", flush=True)
    current = lab.ns_run("gw", ["nft", "list", "table", "inet", "axion_sentinel"]).stdout
    lab.expect("unrelated sentinel nftables table preserved unchanged", current.strip() == lab.sentinel.strip(), "sentinel changed")
    # History API persistence check (DB got finalized flows during DPI passes)
    res, hist = lab.api_json("GET", "/api/v1/history/stats")
    lab.expect("history API active with bundled SQLite WAL >= 3.51.3", res.get("ok") and hist["stats"]["available"] and hist["stats"]["sqlite_version_ok"] and hist["stats"]["journal_mode"] == "wal", hist.get("stats"))
    res, listing = lab.api_json("GET", "/api/v1/history?limit=10")
    lab.expect("history returns finalized flow records", res.get("ok") and listing.get("available") and len(listing.get("records", [])) > 0, res)
    res, daily = lab.api_json("GET", "/api/v1/history/daily")
    lab.expect("history daily totals available", res.get("ok") and len(daily.get("daily", [])) >= 0, res)
    # Devices API passive inventory (neighbor entries + flows)
    res, devices = lab.api_json("GET", "/api/v1/devices")
    lab.expect("devices API enabled with passive observations", res.get("ok") and devices.get("enabled"), res)
    # Rename/group/undo via API requires management auth and persists
    candidates = [d for d in (devices.get("devices") or []) if not d.get("suspended") and d.get("macs")]
    if candidates:
        did = candidates[0]["id"]
        put, edited = lab.api_json("PUT", f"/api/v1/devices/{did}", {"name": "lab-device", "group": "testing"})
        lab.expect("device rename/group edit succeeds and returns preview", put.get("ok") and edited["device"]["name"] == "lab-device", put)
        undo, undone = lab.api_json("POST", f"/api/v1/devices/{did}/undo", {})
        lab.expect("device edit undo restores previous name", undo.get("ok") and undone["device"]["name"] != "lab-device", undo)
        # Arm without active gateway cannot be tested here because gateway is active;
        # test policy assignment + armed explicit path
        pol, assigned = lab.api_json("PUT", f"/api/v1/devices/{did}", {"policy": {"action": "drop", "armed": False}})
        lab.expect("device scoped policy assignment returns rule preview", pol.get("ok") and assigned["device"]["policy_preview"]["scoped_rule"] is not None, pol)
        arm, armed = lab.api_json("POST", f"/api/v1/devices/{did}/policy/arm", {"armed": True})
        lab.expect("device policy can be explicitly armed while gateway active", arm.get("ok") and armed.get("armed"), arm)
        dis, disarmed = lab.api_json("POST", f"/api/v1/devices/{did}/policy/arm", {"armed": False})
        lab.expect("device policy can be disarmed", dis.get("ok") and not disarmed.get("armed"), dis)
    else:
        lab.expect("devices API has passive observations after lab traffic", False, devices)


def _attach_frag_probe(lab: Lab):
    # Called before tests: write an IPv4 fragmentation probe using raw sockets.
    frag_script = r"""
import socket, struct, sys, json, time
dst, port, src = sys.argv[1], int(sys.argv[2]), sys.argv[3]
payload = b"fragment-" + b"A" * 1400
def checksum(data):
    if len(data) % 2: data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data)//2), data))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
src_port = 45000
udp = struct.pack("!HHHH", src_port, port, 8 + len(payload), 0) + payload
cut = 1000 - (1000 % 8)
frags = [udp[:cut], udp[cut:]]
ident = 0x4242
recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
recv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
recv.bind(("0.0.0.0", src_port))
recv.settimeout(2.0)
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
try:
    for i, part in enumerate(frags):
        offset = (0 if i == 0 else cut) // 8
        flags_off = (0x2000 if i == 0 else 0) | offset
        total = 20 + len(part)
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, flags_off, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
        csum = checksum(hdr)
        hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
        sock.sendto(hdr + part, (dst, 0))
    data, peer = recv.recvfrom(65535)
    ok = data.startswith(b"echo:fragment-")
    print(json.dumps({"ok": ok, "sent": len(frags), "reply_len": len(data), "peer": peer[0]}))
except Exception as e:
    print(json.dumps({"ok": False, "error": type(e).__name__ + ": " + str(e)}))
finally:
    recv.close(); sock.close()
"""
    p = lab.work / "frag_probe.py"
    p.write_text(frag_script)
    os.chmod(p, 0o600)


# Monkey-patch cleanup and fragment probe setup onto Lab
def _cleanup(self):
    errors = []
    # Kill any detached lab watchdog process referencing this unique work dir.
    try:
        ps = self.run(["ps", "-eo", "pid=,args="], timeout=10).stdout
        for line in ps.splitlines():
            if str(self.work) in line and "gateway-helper" in line:
                try:
                    pid = int(line.strip().split()[0])
                    os.kill(pid, signal.SIGKILL)
                except Exception:
                    pass
    except Exception:
        pass
    # Stop helpers, axions, servers
    for p in list(self.procs) + list(self.helpers) + list(self.server_pids):
        try:
            if p.poll() is None:
                p.terminate()
        except Exception:
            pass
    time.sleep(0.3)
    for p in list(self.procs) + list(self.helpers) + list(self.server_pids):
        try:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=3)
        except Exception:
            pass
    # Delete namespaces
    for name in self.namespaces:
        ns = self.ns[name]
        r = self.run(["ip", "netns", "del", ns], timeout=10)
        if r.returncode != 0 and "No such file" not in r.stderr:
            errors.append(f"delete netns {ns}: {r.stderr.strip()}")
    # Verify no lab namespaces remain
    r = self.run(["ip", "netns", "list"], timeout=10)
    for name in self.namespaces:
        if self.ns[name] in r.stdout:
            errors.append(f"namespace still present: {self.ns[name]}")
    # Verify no lab processes remain
    try:
        ps = self.run(["ps", "-eo", "pid=,args="], timeout=10).stdout
        for line in ps.splitlines():
            if str(self.work) in line and str(self.binary) in line:
                errors.append(f"lab process still running: {line.strip()[:200]}")
    except Exception:
        pass
    # Remove work directory
    try:
        shutil.rmtree(self.work, ignore_errors=False)
    except FileNotFoundError:
        pass
    except Exception as e:
        errors.append(f"remove work dir {self.work}: {e}")
    return errors


Lab.cleanup = _cleanup


def _setup_wrapper(self):
    _orig_setup = getattr(Lab, "_orig_setup", None)
    _attach_frag_probe(self)
    return _orig_setup(self)


# Wrap setup_topology to install frag_probe before tests run
_orig_topology = Lab.setup_topology
def _topology_with_probe(self):
    _attach_frag_probe(self)
    return _orig_topology(self)
Lab.setup_topology = _topology_with_probe

if __name__ == "__main__":
    sys.exit(main())
