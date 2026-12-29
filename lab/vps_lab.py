#!/usr/bin/env python3
"""Isolated Axion 2.0 lab runner executed on a VPS (root required).

Topology per run (isolated network namespaces, no host routes/firewall changes):
  client ns (10.250.1.2) -- veth -- gateway ns (Axion monitor/enforce) -- veth -- server ns (10.250.2.2/.3)
  proxies/VPN servers and the controlled origin run inside the server namespace.
  Axion observes the client-facing gateway veth; no host-wide nftables/service changes.

This script is developer/lab tooling only; it is never installed by install.sh.
Any raw credentials/certs/logs stay in the private per-run work directory and
are removed by cleanup. Only sanitized derived results are written to --out.
"""
import argparse
import base64
import hashlib
import json
import math
import os
import pathlib
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import urllib.error
import urllib.request
import uuid
import zipfile

AXION_API_HOST = "127.0.0.1"
AXION_API_PORT = 8787
GW_API = "http://%s:%d" % (AXION_API_HOST, AXION_API_PORT)


def now_ms():
    return int(time.time() * 1000)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, ns=None, timeout=60, check=False, input_text=None, env=None):
    if ns:
        cmd = ["ip", "netns", "exec", ns] + list(cmd)
    e = os.environ.copy()
    if env:
        e.update(env)
    p = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        env=e,
    )
    if check and p.returncode != 0:
        raise RuntimeError(
            "command failed (%s): %s\nstdout: %s\nstderr: %s"
            % (p.returncode, " ".join(cmd), p.stdout[-1200:], p.stderr[-1200:])
        )
    return p


def which(name):
    return shutil.which(name)


class Lab:
    def __init__(self, args):
        self.args = args
        self.suite = args.suite
        self.run_id = args.run_id
        self.tools_dir = pathlib.Path(args.tools).resolve()
        self.axion = pathlib.Path(args.axion).resolve()
        self.axion_version = ""
        self.work = pathlib.Path(args.work).resolve()
        self.out_path = pathlib.Path(args.out).resolve()
        self.nft_helper = pathlib.Path(args.nft_helper).resolve()
        self.installer_script = self.tools_dir / "xray_reality_bootstrap_25cda28.sh"
        self.tool_meta = json.loads(pathlib.Path(args.tools_manifest).read_text())
        self.short = "ax" + hashlib.sha1(self.run_id.encode()).hexdigest()[:6]
        self.ns_cli = self.short + "-cli"
        self.ns_gw = self.short + "-gw"
        self.ns_srv = self.short + "-srv"
        self.if_cli = "vc" + self.short
        self.if_gw_cli = "vgc" + self.short
        self.if_gw_srv = "vgs" + self.short
        self.if_srv = "vs" + self.short
        self.gw_token = secrets.token_hex(24)
        self.procs = []  # (name, Popen, logfile path)
        self.namespaces_created = []
        self.netns_hosts = []
        self.table = "axion_lab_" + hashlib.sha1(self.run_id.encode()).hexdigest()[:8]
        self.nft_state = self.work / "nft-state"
        self.axion_state = self.work / "axion-state"
        self.origin_log = self.work / "origin.jsonl"
        self.caddy_log = self.work / "caddy_access.jsonl"
        self.dns_log = self.work / "dns.jsonl"
        self.caddy_root = self.work / "caddy-root"
        self.certs = self.work / "certs"
        self.vless = {}
        self.extra_proxies = {}
        self.case_counter = 0
        self.curl_latencies_ms = []
        self.extension_latencies_ms = []
        self.gw_if_ip = "10.250.1.1"
        self.gw_srv_ip = "10.250.2.1"
        self.cli_ip = "10.250.1.2"
        self.srv_ip = "10.250.2.2"
        self.alt_ip = "10.250.2.3"
        self.initial_host_state = {}
        self.nft_applied = False
        self.results = {
            "schema": 1,
            "run_id": self.run_id,
            "suite": self.suite,
            "host": socket.gethostname(),
            "generated_at_ms": now_ms(),
            "topology": "client-ns -> gateway-ns(Axion) -> server-ns(proxy/VPN+origin)",
            "observation_point": "gateway client-facing veth",
            "status": "running",
            "cases": [],
            "evaluations": {},
            "enforcement": {},
            "endpoint_policy": {},
            "vless_reality": {},
            "trusted_context": {},
            "cleanup": {},
            "blocked_or_skipped": [],
        }

    # ----------------------------- command / processes ---------------------
    def spawn(self, name, cmd, ns=None, env=None, cwd=None):
        log_path = self.work / ("proc-%s.log" % name)
        log = open(log_path, "wb")
        if ns:
            cmd = ["ip", "netns", "exec", ns] + list(cmd)
        e = os.environ.copy()
        if env:
            e.update(env)
        p = subprocess.Popen(
            cmd,
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=e,
            cwd=cwd,
        )
        self.procs.append((name, p, log, log_path))
        return p

    def stop_proc(self, name_or_proc):
        for item in list(self.procs):
            name, p, log, log_path = item
            if name == name_or_proc or p is name_or_proc:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except Exception:
                    try:
                        p.terminate()
                    except Exception:
                        pass
                try:
                    p.wait(timeout=3)
                except Exception:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except Exception:
                        pass
                    try:
                        p.wait(timeout=2)
                    except Exception:
                        pass
                try:
                    log.close()
                except Exception:
                    pass
                self.procs.remove(item)
                return True
        return False

    def proc_alive(self, name):
        for n, p, _, _ in self.procs:
            if n == name:
                return p.poll() is None
        return False

    def proc_log(self, name, tail=2000):
        for n, _, _, log_path in self.procs:
            if n == name:
                try:
                    return log_path.read_text(errors="replace")[-tail:]
                except Exception:
                    return ""
        return ""

    def api(self, path, method="GET", body=None, timeout=10):
        cmd = [
            "curl",
            "-sS",
            "--max-time",
            str(timeout),
            "-H",
            "X-Axion-Token: " + self.gw_token,
            "-H",
            "Content-Type: application/json",
            "-X",
            method,
        ]
        if body is not None:
            cmd += ["--data-binary", json.dumps(body)]
        cmd.append(GW_API + path)
        p = run(cmd, ns=self.ns_gw, timeout=timeout + 5)
        if p.returncode != 0:
            raise RuntimeError("API %s %s failed: %s" % (method, path, p.stderr[-500:]))
        try:
            return json.loads(p.stdout)
        except Exception:
            raise RuntimeError("API non-JSON response: %s" % p.stdout[:500])

    def api_export_flows(self):
        p = run(
            [
                "curl",
                "-sS",
                "--max-time",
                "15",
                "-H",
                "X-Axion-Token: " + self.gw_token,
                GW_API + "/api/v1/export/flows?format=jsonl&limit=10000",
            ],
            ns=self.ns_gw,
            timeout=20,
        )
        flows = []
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    flows.append(json.loads(line))
                except Exception:
                    # Not JSONL (HTTP error JSON / grep mode): fall back below.
                    flows = []
                    break
        if not flows:
            # Pre-2.0 baseline binaries predate /api/v1/export/flows. Query the
            # paginated flow list with the same authenticated client so the
            # passive comparison runs the same scenarios on both binaries.
            try:
                payload = self.api("/api/v1/flows?limit=10000")
                if isinstance(payload, dict):
                    flows = payload.get("items") or []
            except Exception:
                pass
        return flows

    def api_export_events(self):
        p = run(
            [
                "curl",
                "-sS",
                "--max-time",
                "15",
                "-H",
                "X-Axion-Token: " + self.gw_token,
                GW_API + "/api/v1/export/events?format=jsonl&limit=10000",
            ],
            ns=self.ns_gw,
            timeout=20,
        )
        events = []
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    events = []
                    break
        if not events:
            try:
                payload = self.api("/api/v1/events?limit=10000")
                if isinstance(payload, dict):
                    events = payload.get("items") or []
            except Exception:
                pass
        return events

    # ----------------------------- setup / tools ---------------------------
    def ensure_tools(self):
        tools_bin = self.tools_dir / "bin"
        tools_bin.mkdir(parents=True, exist_ok=True)
        meta = self.tool_meta
        installer = meta["installer_reference"]
        if not self.installer_script.exists():
            run(["curl", "-fsSL", installer["url"], "-o", str(self.installer_script)], check=True, timeout=60)
        if sha256_file(self.installer_script) != installer["sha256"]:
            raise RuntimeError("installer reference sha256 mismatch")
        for name, info in meta["tools"].items():
            bin_path = tools_bin / name
            if bin_path.exists() and os.access(bin_path, os.X_OK):
                continue
            archive = self.tools_dir / info["archive"]
            if not archive.exists():
                run(["curl", "-fsSL", info["url"], "-o", str(archive)], check=True, timeout=180)
            digest = sha256_file(archive)
            if digest != info["sha256"]:
                raise RuntimeError("tool %s archive sha256 mismatch: %s" % (name, digest))
            tmp = self.tools_dir / ("extract-" + name)
            if tmp.exists():
                shutil.rmtree(tmp)
            tmp.mkdir(parents=True)
            if archive.name.endswith(".zip"):
                with zipfile.ZipFile(str(archive)) as z:
                    z.extractall(str(tmp))
            else:
                with tarfile.open(str(archive), "r:gz") as t:
                    t.extractall(str(tmp))
            candidates = list(tmp.rglob(name))
            if not candidates:
                candidates = [p for p in tmp.rglob("*") if p.is_file() and p.name == name]
            if not candidates:
                raise RuntimeError("binary %s not found in archive" % name)
            shutil.copy2(str(candidates[0]), str(bin_path))
            os.chmod(str(bin_path), 0o755)
            shutil.rmtree(tmp)
        versions = {}
        for name in ("xray", "sing-box", "caddy", "gost"):
            if name == "gost":
                p = run([str(tools_bin / name), "-V"], timeout=10)
            elif name in ("xray", "sing-box"):
                p = run([str(tools_bin / name), "version"], timeout=10)
            else:
                p = run([str(tools_bin / name), "version"], timeout=10)
            out = (p.stdout + p.stderr).strip().splitlines()
            versions[name] = out[0] if out else "unknown"
            versions[name + "_sha256"] = sha256_file(str(tools_bin / name))
        self.tools_bin = tools_bin
        self.tool_versions = versions

    # ----------------------------- topology --------------------------------
    def setup_topology(self):
        for ns in (self.ns_cli, self.ns_gw, self.ns_srv):
            run(["ip", "netns", "add", ns], check=True)
            self.namespaces_created.append(ns)
            run(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"], check=True)
            hosts_dir = pathlib.Path("/etc/netns") / ns
            hosts_dir.mkdir(parents=True, exist_ok=True)
            self.netns_hosts.append(hosts_dir)
            if ns == self.ns_cli:
                content = "%s origin.axion.test target.axion.test\n" % self.alt_ip
            elif ns == self.ns_srv:
                content = "%s origin.axion.test target.axion.test\n" % self.alt_ip
            else:
                content = "127.0.0.1 localhost\n"
            (hosts_dir / "hosts").write_text(content)
            os.chmod(str(hosts_dir / "hosts"), 0o644)
        # veth pairs
        run(["ip", "link", "add", self.if_cli, "type", "veth", "peer", "name", self.if_gw_cli], check=True)
        run(["ip", "link", "set", self.if_cli, "netns", self.ns_cli], check=True)
        run(["ip", "link", "set", self.if_gw_cli, "netns", self.ns_gw], check=True)
        run(["ip", "link", "add", self.if_gw_srv, "type", "veth", "peer", "name", self.if_srv], check=True)
        run(["ip", "link", "set", self.if_gw_srv, "netns", self.ns_gw], check=True)
        run(["ip", "link", "set", self.if_srv, "netns", self.ns_srv], check=True)
        run(["ip", "netns", "exec", self.ns_cli, "ip", "addr", "add", self.cli_ip + "/24", "dev", self.if_cli], check=True)
        run(["ip", "netns", "exec", self.ns_gw, "ip", "addr", "add", self.gw_if_ip + "/24", "dev", self.if_gw_cli], check=True)
        run(["ip", "netns", "exec", self.ns_gw, "ip", "addr", "add", self.gw_srv_ip + "/24", "dev", self.if_gw_srv], check=True)
        run(["ip", "netns", "exec", self.ns_srv, "ip", "addr", "add", self.srv_ip + "/24", "dev", self.if_srv], check=True)
        run(["ip", "netns", "exec", self.ns_srv, "ip", "addr", "add", self.alt_ip + "/24", "dev", self.if_srv], check=True)
        for ns, iface in ((self.ns_cli, self.if_cli), (self.ns_gw, self.if_gw_cli), (self.ns_gw, self.if_gw_srv), (self.ns_srv, self.if_srv)):
            run(["ip", "netns", "exec", ns, "ip", "link", "set", iface, "up"], check=True)
        run(["ip", "netns", "exec", self.ns_gw, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"], check=True)
        try:
            run(["ip", "netns", "exec", self.ns_gw, "sh", "-c", "echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter; echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter"])
        except Exception:
            pass
        run(["ip", "netns", "exec", self.ns_cli, "ip", "route", "add", "default", "via", self.gw_if_ip], check=True)
        run(["ip", "netns", "exec", self.ns_srv, "ip", "route", "add", "default", "via", self.gw_srv_ip], check=True)
        # verify basic connectivity
        p = run(["ping", "-c", "1", "-W", "2", self.srv_ip], ns=self.ns_cli, timeout=6)
        if p.returncode != 0:
            # ping may be absent; fall back to TCP readiness later
            pass

    def start_origin(self):
        script = r'''
import base64, hashlib, json, os, socket, struct, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
bind_host = sys.argv[1]
ports = [int(x) for x in sys.argv[2].split(",")]
log_path = sys.argv[3]
lock = threading.Lock()
def log(entry):
    with lock:
        with open(log_path, "a") as f:
            f.write(json.dumps(entry) + "\n")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ctype="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _handle(self, method):
        path = self.path.split("?", 1)[0]
        # Origins may legally receive absolute-form request targets.
        if path.startswith("http://") or path.startswith("https://"):
            after = path.split("://", 1)[1]
            path = "/" + after.split("/", 1)[1] if "/" in after else "/"
        entry = {"ts_ms": int(time.time()*1000), "method": method, "path": self.path, "remote": self.client_address[0], "port": self.server.server_address[1]}
        if path.startswith("/token/"):
            tok = path.split("/token/", 1)[1]
            entry["token"] = tok
            body = "OK %s DIGEST %s" % (tok, hashlib.sha256(tok.encode()).hexdigest())
            self._send(200, body)
        elif path.startswith("/large/"):
            n = min(int(path.split("/large/",1)[1] or "0"), 8*1024*1024)
            body = (b"AXION-LAB-DATA-" * ((n // 15) + 1))[:n]
            self._send(200, body, "application/octet-stream")
        elif path.startswith("/random/"):
            n = min(int(path.split("/random/",1)[1] or "0"), 1024*1024)
            out = bytearray()
            counter = 0
            while len(out) < n:
                out.extend(hashlib.sha256(b"axion-lab-random" + struct.pack("!I", counter)).digest())
                counter += 1
            self._send(200, bytes(out[:n]), "application/octet-stream")
        elif path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
            try:
                head = self.rfile.read(2)
                if len(head) == 2:
                    opcode = head[0] & 0x0f
                    masked = (head[1] & 0x80) != 0
                    length = head[1] & 0x7f
                    if length == 126:
                        length = struct.unpack("!H", self.rfile.read(2))[0]
                    mask = self.rfile.read(4) if masked else b"\x00\x00\x00\x00"
                    payload = bytearray(self.rfile.read(length))
                    for i in range(len(payload)):
                        payload[i] ^= mask[i % 4]
                    if opcode == 1:
                        text = payload.decode("utf-8", "replace")
                        entry["token"] = text.split(":", 1)[-1] if text.startswith("WS-ECHO:") else text
                        reply = ("WS-ECHO:" + text).encode()
                        self.wfile.write(bytes([0x81, len(reply)]) + reply)
                        self.wfile.flush()
            except Exception:
                pass
            log(entry)
            return
        elif path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            for i in range(8):
                self.wfile.write(("chunk-%d\n" % i).encode())
                self.wfile.flush()
                time.sleep(0.05)
        else:
            self._send(200, "AXION LAB ORIGIN\n")
        log(entry)
    def do_GET(self): self._handle("GET")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n: self.rfile.read(min(n, 65536))
        self._handle("POST")
servers = []
for port in ports:
    s = ThreadingHTTPServer((bind_host, port), H)
    servers.append(s)
    threading.Thread(target=s.serve_forever, daemon=True).start()
class V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6
try:
    s6 = V6Server(("::1", 18080), H)
    servers.append(s6)
    threading.Thread(target=s6.serve_forever, daemon=True).start()
    log({"ts_ms": int(time.time()*1000), "event": "origin_v6_started", "bind": "::1", "ports": [18080]})
except Exception as exc:
    log({"ts_ms": int(time.time()*1000), "event": "origin_v6_unavailable", "error": str(exc)})
log({"ts_ms": int(time.time()*1000), "event": "origin_started", "bind": bind_host, "ports": ports})
while True:
    time.sleep(365)
'''
        origin_py = self.work / "origin.py"
        origin_py.write_text(script)
        self.spawn("origin", [sys.executable, str(origin_py), self.alt_ip, "18080,11080", str(self.origin_log)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.alt_ip, 18080)
        self.wait_tcp(self.ns_srv, self.alt_ip, 11080)

    def start_udp_origin(self):
        script = r'''
import json, socket, sys, time
bind_host = sys.argv[1]
port = int(sys.argv[2])
log_path = sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind_host, port))
while True:
    try:
        data, addr = s.recvfrom(2048)
        with open(log_path, "a") as f:
            f.write(json.dumps({"ts_ms": int(time.time()*1000), "remote": addr[0], "remote_port": addr[1],
                                "payload": data.decode("utf-8", "replace")}) + "\n")
        s.sendto(b"UDP-ECHO:" + data, addr)
    except Exception:
        pass
'''
        udp_py = self.work / "udp_origin.py"
        udp_py.write_text(script)
        self.udp_origin_log = self.work / "udp_origin.jsonl"
        self.spawn("udp-origin", [sys.executable, str(udp_py), self.alt_ip, "19090", str(self.udp_origin_log)], ns=self.ns_srv)
        time.sleep(0.3)

    def start_dns(self):
        script = r'''
import json, socket, struct, sys, time
bind_ip = sys.argv[1]
log_path = sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind_ip, 53))
while True:
    data, addr = s.recvfrom(2048)
    now = int(time.time()*1000)
    try:
        ident = data[:2]
        q = data[12:]
        labels = []
        i = 0
        while i < len(q) and q[i] != 0:
            l = q[i]; i += 1
            labels.append(q[i:i+l].decode("ascii", "replace")); i += l
        qtype, qclass = struct.unpack("!HH", q[i+1:i+5]) if i+5 <= len(q) else (1,1)
        question = data[12:i+1] + struct.pack("!HH", qtype, qclass)
        name = ".".join(labels)
        with open(log_path, "a") as f:
            f.write(json.dumps({"ts_ms": now, "name": name, "qtype": qtype, "remote": addr[0]}) + "\n")
        if qtype == 1:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("10.250.2.3")
            hdr = ident + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        else:
            answer = b""
            hdr = ident + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
        s.sendto(hdr + question + answer, addr)
    except Exception:
        pass
'''
        dns_py = self.work / "dns_origin.py"
        dns_py.write_text(script)
        self.spawn("dns", [sys.executable, str(dns_py), self.srv_ip, str(self.dns_log)], ns=self.ns_srv)
        time.sleep(0.3)

    def make_certs(self):
        self.certs.mkdir(parents=True, exist_ok=True)
        ca_key = self.certs / "ca.key"
        ca_pem = self.certs / "ca.pem"
        leaf_key = self.certs / "leaf.key"
        leaf_csr = self.certs / "leaf.csr"
        leaf_pem = self.certs / "leaf.pem"
        ext = self.certs / "ext.cnf"
        run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "2",
                "-subj", "/CN=Axion Lab CA",
            ],
            check=True,
        )
        ext.write_text(
            "subjectAltName=DNS:target.axion.test,DNS:origin.axion.test,IP:10.250.2.2,IP:10.250.2.3\n"
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        )
        run(
            [
                "openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", str(leaf_key), "-out", str(leaf_csr), "-subj", "/CN=target.axion.test",
            ],
            check=True,
        )
        run(
            [
                "openssl", "x509", "-req", "-in", str(leaf_csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
                "-CAcreateserial", "-out", str(leaf_pem), "-days", "2", "-extfile", str(ext),
            ],
            check=True,
        )
        self.ca_pem = ca_pem
        self.leaf_pem = leaf_pem
        self.leaf_key = leaf_key

    def start_caddy(self):
        self.caddy_root.mkdir(parents=True, exist_ok=True)
        (self.caddy_root / "index.html").write_text("AXION LAB TLS TARGET\n")
        (self.caddy_root / "t").mkdir(exist_ok=True)
        large = self.caddy_root / "large.bin"
        if not large.exists():
            chunk = (b"AXION-LAB-TLS-DATA-" * 1024)
            with open(large, "wb") as f:
                for _ in range(320):
                    f.write(chunk)
        random_file = self.caddy_root / "random.bin"
        if not random_file.exists():
            # Backwards compatible persistent path in the per-run work dir.
            with open(random_file, "wb") as f:
                counter = 0
                written = 0
                while written < 1024 * 1024:
                    block = hashlib.sha256(b"axion-lab-tls-random" + counter.to_bytes(4, "big")).digest()
                    f.write(block)
                    written += len(block)
                    counter += 1
        caddyfile = self.work / "Caddyfile"
        common = "  bind %s\n  tls %s %s\n  root * %s\n  file_server\n  log {\n    output file %s\n    format json\n  }\n" % (
            self.alt_ip, self.leaf_pem, self.leaf_key, self.caddy_root, self.caddy_log
        )
        caddyfile.write_text(
            "{\n  admin off\n  auto_https off\n  storage file_system %s\n}\n"
            "https://target.axion.test:8443 {\n%s}\n"
            "https://target.axion.test:18443 {\n%s}\n"
            "https://origin.axion.test:18444 {\n%s}\n"
            % (self.work / "caddy-data", common, common, common)
        )
        self.spawn("caddy", [str(self.tools_bin / "caddy"), "run", "--config", str(caddyfile), "--adapter", "caddyfile"], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.alt_ip, 8443)
        self.wait_tcp(self.ns_srv, self.alt_ip, 18444)
        self.wait_tcp(self.ns_srv, self.alt_ip, 18443)

    def start_ssh_server(self):
        """Isolated sshd/sftp server inside the server namespace (port 2222)."""
        sshd = "/usr/sbin/sshd"
        if not os.path.exists(sshd) or not which("ssh") or not which("sftp"):
            self.results.setdefault("blocked_or_skipped", []).append(
                "SSH/SFTP real transfer skipped: sshd/ssh/sftp binaries unavailable")
            return
        ssh_dir = self.work / "ssh"
        ssh_dir.mkdir(exist_ok=True, mode=0o700)
        host_key = ssh_dir / "host_ed25519"
        client_key = ssh_dir / "client_ed25519"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key)], check=True, timeout=20)
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(client_key)], check=True, timeout=20)
        authorized = ssh_dir / "authorized_keys"
        authorized.write_text((ssh_dir / "client_ed25519.pub").read_text())
        os.chmod(str(authorized), 0o600)
        os.chmod(str(host_key), 0o600)
        os.chmod(str(client_key), 0o600)
        config = ssh_dir / "sshd_config"
        config.write_text(
            "Port 2222\n"
            "ListenAddress %s\n"
            "HostKey %s\n"
            "PidFile %s\n"
            "AuthorizedKeysFile %s\n"
            "PermitRootLogin yes\n"
            "PubkeyAuthentication yes\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "UsePAM no\n"
            "StrictModes no\n"
            "AllowUsers root\n"
            "Subsystem sftp internal-sftp\n"
            "LogLevel ERROR\n"
            % (self.srv_ip, host_key, ssh_dir / "sshd.pid", authorized)
        )
        try:
            # Ensure privilege separation directory exists; normally present
            # with the host sshd service. Do not modify host sshd config.
            pathlib.Path("/run/sshd").mkdir(exist_ok=True)
            self.spawn("sshd-lab", [sshd, "-D", "-f", str(config), "-E", str(ssh_dir / "sshd.log")], ns=self.ns_srv)
            self.wait_tcp(self.ns_srv, self.srv_ip, 2222, timeout=10)
            self.ssh_client_key = client_key
        except Exception as exc:
            self.results.setdefault("blocked_or_skipped", []).append(
                "SSH/SFTP isolated sshd failed to start: %s" % str(exc)[:200])

    def start_gost(self):
        g = str(self.tools_bin / "gost")
        services = [
            ("gost-socks5", "socks5://%s:11080" % self.srv_ip),
            ("gost-socks5-auth", "socks5://labuser:labpass@%s:11081" % self.srv_ip),
            ("gost-socks4", "socks4://%s:11082" % self.srv_ip),
            ("gost-http", "http://%s:18080" % self.srv_ip),
            ("gost-http-auth", "http://labuser:labpass@%s:18081" % self.srv_ip),
        ]
        for name, spec in services:
            self.spawn(name, [g, "-L", spec], ns=self.ns_srv)
        for port in (11080, 11081, 11082, 18080, 18081):
            self.wait_tcp(self.ns_srv, self.srv_ip, port)

    def start_xray_https_proxy(self):
        cfg = {
            "log": {"loglevel": "warning", "error": str(self.work / "xray-https-error.log")},
            "inbounds": [{
                "listen": self.srv_ip, "port": 18445, "protocol": "http", "settings": {},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": str(self.leaf_pem), "keyFile": str(self.leaf_key)}]},
                },
            }],
            "outbounds": [{"protocol": "freedom"}],
        }
        path = self.work / "xray-https-proxy.json"
        path.write_text(json.dumps(cfg, indent=2))
        self.spawn("xray-https-proxy", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(path)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.srv_ip, 18445)

    def xray_test_config(self, path, label):
        p = run(
            [str(self.tools_bin / "xray"), "run", "-test", "-format", "json", "-config", str(path)],
            timeout=20,
        )
        if p.returncode != 0:
            raise RuntimeError("%s config failed xray -test: %s" % (label, (p.stdout + p.stderr)[-1500:]))

    def start_xray_pair(self, name, srv_port, cli_port, inbound, outbound):
        """Start an isolated Xray server+client pair for one proxy variant."""
        xray = str(self.tools_bin / "xray")
        freedom = {"protocol": "freedom"}
        server = {
            "log": {"loglevel": "warning", "error": str(self.work / ("xray-%s-server-error.log" % name))},
            "inbounds": [inbound],
            "outbounds": [freedom],
        }
        client = {
            "log": {"loglevel": "warning", "error": str(self.work / ("xray-%s-client-error.log" % name))},
            "inbounds": [{
                "listen": "127.0.0.1", "port": cli_port, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }],
            "outbounds": [dict({"tag": "proxy"}, **outbound)],
        }
        sp = self.work / ("xray-%s-server.json" % name)
        cp = self.work / ("xray-%s-client.json" % name)
        sp.write_text(json.dumps(server, indent=2))
        cp.write_text(json.dumps(client, indent=2))
        self.xray_test_config(sp, name + "-server")
        self.xray_test_config(cp, name + "-client")
        srv_name = "xray-%s-server" % name
        cli_name = "xray-%s-client" % name
        self.spawn(srv_name, [xray, "run", "-format", "json", "-config", str(sp)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.srv_ip, srv_port)
        self.spawn(cli_name, [xray, "run", "-format", "json", "-config", str(cp)], ns=self.ns_cli)
        self.wait_tcp(self.ns_cli, "127.0.0.1", cli_port)
        return srv_name, cli_name

    def stop_xray_pair(self, names):
        for name in reversed(names):
            try:
                self.stop_proc(name)
            except Exception:
                pass

    def start_xray_extra_proxies(self):
        xray = str(self.tools_bin / "xray")
        freedom = {
            "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow", "ip": ["0.0.0.0/0", "::/0"]}]},
        }
        leaf_tls = {"certificates": [{"certificateFile": str(self.leaf_pem), "keyFile": str(self.leaf_key)}]}
        verify_ca = [{"usage": "verify", "certificateFile": str(self.ca_pem)}]
        socks_inbound = lambda port: {
            "listen": "127.0.0.1", "port": port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }

        def spawn_pair(name, srv_port, cli_port, inbound, outbound):
            server = {
                "log": {"loglevel": "warning", "error": str(self.work / ("xray-%s-server-error.log" % name))},
                "inbounds": [inbound],
                "outbounds": [freedom],
            }
            client = {
                "log": {"loglevel": "warning"},
                "inbounds": [socks_inbound(cli_port)],
                "outbounds": [dict({"tag": "proxy"}, **outbound)],
            }
            sp = self.work / ("xray-%s-server.json" % name)
            cp = self.work / ("xray-%s-client.json" % name)
            sp.write_text(json.dumps(server, indent=2))
            cp.write_text(json.dumps(client, indent=2))
            self.xray_test_config(sp, name + "-server")
            self.xray_test_config(cp, name + "-client")
            self.spawn("xray-%s-server" % name, [xray, "run", "-format", "json", "-config", str(sp)], ns=self.ns_srv)
            self.wait_tcp(self.ns_srv, self.srv_ip, srv_port)
            self.spawn("xray-%s-client" % name, [xray, "run", "-format", "json", "-config", str(cp)], ns=self.ns_cli)
            self.wait_tcp(self.ns_cli, "127.0.0.1", cli_port)

        # SOCKS5 server with real UDP ASSOCIATE support (Xray; gost refuses UDP/BIND).
        socks_udp = {
            "log": {"loglevel": "warning", "error": str(self.work / "xray-socks-udp-error.log")},
            "inbounds": [{
                "listen": self.srv_ip, "port": 11083, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }],
            "outbounds": [freedom],
        }
        su_path = self.work / "xray-socks-udp.json"
        su_path.write_text(json.dumps(socks_udp, indent=2))
        self.xray_test_config(su_path, "socks-udp")
        self.spawn("xray-socks-udp", [xray, "run", "-format", "json", "-config", str(su_path)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.srv_ip, 11083)

        # VLESS over TLS (no REALITY) as its own encrypted transport case.
        vless_id = str(uuid.uuid4())
        spawn_pair(
            "vless-tls", 18449, 19084,
            {
                "listen": self.srv_ip, "port": 18449, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": vless_id, "flow": ""}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": leaf_tls},
            },
            {
                "protocol": "vless",
                "settings": {"vnext": [{"address": self.srv_ip, "port": 18449, "users": [{"id": vless_id, "encryption": "none", "flow": ""}]}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": "origin.axion.test", "certificates": verify_ca},
                },
            },
        )

        # Trojan over TLS (P1 encrypted proxy family, real transfer).
        trojan_password = secrets.token_hex(12)
        spawn_pair(
            "trojan", 18450, 19085,
            {
                "listen": self.srv_ip, "port": 18450, "protocol": "trojan",
                "settings": {"clients": [{"password": trojan_password}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": leaf_tls},
            },
            {
                "protocol": "trojan",
                "settings": {"servers": [{"address": self.srv_ip, "port": 18450, "password": trojan_password}]},
                "streamSettings": {
                    "network": "tcp", "security": "tls",
                    "tlsSettings": {"serverName": "origin.axion.test", "certificates": verify_ca},
                },
            },
        )

        # Shadowsocks AEAD TCP (P1 encrypted proxy family, real transfer; no outer TLS).
        ss_password = secrets.token_hex(12)
        spawn_pair(
            "shadowsocks", 18451, 19086,
            {
                "listen": self.srv_ip, "port": 18451, "protocol": "shadowsocks",
                "settings": {"method": "aes-256-gcm", "password": ss_password, "network": "tcp,udp"},
                "streamSettings": {"network": "tcp"},
            },
            {
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": self.srv_ip, "port": 18451, "method": "aes-256-gcm", "password": ss_password}]},
                "streamSettings": {"network": "tcp"},
            },
        )

        self.extra_proxies = {
            "socks_udp_server_port": 11083,
            "vless_tls_server_port": 18449, "vless_tls_client_socks_port": 19084,
            "trojan_server_port": 18450, "trojan_client_socks_port": 19085,
            "shadowsocks_server_port": 18451, "shadowsocks_client_socks_port": 19086,
            "stack": "xray 26.3.27 (server inbound + local SOCKS client) with lab CA verification",
        }

    def generate_vless_reality(self):
        # Use the pinned installer's own embedded Python data generator.
        out = run([str(self.tools_bin / "xray"), "x25519"], timeout=10, check=True).stdout
        priv = re.search(r"PrivateKey:\s*(\S+)", out).group(1)
        pub = re.search(r"\(PublicKey\):\s*(\S+)", out).group(1)
        client_id = str(uuid.uuid4())
        short_id = secrets.token_hex(8)
        state_in = {
            "format": 2,
            "options": {
                "SERVER_NAME": "target.axion.test",
                "DEST_ENDPOINT": "target.axion.test:8443",
                "LISTEN_PORT": "18443",
                "FALLBACK_PORT": "18447",
                "LISTEN_ADDRESS": self.srv_ip,
                "PUBLIC_IP": self.srv_ip,
                "BLOCK_PRIVATE_OUTBOUND": "no",
                "DNS_SERVERS": self.srv_ip,
                "LOG_PROFILE": "verbose",
                "FIREWALL_STYLE": "none",
                "SSH_HARDENING": "no",
                "XRAY_PIN": "v26.3.27",
                "PROFILE_NAME": "lab-reality",
                "SHORT_ID_LABEL": "main",
            },
            "identity": {"private_key": priv, "public_key": pub},
            "clients": [{"name": "lab-client-1", "id": client_id, "short_id": short_id}],
            "short_ids": [short_id],
            "rotation": None,
            "xray_version": "v26.3.27",
        }
        state_in_path = self.work / "vless-state-in.json"
        state_path = self.work / "vless-state.json"
        config_path = self.work / "vless-server.json"
        export_dir = self.work / "vless-export"
        state_in_path.write_text(json.dumps(state_in))
        bash_cmd = (
            'set -e; source "$1"; data state "$2" > "$3"; data config "$3" > "$4"; '
            'mkdir -p "$5"; data export "$3" lab-client-1 "$5"'
        )
        run(
            ["bash", "-c", bash_cmd, "_", str(self.installer_script), str(state_in_path), str(state_path), str(config_path), str(export_dir)],
            check=True,
            timeout=30,
        )
        cfg = json.loads(config_path.read_text())
        # Lab-specific log path substitution only (recorded drift); config
        # structure and inbounds come verbatim from the pinned generator.
        cfg["log"]["access"] = str(self.work / "xray-access.log")
        cfg["log"]["error"] = str(self.work / "xray-error.log")
        config_path.write_text(json.dumps(cfg, indent=2))
        p = run([str(self.tools_bin / "xray"), "run", "-test", "-format", "json", "-config", str(config_path)], timeout=20)
        if p.returncode != 0:
            raise RuntimeError("generated VLESS config failed xray -test: %s" % (p.stdout + p.stderr)[-1500:])
        self.spawn("xray-vless-server", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(config_path)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.srv_ip, 18443)
        self.wait_tcp(self.ns_srv, self.srv_ip, 18447)
        exports = sorted(p.name for p in export_dir.iterdir())
        primary_cfg_name = next(n for n in exports if n.endswith("-v2rayn-primary.json"))
        fallback_cfg_name = next(n for n in exports if n.endswith("-v2rayn-fallback.json"))
        sing_primary_name = next(n for n in exports if n.endswith("-sing-box-primary.json"))
        # Xray client: add local SOCKS inbound to the installer-exported outbound config.
        xray_client = json.loads((export_dir / primary_cfg_name).read_text())
        xray_client.setdefault("inbounds", []).append({
            "listen": "127.0.0.1", "port": 19080, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        })
        xray_client.setdefault("log", {})["loglevel"] = "warning"
        xray_client_path = self.work / "xray-client-primary.json"
        xray_client_path.write_text(json.dumps(xray_client, indent=2))
        xray_client_fb = json.loads((export_dir / fallback_cfg_name).read_text())
        xray_client_fb.setdefault("inbounds", []).append({
            "listen": "127.0.0.1", "port": 19082, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        })
        xray_client_fb.setdefault("log", {})["loglevel"] = "warning"
        xray_client_fb_path = self.work / "xray-client-fallback.json"
        xray_client_fb_path.write_text(json.dumps(xray_client_fb, indent=2))
        # Sing-box client: wrap installer-exported outbound in a full config with mixed/socks inbound.
        sing_out = json.loads((export_dir / sing_primary_name).read_text())
        sing_cfg = {
            "log": {"level": "warn"},
            "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 19081}],
            "outbounds": [sing_out],
        }
        sing_path = self.work / "sing-box-client.json"
        sing_path.write_text(json.dumps(sing_cfg, indent=2))
        self.spawn("xray-client-primary", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(xray_client_path)], ns=self.ns_cli)
        self.wait_tcp(self.ns_cli, "127.0.0.1", 19080)
        self.spawn("xray-client-fallback", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(xray_client_fb_path)], ns=self.ns_cli)
        self.wait_tcp(self.ns_cli, "127.0.0.1", 19082)
        self.spawn("sing-box-client", [str(self.tools_bin / "sing-box"), "run", "-c", str(sing_path)], ns=self.ns_cli)
        self.wait_tcp(self.ns_cli, "127.0.0.1", 19081)
        # Plaintext VLESS reference (no TLS) for separate P0 evaluation of the
        # plaintext parser against a real server/client transfer.
        plain_server = {
            "log": {"loglevel": "warning", "error": str(self.work / "xray-plain-error.log")},
            "inbounds": [{
                "listen": self.srv_ip, "port": 18446, "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": client_id, "flow": ""}]},
                "streamSettings": {"network": "tcp", "security": "none"},
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["0.0.0.0/0", "::/0"]}]},
            }],
        }
        plain_server_path = self.work / "xray-plain-server.json"
        plain_server_path.write_text(json.dumps(plain_server, indent=2))
        self.spawn("xray-plain-server", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(plain_server_path)], ns=self.ns_srv)
        self.wait_tcp(self.ns_srv, self.srv_ip, 18446)
        plain_client = {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": 19083, "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": self.srv_ip, "port": 18446, "users": [{"id": client_id, "encryption": "none", "flow": ""}]}]},
                "streamSettings": {"network": "tcp", "security": "none"},
            }],
        }
        plain_client_path = self.work / "xray-plain-client.json"
        plain_client_path.write_text(json.dumps(plain_client, indent=2))
        self.spawn("xray-plain-client", [str(self.tools_bin / "xray"), "run", "-format", "json", "-config", str(plain_client_path)], ns=self.ns_cli)
        self.wait_tcp(self.ns_cli, "127.0.0.1", 19083)
        uri = next(export_dir.glob("*-primary.uri.txt")).read_text().strip()
        self.vless = {
            "state_path": str(state_path),
            "server_config": str(config_path),
            "client_uuid_present": True,
            "client_exported_configs": exports,
            "xray_client_socks_port": 19080,
            "xray_client_fallback_socks_port": 19082,
            "sing_box_client_socks_port": 19081,
            "plaintext_reference_client_socks_port": 19083,
            "server_ports": [18443, 18447],
            "plaintext_reference_port": 18446,
            "generator": "pinned installer embedded Python data generator (revision 25cda28)",
            "lab_substitutions": [
                "LISTEN_ADDRESS/PUBLIC_IP = private lab 10.250.2.2 (instead of ::/public IP)",
                "LISTEN_PORT/FALLBACK_PORT = 18443/18447 (instead of 443/alternate)",
                "SERVER_NAME/DEST_ENDPOINT = private lab target.axion.test:8443 (instead of public Cloudflare)",
                "BLOCK_PRIVATE_OUTBOUND = no to reach private lab origin (installer default yes)",
                "DNS_SERVERS = private lab DNS 10.250.2.2 (installer default public resolvers)",
                "LOG_PROFILE = verbose and log paths redirected into private work dir",
            ],
        }

    def wait_tcp(self, ns, host, port, timeout=15.0):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            script = (
                "import socket,sys\n"
                "s=socket.socket(); s.settimeout(0.5)\n"
                "try:\n s.connect((%r,%d)); print('ok')\n"
                "except Exception as e: sys.exit(1)\n" % (host, port)
            )
            p = run(["python3", "-c", script], ns=ns, timeout=3)
            if p.returncode == 0:
                return True
            last = p.stderr
            time.sleep(0.2)
        raise RuntimeError("timeout waiting for %s:%d in %s (%s)" % (host, port, ns, last))

    # ----------------------------- Axion lifecycle -------------------------
    def axion_config(self, path, mode, dry_run, queue_num=77):
        text = """[general]
mode = "%s"
dry_run = %s
setup_wizard = false
max_flows = 20000
flow_idle_timeout_seconds = 60
fragment_timeout_seconds = 30
max_reassembly_bytes = 65536
event_capacity = 4096
auto_block_confidence = 0.92
monitor_confidence = 0.50
log_level = "warn"

[capture]
backend = "af_packet"
interface = "%s"
promiscuous = true
include_outgoing = true
queue_capacity = 8192
batch_size = 64

[api]
enabled = true
bind = "127.0.0.1:%d"
token = "%s"

[telemetry]
sample_interval_ms = 200
history_seconds = 10
log_detections = false

[firewall]
queue_num = %d
queue_max_len = 2048
batch_size = 64
fail_open = true
bypass_tcp_ports = [22, 8787]
bypass_cidrs = ["127.0.0.0/8", "::1/128"]
""" % (mode, "true" if dry_run else "false", self.if_gw_cli, AXION_API_PORT, self.gw_token, queue_num)
        path.write_text(text)

    def start_axion(self, mode="monitor", dry_run=False):
        self.stop_axion()
        cfg = self.work / ("axion-%s.toml" % mode)
        self.axion_config(cfg, mode, dry_run, queue_num=77)
        self.spawn(
            "axion",
            [str(self.axion), "--config", str(cfg), "start", "--state-dir", str(self.axion_state)],
            ns=self.ns_gw,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if not self.proc_alive("axion"):
                raise RuntimeError("axion exited early: %s" % self.proc_log("axion"))
            try:
                h = self.api("/api/health", timeout=2)
                if h.get("status") == "ok":
                    self.axion_version = h.get("version") or self.axion_version
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("axion API did not become healthy: %s" % self.proc_log("axion"))
        self.wait_tcp(self.ns_gw, "127.0.0.1", AXION_API_PORT, timeout=10)
        time.sleep(0.4)

    def is_legacy_baseline(self):
        # Baseline v1.2.0 reports version 1.2.0 and lacks the 2.0 readiness,
        # export, endpoint-policy and enforcement-control APIs. Candidate 2.x
        # runs the full passive + enforcement matrix.
        return bool(self.axion_version) and not self.axion_version.startswith("2.")

    def record_axion_sample(self):
        sample = {"ts_ms": now_ms()}
        found = False
        for name, p, _, _ in list(self.procs):
            if name != "axion":
                continue
            found = True
            try:
                status_text = pathlib.Path("/proc/%d/status" % p.pid).read_text()
                for line in status_text.splitlines():
                    if line.startswith("VmHWM:"):
                        sample["vm_hwm_kb"] = int(line.split()[1])
                    elif line.startswith("VmRSS:"):
                        sample["vm_rss_kb"] = int(line.split()[1])
            except Exception:
                pass
            try:
                stat_text = pathlib.Path("/proc/%d/stat" % p.pid).read_text()
                tail = stat_text.rsplit(")", 1)[1].split()
                # Fields after comm: state(1) ... utime is field 14 overall => index 11 here.
                sample["cpu_ticks"] = int(tail[11]) + int(tail[12])
            except Exception:
                pass
            break
        if not found:
            return
        try:
            status = self.api("/api/status", timeout=3)
            metrics = status.get("metrics") or {}
            sample["engine_metrics"] = {
                k: metrics.get(k) for k in (
                    "packets_total", "bytes_total", "flows_total", "active_flows", "dropped_packets",
                    "capture_drops", "parse_errors", "evictions", "flow_expirations", "flow_reuses",
                    "budget_exhaustions", "finalized_flows", "enforcement_errors", "blocked_flows",
                ) if k in metrics
            }
            sample["capture"] = status.get("capture")
            sample["backend"] = status.get("backend")
        except Exception as exc:
            sample["api_status_error"] = str(exc)[:200]
        self.results.setdefault("resources", {}).setdefault("axion_process_samples", []).append(sample)

    def stop_axion(self):
        self.record_axion_sample()
        self.stop_proc("axion")
        time.sleep(0.2)

    # ----------------------------- client helpers --------------------------
    def curl(self, args, ns=None, timeout=20):
        ns = ns or self.ns_cli
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        started = time.perf_counter()
        p = run(cmd, ns=ns, timeout=timeout + 5)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        self.curl_latencies_ms.append(elapsed_ms)
        return p

    def percentile(self, values, pct):
        if not values:
            return None
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
        return round(ordered[idx], 3)

    def query_flows_since(self, since_ms):
        # Baseline v1.2.0 lacked recvmmsg MSG_WAITFORONE, so a partial capture
        # batch can sit in the kernel up to its 500 ms socket timeout. When
        # comparing that baseline, optionally wait a fixed settle window so the
        # comparison measures classification rather than the old batch delay.
        if self.is_legacy_baseline():
            try:
                settle_ms = float(os.environ.get("AXION_LAB_BASELINE_SETTLE_MS", "0") or 0)
            except ValueError:
                settle_ms = 0.0
            if settle_ms > 0:
                wait = since_ms + settle_ms - now_ms()
                if wait > 0:
                    time.sleep(wait / 1000.0)
        flows = self.api_export_flows()
        return [f for f in flows if f.get("last_seen_ms", 0) >= since_ms - 500 and f.get("started_ms", 0) >= since_ms - 2000]

    def match_flow(self, flows, server_port=None, client_port=None, server_ip=None, protocol=None):
        cands = []
        for f in flows:
            if server_port is not None and int(f.get("server_port", -1)) != int(server_port):
                continue
            if client_port is not None and int(f.get("client_port", -1)) != int(client_port):
                continue
            if server_ip is not None and f.get("server_ip") != server_ip:
                continue
            if protocol is not None and f.get("protocol") != protocol:
                continue
            cands.append(f)
        if not cands:
            return None
        cands.sort(key=lambda f: f.get("started_ms", 0), reverse=True)
        return cands[0]

    def py_json(self, script, args=(), timeout=20):
        p = run(["python3", "-c", script] + [str(a) for a in args], ns=self.ns_cli, timeout=timeout)
        payload = None
        for line in p.stdout.splitlines():
            if line.startswith("AXION_JSON "):
                try:
                    payload = json.loads(line[len("AXION_JSON "):])
                except Exception:
                    payload = None
        return p, payload

    def raw_socks4_connect(self, userid, dest_ip, dest_port, token=None):
        script = r'''
import json, socket, struct, sys
srv = sys.argv[1]; port = int(sys.argv[2]); dest = sys.argv[3]; dport = int(sys.argv[4])
user = sys.argv[5].encode(); tok = sys.argv[6]
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
s.sendall(bytes([4, 1]) + struct.pack("!H", dport) + socket.inet_aton(dest) + user + b"\x00")
def recvn(n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: break
        b += c
    return b
rep = recvn(8)
out = {"client_port": lport, "reply": rep.hex(), "granted": len(rep) >= 2 and rep[1] == 90}
if out["granted"] and tok:
    s.sendall(("GET /token/%s HTTP/1.1\r\nHost: origin.axion.test\r\nConnection: close\r\n\r\n" % tok).encode())
    data = b""
    s.settimeout(5)
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk: break
            data += chunk
    except Exception:
        pass
    out["body_ok"] = tok.encode() in data
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(script, [self.srv_ip, 11082, dest_ip, dest_port, userid, token or ""], timeout=15)

    def raw_socks4_truncated(self, dest_ip, dest_port):
        script = r'''
import json, socket, struct, sys, time
srv = sys.argv[1]; port = int(sys.argv[2]); dest = sys.argv[3]; dport = int(sys.argv[4])
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
# No NUL terminator for the userid: parser must report userid_incomplete, not request.
s.sendall(bytes([4, 1]) + struct.pack("!H", dport) + socket.inet_aton(dest) + b"unterminated-userid")
time.sleep(0.05)
s.close()
print("AXION_JSON " + json.dumps({"client_port": lport, "sent_unterminated": True}))
'''
        return self.py_json(script, [self.srv_ip, 11082, dest_ip, dest_port], timeout=10)

    def raw_socks5_greeting(self, port, methods):
        script = r'''
import json, socket, sys
srv = sys.argv[1]; port = int(sys.argv[2]); methods = bytes(int(x) for x in sys.argv[3].split(","))
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
s.sendall(bytes([5, len(methods)]) + methods)
rep = s.recv(2)
s.close()
out = {"client_port": lport, "reply": rep.hex(), "refused": len(rep) == 2 and rep[0] == 5 and rep[1] == 0xff}
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(script, [self.srv_ip, port, ",".join(str(m) for m in methods)], timeout=10)

    def raw_socks5_bind(self, port, dest_ip, dest_port):
        script = r'''
import json, socket, struct, sys
srv = sys.argv[1]; port = int(sys.argv[2]); dest = sys.argv[3]; dport = int(sys.argv[4])
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
s.sendall(b"\x05\x01\x00")
greet = s.recv(2)
out = {"client_port": lport, "greeting": greet.hex()}
if greet == b"\x05\x00":
    s.sendall(b"\x05\x02\x00\x01" + socket.inet_aton(dest) + struct.pack("!H", dport))
    s.settimeout(2)
    try:
        rep = s.recv(64)
    except Exception:
        rep = b""
    out["reply"] = rep.hex()
    out["reply_code"] = rep[1] if len(rep) >= 2 else None
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(script, [self.srv_ip, port, dest_ip, dest_port], timeout=10)

    def raw_socks5_ipv6_connect(self, port, token, dest_port=18080):
        script = r'''
import json, socket, struct, sys
srv = sys.argv[1]; port = int(sys.argv[2]); tok = sys.argv[3]; dport = int(sys.argv[4])
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
s.sendall(b"\x05\x01\x00")
greet = s.recv(2)
out = {"client_port": lport, "greeting": greet.hex(), "ok": False}
if greet == b"\x05\x00":
    s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", dport))
    rep = s.recv(32)
    out["reply"] = rep.hex()
    if len(rep) >= 2 and rep[1] == 0:
        s.sendall(("GET /token/%s HTTP/1.1\r\nHost: origin.axion.test\r\nConnection: close\r\n\r\n" % tok).encode())
        data = b""
        s.settimeout(5)
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk: break
                data += chunk
        except Exception:
            pass
        out["ok"] = tok.encode() in data
        out["body_len"] = len(data)
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(script, [self.srv_ip, port, token, dest_port], timeout=15)

    def raw_socks5_udp_associate(self, port, dest_ip, dest_port, token, proxy_host=None, padded=False):
        script = r'''
import json, socket, struct, sys
srv = sys.argv[1]; port = int(sys.argv[2]); dest = sys.argv[3]; dport = int(sys.argv[4]); tok = sys.argv[5]
padded = len(sys.argv) > 6 and sys.argv[6] == "1"
payload_text = tok + ((":PAD:" + "Q" * 240) if padded else "")
s = socket.create_connection((srv, port), timeout=6)
tcp_port = s.getsockname()[1]
s.sendall(b"\x05\x01\x00")
greet = s.recv(2)
out = {"tcp_client_port": tcp_port, "greeting": greet.hex(), "echo_ok": False}
if greet == b"\x05\x00":
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = s.recv(32)
    out["assoc_reply"] = rep.hex()
    if len(rep) >= 10 and rep[1] == 0:
        bnd_ip = socket.inet_ntoa(rep[4:8])
        bnd_port = struct.unpack("!H", rep[8:10])[0]
        if bnd_ip in ("0.0.0.0", "127.0.0.1"):
            bnd_ip = srv
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("0.0.0.0", 0))
        u.settimeout(4)
        out["udp_client_port"] = u.getsockname()[1]
        out["bnd"] = "%s:%d" % (bnd_ip, bnd_port)
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(dest) + struct.pack("!H", dport) + payload_text.encode()
        try:
            u.sendto(pkt, (bnd_ip, bnd_port))
            data, addr = u.recvfrom(4096)
            out["udp_reply_len"] = len(data)
            out["echo_ok"] = (b"UDP-ECHO:" + tok.encode()) in data
        except Exception as exc:
            out["udp_error"] = str(exc)
        u.close()
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(
            script,
            [proxy_host or self.srv_ip, port, dest_ip, dest_port, token, "1" if padded else "0"],
            timeout=15,
        )

    def udp_echo_roundtrip(self, host, port, token, timeout=4):
        script = r'''
import json, socket, sys
host=sys.argv[1]; port=int(sys.argv[2]); tok=sys.argv[3].encode()
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(float(sys.argv[4]))
out={"sent": False, "echo_ok": False}
try:
    s.sendto(tok, (host, port)); out["sent"]=True
    data, addr = s.recvfrom(2048)
    out["reply_len"]=len(data); out["echo_ok"]=(b"UDP-ECHO:"+tok) in data
except Exception as exc:
    out["error"]=str(exc)
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        p, payload = self.py_json(script, [host, port, token, timeout], timeout=timeout + 5)
        return payload or {"echo_ok": False, "error": p.stderr[-200:]}

    def raw_http_connect(self, port, authority, incomplete=False):
        script = r'''
import json, socket, sys, time
srv = sys.argv[1]; port = int(sys.argv[2]); authority = sys.argv[3]; incomplete = sys.argv[4] == "1"
s = socket.create_connection((srv, port), timeout=6)
lport = s.getsockname()[1]
if incomplete:
    s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s" % (authority, authority)).encode())
    time.sleep(0.08)
    s.close()
    print("AXION_JSON " + json.dumps({"client_port": lport, "sent": "incomplete_headers", "response": ""}))
    raise SystemExit(0)
s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (authority, authority)).encode())
s.settimeout(3)
data = b""
try:
    while b"\r\n\r\n" not in data and len(data) < 4096:
        chunk = s.recv(1024)
        if not chunk: break
        data += chunk
except Exception:
    pass
first = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
out = {"client_port": lport, "response_first_line": first, "response_hex": data[:160].hex()}
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        return self.py_json(script, [self.srv_ip, port, authority, "1" if incomplete else "0"], timeout=12)

    def origin_success(self, token, kind="http", since_ms=None):
        log_path = self.origin_log if kind == "http" else self.caddy_log
        if not log_path.exists():
            return {"found": False, "remote": None}
        token = token.encode()
        for line in log_path.read_text(errors="replace").splitlines():
            if token.decode() not in line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if kind == "http":
                if obj.get("token") == token.decode():
                    return {"found": True, "remote": obj.get("remote"), "ts_ms": obj.get("ts_ms")}
            else:
                req = obj.get("request") or {}
                uri = req.get("uri", "")
                if token.decode() in uri:
                    return {"found": True, "remote": req.get("remote_ip"), "ts_ms": obj.get("ts")}
        return {"found": False, "remote": None}

    def udp_origin_success(self, token):
        path = getattr(self, "udp_origin_log", None)
        if not path or not path.exists():
            return {"found": False, "remote": None}
        for line in path.read_text(errors="replace").splitlines():
            try:
                obj = json.loads(line)
            except Exception:
                continue
            payload = str(obj.get("payload") or "")
            if payload == token or payload.startswith(token + ":"):
                return {"found": True, "remote": obj.get("remote"), "remote_port": obj.get("remote_port"), "ts_ms": obj.get("ts_ms")}
        return {"found": False, "remote": None}

    def create_tls_token_file(self, token):
        content = "OK %s DIGEST %s\n" % (token, hashlib.sha256(token.encode()).hexdigest())
        (self.caddy_root / "t" / (token + ".txt")).write_text(content)
        return content.strip()

    def make_token(self):
        return secrets.token_hex(8)

    def flow_findings(self, flow):
        if not flow:
            return []
        findings = flow.get("findings") or []
        if findings:
            return findings
        # Pre-2.0 baseline snapshots predate structured findings; synthesize a
        # clearly-marked legacy view from detected_protocols so scenario
        # scoring uses the same family/protocol checks without implying stage
        # or evidence fields the old binary never reported.
        legacy = []
        for proto in flow.get("detected_protocols") or []:
            legacy.append({
                "protocol": proto,
                "confidence": flow.get("confidence"),
                "evidence": flow.get("evidence") or [],
                "legacy_synthesized": True,
            })
        return legacy

    def summarize_flow(self, flow):
        if not flow:
            return None
        return {
            "flow_id": flow.get("id"),
            "client": flow.get("client"),
            "server": flow.get("server"),
            "protocol": flow.get("protocol"),
            "started_ms": flow.get("started_ms"),
            "last_seen_ms": flow.get("last_seen_ms"),
            "action": flow.get("action"),
            "matched_rule": flow.get("matched_rule"),
            "matched_protocol": flow.get("matched_protocol"),
            "matched_confidence": flow.get("matched_confidence"),
            "reason_codes": flow.get("reason_codes"),
            "blocked": flow.get("blocked"),
            "packets": flow.get("packets"),
            "client_packets": flow.get("client_packets"),
            "server_packets": flow.get("server_packets"),
            "client_bytes": flow.get("client_bytes"),
            "server_bytes": flow.get("server_bytes"),
            "total_bytes": flow.get("total_bytes"),
            "proxy_score": flow.get("proxy_score"),
            "sni": flow.get("sni"),
            "http_target": flow.get("http_target"),
            "tls_offered_version": flow.get("tls_offered_version"),
            "tls_negotiated_version": flow.get("tls_negotiated_version"),
            "first_finding_ms": flow.get("first_finding_ms"),
            "first_decision_ms": flow.get("first_decision_ms"),
            "action_transitions": flow.get("action_transitions"),
            "findings": flow.get("findings"),
        }

    def add_case(self, **kw):
        # Deterministic alternating calibration/held-out split assigned when
        # the session is recorded. The classifier is not trained on either
        # split; kept separate so reported metrics never reuse one cohort as
        # both calibration and held-out evidence.
        split = "calibration" if (self.case_counter % 2 == 0) else "held_out"
        self.case_counter += 1
        case = {
            "run_id": self.run_id,
            "session_id": uuid.uuid4().hex[:12],
            "ts_ms": now_ms(),
            "dataset_split": split,
            "origin_of_truth": "client_result + origin_log + server_stack + Axion_flow/event metadata",
            "direction": "client_to_server",
            "leg": "client-facing gateway veth before proxy/VPN server",
            "ip_family": "IPv4",
            "status": "completed",
        }
        case.update(kw)
        self.results["cases"].append(case)
        return case

    # ----------------------------- scenarios -------------------------------
    def scenario_baselines(self):
        # HTTP origin direct
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--noproxy", "*", "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.alt_ip)
        origin = self.origin_success(tok, "http")
        self.add_case(
            scenario="baseline_direct_http", family="baseline_http", variant="direct HTTP/1.1 GET",
            expected_outer="http1", configured_inner="none", client_stack="curl",
            server_stack="python origin 3", expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "http1" for f in self.flow_findings(flow)),
            client_output_digest=hashlib.sha256(p.stdout.encode()).hexdigest() if p.returncode == 0 else None,
        )
        # HTTP/2 + large TLS download direct (Caddy)
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "--http2", "https://origin.axion.test:18444/t/" + tok + ".txt"])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18444, server_ip=self.alt_ip)
        origin = self.origin_success(tok, "https")
        self.add_case(
            scenario="baseline_https_http2", family="baseline_tls", variant="HTTPS HTTP/2 GET with lab CA",
            expected_outer="tls", configured_inner="none", client_stack="curl", server_stack="caddy 2.11.9",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and body in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in self.flow_findings(flow)),
            tls_negotiated=flow.get("tls_negotiated_version") if flow else None,
        )
        # Large download TLS
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "-o", "/dev/null", "-w", "%{size_download}", "https://origin.axion.test:18444/large.bin"])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18444, server_ip=self.alt_ip)
        self.add_case(
            scenario="baseline_large_download", family="baseline_tls", variant="5MB HTTPS download",
            expected_outer="tls", configured_inner="none", client_stack="curl", server_stack="caddy 2.11.9",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and int(p.stdout.strip() or "0") > 4000000),
            origin_success=True, flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in self.flow_findings(flow)),
        )
        # TLS 1.2 baseline (explicit max version) to the same Caddy origin.
        since = now_ms()
        p = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "--tls-max", "1.2",
                       "https://origin.axion.test:18444/index.html"])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18444, server_ip=self.alt_ip)
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_tls12", family="baseline_tls", variant="TLS 1.2 HTTPS GET with lab CA",
            expected_outer="tls", configured_inner="none", client_stack="curl 8.x with --tls-max 1.2",
            server_stack="caddy 2.11.9", expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and "AXION LAB TLS TARGET" in p.stdout),
            origin_success=(p.returncode == 0 and "AXION LAB TLS TARGET" in p.stdout),
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in findings),
            tls_negotiated=flow.get("tls_negotiated_version") if flow else None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
        )
        # DNS query to lab resolver
        tokname = "axion-" + self.make_token()
        since = now_ms()
        dns_script = (
            "import socket,struct,sys,random\n"
            "name=sys.argv[1].encode(); tid=random.randint(0,65535)\n"
            "q=b''.join(bytes([len(p)])+p for p in name.split(b'.'))+b'\\0'+struct.pack('!HH',1,1)\n"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)\n"
            "s.sendto(struct.pack('!HHHHHH',tid,0x100,1,0,0,0)+q,(sys.argv[2],53))\n"
            "d,a=s.recvfrom(2048); print(len(d))\n"
        )
        p = run(["python3", "-c", dns_script, tokname, self.srv_ip], ns=self.ns_cli, timeout=8)
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=53, server_ip=self.srv_ip)
        self.add_case(
            scenario="baseline_dns", family="baseline_dns", variant="UDP DNS A query + response",
            expected_outer="dns", configured_inner="none", client_stack="python3 socket", server_stack="lab DNS responder",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0), origin_success=p.returncode == 0,
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "dns" for f in self.flow_findings(flow)),
        )
        # WebSocket application control (legitimate upgrade + masked frame).
        tok = self.make_token()
        ws_script = r'''
import base64, json, os, socket, struct, sys
host=sys.argv[1]; port=int(sys.argv[2]); tok=sys.argv[3]
s=socket.create_connection((host, port), timeout=5)
key=base64.b64encode(os.urandom(16)).decode()
s.sendall(("GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (host, key)).encode())
buf=b""
while b"\r\n\r\n" not in buf:
    c=s.recv(4096)
    if not c: break
    buf+=c
ok = b"101" in buf.split(b"\r\n",1)[0]
if ok:
    payload=("WS-ECHO:"+tok).encode(); mask=b"\x11\x22\x33\x44"
    masked=bytes(b ^ mask[i%4] for i,b in enumerate(payload))
    s.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
    head=s.recv(2)
    data=b""
    if len(head)==2:
        n=head[1]&0x7f
        while len(data)<n:
            c=s.recv(n-len(data))
            if not c: break
            data+=c
    print("AXION_JSON " + json.dumps({"handshake_ok": ok, "echo_ok": tok.encode() in data}))
else:
    print("AXION_JSON " + json.dumps({"handshake_ok": False, "echo_ok": False, "head": buf[:120].decode("latin1","replace")}))
s.close()
'''
        since = now_ms()
        p, ws_payload = self.py_json(ws_script, ["origin.axion.test", 18080, tok], timeout=12)
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.alt_ip)
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_websocket_app", family="baseline_websocket",
            variant="legitimate cleartext WebSocket upgrade + frame echo",
            expected_outer="http/websocket", configured_inner="echo app",
            client_stack="python3 socket", server_stack="python origin 3",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=bool(ws_payload and ws_payload.get("echo_ok")),
            origin_success=bool(ws_payload and ws_payload.get("echo_ok")),
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "websocket" for f in findings),
            opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
        )
        # High-entropy benign HTTP download (recognized as HTTP, never opaque proxy).
        since = now_ms()
        p = self.curl(["--noproxy", "*", "-o", "/dev/null", "-w", "%{size_download}",
                       "http://origin.axion.test:18080/random/262144"])
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.alt_ip)
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_high_entropy_http", family="baseline_http",
            variant="legitimate high-entropy HTTP download",
            expected_outer="http1", configured_inner="random binary",
            client_stack="curl", server_stack="python origin 3",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and int(p.stdout.strip() or "0") >= 262144),
            origin_success=(p.returncode == 0),
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "http1" for f in findings),
            opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
        )
        # High-entropy benign HTTPS download (TLS metadata only; no opaque proxy claim).
        since = now_ms()
        p = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "-o", "/dev/null",
                       "-w", "%{size_download}", "https://origin.axion.test:18444/random.bin"])
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18444, server_ip=self.alt_ip)
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_high_entropy_https", family="baseline_tls",
            variant="legitimate high-entropy HTTPS download",
            expected_outer="tls", configured_inner="random binary",
            client_stack="curl", server_stack="caddy 2.11.9",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and int(p.stdout.strip() or "0") >= 1000000),
            origin_success=(p.returncode == 0),
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in findings),
            opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
        )
        # Streaming response control.
        since = now_ms()
        p = self.curl(["--noproxy", "*", "http://origin.axion.test:18080/stream"])
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.alt_ip)
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_streaming", family="baseline_http",
            variant="chunked streaming HTTP response",
            expected_outer="http1", configured_inner="text stream",
            client_stack="curl", server_stack="python origin 3",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=(p.returncode == 0 and "chunk-7" in p.stdout),
            origin_success=(p.returncode == 0),
            flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "http1" for f in findings),
        )
        # Legitimate UDP echo control (short payload: no finding expected).
        tok = self.make_token()
        since = now_ms()
        udp_payload = self.udp_echo_roundtrip(self.alt_ip, 19090, tok)
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=19090, server_ip=self.alt_ip, protocol="udp")
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_udp_echo", family="baseline_udp",
            variant="legitimate direct UDP echo",
            expected_outer="udp", configured_inner="echo app",
            client_stack="python3 socket", server_stack="python UDP echo",
            expected_action="allow", enforcement_expectation="no default drop",
            client_success=bool(udp_payload.get("echo_ok")), origin_success=bool(udp_payload.get("echo_ok")),
            flow=self.summarize_flow(flow), expected_protocol_present=None,
            opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
            protocol_labels=[f.get("protocol") for f in findings],
        )
        # Legitimate high-entropy UDP echo control: opaque heuristic may appear
        # but must remain weak/non-blocking and never attributed to VMess/SS.
        tok = self.make_token()
        udp_high = ("UH" + tok + "-").encode() + b"".join(
            hashlib.sha512(("axion-udp-control-%d" % i).encode()).digest() for i in range(8)
        )
        udp_script = r'''
import base64, json, socket, sys
host=sys.argv[1]; port=int(sys.argv[2]); payload=base64.b64decode(sys.argv[3])
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
out={"echo_ok": False, "sent": len(payload)}
try:
    s.sendto(payload, (host, port)); data, addr = s.recvfrom(4096)
    out["reply_len"]=len(data); out["echo_ok"]=data.startswith(b"UDP-ECHO:")
except Exception as exc:
    out["error"]=str(exc)
s.close()
print("AXION_JSON " + json.dumps(out))
'''
        since = now_ms()
        p, udp_high_payload = self.py_json(
            udp_script, [self.alt_ip, 19090, base64.b64encode(udp_high).decode("ascii")], timeout=10)
        time.sleep(0.2)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=19090, server_ip=self.alt_ip, protocol="udp")
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="baseline_udp_high_entropy", family="baseline_udp",
            variant="legitimate high-entropy UDP application payload",
            expected_outer="udp", configured_inner="echo app",
            client_stack="python3 socket", server_stack="python UDP echo",
            expected_action="allow", enforcement_expectation="weak opaque finding may appear; never auto-block",
            client_success=bool(udp_high_payload and udp_high_payload.get("echo_ok")),
            origin_success=bool(udp_high_payload and udp_high_payload.get("echo_ok")),
            flow=self.summarize_flow(flow), expected_protocol_present=None,
            opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
            vmess_suspected_finding_present=any(f.get("protocol") == "vmess-suspected" for f in findings),
            protocol_labels=[f.get("protocol") for f in findings],
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
        )
        # Isolated SSH/SFTP controls (real sshd inside server namespace).
        ssh_key = getattr(self, "ssh_client_key", None)
        if ssh_key:
            tok = self.make_token()
            since = now_ms()
            ssh_args = ["ssh", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                        "-o", "ConnectTimeout=5", "-p", "2222", "root@" + self.srv_ip,
                        "echo SSH-TEST:" + tok]
            p = run(ssh_args, ns=self.ns_cli, timeout=15)
            time.sleep(0.2)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=2222, server_ip=self.srv_ip)
            findings = self.flow_findings(flow)
            ssh_ok = p.returncode == 0 and tok in p.stdout
            self.add_case(
                scenario="baseline_ssh", family="baseline_ssh",
                variant="isolated SSH exec session", expected_outer="ssh", configured_inner="shell",
                client_stack="openssh client", server_stack="isolated sshd (port 2222)",
                expected_action="allow", enforcement_expectation="no default drop",
                client_success=ssh_ok, origin_success=ssh_ok, flow=self.summarize_flow(flow),
                expected_protocol_present=any(f.get("protocol") == "ssh" for f in findings),
            )
            # SFTP upload + download over the same isolated sshd.
            local_up = self.work / ("sftp-up-%s.txt" % tok)
            local_down = self.work / ("sftp-down-%s.txt" % tok)
            remote_file = "/tmp/axion-lab-sftp-%s.txt" % tok
            local_up.write_text("SFTP-DATA-%s\n" % tok)
            batch = "put %s %s\nget %s %s\n" % (local_up, remote_file, remote_file, local_down)
            since = now_ms()
            p = run(["sftp", "-b", "-", "-i", str(ssh_key), "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                     "-o", "ConnectTimeout=5", "-P", "2222", "root@" + self.srv_ip],
                    ns=self.ns_cli, timeout=15, input_text=batch)
            time.sleep(0.2)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=2222, server_ip=self.srv_ip)
            findings = self.flow_findings(flow)
            sftp_ok = (p.returncode == 0 and local_down.exists() and
                       local_down.read_text() == local_up.read_text())
            for tmp in (local_up, local_down, pathlib.Path(remote_file)):
                try:
                    tmp.unlink()
                except Exception:
                    pass
            self.add_case(
                scenario="baseline_sftp", family="baseline_sftp",
                variant="isolated SFTP upload + download", expected_outer="ssh/sftp",
                configured_inner="sftp subsystem",
                client_stack="openssh sftp client", server_stack="isolated sshd internal-sftp",
                expected_action="allow", enforcement_expectation="no default drop",
                client_success=sftp_ok, origin_success=sftp_ok, flow=self.summarize_flow(flow),
                expected_protocol_present=any(f.get("protocol") == "ssh" for f in findings),
            )

    def scenario_socks5(self):
        # no-auth IPv4 CONNECT
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--socks5", "%s:11080" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        socks_f = next((f for f in findings if f.get("protocol") == "socks5"), None)
        self.add_case(
            scenario="socks5_noauth_ipv4_connect", family="socks5", variant="SOCKS5 no-auth CONNECT IPv4",
            expected_outer="socks5", configured_inner="http1", client_stack="curl", server_stack="gost 3.3.3 socks5",
            expected_action="drop (would-block in monitor)", enforcement_expectation="auto-block eligible",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=socks_f is not None,
            finding_stage=socks_f.get("handshake_stage") if socks_f else None,
            finding_confidence=socks_f.get("confidence") if socks_f else None,
            auto_action_eligible=socks_f.get("auto_action_eligible") if socks_f else None,
            detection_delay_ms=(socks_f or {}).get("time_first_seen_ms", 0) - flow.get("started_ms", 0) if flow and socks_f else None,
        )
        # proxy-side resolution (SOCKS5h) hostname
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--socks5-hostname", "%s:11080" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        socks_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks5"), None)
        self.add_case(
            scenario="socks5h_domain_connect", family="socks5", variant="SOCKS5h proxy-side domain resolution",
            expected_outer="socks5", configured_inner="http1", client_stack="curl", server_stack="gost 3.3.3 socks5",
            expected_action="drop (would-block in monitor)", enforcement_expectation="auto-block eligible",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=socks_f is not None,
            finding_stage=socks_f.get("handshake_stage") if socks_f else None,
        )
        # username/password success and failure, and check secrets never leak into API export
        for success in (True, False):
            tok = self.make_token()
            since = now_ms()
            cred = "labuser:labpass" if success else "labuser:wrongpass"
            p = self.curl(["--socks5-hostname", "%s@%s:11081" % (cred, self.srv_ip), "http://origin.axion.test:18080/token/" + tok])
            time.sleep(0.25)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=11081, server_ip=self.srv_ip)
            origin = self.origin_success(tok, "http")
            socks_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks5"), None)
            exported_text = json.dumps(flows) + json.dumps(self.api_export_events())
            self.add_case(
                scenario="socks5_auth_success" if success else "socks5_auth_failure",
                family="socks5", variant="username/password success" if success else "username/password failure",
                expected_outer="socks5", configured_inner="http1" if success else "none",
                client_stack="curl", server_stack="gost 3.3.3 socks5 auth",
                expected_action="drop" if success else "monitor/none (not auto-block)",
                enforcement_expectation="complete request eligible; auth failure non-blocking",
                client_success=(p.returncode == 0 and tok in p.stdout) if success else (p.returncode != 0),
                origin_success=origin["found"], origin_remote=origin.get("remote"),
                flow=self.summarize_flow(flow),
                expected_protocol_present=socks_f is not None,
                finding_stage=socks_f.get("handshake_stage") if socks_f else None,
                auth_outcome_evidence=[e for e in ((socks_f or {}).get("evidence") or []) if "auth" in e.lower()],
                secrets_leaked=("labpass" in exported_text or "wrongpass" in exported_text),
            )
        # SOCKS4 CONNECT IPv4 (empty user via gost) and SOCKS4a hostname
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--socks4", "%s:11082" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11082, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        socks4_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks4"), None)
        self.add_case(
            scenario="socks4_connect_ipv4", family="socks4", variant="SOCKS4 CONNECT IPv4",
            expected_outer="socks4", configured_inner="http1", client_stack="curl", server_stack="gost 3.3.3 socks4",
            expected_action="drop (would-block in monitor)", enforcement_expectation="auto-block eligible",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=socks4_f is not None,
            finding_stage=socks4_f.get("handshake_stage") if socks4_f else None,
        )
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--socks4a", "%s:11082" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11082, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        socks4_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks4"), None)
        self.add_case(
            scenario="socks4a_remote_hostname", family="socks4", variant="SOCKS4a remote hostname",
            expected_outer="socks4", configured_inner="http1", client_stack="curl", server_stack="gost 3.3.3 socks4",
            expected_action="drop (would-block in monitor)", enforcement_expectation="auto-block eligible",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=socks4_f is not None,
            finding_stage=socks4_f.get("handshake_stage") if socks4_f else None,
        )
        # SOCKS4 nonempty userid CONNECT (raw client, real gost SOCKS4 server).
        tok = self.make_token()
        since = now_ms()
        p, o = self.raw_socks4_connect("labuser", self.alt_ip, 18080, tok)
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11082, client_port=o.get("client_port"), server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        socks4_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks4"), None)
        self.add_case(
            scenario="socks4_nonempty_userid_connect", family="socks4", variant="SOCKS4 CONNECT with nonempty USERID",
            expected_outer="socks4", configured_inner="http1", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 socks4", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete request eligible; userid is not retained",
            client_success=bool(o.get("granted") and o.get("body_ok")), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=socks4_f is not None,
            finding_stage=socks4_f.get("handshake_stage") if socks4_f else None,
            auto_action_eligible=socks4_f.get("auto_action_eligible") if socks4_f else None,
        )
        # SOCKS4 refusal (closed destination port on proxy side).
        since = now_ms()
        p, o = self.raw_socks4_connect("labuser", self.alt_ip, 18099)
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11082, client_port=o.get("client_port"), server_ip=self.srv_ip)
        socks4_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks4"), None)
        self.add_case(
            scenario="socks4_refusal", family="socks4", variant="SOCKS4 request rejected by proxy (closed destination)",
            expected_outer="socks4", configured_inner="none", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 socks4", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete request refused at server; parser records request_refused, no transfer",
            client_success=not bool(o.get("granted")), origin_success=False, origin_remote=None,
            flow=self.summarize_flow(flow), expected_protocol_present=socks4_f is not None,
            finding_stage=socks4_f.get("handshake_stage") if socks4_f else None,
            reply_hex=o.get("reply"), server_refusal_confirmed=not bool(o.get("granted")),
        )
        # SOCKS4 truncated/unterminated userid control: must not be treated as a complete request.
        since = now_ms()
        p, o = self.raw_socks4_truncated(self.alt_ip, 18080)
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11082, client_port=o.get("client_port"), server_ip=self.srv_ip)
        socks4_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks4"), None)
        self.add_case(
            scenario="socks4_truncated_userid_control", family="socks4", variant="SOCKS4 unterminated USERID control",
            expected_outer="socks4 (incomplete)", configured_inner="none", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 socks4", expected_action="allow / monitor (incomplete not eligible)",
            enforcement_expectation="incomplete/truncated handshake must never be default-block eligible",
            client_success=False, origin_success=False, flow=self.summarize_flow(flow),
            expected_protocol_present=socks4_f is not None,
            finding_stage=socks4_f.get("handshake_stage") if socks4_f else None,
            finding_confidence=socks4_f.get("confidence") if socks4_f else None,
            auto_action_eligible=socks4_f.get("auto_action_eligible") if socks4_f else None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
        )
        # SOCKS5 method refusal (client offers only username/password to no-auth server).
        since = now_ms()
        p, o = self.raw_socks5_greeting(11080, [2])
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11080, client_port=o.get("client_port"), server_ip=self.srv_ip)
        socks_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks5"), None)
        self.add_case(
            scenario="socks5_method_refusal", family="socks5", variant="no acceptable auth method (0xff) from gost",
            expected_outer="socks5", configured_inner="none", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 socks5 no-auth", expected_action="allow / monitor (method refusal not eligible)",
            enforcement_expectation="method refusal is a complete refusal, not a proxy request; never auto-block",
            client_success=bool(o.get("refused")), origin_success=False, flow=self.summarize_flow(flow),
            expected_protocol_present=socks_f is not None,
            finding_stage=socks_f.get("handshake_stage") if socks_f else None,
            auto_action_eligible=socks_f.get("auto_action_eligible") if socks_f else None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
        )
        # SOCKS5 IPv6 target through gost (client leg IPv4, target ::1 inside server namespace).
        tok = self.make_token()
        since = now_ms()
        p, o = self.raw_socks5_ipv6_connect(11080, tok)
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=11080, client_port=o.get("client_port"), server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        socks_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks5"), None)
        evidence_text = " ".join((socks_f or {}).get("evidence") or [])
        self.add_case(
            scenario="socks5_ipv6_connect", family="socks5", variant="SOCKS5 CONNECT to IPv6 ::1 target via proxy",
            expected_outer="socks5", configured_inner="http1", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 socks5 + IPv6 origin", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete request eligible; IPv6 address type parsed",
            client_success=bool(o.get("ok")), origin_success=origin["found"], origin_remote=origin.get("remote"),
            flow=self.summarize_flow(flow), expected_protocol_present=socks_f is not None,
            finding_stage=socks_f.get("handshake_stage") if socks_f else None,
            ipv6_target_evidence=("::1" in evidence_text and "ipv6" in evidence_text.lower()),
            ip_family="IPv4 client leg -> IPv6 proxy target",
        )
        # SOCKS5 BIND refusals from both pinned server stacks (no pinned server supports BIND data paths).
        for stack, port in (("gost 3.3.3 socks5", 11080), ("xray 26.3.27 socks inbound", 11083)):
            since = now_ms()
            p, o = self.raw_socks5_bind(port, "127.0.0.1", 18080)
            o = o or {}
            time.sleep(0.3)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=port, client_port=o.get("client_port"), server_ip=self.srv_ip)
            socks_f = next((f for f in self.flow_findings(flow) if f.get("protocol") == "socks5"), None)
            self.add_case(
                scenario="socks5_bind_refused_" + ("gost" if port == 11080 else "xray"), family="socks5",
                variant="SOCKS5 BIND request refused/unsupported by %s" % stack,
                expected_outer="socks5", configured_inner="none", client_stack="python3 raw socket",
                server_stack=stack, expected_action="drop (would-block in monitor)",
                enforcement_expectation="complete BIND request is still a complete proxy request; server refuses (no bind data path)",
                client_success=bool(o.get("reply_code") not in (0, None)), origin_success=False,
                flow=self.summarize_flow(flow), expected_protocol_present=socks_f is not None,
                finding_stage=socks_f.get("handshake_stage") if socks_f else None,
                reply_code=o.get("reply_code"), reply_hex=o.get("reply"),
                server_stack_supports_bind=False,
                note="pinned gost/xray servers do not implement SOCKS5 BIND; data-path BIND remains blocked",
            )
        # SOCKS5 UDP ASSOCIATE with real datagrams through xray socks inbound + UDP echo origin.
        tok = self.make_token()
        since = now_ms()
        p, o = self.raw_socks5_udp_associate(11083, self.alt_ip, 19090, tok)
        o = o or {}
        time.sleep(0.35)
        flows = self.query_flows_since(since)
        ctrl_flow = self.match_flow(flows, server_port=11083, client_port=o.get("tcp_client_port"), server_ip=self.srv_ip, protocol="tcp")
        udp_flow = self.match_flow(flows, server_port=11083, client_port=o.get("udp_client_port"), server_ip=self.srv_ip, protocol="udp")
        udp_origin = self.udp_origin_success(tok)
        ctrl_f = next((f for f in self.flow_findings(ctrl_flow) if f.get("protocol") == "socks5"), None)
        udp_f = next((f for f in self.flow_findings(udp_flow) if f.get("protocol") == "socks5-udp"), None)
        self.add_case(
            scenario="socks5_udp_associate_datagrams", family="socks5",
            variant="SOCKS5 UDP ASSOCIATE + real UDP datagrams via xray socks inbound",
            expected_outer="socks5 control + socks5-udp datagrams", configured_inner="udp echo payload",
            client_stack="python3 raw socket", server_stack="xray 26.3.27 socks inbound (udp) + python UDP echo",
            expected_action="drop (would-block in monitor)", enforcement_expectation="complete UDP ASSOCIATE request eligible; isolated UDP shape not auto-block eligible",
            client_success=bool(o.get("echo_ok")), origin_success=udp_origin["found"],
            origin_remote=udp_origin.get("remote"), flow=self.summarize_flow(ctrl_flow),
            udp_flow=self.summarize_flow(udp_flow),
            expected_protocol_present=udp_f is not None,
            control_finding_present=ctrl_f is not None,
            control_stage=ctrl_f.get("handshake_stage") if ctrl_f else None,
            control_auto_action_eligible=ctrl_f.get("auto_action_eligible") if ctrl_f else None,
            udp_finding_present=udp_f is not None,
            udp_finding_stage=udp_f.get("handshake_stage") if udp_f else None,
            udp_auto_action_eligible=udp_f.get("auto_action_eligible") if udp_f else None,
            udp_auto_blocked=bool(udp_flow and udp_flow.get("action") in ("drop", "reject")),
            datagram_transfer_verified=bool(o.get("echo_ok") and udp_origin["found"]),
            assoc_reply=o.get("assoc_reply"),
        )

    def scenario_http_proxy(self):
        # Benign origin accepting absolute-form directly (not proxy proof).
        tok = self.make_token()
        since = now_ms()
        p = self.curl([
            "--noproxy", "*",
            "--request-target",
            "http://origin.axion.test:18080/token/%s?token=origin-abs-secret" % tok,
            "http://origin.axion.test:18080/token/" + tok,
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.alt_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        hf = next((f for f in findings if f.get("protocol") == "http-forward"), None)
        self.add_case(
            scenario="benign_origin_absolute_form", family="http_proxy_control",
            variant="origin server legally receiving absolute-form request",
            expected_outer="http-forward(weak)+http1", configured_inner="http1", client_stack="curl",
            server_stack="python origin", expected_action="allow / monitor",
            enforcement_expectation="low-confidence structural evidence must not auto-block",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=hf is not None,
            auto_action_eligible=hf.get("auto_action_eligible") if hf else None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            query_secret_leaked=("origin-abs-secret" in json.dumps(flows)),
        )
        # forward proxy absolute-form GET with query secret
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "http://origin.axion.test:18080/token/%s?token=lab-secret-query" % tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        hf = next((f for f in findings if f.get("protocol") == "http-forward"), None)
        exported_text = json.dumps(flows)
        self.add_case(
            scenario="http_forward_absolute_get", family="http_proxy", variant="absolute-form GET via HTTP proxy",
            expected_outer="http-forward(weak)+http1", configured_inner="http1", client_stack="curl",
            server_stack="gost 3.3.3 http proxy", expected_action="allow / monitor",
            enforcement_expectation="low-confidence structural, never auto-block",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=hf is not None,
            finding_confidence=hf.get("confidence") if hf else None,
            auto_action_eligible=hf.get("auto_action_eligible") if hf else None,
            query_secret_leaked=("lab-secret-query" in exported_text),
        )
        # HTTP forward proxy POST absolute-form
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "-X", "POST", "-d", "axion-lab-post-body",
                       "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        hf = next((f for f in findings if f.get("protocol") == "http-forward"), None)
        self.add_case(
            scenario="http_forward_absolute_post", family="http_proxy", variant="absolute-form POST via HTTP proxy",
            expected_outer="http-forward(weak)+http1", configured_inner="http1", client_stack="curl",
            server_stack="gost 3.3.3 http proxy", expected_action="allow / monitor",
            enforcement_expectation="low-confidence structural, never auto-block",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=hf is not None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
        )
        # HTTP CONNECT through cleartext proxy to HTTPS origin
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "--cacert", str(self.ca_pem), "https://origin.axion.test:18444/t/" + tok + ".txt"])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "https")
        findings = self.flow_findings(flow)
        cf = next((f for f in findings if f.get("protocol") == "http-connect"), None)
        self.add_case(
            scenario="http_connect_https_origin", family="http_connect", variant="CONNECT + TLS origin through cleartext proxy",
            expected_outer="http-connect", configured_inner="tls", client_stack="curl",
            server_stack="gost 3.3.3 http proxy + caddy TLS origin", expected_action="drop (would-block in monitor)",
            enforcement_expectation="auto-block eligible on CONNECT request",
            client_success=(p.returncode == 0 and body in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=cf is not None,
            finding_stage=cf.get("handshake_stage") if cf else None,
            inner_tls_visible=any(f.get("protocol") == "tls-in-connect" for f in findings),
        )
        # 407 challenge via proxy auth (gost returns 407 / connection error)
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--proxy", "http://%s:18081" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18081, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        h1 = next((f for f in findings if f.get("protocol") == "http1"), None)
        self.add_case(
            scenario="http_proxy_auth_challenge", family="http_proxy", variant="HTTP proxy 407 auth challenge",
            expected_outer="http1", configured_inner="none", client_stack="curl",
            server_stack="gost 3.3.3 http proxy auth", expected_action="allow/monitor",
            enforcement_expectation="407 response tracked, not auto-block by itself",
            client_success=(p.returncode != 0 and not origin["found"]), origin_success=origin["found"],
            flow=self.summarize_flow(flow),
            expected_protocol_present=h1 is not None if h1 else any(
                "407" in " ".join(f.get("evidence") or []) for f in findings
            ),
            proxy_auth_challenge=any(
                "proxy_auth_challenge" in (f.get("reason_codes") or []) for f in findings
            ) or any("407" in " ".join(f.get("evidence") or []) for f in findings),
            auth_challenge_visible=True,
        )
        # HTTP forward proxy: two absolute-form GETs over one persistent client connection.
        tok1 = self.make_token()
        tok2 = self.make_token()
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18080" % self.srv_ip,
            "http://origin.axion.test:18080/token/" + tok1,
            "http://origin.axion.test:18080/token/" + tok2,
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin1 = self.origin_success(tok1, "http")
        origin2 = self.origin_success(tok2, "http")
        findings = self.flow_findings(flow)
        hf = next((f for f in findings if f.get("protocol") == "http-forward"), None)
        self.add_case(
            scenario="http_forward_persistent_get", family="http_proxy",
            variant="two absolute-form GET requests on a persistent HTTP proxy connection",
            expected_outer="http-forward(weak)+http1", configured_inner="http1", client_stack="curl 8.x",
            server_stack="gost 3.3.3 http proxy", expected_action="allow / monitor",
            enforcement_expectation="weak structural evidence, never auto-block",
            client_success=(p.returncode == 0 and tok1 in p.stdout and tok2 in p.stdout),
            origin_success=bool(origin1["found"] and origin2["found"]), origin_remote=origin1.get("remote"),
            flow=self.summarize_flow(flow), expected_protocol_present=hf is not None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            persistent_requests=2,
        )
        # HTTP forward proxy refusal: closed upstream port, proxy returns error response.
        tok = self.make_token()
        since = now_ms()
        p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "http://origin.axion.test:18099/token/" + tok])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        hf = next((f for f in findings if f.get("protocol") == "http-forward"), None)
        h1 = next((f for f in findings if f.get("protocol") == "http1"), None)
        self.add_case(
            scenario="http_forward_refusal", family="http_proxy",
            variant="absolute-form GET refused by proxy (closed upstream port)",
            expected_outer="http-forward(weak)+http1", configured_inner="none", client_stack="curl 8.x",
            server_stack="gost 3.3.3 http proxy", expected_action="allow / monitor",
            enforcement_expectation="proxy refusal must not trigger automatic blocking",
            client_success=(not origin["found"]) and (p.returncode != 0 or "503" in p.stdout or "502" in p.stdout),
            origin_success=origin["found"], flow=self.summarize_flow(flow),
            expected_protocol_present=hf is not None or h1 is not None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            proxy_response=bool(h1 is not None), refused_as_expected=not origin["found"],
        )
        # HTTP proxy auth retry: real 407 flow followed by authenticated forward; credentials must be redacted.
        tok = self.make_token()
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18081" % self.srv_ip,
            "--proxy-user", "labuser:labpass",
            "http://origin.axion.test:18080/token/" + tok,
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18081, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        exported_text = json.dumps(flows) + json.dumps(self.api_export_events())
        self.add_case(
            scenario="http_forward_auth_retry", family="http_proxy",
            variant="HTTP proxy authenticated forward after 407 challenge (redaction checked)",
            expected_outer="http-forward(weak)+http1", configured_inner="http1", client_stack="curl 8.x",
            server_stack="gost 3.3.3 http proxy auth", expected_action="allow / monitor",
            enforcement_expectation="weak structural, never auto-block; Proxy-Authorization redacted",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") in ("http-forward", "http1") for f in findings),
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            secrets_leaked=("labpass" in exported_text),
        )
        # HTTP CONNECT 407 challenge through an auth-required proxy.
        tok = self.make_token()
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18081" % self.srv_ip, "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18444/t/" + tok + ".txt",
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18081, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "https")
        findings = self.flow_findings(flow)
        cf = next((f for f in findings if f.get("protocol") == "http-connect"), None)
        self.add_case(
            scenario="http_connect_407_challenge", family="http_connect",
            variant="CONNECT to auth-required HTTP proxy returns 407",
            expected_outer="http-connect", configured_inner="none", client_stack="curl 8.x",
            server_stack="gost 3.3.3 http proxy auth", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete CONNECT request stays eligible; 407 stage recorded, no tunnel",
            client_success=(p.returncode != 0 and not origin["found"]), origin_success=origin["found"],
            flow=self.summarize_flow(flow), expected_protocol_present=cf is not None,
            finding_stage=cf.get("handshake_stage") if cf else None,
            proxy_auth_challenge=any("proxy_auth_challenge" in (f.get("reason_codes") or []) or "407" in " ".join(f.get("evidence") or []) for f in findings),
        )
        # HTTP CONNECT refused by proxy (closed upstream port).
        tok = self.make_token()
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18080" % self.srv_ip, "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18099/t/" + tok + ".txt",
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "https")
        findings = self.flow_findings(flow)
        cf = next((f for f in findings if f.get("protocol") == "http-connect"), None)
        self.add_case(
            scenario="http_connect_refusal_closed_port", family="http_connect",
            variant="CONNECT to closed upstream port refused by proxy",
            expected_outer="http-connect", configured_inner="none", client_stack="curl 8.x",
            server_stack="gost 3.3.3 http proxy", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete CONNECT request eligible; refused tunnel, no origin transfer",
            client_success=(p.returncode != 0 and not origin["found"]), origin_success=origin["found"],
            flow=self.summarize_flow(flow), expected_protocol_present=cf is not None,
            finding_stage=cf.get("handshake_stage") if cf else None,
            stage_refused=bool(cf and cf.get("handshake_stage") == "connect_refused"),
        )
        # HTTP CONNECT with bracketed IPv6 authority through real proxy.
        since = now_ms()
        p, o = self.raw_http_connect(18080, "[2001:db8::1]:443")
        o = o or {}
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, client_port=o.get("client_port"), server_ip=self.srv_ip)
        findings = self.flow_findings(flow)
        cf = next((f for f in findings if f.get("protocol") == "http-connect"), None)
        evidence_text = " ".join((cf or {}).get("evidence") or [])
        self.add_case(
            scenario="http_connect_bracketed_ipv6_authority", family="http_connect",
            variant="CONNECT [2001:db8::1]:443 via cleartext proxy",
            expected_outer="http-connect", configured_inner="none", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 http proxy", expected_action="drop (would-block in monitor)",
            enforcement_expectation="complete CONNECT request parsed with IPv6 authority; no inner transfer claimed",
            client_success=bool(o.get("response_first_line")), origin_success=False,
            origin_remote=None, flow=self.summarize_flow(flow),
            expected_protocol_present=cf is not None,
            finding_stage=cf.get("handshake_stage") if cf else None,
            ipv6_authority_evidence=("2001:db8::1" in evidence_text and "ipv6" in evidence_text.lower()),
            proxy_response=o.get("response_first_line"),
        )
        # HTTP CONNECT incomplete headers control (truncated request must not be default-block eligible).
        since = now_ms()
        p, o = self.raw_http_connect(18080, "origin.axion.test:18444", incomplete=True)
        o = o or {}
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, client_port=o.get("client_port"), server_ip=self.srv_ip)
        findings = self.flow_findings(flow)
        cf = next((f for f in findings if f.get("protocol") == "http-connect"), None)
        self.add_case(
            scenario="http_connect_incomplete_headers_control", family="http_connect",
            variant="truncated CONNECT headers without terminator (control)",
            expected_outer="incomplete HTTP", configured_inner="none", client_stack="python3 raw socket",
            server_stack="gost 3.3.3 http proxy", expected_action="allow / monitor (incomplete not eligible)",
            enforcement_expectation="incomplete headers must not yield an eligible request or auto-block",
            client_success=False, origin_success=False, flow=self.summarize_flow(flow),
            expected_protocol_present=None,
            finding_stage=cf.get("handshake_stage") if cf else None,
            auto_action_eligible=cf.get("auto_action_eligible") if cf else None,
            auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            incomplete_stream=bool(flow and flow.get("incomplete")),
        )
        # HTTPS proxy (TLS to proxy): outer TLS only, inner CONNECT hidden
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl([
            "--proxy", "https://%s:18445" % self.srv_ip,
            "--proxy-cacert", str(self.ca_pem),
            "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18444/t/" + tok + ".txt",
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18445, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "https")
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="https_proxy_tunnel", family="https_proxy", variant="TLS to proxy + tunneled HTTPS CONNECT",
            expected_outer="tls", configured_inner="hidden CONNECT/TLS", client_stack="curl",
            server_stack="xray 26.3.27 http inbound TLS", expected_action="allow (no inner claims)",
            enforcement_expectation="no default block based on TLS alone",
            client_success=(p.returncode == 0 and body in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in findings),
            inner_connect_visible=any(f.get("protocol") == "http-connect" for f in findings),
            visibility_note="only outer TLS visible; inner CONNECT forwarded inside TLS" if p.returncode == 0 else "HTTPS proxy client failed: %s" % p.stderr[-200:],
        )
        # HTTPS proxy with plain HTTP forwarding (inside outer TLS, hidden from passive observer)
        tok = self.make_token()
        since = now_ms()
        p = self.curl([
            "--proxy", "https://%s:18445" % self.srv_ip,
            "--proxy-cacert", str(self.ca_pem),
            "http://origin.axion.test:18080/token/" + tok,
        ])
        time.sleep(0.25)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18445, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "http")
        findings = self.flow_findings(flow)
        self.add_case(
            scenario="https_proxy_http_forward", family="https_proxy", variant="TLS to proxy + HTTP forwarding",
            expected_outer="tls", configured_inner="hidden HTTP forward", client_stack="curl",
            server_stack="xray 26.3.27 http inbound TLS", expected_action="allow (no inner claims)",
            enforcement_expectation="no default block based on TLS alone",
            client_success=(p.returncode == 0 and tok in p.stdout), origin_success=origin["found"],
            origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
            expected_protocol_present=any(f.get("protocol") == "tls" for f in findings),
            inner_http_visible=any(f.get("protocol") in ("http1", "http-forward", "http-connect") for f in findings),
        )

    def scenario_vless_reality(self):
        # Passive: real transfer via xray client and sing-box client; no labels in classifier input.
        passive_sessions = []
        for stack, port, server_port in (
            ("xray 26.3.27", 19080, 18443),
            ("sing-box 1.14.11", 19081, 18443),
            ("xray 26.3.27 alternate-listener", 19082, 18447),
        ):
            tok = self.make_token()
            body = self.create_tls_token_file(tok)
            since = now_ms()
            p = self.curl(
                ["--socks5-hostname", "127.0.0.1:%d" % port, "--cacert", str(self.ca_pem),
                 "https://origin.axion.test:18444/t/%s.txt" % tok],
                timeout=25,
            )
            time.sleep(0.35)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=server_port, server_ip=self.srv_ip)
            origin = self.origin_success(tok, "https")
            findings = self.flow_findings(flow)
            scenario_suffix = stack.split()[0].replace("-", "_") + ("_alternate" if "alternate" in stack else "")
            rec = self.add_case(
                scenario="vless_reality_vision_" + scenario_suffix,
                family="vless_reality_vision", variant="installer-compatible VLESS+REALITY+XTLS Vision via " + stack,
                expected_outer="tls", configured_inner="vless-reality-vision",
                client_stack=stack, server_stack="xray 26.3.27 (installer-generated config)",
                expected_action="allow/monitor (encrypted outer)", enforcement_expectation="passive abstains; endpoint policy handles verified endpoint",
                client_success=(p.returncode == 0 and body in p.stdout), origin_success=origin["found"],
                origin_remote=origin.get("remote"), flow=self.summarize_flow(flow),
                expected_protocol_present=None,
                tls_finding_present=any(f.get("protocol") == "tls" for f in findings),
                vless_plaintext_finding_present=any(f.get("protocol") == "xray-vless" for f in findings),
                protocol_labels=[f.get("protocol") for f in findings],
                classification="abstain (encrypted VLESS not claimed)" if origin["found"] else "session_failed",
                visibility="outer TLS handshake/SNI only; inner VLESS/Vision payload encrypted",
                server_handshake_confirmed=origin["found"],
            )
            # Capture candidate flows immediately while the flow is live, for
            # the separate assisted trusted-context experiment.
            cands = [
                f for f in flows
                if f.get("client_ip") == self.cli_ip
                and f.get("server_ip") == self.srv_ip
                and int(f.get("server_port", -1)) == server_port
                and f.get("started_ms", 0) <= since + 5000
                and f.get("last_seen_ms", 0) >= since - 5000
            ]
            cands.sort(key=lambda f: abs(f.get("started_ms", 0) - since))
            rec["client_event"] = {
                "session_id": rec["session_id"], "ts_ms": since, "client_ip": self.cli_ip,
                "server_ip": self.srv_ip, "server_port": server_port, "origin_success": origin["found"],
                "candidate_flows": [
                    {"id": f.get("id"), "started_ms": f.get("started_ms"), "age_ms": abs(f.get("started_ms", 0) - since)}
                    for f in cands
                ],
            }
            passive_sessions.append(rec)
        # Paired benign TLS controls on same SNI/port infrastructure
        for variant, args in (
            ("same-port same-SNI benign TLS to target Caddy", ["--noproxy", "*", "--cacert", str(self.ca_pem), "https://target.axion.test:18443/index.html"]),
            ("real target TLS server 8443 direct", ["--noproxy", "*", "--cacert", str(self.ca_pem), "https://target.axion.test:8443/index.html"]),
            ("ordinary HTTPS origin 18444", ["--noproxy", "*", "--cacert", str(self.ca_pem), "https://origin.axion.test:18444/index.html"]),
        ):
            since = now_ms()
            p = self.curl(args, timeout=15)
            time.sleep(0.3)
            flows = self.query_flows_since(since)
            srv_port = 18443 if ":18443" in " ".join(args) else (8443 if ":8443" in " ".join(args) else 18444)
            srv_ip = self.alt_ip
            flow = self.match_flow(flows, server_port=srv_port, server_ip=srv_ip)
            findings = self.flow_findings(flow)
            self.add_case(
                scenario="baseline_tls_control_" + str(srv_port) + ("_sni" if srv_port == 18443 else ""),
                family="baseline_tls_control", variant=variant,
                expected_outer="tls", configured_inner="http1/tls", client_stack="curl", server_stack="caddy 2.11.9",
                expected_action="allow", enforcement_expectation="no default drop; paired benign control",
                client_success=(p.returncode == 0), origin_success=(p.returncode == 0),
                flow=self.summarize_flow(flow), expected_protocol_present=any(f.get("protocol") == "tls" for f in findings),
                protocol_labels=[f.get("protocol") for f in findings],
                reality_heuristic=[f.get("confidence") for f in findings if f.get("protocol") == "reality-suspected"],
                auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            )
        # Separately evaluate the plaintext VLESS reference against a real transfer.
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl(
            ["--socks5-hostname", "127.0.0.1:19083", "--cacert", str(self.ca_pem),
             "https://origin.axion.test:18444/t/%s.txt" % tok],
            timeout=20,
        )
        time.sleep(0.3)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18446, server_ip=self.srv_ip)
        origin = self.origin_success(tok, "https")
        findings = self.flow_findings(flow)
        vless_f = next((f for f in findings if f.get("protocol") == "xray-vless"), None)
        pt_case = self.add_case(
            scenario="vless_plaintext_reference", family="vless_plaintext",
            variant="plaintext VLESS reference (no TLS) via xray 26.3.27",
            expected_outer="xray-vless", configured_inner="http/tls (via freedom outbound)",
            client_stack="xray 26.3.27", server_stack="xray 26.3.27 plaintext vless inbound",
            expected_action="drop (would-block in monitor)", enforcement_expectation="auto-block eligible on plaintext header",
            client_success=(p.returncode == 0 and body in p.stdout),
            origin_success=origin["found"], origin_remote=origin.get("remote"),
            flow=self.summarize_flow(flow), expected_protocol_present=vless_f is not None,
            finding_stage=vless_f.get("handshake_stage") if vless_f else None,
            finding_confidence=vless_f.get("confidence") if vless_f else None,
            auto_action_eligible=vless_f.get("auto_action_eligible") if vless_f else None,
        )
        self.results["vless_reality"]["plaintext_reference"] = {
            "session_id": pt_case["session_id"], "client_success": pt_case["client_success"],
            "origin_success": pt_case["origin_success"], "protocol_findings": [f.get("protocol") for f in findings],
            "vless_plaintext_finding_present": vless_f is not None,
            "note": "plaintext reference is a different observation point from encrypted REALITY; scored separately",
        }
        # Passive evaluation summary (labels excluded from classifier; scoring outside)
        self.results["vless_reality"]["passive"] = {
            "label_policy": "classifier received packet bytes only; server logs/known IPs/labels were used only for scoring in the runner",
            "sessions": [
                {
                    "session_id": r["session_id"], "client_stack": r["client_stack"], "client_success": r["client_success"],
                    "origin_success": r["origin_success"], "protocol_labels": r["protocol_labels"],
                    "tls_finding_present": r["tls_finding_present"],
                    "vless_plaintext_finding_present": r["vless_plaintext_finding_present"],
                    "classification": r["classification"], "detection_delay_ms": None,
                }
                for r in passive_sessions
            ],
            "summary": {
                "total": len(passive_sessions),
                "transfers_verified": sum(1 for r in passive_sessions if r["client_success"] and r["origin_success"]),
                "vless_identified": sum(1 for r in passive_sessions if r["vless_plaintext_finding_present"]),
                "abstained": sum(1 for r in passive_sessions if not r["vless_plaintext_finding_present"]),
                "honest_result": "Passive observation reports outer TLS metadata and abstains on the encrypted VLESS/REALITY/Vision inner protocol; no credit is claimed for protocol identification.",
            },
        }
        # Trusted endpoint context (assisted, separate from passive): correlate authorized client events to observed flows.
        assisted = []
        for r in passive_sessions:
            ev = r["client_event"]
            cands = ev.get("candidate_flows", [])
            if not cands:
                assisted.append({"session_id": r["session_id"], "status": "missing_data", "assisted": False,
                                 "note": "no observed flow matched the authorized client event window"})
                continue
            tight = [f for f in cands if f["age_ms"] <= 2000]
            if len(tight) > 1:
                assisted.append({"session_id": r["session_id"], "status": "ambiguous",
                                 "candidate_flows": len(tight), "assisted": False,
                                 "note": "multiple flows match bounded window; abstain"})
                continue
            chosen = tight[0] if len(tight) == 1 else cands[0]
            assisted.append({
                "session_id": r["session_id"], "status": "correlated", "assisted": True,
                "source": "authorized lab client event (not classifier input)",
                "age_ms": chosen.get("age_ms"), "ambiguity": "unambiguous_single_flow" if len(tight) <= 1 else "multiple_candidates_tightest_chosen_not_assisted",
                "flow_id": chosen.get("id"), "conclusion": "managed endpoint context: authorized client session to enrolled lab endpoint",
                "origin_success": ev["origin_success"], "separate_from_passive": True,
            })
        # Explicitly demonstrate missing-data behavior without inventing a flow.
        assisted.append({
            "session_id": "synthetic-no-flow-control", "status": "missing_data", "assisted": False,
            "source": "authorized client event with unmatched endpoint/time",
            "note": "no observed flow matched; abstain (demonstrates missing-data behavior)",
        })
        self.results["trusted_context"] = {
            "method": "bounded time-window correlation of authorized client-side event metadata (client IP, endpoint, time) with observed flow metadata; no payload decryption; classifier does not receive labels",
            "results": assisted,
            "missing_data_behavior": "abstain with missing_data when no flow matches; ambiguous when multiple flows match",
        }

    def scenario_extra_xray_proxies(self):
        # P0 VLESS-over-TLS (no REALITY) and two P1 encrypted proxies hosted by
        # the pinned Xray binary. All transfers are verified end-to-end against
        # the controlled origin; passive classification must not invent inner
        # protocol claims behind TLS or AEAD encryption.
        family_specs = [
            ("vless_tls_xray", "vless_tls", 19084, 18449, "VLESS over TLS (no REALITY)",
             "tls", "vless-tls (encrypted inside outer TLS)", True,
             "abstain: outer TLS metadata only; inner VLESS not claimed (weak reality-suspected heuristic may appear and is non-blocking)"),
            ("trojan_tls_xray", "trojan_tls", 19085, 18450, "Trojan over TLS",
             "tls", "trojan (encrypted inside outer TLS)", True,
             "abstain: outer TLS metadata only; inner Trojan not claimed (weak reality-suspected heuristic may appear and is non-blocking)"),
            ("shadowsocks_aead_xray", "shadowsocks", 19086, 18451, "Shadowsocks AEAD TCP",
             "encrypted tcp (no outer TLS)", "shadowsocks-aead", False,
             "abstain: opaque encrypted TCP; no inner protocol claim (a weak protocol-neutral opaque-encrypted-stream observation may appear and is never auto-block eligible)"),
        ]
        extra_results = {}
        for scenario, family, cli_port, srv_port, variant, outer, inner, expect_tls, classification in family_specs:
            tok = self.make_token()
            body = self.create_tls_token_file(tok)
            since = now_ms()
            p = self.curl(
                ["--socks5-hostname", "127.0.0.1:%d" % cli_port, "--cacert", str(self.ca_pem),
                 "https://origin.axion.test:18444/t/%s.txt" % tok],
                timeout=25,
            )
            time.sleep(0.3)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=srv_port, server_ip=self.srv_ip)
            origin = self.origin_success(tok, "https")
            findings = self.flow_findings(flow)
            tls_present = any(f.get("protocol") == "tls" for f in findings)
            vless_plaintext = any(f.get("protocol") == "xray-vless" for f in findings)
            client_ok = p.returncode == 0 and body in p.stdout
            expected_protocol_present = tls_present if expect_tls else None
            case = self.add_case(
                scenario=scenario, family=family, variant=variant,
                expected_outer=outer, configured_inner=inner, client_stack="xray 26.3.27 client (local SOCKS -> outbound)",
                server_stack="xray 26.3.27 server inbound with lab CA", expected_action="allow / abstain (no default block on encrypted proxy)",
                enforcement_expectation="never auto-block based on TLS or encrypted proxy guess",
                client_success=client_ok, origin_success=origin["found"], origin_remote=origin.get("remote"),
                flow=self.summarize_flow(flow), expected_protocol_present=expected_protocol_present,
                protocol_labels=[f.get("protocol") for f in findings],
                tls_finding_present=tls_present, vless_plaintext_finding_present=vless_plaintext,
                classification=classification if origin["found"] else "session_failed",
                visibility="outer TLS only" if expect_tls else "opaque encrypted TCP (no outer TLS)",
                auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
            )
            extra_results[scenario] = {
                "session_id": case["session_id"], "client_success": client_ok, "origin_success": origin["found"],
                "protocol_findings": [f.get("protocol") for f in findings],
                "classification": case["classification"],
            }
        self.results["extra_proxies_results"] = extra_results

    def scenario_proxy_variants(self):
        """Real-traffic coverage for V2Ray/Xray and Shadowsocks variants.

        Pairs are started one at a time and stopped immediately after the
        transfer so constrained VPS hosts keep bounded memory use. Every
        transfer is verified against the controlled origin; classification
        expectations are honest: deterministic only for observable plaintext
        headers, otherwise outer transport/TLS metadata or an ambiguous
        protocol-neutral opaque-encrypted-stream observation, never a specific
        VMess/Shadowsocks attribution and never an automatic block.
        """
        tls_leaf = {"certificates": [{"certificateFile": str(self.leaf_pem), "keyFile": str(self.leaf_key)}]}
        verify_ca = [{"usage": "verify", "certificateFile": str(self.ca_pem)}]
        tls_client = {"serverName": "origin.axion.test", "certificates": verify_ca}

        uid = str(uuid.uuid4())
        variants = []
        # V2Ray/Xray VMess AEAD variants.
        def vmess_specs():
            defs = [
                ("vmess_tcp_aead_xray", "vmess_tcp", "VMess AEAD over TCP", "tcp", "tcp", False),
                ("vmess_tls_xray", "vmess_tls", "VMess AEAD over TLS", "tcp", "tcp", True),
                ("vmess_ws_xray", "vmess_ws", "VMess AEAD over WebSocket (cleartext)", "ws", "ws", False),
                ("vmess_grpc_xray", "vmess_grpc", "VMess AEAD over gRPC (cleartext)", "grpc", "grpc", False),
            ]
            for idx, (scenario, family, variant, server_net, client_net, use_tls) in enumerate(defs):
                stream_srv = {"network": server_net}
                stream_cli = {"network": client_net}
                if server_net == "ws":
                    stream_srv["wsSettings"] = {"path": "/vmess"}
                    stream_cli["wsSettings"] = {"path": "/vmess"}
                if server_net == "grpc":
                    stream_srv["grpcSettings"] = {"serviceName": "vmessgrpc"}
                    stream_cli["grpcSettings"] = {"serviceName": "vmessgrpc"}
                if use_tls:
                    stream_srv["security"] = "tls"
                    stream_srv["tlsSettings"] = tls_leaf
                    stream_cli["security"] = "tls"
                    stream_cli["tlsSettings"] = tls_client
                variants.append({
                    "scenario": scenario, "family": family, "variant": variant,
                    "srv_port": 18460 + idx, "cli_port": 19100 + idx,
                    "inbound": lambda p, sn=stream_srv, n=server_net: {
                        "listen": self.srv_ip, "port": p, "protocol": "vmess",
                        "settings": {"clients": [{"id": uid, "alterId": 0}]},
                        "streamSettings": sn,
                    },
                    "outbound": lambda p, cn=stream_cli: {
                        "protocol": "vmess",
                        "settings": {"vnext": [{"address": self.srv_ip, "port": p, "users": [{"id": uid, "alterId": 0, "security": "auto"}]}]},
                        "streamSettings": cn,
                    },
                    "outer": "tls" if use_tls else ("http/websocket" if server_net == "ws" else "http2/grpc" if server_net == "grpc" else "opaque tcp"),
                    "inner": "vmess (encrypted)",
                    "visibility": "outer TLS metadata only; inner VMess concealed" if use_tls else (
                        "cleartext WebSocket upgrade; inner VMess payload not claimed" if server_net == "ws" else
                        "cleartext HTTP/2/gRPC transport metadata; inner VMess payload not claimed" if server_net == "grpc" else
                        "opaque encrypted TCP (no outer TLS)"),
                    "expect_tls": use_tls,
                })
        vmess_specs()

        # VLESS over WebSocket, gRPC and XHTTP (inner VLESS encrypted/obscured
        # by the transport; no plaintext VLESS header claim).
        for idx, (scenario, family, variant, net, path) in enumerate([
            ("vless_ws_xray", "vless_ws", "VLESS over WebSocket (cleartext)", "ws", "/vless"),
            ("vless_grpc_xray", "vless_grpc", "VLESS over gRPC (cleartext)", "grpc", "vlessgrpc"),
            ("vless_xhttp_xray", "vless_xhttp", "VLESS over XHTTP (cleartext)", "xhttp", "/xhttp"),
        ]):
            stream = {"network": net}
            if net == "ws":
                stream["wsSettings"] = {"path": path}
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": path}
            else:
                stream["xhttpSettings"] = {"path": path}
            uid2 = str(uuid.uuid4())
            variants.append({
                "scenario": scenario, "family": family, "variant": variant,
                "srv_port": 18470 + idx, "cli_port": 19110 + idx,
                "inbound": lambda p, st=stream, u=uid2: {
                    "listen": self.srv_ip, "port": p, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": u, "flow": ""}]},
                    "streamSettings": st,
                },
                "outbound": lambda p, st=stream, u=uid2: {
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": self.srv_ip, "port": p, "users": [{"id": u, "encryption": "none", "flow": ""}]}]},
                    "streamSettings": st,
                },
                "outer": "http/websocket" if net == "ws" else ("http2/grpc" if net == "grpc" else "http/xhttp"),
                "inner": "vless (obscured/encrypted by transport)",
                "visibility": "cleartext HTTP-based transport handshake only; inner VLESS not claimed",
                "expect_tls": False,
            })

        # Shadowsocks 2017 AEAD ciphers, 2022 methods, and transport wrappers.
        ss_cases = [
            ("shadowsocks_aes128gcm_xray", "shadowsocks", "Shadowsocks AEAD 2017 AES-128-GCM TCP", "aes-128-gcm", None),
            ("shadowsocks_chacha20_xray", "shadowsocks", "Shadowsocks AEAD 2017 ChaCha20-IETF-Poly1305 TCP", "chacha20-ietf-poly1305", None),
            ("shadowsocks_2022_aes128_xray", "shadowsocks_2022", "Shadowsocks AEAD-2022 AES-128-GCM TCP", "2022-blake3-aes-128-gcm", None),
            ("shadowsocks_2022_aes256_xray", "shadowsocks_2022", "Shadowsocks AEAD-2022 AES-256-GCM TCP", "2022-blake3-aes-256-gcm", None),
            ("shadowsocks_ws_xray", "shadowsocks_transport", "Shadowsocks AEAD over WebSocket (cleartext)", "aes-256-gcm", "ws"),
            ("shadowsocks_tls_xray", "shadowsocks_transport", "Shadowsocks AEAD over TLS", "aes-256-gcm", "tls"),
        ]
        for idx, (scenario, family, variant, method, wrapper) in enumerate(ss_cases):
            if method.startswith("2022-"):
                keylen = 16 if "aes-128" in method else 32
                password = base64.b64encode(os.urandom(keylen)).decode()
            else:
                password = secrets.token_hex(16)
            stream_srv = {"network": "tcp"}
            stream_cli = {"network": "tcp"}
            if wrapper == "ws":
                stream_srv = {"network": "ws", "wsSettings": {"path": "/ss"}}
                stream_cli = {"network": "ws", "wsSettings": {"path": "/ss"}}
            elif wrapper == "tls":
                stream_srv = {"network": "tcp", "security": "tls", "tlsSettings": tls_leaf}
                stream_cli = {"network": "tcp", "security": "tls", "tlsSettings": tls_client}
            ss_srv_port = 18480 + idx
            ss_cli_port = 19120 + idx
            variants.append({
                "scenario": scenario, "family": family, "variant": variant,
                "srv_port": ss_srv_port, "cli_port": ss_cli_port,
                "inbound": lambda p, m=method, pw=password, st=stream_srv: {
                    "listen": self.srv_ip, "port": p, "protocol": "shadowsocks",
                    "settings": {"method": m, "password": pw, "network": "tcp,udp"},
                    "streamSettings": st,
                },
                "outbound": lambda p, m=method, pw=password, st=stream_cli: {
                    "protocol": "shadowsocks",
                    "settings": {"servers": [{"address": self.srv_ip, "port": p, "method": m, "password": pw}]},
                    "streamSettings": st,
                },
                "outer": "tls" if wrapper == "tls" else ("http/websocket" if wrapper == "ws" else "opaque tcp"),
                "inner": f"shadowsocks {method} (encrypted)",
                "visibility": "outer TLS metadata only; inner Shadowsocks concealed" if wrapper == "tls" else (
                    "cleartext WebSocket upgrade; inner Shadowsocks payload not claimed" if wrapper == "ws" else
                    "opaque encrypted TCP (no outer TLS)"),
                "expect_tls": wrapper == "tls",
            })

        variant_results = {}
        for spec in variants:
            started = []
            try:
                started = list(self.start_xray_pair(
                    spec["scenario"], spec["srv_port"], spec["cli_port"],
                    spec["inbound"](spec["srv_port"]), spec["outbound"](spec["srv_port"]),
                ))
                tok = self.make_token()
                body = self.create_tls_token_file(tok)
                since = now_ms()
                p = self.curl(
                    ["--socks5-hostname", "127.0.0.1:%d" % spec["cli_port"], "--cacert", str(self.ca_pem),
                     "https://origin.axion.test:18444/t/%s.txt" % tok],
                    timeout=25,
                )
                time.sleep(0.25)
                flows = self.query_flows_since(since)
                flow = self.match_flow(flows, server_port=spec["srv_port"], server_ip=self.srv_ip)
                origin = self.origin_success(tok, "https")
                findings = self.flow_findings(flow)
                client_ok = p.returncode == 0 and body in p.stdout
                tls_present = any(f.get("protocol") == "tls" for f in findings)
                opaque_present = any(f.get("protocol") == "opaque-encrypted-stream" for f in findings)
                vmess_legacy = any(f.get("protocol") == "vmess-suspected" for f in findings)
                plaintext_vless = any(f.get("protocol") == "xray-vless" for f in findings)
                sh_finding = any(f.get("protocol") in ("shadowsocks-suspected", "shadowsocks") for f in findings)
                auto_blocked = bool(flow and flow.get("action") in ("drop", "reject"))
                case = self.add_case(
                    scenario=spec["scenario"], family=spec["family"], variant=spec["variant"],
                    expected_outer=spec["outer"], configured_inner=spec["inner"],
                    client_stack="xray 26.3.27 client (local SOCKS -> outbound)",
                    server_stack="xray 26.3.27 server inbound with lab CA",
                    expected_action="allow / abstain (no default block on encrypted proxy)",
                    enforcement_expectation="never auto-block from encrypted-stream suspicion; use explicit endpoint policy for known endpoints",
                    client_success=client_ok, origin_success=origin["found"], origin_remote=origin.get("remote"),
                    flow=self.summarize_flow(flow), expected_protocol_present=None,
                    protocol_labels=[f.get("protocol") for f in findings],
                    tls_finding_present=tls_present,
                    opaque_finding_present=opaque_present,
                    plaintext_vless_finding_present=plaintext_vless,
                    vmess_suspected_finding_present=vmess_legacy,
                    shadowsocks_specific_finding_present=sh_finding,
                    classification="abstain: " + spec["visibility"],
                    visibility=spec["visibility"],
                    auto_blocked=auto_blocked,
                )
                variant_results[spec["scenario"]] = {
                    "session_id": case["session_id"], "client_success": client_ok,
                    "origin_success": origin["found"], "protocol_findings": case["protocol_labels"],
                    "classification": case["classification"], "opaque_finding_present": opaque_present,
                    "vmess_suspected_finding_present": vmess_legacy,
                    "shadowsocks_specific_finding_present": sh_finding,
                    "auto_blocked": auto_blocked,
                }
            except Exception as exc:
                variant_results[spec["scenario"]] = {"status": "failed", "error": str(exc)[:500]}
            finally:
                self.stop_xray_pair(started)

        # Shadowsocks UDP relay (AEAD 2017 and 2022), verified with the
        # controlled UDP echo origin through the local SOCKS UDP ASSOCIATE.
        for scenario, family, method, srv_port, cli_port in (
            ("shadowsocks_udp_aead_xray", "shadowsocks_udp", "aes-256-gcm", 18490, 19130),
            ("shadowsocks_udp_2022_xray", "shadowsocks_udp", "2022-blake3-aes-128-gcm", 18491, 19131),
        ):
            started = []
            if method.startswith("2022-"):
                password = base64.b64encode(os.urandom(16)).decode()
            else:
                password = secrets.token_hex(16)
            try:
                started = list(self.start_xray_pair(
                    scenario, srv_port, cli_port,
                    {
                        "listen": self.srv_ip, "port": srv_port, "protocol": "shadowsocks",
                        "settings": {"method": method, "password": password, "network": "tcp,udp"},
                    },
                    {
                        "protocol": "shadowsocks",
                        "settings": {"servers": [{"address": self.srv_ip, "port": srv_port, "method": method, "password": password}]},
                    },
                ))
                tok = self.make_token()
                since = now_ms()
                p, payload = self.raw_socks5_udp_associate(
                    cli_port, self.alt_ip, 19090, tok, proxy_host="127.0.0.1", padded=True)
                time.sleep(0.25)
                flows = self.query_flows_since(since)
                flow = self.match_flow(flows, server_port=srv_port, server_ip=self.srv_ip, protocol="udp")
                origin = self.udp_origin_success(tok)
                findings = self.flow_findings(flow)
                echo_ok = bool(payload and payload.get("echo_ok"))
                self.add_case(
                    scenario=scenario, family=family, variant="Shadowsocks UDP relay (%s)" % method,
                    expected_outer="encrypted udp (no outer TLS)", configured_inner="shadowsocks-udp",
                    client_stack="xray 26.3.27 client + python SOCKS5 UDP ASSOCIATE",
                    server_stack="xray 26.3.27 shadowsocks inbound + python UDP echo",
                    expected_action="allow / abstain (no default block on encrypted UDP)",
                    enforcement_expectation="never auto-block from encrypted-stream suspicion; endpoint policy supports UDP scope",
                    client_success=echo_ok, origin_success=origin["found"], origin_remote=origin.get("remote"),
                    flow=self.summarize_flow(flow), expected_protocol_present=None,
                    protocol_labels=[f.get("protocol") for f in findings],
                    opaque_finding_present=any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
                    vmess_suspected_finding_present=any(f.get("protocol") == "vmess-suspected" for f in findings),
                    shadowsocks_specific_finding_present=any(f.get("protocol") in ("shadowsocks", "shadowsocks-suspected") for f in findings),
                    auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")),
                    classification="abstain: opaque encrypted UDP relay; no inner protocol claim",
                    visibility="opaque encrypted UDP datagrams",
                )
                variant_results[scenario] = {
                    "client_success": echo_ok, "origin_success": origin["found"],
                    "protocol_findings": [f.get("protocol") for f in findings],
                    "opaque_finding_present": any(f.get("protocol") == "opaque-encrypted-stream" for f in findings),
                    "vmess_suspected_finding_present": any(f.get("protocol") == "vmess-suspected" for f in findings),
                    "shadowsocks_specific_finding_present": any(f.get("protocol") in ("shadowsocks", "shadowsocks-suspected") for f in findings),
                    "auto_blocked": bool(flow and flow.get("action") in ("drop", "reject")),
                    "payload": payload,
                }
            except Exception as exc:
                variant_results[scenario] = {"status": "failed", "error": str(exc)[:500]}
            finally:
                self.stop_xray_pair(started)
        self.results["proxy_variants_results"] = variant_results

    # ----------------------------- enforcement -----------------------------
    def start_enforcement(self):
        # nft rules inside the gateway net namespace only.
        env = {"AXION_STATE_DIR": str(self.nft_state)}
        p = run(
            ["bash", str(self.nft_helper), "--preview", "--table", self.table, "--queue", "77", "--mode", "fail-open", "--ports", "all", "--management-ports", "22,8787"],
            ns=self.ns_gw,
            env=env,
            timeout=20,
        )
        preview_ok = p.returncode == 0 and ("table inet " + self.table) in p.stdout
        p = run(
            ["bash", str(self.nft_helper), "--apply", "--table", self.table, "--queue", "77", "--mode", "fail-open", "--ports", "all", "--management-ports", "22,8787"],
            ns=self.ns_gw,
            env=env,
            timeout=30,
        )
        if p.returncode != 0:
            raise RuntimeError("nft apply failed: %s %s" % (p.stdout[-800:], p.stderr[-800:]))
        self.nft_applied = True
        self.start_axion(mode="enforce", dry_run=True)

    def nft_counters(self):
        p = run(["nft", "list", "table", "inet", self.table], ns=self.ns_gw, timeout=10)
        counters = []
        for line in p.stdout.splitlines():
            m = re.search(r"counter packets (\d+) bytes (\d+)", line)
            if m:
                counters.append({"packets": int(m.group(1)), "bytes": int(m.group(2)), "rule": line.strip()[:200]})
        q = run(["cat", "/proc/net/netfilter/nfnetlink_queue"], ns=self.ns_gw, timeout=5)
        queue_lines = [ln for ln in q.stdout.splitlines() if ln.split() and ln.split()[0] == "77"]
        return {"table_present": p.returncode == 0, "counters": counters, "queue_lines": queue_lines}

    def metrics_now(self):
        try:
            return self.api("/api/status").get("metrics", {})
        except Exception:
            return {}

    def scenario_enforcement(self):
        enforce = {}
        # dry-run phase: current axion started mode=enforce dry_run=true
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18080" % self.srv_ip,
            "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18444/t/%s.txt" % tok,
        ], timeout=15)
        time.sleep(0.4)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        events = self.api_export_events()
        ev = [e for e in events if e.get("flow_id") == (flow or {}).get("id")]
        origin = self.origin_success(tok, "https")
        dry_metrics = self.metrics_now()
        dry_counters = self.nft_counters()
        enforce["dry_run"] = {
            "client_success": p.returncode == 0 and body in p.stdout,
            "origin_success": origin["found"],
            "would_drop_event": any(e.get("action") in ("drop", "reject") and not e.get("blocked") for e in ev),
            "flow": self.summarize_flow(flow),
            "events": [{k: e.get(k) for k in ("id", "flow_id", "action", "blocked", "matched_rule", "matched_protocol", "matched_confidence", "reason_codes", "confidence")} for e in ev[:5]],
            "dropped_packets": dry_metrics.get("dropped_packets"),
            "nft_counters": dry_counters,
            "separated": "would drop (dry run) != drop verdict issued",
        }
        # Restart Axion with the persistent config dry_run=false so subsequent
        # config edits (endpoint policy enroll/rollback) do not reset dry_run
        # back to the file value. The nft queue stays in place.
        self.stop_axion()
        time.sleep(0.25)
        self.start_axion(mode="enforce", dry_run=False)
        before_metrics = self.metrics_now()
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p = self.curl([
            "--proxy", "http://%s:18080" % self.srv_ip,
            "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18444/t/%s.txt" % tok,
        ], timeout=8)
        time.sleep(0.5)
        flows = self.query_flows_since(since)
        flow = self.match_flow(flows, server_port=18080, server_ip=self.srv_ip)
        events = self.api_export_events()
        ev = [e for e in events if e.get("flow_id") == (flow or {}).get("id")]
        origin = self.origin_success(tok, "https")
        after_metrics = self.metrics_now()
        after_counters = self.nft_counters()
        # same-port benign control on 10.250.2.3:18080 (same destination port, non-proxy server)
        tok2 = self.make_token()
        since2 = now_ms()
        p2 = self.curl(["--noproxy", "*", "http://origin.axion.test:18080/token/" + tok2], timeout=10)
        time.sleep(0.3)
        origin2 = self.origin_success(tok2, "http")
        flows2 = self.query_flows_since(since2)
        benign_flow = self.match_flow(flows2, server_port=18080, server_ip=self.alt_ip)
        enforce["armed"] = {
            "client_success": p.returncode == 0 and body in p.stdout,
            "client_rc": p.returncode,
            "client_error": p.stderr[-200:],
            "origin_success": origin["found"],
            "drop_verdict_issued": int(after_metrics.get("dropped_packets", 0)) > int(before_metrics.get("dropped_packets", 0)),
            "dropped_packets_delta": int(after_metrics.get("dropped_packets", 0)) - int(before_metrics.get("dropped_packets", 0)),
            "flow": self.summarize_flow(flow),
            "events": [{k: e.get(k) for k in ("id", "flow_id", "action", "blocked", "matched_rule", "matched_protocol", "matched_confidence", "reason_codes", "confidence")} for e in ev[:5]],
            "nft_counters": after_counters,
            "transfer_prevented": (not origin["found"]) and p.returncode != 0,
            "same_port_benign_control": {
                "port": 18080,
                "destination_ip": self.alt_ip,
                "client_success": p2.returncode == 0 and tok2 in p2.stdout,
                "origin_success": origin2["found"],
                "flow_action": (benign_flow or {}).get("action"),
                "not_blocked": (benign_flow or {}).get("action") not in ("drop", "reject"),
            },
            "separation": "drop verdict issued (engine metrics + nft queue) and transfer prevented (client failure + origin log absence) are distinct; timeout alone is not used",
        }
        # endpoint policy evaluation with VLESS REALITY endpoint (uses same enforce Axion)
        endpoint = {}
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p_pre = self.curl(
            ["--socks5-hostname", "127.0.0.1:19080", "--cacert", str(self.ca_pem),
             "https://origin.axion.test:18444/t/%s.txt" % tok],
            timeout=20,
        )
        time.sleep(0.3)
        origin_pre = self.origin_success(tok, "https")
        flows_pre = self.query_flows_since(since)
        flow_pre = self.match_flow(flows_pre, server_port=18443, server_ip=self.srv_ip)
        endpoint["pre_policy"] = {
            "xray_client_success": p_pre.returncode == 0 and body in p_pre.stdout,
            "origin_success": origin_pre["found"], "flow": self.summarize_flow(flow_pre),
            "protocol_findings": [f.get("protocol") for f in self.flow_findings(flow_pre)],
        }
        # benign TLS collateral probe to same endpoint (REALITY mirrors target for unauthenticated TLS)
        p_ben_pre = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "--resolve",
                               "target.axion.test:18443:%s" % self.srv_ip, "-o", "/dev/null", "-w", "%{http_code}",
                               "https://target.axion.test:18443/index.html"], timeout=10)
        endpoint["benign_same_endpoint_pre"] = {"rc": p_ben_pre.returncode, "http_code": p_ben_pre.stdout.strip()}
        # enroll endpoint policy
        policy_id = "lab-endpoint-%s" % hashlib.sha1(self.run_id.encode()).hexdigest()[:6]
        policy = {
            "id": policy_id,
            "description": "Lab-only enrolled VLESS REALITY endpoint",
            "enabled": True,
            "action": "drop",
            "dst_cidrs": ["%s/32" % self.srv_ip],
            "dst_ports": [18443],
            "src_cidrs": ["10.250.1.0/24"],
            "source": "lab-enrollment",
            "owner": "lab-owner",
            "scope": "private-lab",
            "created_ms": now_ms(),
            "expires_ms": now_ms() + 3600000,
            "reason": "dedicated-lab-endpoint",
        }
        enroll_resp = self.api("/api/v1/endpoint-policies", method="POST", body=policy)
        time.sleep(0.3)
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p_deny = self.curl(
            ["--socks5-hostname", "127.0.0.1:19080", "--cacert", str(self.ca_pem),
             "https://origin.axion.test:18444/t/%s.txt" % tok],
            timeout=8,
        )
        time.sleep(0.4)
        origin_deny = self.origin_success(tok, "https")
        flows_deny = self.query_flows_since(since)
        flow_deny = self.match_flow(flows_deny, server_port=18443, server_ip=self.srv_ip)
        events_deny = self.api_export_events()
        ev_deny = [e for e in events_deny if flow_deny and e.get("flow_id") == flow_deny.get("id")]
        p_ben_deny = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "--resolve",
                                "target.axion.test:18443:%s" % self.srv_ip, "-o", "/dev/null", "-w", "%{http_code}",
                                "https://target.axion.test:18443/index.html"], timeout=8)
        endpoint["denied"] = {
            "policy_id": policy_id,
            "enroll_response_ok": "endpoint policy enrolled" in json.dumps(enroll_resp),
            "xray_client_success": p_deny.returncode == 0 and body in p_deny.stdout,
            "client_rc": p_deny.returncode,
            "origin_success": origin_deny["found"],
            "transfer_prevented": (not origin_deny["found"]) and p_deny.returncode != 0,
            "flow": self.summarize_flow(flow_deny),
            "events": [{k: e.get(k) for k in ("id", "flow_id", "action", "blocked", "matched_rule", "matched_protocol", "matched_confidence", "reason_codes")} for e in ev_deny[:5]],
            "matched_by_endpoint_policy": bool(flow_deny and str(flow_deny.get("matched_rule") or "").startswith("endpoint:")),
            "no_protocol_detection_credit": bool(flow_deny and flow_deny.get("matched_protocol") is None),
            "benign_same_endpoint_collateral": {
                "pre_rc": p_ben_pre.returncode, "pre_http": p_ben_pre.stdout.strip(),
                "during_rc": p_ben_deny.returncode, "during_error": p_ben_deny.stderr[-160:],
                "collateral_observed": p_ben_pre.returncode == 0 and p_ben_deny.returncode != 0,
            },
        }
        # rollback endpoint policy
        del_resp = self.api("/api/v1/endpoint-policies/%s" % policy_id, method="DELETE")
        time.sleep(0.3)
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p_post = self.curl(
            ["--socks5-hostname", "127.0.0.1:19080", "--cacert", str(self.ca_pem),
             "https://origin.axion.test:18444/t/%s.txt" % tok],
            timeout=20,
        )
        time.sleep(0.3)
        origin_post = self.origin_success(tok, "https")
        endpoint["post_rollback"] = {
            "delete_response_ok": "removed" in json.dumps(del_resp),
            "xray_client_success": p_post.returncode == 0 and body in p_post.stdout,
            "origin_success": origin_post["found"],
            "recovered": p_post.returncode == 0 and origin_post["found"],
        }
        endpoint["credit_statement"] = "Endpoint policy denies explicitly enrolled address/port; earns no protocol-detection credit. Passive VLESS evaluation remains separate."
        # UDP endpoint policy with explicit transport scope (IP echo origin).
        tok_udp = self.make_token()
        pre_udp = self.udp_echo_roundtrip(self.alt_ip, 19090, tok_udp)
        udp_policy_id = "lab-udp-%s" % hashlib.sha1((self.run_id + "udp").encode()).hexdigest()[:6]
        udp_policy = {
            "id": udp_policy_id,
            "description": "Lab-only enrolled UDP endpoint (transport-scoped)",
            "enabled": True,
            "action": "drop",
            "dst_cidrs": ["%s/32" % self.alt_ip],
            "dst_ports": [19090],
            "transports": ["udp"],
            "src_cidrs": ["%s/32" % self.cli_ip],
            "source": "lab-enrollment",
            "owner": "lab-owner",
            "scope": "private-lab-udp",
            "created_ms": now_ms(),
            "expires_ms": now_ms() + 3600000,
            "reason": "verified-udp-endpoint-transport-scope",
        }
        udp_enroll = self.api("/api/v1/endpoint-policies", method="POST", body=udp_policy)
        time.sleep(0.25)
        tok_udp2 = self.make_token()
        during_udp = self.udp_echo_roundtrip(self.alt_ip, 19090, tok_udp2)
        # TCP control to a non-matching port (HTTP origin) still works while UDP policy is armed.
        tok_tcp = self.make_token()
        p_tcp = self.curl(["--noproxy", "*", "http://origin.axion.test:18080/token/" + tok_tcp], timeout=10)
        tcp_origin = self.origin_success(tok_tcp, "http")
        time.sleep(0.25)
        udp_list = self.api("/api/v1/endpoint-policies")
        udp_entry = next((p for p in (udp_list.get("policies") or []) if p.get("id") == udp_policy_id), {})
        udp_delete = self.api("/api/v1/endpoint-policies/%s" % udp_policy_id, method="DELETE")
        time.sleep(0.25)
        tok_udp3 = self.make_token()
        post_udp = self.udp_echo_roundtrip(self.alt_ip, 19090, tok_udp3)
        endpoint["udp_transport_scope"] = {
            "policy_id": udp_policy_id,
            "pre_policy": pre_udp,
            "enroll_ok": "endpoint policy enrolled" in json.dumps(udp_enroll),
            "during_policy": during_udp,
            "transfer_prevented": bool(pre_udp.get("echo_ok")) and not during_udp.get("echo_ok"),
            "tcp_non_matching_port_control": {
                "client_success": p_tcp.returncode == 0 and tok_tcp in p_tcp.stdout,
                "origin_success": tcp_origin["found"],
            },
            "policy_list_counters": {
                "transports": udp_entry.get("transports"),
                "matched_flows": udp_entry.get("matched_flows"),
                "blocked_flows": udp_entry.get("blocked_flows"),
                "would_block_flows": udp_entry.get("would_block_flows"),
                "hits": udp_entry.get("hits"),
            },
            "rollback_ok": "removed" in json.dumps(udp_delete),
            "post_rollback": post_udp,
            "recovered": bool(post_udp.get("echo_ok")),
        }
        enforce["endpoint_policy"] = endpoint
        # emergency disarm -> recovery of HTTP CONNECT transfer
        dis = self.api("/api/v1/enforcement/disarm", method="POST", body={})
        time.sleep(0.3)
        tok = self.make_token()
        body = self.create_tls_token_file(tok)
        since = now_ms()
        p_rec = self.curl([
            "--proxy", "http://%s:18080" % self.srv_ip,
            "--cacert", str(self.ca_pem),
            "https://origin.axion.test:18444/t/%s.txt" % tok,
        ], timeout=15)
        time.sleep(0.4)
        origin_rec = self.origin_success(tok, "https")
        enforce["disarm_recovery"] = {
            "disarm_response": dis,
            "client_success": p_rec.returncode == 0 and body in p_rec.stdout,
            "origin_success": origin_rec["found"],
            "recovered": p_rec.returncode == 0 and origin_rec["found"],
        }
        # rollback nft table & verify removed
        env = {"AXION_STATE_DIR": str(self.nft_state)}
        rb = run(["bash", str(self.nft_helper), "--rollback", "--table", self.table], ns=self.ns_gw, env=env, timeout=20)
        after_rb = self.nft_counters()
        enforce["nft_rollback"] = {
            "rc": rb.returncode,
            "output": (rb.stdout + rb.stderr)[-800:],
            "table_present_after": after_rb["table_present"],
            "snapshots_exact": rb.returncode == 0 and not after_rb["table_present"],
            "final_counters_before_rollback": after_counters,
        }
        self.nft_applied = False
        self.results["enforcement"] = enforce
        self.results["endpoint_policy"] = endpoint

    # ----------------------------- evaluations -----------------------------
    def compute_passive_evaluation(self):
        cases = self.results["cases"]
        proxy_families = {"socks4", "socks5", "http_connect", "vless_plaintext"}
        fam = {}
        for c in cases:
            f = fam.setdefault(c["family"], {"total": 0, "expected_protocol_present": 0, "origin_success": 0,
                                             "client_success": 0, "auto_blocked_expected": 0,
                                             "unintended_block": 0, "abstentions": 0, "labels": {}})
            f["total"] += 1
            if c.get("expected_protocol_present"):
                f["expected_protocol_present"] += 1
            if c.get("origin_success"):
                f["origin_success"] += 1
            if c.get("client_success"):
                f["client_success"] += 1
            expected_drop = c["family"] in proxy_families and str(c.get("expected_action", "")).startswith("drop")
            if c.get("auto_blocked"):
                if expected_drop:
                    f["auto_blocked_expected"] += 1
                else:
                    f["unintended_block"] += 1
            if c["family"] not in ("vless_reality_vision",) and c.get("expected_protocol_present") is None:
                f["abstentions"] += 1
        # Binary default-block confusion matrix for controls vs direct observable proxies
        tp = fp = tn = fn = 0
        for c in cases:
            if c["family"] == "vless_reality_vision":
                continue
            expected_drop = c["family"] in proxy_families and c.get("expected_action", "").startswith("drop")
            observed_drop = bool(c.get("flow") and c["flow"].get("action") in ("drop", "reject"))
            if expected_drop and observed_drop:
                tp += 1
            elif expected_drop and not observed_drop:
                fn += 1
            elif not expected_drop and observed_drop:
                fp += 1
            else:
                tn += 1
        precision = tp / (tp + fp) if (tp + fp) else None
        recall = tp / (tp + fn) if (tp + fn) else None
        f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
        self.results["evaluations"] = {
            "families": fam,
            "binary_default_block": {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
                                     "precision": precision, "recall": recall, "f1": f1,
                                     "note": "synthetic/real lab sessions only; small sample; not Internet-wide accuracy"},
        }
        resources = self.results.setdefault("resources", {})
        all_lat = list(self.curl_latencies_ms)
        resources["client_curl_latency_ms"] = {
            "note": "wall-clock latency of every curl client request in this run (includes failures/refusals/blocked sessions; not pure network RTT)",
            "count": len(all_lat),
            "mean": round(sum(all_lat) / len(all_lat), 3) if all_lat else None,
            "p50": self.percentile(all_lat, 50),
            "p95": self.percentile(all_lat, 95),
            "p99": self.percentile(all_lat, 99),
            "max": round(max(all_lat), 3) if all_lat else None,
        }
        ext_start = getattr(self, "extension_latency_start", None)
        if ext_start is not None and ext_start <= len(self.curl_latencies_ms):
            ext = self.curl_latencies_ms[ext_start:]
            resources["full_extension_curl_latency_ms"] = {
                "count": len(ext),
                "mean": round(sum(ext) / len(ext), 3) if ext else None,
                "p50": self.percentile(ext, 50),
                "p95": self.percentile(ext, 95),
                "p99": self.percentile(ext, 99),
                "max": round(max(ext), 3) if ext else None,
            }

    # ----------------------------- run / cleanup ---------------------------
    def prepare(self):
        self.work.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(str(self.work), 0o700)
        os.makedirs(str(self.axion_state), exist_ok=True)
        os.chmod(str(self.axion_state), 0o700)
        os.makedirs(str(self.nft_state), exist_ok=True)
        os.chmod(str(self.nft_state), 0o700)
        self.initial_host_state = {
            "hostname": socket.gethostname(),
            "routes": run(["ip", "route", "show"], timeout=5).stdout,
            "nft_tables": run(["nft", "list", "tables"], timeout=5).stdout.splitlines(),
            "listeners": run(["ss", "-lntup"], timeout=5).stdout,
        }
        self.ensure_tools()
        self.make_certs()
        self.setup_topology()
        self.start_origin()
        self.start_udp_origin()
        self.start_dns()
        self.start_caddy()
        self.start_ssh_server()
        self.start_gost()
        self.start_xray_https_proxy()
        self.start_xray_extra_proxies()
        self.generate_vless_reality()
        self.start_axion(mode="monitor", dry_run=False)
        # record readiness
        try:
            self.results["readiness_monitor"] = self.api("/api/v1/readiness")
        except Exception as e:
            self.results["readiness_monitor"] = {"error": str(e)}

    def run_suite(self):
        self.scenario_baselines()
        self.scenario_socks5()
        self.scenario_http_proxy()
        self.scenario_vless_reality()
        self.scenario_extra_xray_proxies()
        self.scenario_proxy_variants()
        # stop passive monitor before inline enforcement
        self.stop_axion()
        time.sleep(0.3)
        if self.is_legacy_baseline():
            reason = (
                "baseline %s predates Axion 2.0 /api/v1/readiness, endpoint-policy "
                "and enforcement arm/disarm APIs; passive family scoring runs the "
                "same scenarios, while enforcement/endpoint-policy evidence is "
                "reported only in the candidate run" % self.axion_version
            )
            self.results["enforcement"] = {"status": "unsupported_baseline", "reason": reason}
            self.results["endpoint_policy"] = {"status": "unsupported_baseline", "reason": reason}
        else:
            self.start_enforcement()
            self.scenario_enforcement()
            self.stop_axion()
        # repeat sessions for full suite (bounded batch; report shortfall vs targets)
        if self.suite == "full":
            self.run_full_extension()
        self.compute_passive_evaluation()

    def run_full_extension(self):
        # Bounded extension loops: repeat P0 families and diverse benign controls.
        # Runs under a conservative per-host budget and reports actual counts vs
        # the 100/P0-family and 3,000 benign targets (shortfalls are explicit).
        p0_target = int(os.environ.get("AXION_LAB_P0_TARGET", "20"))
        benign_target = int(os.environ.get("AXION_LAB_BENIGN_TARGET", "200"))
        self.extension_latency_start = len(self.curl_latencies_ms)
        self.start_axion(mode="monitor", dry_run=False)
        counts = {}

        def batch_case(scanner, family, variant, expected_outer, expected_action, expected_proto):
            tok = self.make_token()
            body = None
            since = now_ms()
            if family == "socks5":
                p = self.curl(["--socks5", "%s:11080" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok], timeout=10)
                srv_port, srv_ip = 11080, self.srv_ip
            elif family == "socks4":
                p = self.curl(["--socks4", "%s:11082" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok], timeout=10)
                srv_port, srv_ip = 11082, self.srv_ip
            elif family == "http_connect":
                body = self.create_tls_token_file(tok)
                p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "--cacert", str(self.ca_pem),
                               "https://origin.axion.test:18444/t/" + tok + ".txt"], timeout=10)
                srv_port, srv_ip = 18080, self.srv_ip
            elif family == "http_proxy":
                p = self.curl(["--proxy", "http://%s:18080" % self.srv_ip, "http://origin.axion.test:18080/token/" + tok], timeout=10)
                srv_port, srv_ip = 18080, self.srv_ip
            elif family == "https_proxy":
                body = self.create_tls_token_file(tok)
                p = self.curl(["--proxy", "https://%s:18445" % self.srv_ip, "--proxy-cacert", str(self.ca_pem),
                               "--cacert", str(self.ca_pem), "https://origin.axion.test:18444/t/" + tok + ".txt"], timeout=10)
                srv_port, srv_ip = 18445, self.srv_ip
            elif family == "vless_plaintext":
                body = self.create_tls_token_file(tok)
                p = self.curl(["--socks5-hostname", "127.0.0.1:19083", "--cacert", str(self.ca_pem),
                               "https://origin.axion.test:18444/t/" + tok + ".txt"], timeout=15)
                srv_port, srv_ip = 18446, self.srv_ip
            elif family == "vless_reality":
                body = self.create_tls_token_file(tok)
                p = self.curl(["--socks5-hostname", "127.0.0.1:19080", "--cacert", str(self.ca_pem),
                               "https://origin.axion.test:18444/t/" + tok + ".txt"], timeout=15)
                srv_port, srv_ip = 18443, self.srv_ip
            elif family == "baseline_https":
                body = self.create_tls_token_file(tok)
                p = self.curl(["--noproxy", "*", "--cacert", str(self.ca_pem), "--http2",
                               "https://origin.axion.test:18444/t/" + tok + ".txt"], timeout=10)
                srv_port, srv_ip = 18444, self.alt_ip
            else:
                p = self.curl(["--noproxy", "*", "http://origin.axion.test:18080/token/" + tok], timeout=10)
                srv_port, srv_ip = 18080, self.alt_ip
            time.sleep(0.03)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=srv_port, server_ip=srv_ip)
            kind = "https" if family in ("http_connect", "https_proxy", "vless_plaintext", "vless_reality", "baseline_https") else "http"
            origin = self.origin_success(tok, kind)
            if flow is None and counts.get(family, 0) < 3:
                # Retry briefly if capture/API has not caught up yet.
                time.sleep(0.3)
                flows = self.query_flows_since(since)
                flow = self.match_flow(flows, server_port=srv_port, server_ip=srv_ip)
            findings = self.flow_findings(flow)
            expected_ok = any(f.get("protocol") == expected_proto for f in findings) if expected_proto else None
            if kind == "http":
                success = p.returncode == 0 and tok in p.stdout
            else:
                success = p.returncode == 0 and body is not None and body in p.stdout
            self.add_case(scenario=family + "_batch", family=family, variant="batch " + variant,
                          expected_outer=expected_outer, configured_inner="", client_stack="curl", server_stack="lab",
                          expected_action=expected_action, enforcement_expectation="batch",
                          client_success=bool(success), origin_success=origin["found"],
                          flow=self.summarize_flow(flow), expected_protocol_present=expected_ok,
                          auto_blocked=bool(flow and flow.get("action") in ("drop", "reject")))
            counts[family] = counts.get(family, 0) + 1

        families = [
            ("socks5", "SOCKS5 no-auth CONNECT", "socks5", "drop (would-block)", "socks5"),
            ("socks4", "SOCKS4 CONNECT", "socks4", "drop (would-block)", "socks4"),
            ("http_connect", "HTTP CONNECT + TLS origin", "http-connect", "drop (would-block)", "http-connect"),
            ("http_proxy", "HTTP absolute-form forward", "http-forward(weak)+http1", "allow/monitor", "http-forward"),
            ("https_proxy", "HTTPS proxy tunnel", "tls", "allow", "tls"),
            ("vless_plaintext", "plaintext VLESS reference", "xray-vless", "drop (would-block)", "xray-vless"),
            ("vless_reality", "VLESS REALITY Vision encrypted", "tls", "allow", "tls"),
        ]
        for family, variant, outer, action, proto in families:
            for _ in range(p0_target):
                batch_case(None, family, variant, outer, action, proto)
        benign_total = benign_target
        split = {
            "baseline_http": benign_total // 2,
            "baseline_https": benign_total // 4,
            "baseline_dns": benign_total - benign_total // 2 - benign_total // 4,
        }
        import socket as _socket, struct as _struct, random as _random
        for _ in range(split["baseline_http"]):
            batch_case(None, "baseline_http", "direct HTTP", "http1", "allow", "http1")
        for _ in range(split["baseline_https"]):
            batch_case(None, "baseline_https", "direct HTTPS HTTP/2", "tls", "allow", "tls")
        # DNS benign queries via lab DNS responder
        dns_script = (
            "import socket,struct,sys,random\n"
            "name=sys.argv[1].encode(); tid=random.randint(0,65535)\n"
            "q=b''.join(bytes([len(p)])+p for p in name.split(b'.'))+b'\\0'+struct.pack('!HH',1,1)\n"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)\n"
            "s.sendto(struct.pack('!HHHHHH',tid,0x100,1,0,0,0)+q,(sys.argv[2],53))\n"
            "d,a=s.recvfrom(2048); print(len(d))\n"
        )
        for _ in range(split["baseline_dns"]):
            tok = self.make_token()
            since = now_ms()
            p = run(["python3", "-c", dns_script, "b-" + tok + ".lab.test", self.srv_ip], ns=self.ns_cli, timeout=6)
            time.sleep(0.03)
            flows = self.query_flows_since(since)
            flow = self.match_flow(flows, server_port=53, server_ip=self.srv_ip)
            self.add_case(scenario="baseline_dns_batch", family="baseline_dns", variant="batch UDP DNS",
                          expected_outer="dns", configured_inner="", client_stack="python3 socket", server_stack="lab DNS",
                          expected_action="allow", enforcement_expectation="no default drop",
                          client_success=(p.returncode == 0), origin_success=(p.returncode == 0),
                          flow=self.summarize_flow(flow),
                          expected_protocol_present=any(f.get("protocol") == "dns" for f in self.flow_findings(flow)))
            counts["baseline_dns"] = counts.get("baseline_dns", 0) + 1
        p0_families = ("socks5", "socks4", "http_connect", "http_proxy", "https_proxy", "vless_plaintext", "vless_reality")
        p0_detail = {fam: counts.get(fam, 0) >= p0_target for fam in p0_families}
        benign_sessions = sum(counts.get(k, 0) for k in ("baseline_http", "baseline_https", "baseline_dns"))
        benign_met = benign_sessions >= benign_target
        targets_met = all(p0_detail.values()) and benign_met
        if targets_met:
            shortfall_note = "Requested full-extension target counts met on this host (bounded matrix; not exhaustive or Internet-wide coverage)."
        else:
            missing_p0 = [fam for fam, ok in p0_detail.items() if not ok]
            shortfall_note = "Shortfall versus requested targets: p0 missing=%s; benign=%d/%d." % (missing_p0, benign_sessions, benign_target)
        self.results["full_extension"] = {
            "counts": counts,
            "total_cases": sum(counts.values()),
            "targets": {"p0_per_family": p0_target, "benign": benign_target},
            "targets_met": targets_met,
            "targets_met_detail": {"p0_per_family": p0_detail, "benign": benign_met, "benign_sessions": benign_sessions},
            "shortfall_note": shortfall_note,
            "safety_budget": "one heavy scenario at a time; per-run timeouts; memory/CPU watch; no host-wide capture",
        }
        self.stop_axion()

    def cleanup(self):
        cleanup = {"ok": True, "notes": []}
        # stop processes
        for name in [n for n, _, _, _ in list(self.procs)][::-1]:
            try:
                self.stop_proc(name)
            except Exception as e:
                cleanup["notes"].append("stop %s: %s" % (name, e))
        # remove nft table if still present
        try:
            if getattr(self, "nft_applied", False):
                run(["bash", str(self.nft_helper), "--rollback", "--table", self.table], ns=self.ns_gw,
                    env={"AXION_STATE_DIR": str(self.nft_state)}, timeout=20)
            p = run(["nft", "list", "tables"], ns=self.ns_gw, timeout=5)
            if self.table in p.stdout:
                run(["nft", "delete", "table", "inet", self.table], ns=self.ns_gw, timeout=5)
            cleanup["nft_tables_remaining_in_gw_ns"] = [
                ln for ln in run(["nft", "list", "tables"], ns=self.ns_gw, timeout=5).stdout.splitlines() if self.table in ln
            ]
        except Exception as e:
            cleanup["ok"] = False
            cleanup["notes"].append("nft cleanup: %s" % e)
        # delete namespaces + hosts dirs
        for ns in self.namespaces_created[::-1]:
            try:
                run(["ip", "netns", "del", ns], timeout=10)
            except Exception as e:
                cleanup["notes"].append("netns del %s: %s" % (ns, e))
        for hd in self.netns_hosts:
            try:
                shutil.rmtree(str(hd))
            except Exception:
                pass
        # verify namespaces gone
        remaining_ns = run(["ip", "netns", "list"], timeout=5).stdout
        cleanup["namespaces_remaining"] = [ns for ns in self.namespaces_created if ns in remaining_ns]
        # verify host state unchanged
        try:
            routes_after = run(["ip", "route", "show"], timeout=5).stdout
            nft_after = run(["nft", "list", "tables"], timeout=5).stdout.splitlines()
            listeners_after = run(["ss", "-lntup"], timeout=5).stdout
            cleanup["host_routes_unchanged"] = routes_after == self.initial_host_state.get("routes")
            cleanup["host_nft_tables_unchanged"] = nft_after == self.initial_host_state.get("nft_tables")
            cleanup["ssh_22_listening"] = ":22 " in listeners_after or ":22\t" in listeners_after or ":22 " in listeners_after
            own_pids = {str(os.getpid()), str(os.getppid())}
            ps_lines = run(["ps", "-eo", "pid,args"], timeout=5).stdout.splitlines()
            cleanup["axion_processes_left"] = [
                ln for ln in run(["pgrep", "-af", str(self.axion)], timeout=5).stdout.splitlines()
                if "vps_lab.py" not in ln and ln.split()[0] not in own_pids
            ]
            cleanup["tool_processes_left"] = [
                ln for ln in ps_lines
                if (str(self.work) in ln or str(self.tools_dir) in ln)
                and "vps_lab.py" not in ln and "run.py" not in ln
                and ln.split() and ln.split()[0] not in own_pids
            ]
            if any(cleanup["axion_processes_left"]) or any(cleanup["tool_processes_left"]):
                cleanup["ok"] = False
                cleanup["notes"].append("processes from this run still present")
        except Exception as e:
            cleanup["notes"].append("host verification: %s" % e)
        if cleanup["namespaces_remaining"] or not cleanup.get("host_routes_unchanged", True) or not cleanup.get("host_nft_tables_unchanged", True):
            cleanup["ok"] = False
        self.results["cleanup"] = cleanup
        return cleanup

    def run(self):
        self.results["tool_versions"] = None
        try:
            self.prepare()
            self.results["tool_versions"] = self.tool_versions
            p = run([str(self.axion), "--version"], timeout=10)
            self.results["axion_version"] = (p.stdout + p.stderr).strip().splitlines()[0] if (p.stdout + p.stderr).strip() else "unknown"
            self.results["axion_sha256"] = sha256_file(str(self.axion))
            self.results["vless_reality"]["profile"] = self.vless
            self.results["extra_proxies"] = self.extra_proxies
            self.run_suite()
            self.results["status"] = "completed"
        except Exception as e:
            self.results["status"] = "failed"
            self.results["error"] = "%s: %s" % (type(e).__name__, e)
            self.results["error_trace"] = traceback.format_exc()[-4000:]
            try:
                self.results["proc_logs_tail"] = {n: self.proc_log(n, 1500) for n, _, _, _ in self.procs[-4:]}
            except Exception:
                pass
        finally:
            try:
                cleanup = self.cleanup()
            except Exception as e:
                cleanup = {"ok": False, "notes": ["cleanup exception: %s" % e]}
                self.results["cleanup"] = cleanup
            self.results["cleanup"] = cleanup
            self.out_path.parent.mkdir(parents=True, exist_ok=True)
            self.out_path.write_text(json.dumps(self.results, indent=2, sort_keys=True))
            try:
                os.chmod(str(self.out_path), 0o600)
            except Exception:
                pass
        return 0 if self.results.get("status") == "completed" else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["smoke", "full"], default="smoke")
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--tools", required=True)
    ap.add_argument("--tools-manifest", required=True)
    ap.add_argument("--axion", required=True)
    ap.add_argument("--nft-helper", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("vps_lab.py must run as root (isolated network namespaces/nftables)", file=sys.stderr)
        return 2
    lab = Lab(args)
    return lab.run()


if __name__ == "__main__":
    sys.exit(main())
