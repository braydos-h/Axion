#!/usr/bin/env python3
"""Loopback-only controlled browser workload with optional offline capture correlation.

The server independently records HTTP version, negotiated TLS version and the
peer socket for each request. A session is not a flow; a connection is not a
request. Axion observations remain unavailable without a matched capture.
"""
import argparse
import asyncio
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import random
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIZES = {"smoke": 20, "small": 100, "standard": 1000, "extended": 10000}
SCENARIOS = ("https", "http1", "http2", "http3", "tls12", "tls13", "websocket",
             "sse", "media", "download", "upload", "tabs", "persistent", "navigation",
             "cache", "images", "json", "compression", "redirect", "background")
UNSUPPORTED = {
    "http3": "the built-in origin has no QUIC/HTTP/3 endpoint",
    "background": "normal browser background activity is not controlled or independently verified",
}


def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def isolated_loopback_only(parent_fd):
    """Verify a launcher-inherited parent namespace FD differs, and only lo exists."""
    if platform.system() != "Linux" or parent_fd is None:
        return False
    try:
        current = os.readlink("/proc/self/ns/net")
        parent = os.readlink(f"/proc/self/fd/{parent_fd}")
        if not (parent.startswith("net:[") and parent.endswith("]") and parent != current):
            return False
        # In unprivileged WSL user namespaces /proc/1/ns/net is often not
        # readable. If it is accessible, it must also differ from this namespace.
        try:
            if os.readlink("/proc/1/ns/net") == current:
                return False
        except PermissionError:
            pass
        return {name for _, name in socket.if_nameindex()} == {"lo"}
    except OSError:
        return False


def command(*args):
    try:
        return subprocess.check_output(args, cwd=ROOT, text=True, stderr=subprocess.DEVNULL,
                                       timeout=5).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def schedule(size, seed, browsers):
    """Stable randomized schedule independent of execution order or concurrency."""
    randomizer = random.Random(seed)
    pairs = [(s, b) for s in SCENARIOS for b in browsers]
    result = []
    while len(result) < size:
        cycle = pairs[:]
        randomizer.shuffle(cycle)
        result.extend(cycle)
    return result[:size]


class Origin(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, tls_version=None, cert=None, key=None):
        super().__init__(("127.0.0.1", 0), Handler)
        self.events = []
        self.active_sessions = set()
        self.lock = threading.Lock()
        self.request_slots = threading.BoundedSemaphore(64)
        if tls_version:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = tls_version
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(cert, key)
            self.socket = context.wrap_socket(self.socket, server_side=True)

    def process_request(self, request, client_address):
        if not self.request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_request(self):
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query)
        session = params.get("sid", [""])[0]
        # Only generated UUIDs are recorded; neither payloads nor browser headers persist.
        if len(session) != 32 or any(c not in "0123456789abcdef" for c in session):
            self.send_error(400)
            return
        with self.server.lock:
            valid = session in self.server.active_sessions
            full = sum(event["session_id"] == session for event in self.server.events) >= 64
        if not valid or full:
            self.send_error(429 if full else 403)
            return
        if parsed.path == "/websocket":
            key = self.headers.get("Sec-WebSocket-Key")
            if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
                self.send_error(400)
                return
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            with self.server.lock:
                self.server.events.append({"session_id": session, "path": parsed.path,
                    "connection_id": "%s:%d" % self.client_address, "server_port": self.server.server_port, "http_version": self.request_version,
                    "tls_version": self.connection.version() if isinstance(self.connection, ssl.SSLSocket) else None,
                    "alpn": self.connection.selected_alpn_protocol() if isinstance(self.connection, ssl.SSLSocket) else None,
                    "status": 101, "received_bytes": 0})
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.connection.settimeout(5)
            try:
                header = self.rfile.read(2)
                if len(header) != 2 or not (header[1] & 128) or (header[1] & 127) > 125:
                    return
                length = header[1] & 127
                mask, data = self.rfile.read(4), self.rfile.read(length)
                if len(mask) != 4 or len(data) != length:
                    return
                decoded = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
                self.wfile.write(bytes([0x81, len(decoded)]) + decoded)
            finally:
                self.close_connection = True
            return
        body = self.rfile.read(min(int(self.headers.get("Content-Length", "0")), 1048576))
        path = parsed.path
        status = 200
        content_type = "text/plain"
        headers = {}
        if path == "/redirect":
            status, payload = 302, b""
            headers["Location"] = "/page?sid=" + session
        elif path == "/json":
            payload, content_type = b'{"ok":true}', "application/json"
        elif path == "/sse":
            payload, content_type = b"data: ok\n\n", "text/event-stream"
        elif path == "/download":
            payload = b"axion-controlled-data\n" * 50000
            headers["Content-Disposition"] = 'attachment; filename="controlled.txt"'
        elif path == "/upload":
            payload = str(len(body)).encode()
        elif path in ("/media/audio", "/media/video"):
            filename = "controlled-audio.wav" if path.endswith("audio") else "controlled-video.webm"
            payload = (ROOT / "lab" / "fixtures" / filename).read_bytes()
            content_type = "audio/wav" if path.endswith("audio") else "video/webm"
            headers["Accept-Ranges"] = "bytes"
            requested = self.headers.get("Range")
            if requested:
                import re
                match = re.fullmatch(r"bytes=(\d+)-(\d*)", requested.strip())
                if not match:
                    self.send_error(416)
                    return
                begin = int(match.group(1))
                end = int(match.group(2)) if match.group(2) else len(payload) - 1
                if begin >= len(payload) or begin > end:
                    self.send_error(416)
                    return
                end = min(end, len(payload) - 1)
                headers["Content-Range"] = f"bytes {begin}-{end}/{len(payload)}"
                payload = payload[begin:end + 1]
                status = 206
        elif path == "/image":
            payload = b'<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8" fill="blue"/></svg>'
            content_type = "image/svg+xml"
            headers["Cache-Control"] = "public, max-age=3600"
        elif path == "/compressed":
            import gzip
            payload = gzip.compress(b"controlled response" * 100)
            headers["Content-Encoding"] = "gzip"
        else:
            payload = b"<!doctype html><title>Axion controlled origin</title><p>ready</p>"
            content_type = "text/html"
        with self.server.lock:
            event = {"session_id": session, "path": path,
                "connection_id": "%s:%d" % self.client_address, "server_port": self.server.server_port,
                "http_version": self.request_version,
                "tls_version": self.connection.version() if isinstance(self.connection, ssl.SSLSocket) else None,
                "alpn": self.connection.selected_alpn_protocol() if isinstance(self.connection, ssl.SSLSocket) else None,
                "status": status, "received_bytes": len(body), "sent_bytes": 0}
            self.server.events.append(event)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        sent = 0
        for start in range(0, len(payload), 1024):
            part = payload[start:start + 1024]
            self.wfile.write(part)
            sent += len(part)
            if path.startswith("/media/"):
                self.wfile.flush()
                time.sleep(0.003)
        with self.server.lock:
            event["sent_bytes"] = sent

    do_GET = handle_request
    do_POST = handle_request


def make_servers(directory):
    cert, key = pathlib.Path(directory) / "cert.pem", pathlib.Path(directory) / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    origins = {}
    try:
        for name, version in (("http", None), ("tls12", ssl.TLSVersion.TLSv1_2),
                              ("tls13", ssl.TLSVersion.TLSv1_3)):
            origin = Origin(version, cert, key)
            origins[name] = origin
            threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            from browser_h2 import HTTP2Origin
        except ImportError:
            pass  # explicit unsupported result if h2 is not installed
        else:
            origin = HTTP2Origin(str(cert), str(key))
            origins["h2"] = origin
            threading.Thread(target=origin.serve_forever, daemon=True).start()
    except Exception:
        close_servers(origins)
        raise
    return origins


def close_servers(origins):
    for origin in origins.values():
        origin.shutdown()
        origin.server_close()


def atomic_json(path, value):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temp, path)


async def exercise(page, scenario, base, sid):
    def url(path):
        return base + path + "?sid=" + sid
    if scenario == "redirect":
        response = await page.goto(url("/redirect"))
    else:
        response = await page.goto(url("/page"))
    if not response or not response.ok:
        raise RuntimeError("initial navigation did not succeed")
    if scenario == "navigation":
        for _ in range(3):
            await page.goto(url("/page"))
    elif scenario == "tabs":
        other = await page.context.new_page()
        try:
            await asyncio.gather(page.goto(url("/page")), other.goto(url("/page")))
        finally:
            await other.close()
    elif scenario == "download":
        async with page.expect_download() as download_info:
            await page.evaluate("url => {let a=document.createElement('a'); a.href=url; a.click()}", url("/download"))
        download = await download_info.value
        if await download.failure():
            raise RuntimeError("download failed")
        await download.delete()
    elif scenario == "sse":
        value = await page.evaluate("""url => new Promise((resolve, reject) => {
            let e = new EventSource(url); e.onmessage = m => { e.close(); resolve(m.data) };
            e.onerror = () => { e.close(); reject(new Error('SSE failed')) };
        })""", url("/sse"))
        if value != "ok":
            raise RuntimeError("unexpected SSE event")
    elif scenario == "websocket":
        value = await page.evaluate("""url => new Promise((resolve, reject) => {
            let ws = new WebSocket(url.replace(/^http/, 'ws'));
            ws.onopen = () => ws.send('controlled echo');
            ws.onmessage = m => { ws.close(); resolve(m.data) };
            ws.onerror = () => reject(new Error('WebSocket failed'));
        })""", url("/websocket"))
        if value != "controlled echo":
            raise RuntimeError("unexpected WebSocket echo")
    elif scenario == "cache":
        result = await page.evaluate("""async url => {
            performance.clearResourceTimings();
            for (let i = 0; i < 2; i++) {
                const response = await fetch(url);
                if (!response.ok || !(await response.text()).length) throw new Error('cache request failed');
            }
            const entries = performance.getEntriesByName(url);
            return {count: entries.length, finalTransfer: entries.at(-1)?.transferSize,
                    finalDecoded: entries.at(-1)?.decodedBodySize};
        }""", url("/image"))
        if result["count"] < 2 or result["finalTransfer"] != 0 or not result["finalDecoded"]:
            raise RuntimeError("browser resource timing did not confirm a cache hit")
    elif scenario == "media":
        result = await page.evaluate("""async ([audioUrl, videoUrl]) => {
            const audio = document.createElement('audio');
            const video = document.createElement('video');
            audio.muted = video.muted = true;
            audio.src = audioUrl; video.src = videoUrl;
            document.body.append(audio, video);
            await Promise.all([audio.play(), video.play()]);
            await new Promise((resolve, reject) => {
                let timer = setInterval(() => {
                    if (audio.error || video.error) { clearInterval(timer); reject(new Error('media decode failed')); }
                    else if (audio.currentTime > 0 && video.currentTime > 0 && video.videoWidth > 0) { clearInterval(timer); resolve(); }
                }, 25);
            });
            const verified = {audioTime: audio.currentTime, videoTime: video.currentTime, videoWidth: video.videoWidth};
            audio.pause(); video.pause(); return verified;
        }""", [url("/media/audio"), url("/media/video")])
        if result["audioTime"] <= 0 or result["videoTime"] <= 0 or result["videoWidth"] <= 0:
            raise RuntimeError("audio/video playback was not verified")
    elif scenario == "images":
        await page.evaluate("""url => Promise.all(Array.from({length:12}, (_, i) => new Promise((resolve, reject) => {
            let image = new Image(); image.onload = resolve; image.onerror = reject;
            image.src = url + '&image=' + i; document.body.appendChild(image);
        })))""", url("/image"))
    elif scenario in ("json", "compression", "upload", "persistent"):
        paths = {"json": ["/json"], "compression": ["/compressed"], "upload": ["/upload"],
                 "persistent": ["/json"] * 4}[scenario]
        for path in paths:
            result = await page.evaluate("""async ([url, upload]) => {
                let r = await fetch(url, upload ? {method:'POST', body:'controlled upload'} : {});
                let text = await r.text(); return {ok:r.ok, length:text.length};
            }""", [url(path), scenario == "upload"])
            if not result["ok"] or result["length"] == 0:
                raise RuntimeError("controlled request failed")


async def run_sessions(args, out, manifest):
    from playwright.async_api import async_playwright
    from importlib.metadata import version
    if version("playwright") != "1.51.0":
        raise RuntimeError("Playwright 1.51.0 is required; install lab/requirements-browser.txt")
    prior = []
    records_path = out / "browser-sessions.jsonl"
    if records_path.exists():
        with records_path.open(encoding="utf-8") as stream:
            prior = [json.loads(line) for line in stream if line.strip()]
    completed = {r["sequence"] for r in prior}
    seen_flow_groups = {flow.get("duplicate_group") for row in prior for flow in row.get("flows", []) if flow.get("duplicate_group")}
    work = [(i, scenario, browser) for i, (scenario, browser) in enumerate(
        schedule(manifest["size"], manifest["seed"], manifest["browsers"])) if i not in completed]
    with tempfile.TemporaryDirectory(prefix="axion-browser-lab-") as temp:
        origins = make_servers(temp)
        try:
            async with async_playwright() as playwright:
                semaphore = asyncio.Semaphore(args.concurrency)
                write_lock = asyncio.Lock()

                async def one(index, scenario, browser_name):
                    async with semaphore:
                        sid = uuid.uuid4().hex
                        expected = "http1" if scenario in ("http1", "cache") else "tls"
                        record = {"run_id": manifest["run_id"], "session_id": sid, "sequence": index,
                                  "scenario_id": scenario, "browser": browser_name, "browser_version": None,
                                  "operating_system": platform.platform(), "axion_version": manifest["axion_version"],
                                  "axion_commit": manifest["axion_commit"], "expected_observable_protocol": expected,
                                  "independently_verified_protocol": None, "expected_policy_outcome": "allow",
                                  "observed_classification": None, "finding_evidence_strength": None,
                                  "classification_confidence": None, "actual_policy_decision": None,
                                  "actual_enforcement_status": None, "connection_success": False,
                                  "request_success": False, "server_confirmed_outcome": False,
                                  "classification_time_ms": None, "capture_completeness": "unavailable",
                                  "failure_or_exclusion_reason": None, "dataset_origin": "controlled-browser-lab",
                                  "cohort": manifest["cohort"], "timestamp": timestamp(),
                                  "connections": [], "requests": [], "flows": [], "capture_error": None, "capture_metadata": None}
                        unsupported_reason = UNSUPPORTED.get(scenario)
                        if scenario == "cache" and not isolated_loopback_only(args.namespace_fd):
                            unsupported_reason = "browser cache requires an isolated network namespace with only loopback"
                        if scenario == "http2" and "h2" not in origins:
                            unsupported_reason = "controlled HTTP/2 origin unavailable; install pinned h2 dependencies"
                        if unsupported_reason:
                            record.update(status="unsupported", failure_or_exclusion_reason=unsupported_reason)
                        else:
                            browser = None
                            capture = None
                            capture_dir = tempfile.TemporaryDirectory(prefix="axion-browser-capture-") if args.capture else None
                            capture_path = pathlib.Path(capture_dir.name) / "session.pcap" if capture_dir else None
                            selected = "http" if scenario in ("http1", "cache") else ("h2" if scenario == "http2" else ("tls12" if scenario == "tls12" else "tls13"))
                            origin = origins[selected]
                            if args.capture:
                                try:
                                    from browser_capture import LoopbackCapture
                                    capture = LoopbackCapture(capture_path, origin.server_port)
                                    capture.start()
                                except (OSError, RuntimeError) as error:
                                    record["capture_error"] = f"capture unavailable: {type(error).__name__}: {error}"[:400]
                            try:
                                browser_type = getattr(playwright, "chromium" if browser_name == "edge" else browser_name)
                                opts = {"headless": True, "timeout": int(args.timeout * 1000)}
                                if browser_name == "edge":
                                    opts["channel"] = "msedge"
                                if browser_name in ("chromium", "edge"):
                                    opts["args"] = ["--disable-background-networking"]
                                browser = await browser_type.launch(**opts)
                                record["browser_version"] = browser.version
                                context = await browser.new_context(ignore_https_errors=True)
                                async def local_only(route):
                                    if urlsplit(route.request.url).hostname != "127.0.0.1":
                                        await route.abort()
                                    else:
                                        await route.continue_()
                                # Playwright routing disables the HTTP cache. For this one
                                # scenario, OS network namespace isolation replaces routing.
                                if scenario != "cache":
                                    await context.route("**/*", local_only)
                                page = await context.new_page()
                                with origin.lock:
                                    origin.active_sessions.add(sid)
                                base = ("http" if selected == "http" else "https") + "://127.0.0.1:%d" % origin.server_port
                                await asyncio.wait_for(exercise(page, scenario, base, sid), timeout=args.timeout)
                                await context.close()
                                record.update(status="completed", connection_success=True, request_success=True)
                            except Exception as error:
                                record.update(status="blocked", failure_or_exclusion_reason=(type(error).__name__ + ": " + str(error).splitlines()[0])[:400])
                            finally:
                                if browser:
                                    try:
                                        await browser.close()
                                    except Exception as error:
                                        record["capture_error"] = f"browser cleanup failed: {type(error).__name__}"[:400]
                                if capture:
                                    await asyncio.sleep(0.2)  # drain FIN/ACK traffic before stopping
                                    await asyncio.to_thread(capture.stop)
                            events = []
                            for origin in origins.values():
                                with origin.lock:
                                    events.extend(event for event in origin.events if event["session_id"] == sid)
                                    origin.events[:] = [event for event in origin.events if event["session_id"] != sid]
                                    origin.active_sessions.discard(sid)
                            record["requests"] = events
                            record["connections"] = sorted(set(e["connection_id"] for e in events))
                            record["server_confirmed_outcome"] = bool(events) and all(e["status"] < 400 for e in events)
                            if scenario == "cache" and record["status"] == "completed":
                                cache_requests = [e for e in events if e["path"] == "/image"]
                                if len(cache_requests) != 1 or cache_requests[0]["status"] != 200:
                                    record.update(status="blocked", failure_or_exclusion_reason="origin did not verify a single request for two browser fetches")
                            if scenario == "media" and record["status"] == "completed":
                                paths = {e["path"] for e in events if e.get("sent_bytes", 0) > 0 and e["status"] < 400}
                                if not {"/media/audio", "/media/video"} <= paths:
                                    record.update(status="blocked", failure_or_exclusion_reason="origin did not confirm audio and video transmission")
                            if scenario == "http2" and record["status"] == "completed" and not (events and all(e["alpn"] == "h2" and e["http_version"] == "HTTP/2" for e in events)):
                                record.update(status="blocked", failure_or_exclusion_reason="origin did not verify HTTP/2 ALPN and frames")
                            if scenario == "persistent" and record["status"] == "completed" and len(record["connections"]) != 1:
                                record.update(status="blocked", failure_or_exclusion_reason="persistent connection reuse was not verified")
                            if events:
                                record["independently_verified_protocol"] = {"http": sorted(set(e["http_version"] for e in events)),
                                    "tls": sorted(set(e["tls_version"] for e in events if e["tls_version"])),
                                    "alpn": sorted(set(e["alpn"] for e in events if e["alpn"]))}
                            if capture:
                                record["capture_metadata"] = capture.metadata()
                                try:
                                    from browser_capture import analyze, correlate
                                    analysis = await asyncio.to_thread(analyze, capture_path, args.axion_binary, args.timeout)
                                    record["flows"] = correlate(record, capture, analysis, manifest["run_id"])
                                    record["capture_completeness"] = (
                                        "complete" if record["flows"] and all(f["capture_completeness"] == "complete" for f in record["flows"])
                                        else "partial")
                                except (OSError, ValueError, subprocess.SubprocessError) as error:
                                    record["capture_error"] = f"Axion replay unavailable: {type(error).__name__}: {error}"[:400]
                                    record["capture_completeness"] = "unavailable"
                            if args.capture and record["capture_error"]:
                                from browser_capture import correlate
                                record["flows"] = correlate(record, None, {"flows": []}, manifest["run_id"])
                                for flow in record["flows"]:
                                    flow["exclusion_reason"] = record["capture_error"]
                            if capture_dir:
                                capture_dir.cleanup()
                        async with write_lock:
                            for flow in record.get("flows", []):
                                group = flow.get("duplicate_group")
                                if group in seen_flow_groups:
                                    flow["exclusion_reason"] = "duplicate or reused connection tuple within run"
                                if group:
                                    seen_flow_groups.add(group)
                            with records_path.open("a", encoding="utf-8") as stream:
                                stream.write(json.dumps(record, sort_keys=True) + "\n")
                                stream.flush()
                            prior.append(record)
                # Batch creation bounds task memory even for the extended suite.
                for start in range(0, len(work), args.concurrency):
                    await asyncio.gather(*(one(*item) for item in work[start:start + args.concurrency]))
                    if (start + args.concurrency) % 100 < args.concurrency:
                        report(out, manifest, prior)
        finally:
            close_servers(origins)
    return prior


def report(out, manifest, records):
    counts = Counter(r["status"] for r in records)
    exclusions = [{"session_id": r["session_id"], "scenario_id": r["scenario_id"],
                   "status": r["status"], "reason": r["failure_or_exclusion_reason"]}
                  for r in records if r["status"] != "completed"]
    flows = [f for r in records for f in r.get("flows", [])]
    eligible = [f for f in flows if f.get("correlation_status") == "matched" and f.get("capture_completeness") == "complete"
                and f.get("expected_protocol") and isinstance(f.get("observed_protocols"), list) and not f.get("exclusion_reason")]
    summary = {"schema": 1, "kind": "axion-browser-evaluation", "run_id": manifest["run_id"],
               "cohort": manifest["cohort"], "dataset_origin": "controlled-browser-lab",
               "total_sessions": len(records), "completed_sessions": counts["completed"],
               "excluded_sessions": len(exclusions), "sessions": records,
               "flows_evaluated": len(eligible) if manifest.get("capture_enabled") else None, "protocol_accuracy": None,
               "flow_evaluation": {"correlated_connections": sum(f.get("correlation_status") == "matched" for f in flows),
                   "eligible_flows": len(eligible), "expected_outer_protocol_present": sum(f["expected_protocol"] in f["observed_protocols"] for f in eligible),
                   "excluded_flows": len(flows) - len(eligible)} if manifest.get("capture_enabled") else None,
               "offline_loopback_override": bool(manifest.get("capture_enabled")),
               "note": "Flow records are correlated using origin-confirmed socket tuples and Axion offline replay. Offline replay explicitly removes Axion’s default loopback CIDR bypass; it does not represent default live loopback monitoring. Offline policy decisions are simulated; enforcement is not measured. Sessions and requests are not independent flows." if manifest.get("capture_enabled") else "No Axion capture is correlated; no classification or enforcement accuracy is measured. Sessions and server-side connections are not independent flow samples."}
    atomic_json(out / "browser-summary.json", summary)
    atomic_json(out / "exclusions.json", exclusions)
    (out / "browser-report.md").write_text(
        "# Browser lab: " + manifest["run_id"] + "\n\n" +
        f"Sessions: {len(records)}; completed: {counts['completed']}; excluded: {len(exclusions)}.\n\n" +
        summary["note"] + "\n\nSee exclusions.json for individual reasons.\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", choices=SIZES, default="smoke")
    parser.add_argument("--seed", type=int, default=2027)
    parser.add_argument("--cohort", choices=("development", "held_out"), required=True)
    parser.add_argument("--browsers", default="chromium,firefox,webkit,edge")
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--namespace-fd", type=int, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--capture", action="store_true", help="capture loopback and replay through Axion; requires CAP_NET_RAW")
    parser.add_argument("--axion-binary", type=pathlib.Path, default=ROOT / "target" / "release" / "axion")
    args = parser.parse_args()
    if args.namespace_fd is not None:
        if not isolated_loopback_only(args.namespace_fd):
            parser.error("cannot prove a separate loopback-only network namespace")
        try:
            subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as error:
            parser.error(f"could not enable isolated loopback: {error}")
    browsers = args.browsers.split(",")
    if not browsers or len(set(browsers)) != len(browsers) or any(b not in ("chromium", "firefox", "webkit", "edge") for b in browsers):
        parser.error("browsers must be unique comma-separated chromium,firefox,webkit,edge")
    if not 1 <= args.concurrency <= 8 or not 1 <= args.timeout <= 300:
        parser.error("concurrency must be 1..8 and timeout 1..300 seconds")
    if args.capture and (not args.axion_binary.is_file() or not os.access(args.axion_binary, os.X_OK)):
        parser.error("--capture requires an executable --axion-binary")
    run_id = args.run_id or (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6])
    if not run_id or len(run_id) > 80 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in run_id):
        parser.error("invalid run ID")
    out = ROOT / "lab" / "reports" / run_id
    git_status = command("git", "status", "--porcelain")
    manifest = {"schema": 1, "run_id": run_id, "size": SIZES[args.size], "seed": args.seed,
                "browsers": browsers, "cohort": args.cohort, "axion_commit": command("git", "rev-parse", "HEAD"),
                "axion_version": command(str(args.axion_binary), "--version") if args.capture else None,
                "capture_enabled": args.capture,
                "axion_binary_sha256": hashlib.sha256(args.axion_binary.read_bytes()).hexdigest() if args.capture else None,
                "runner_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                "capture_module_sha256": hashlib.sha256((ROOT / "lab" / "browser_capture.py").read_bytes()).hexdigest() if args.capture else None,
                "http2_module_sha256": hashlib.sha256((ROOT / "lab" / "browser_h2.py").read_bytes()).hexdigest(),
                "namespace_launcher_sha256": hashlib.sha256((ROOT / "lab" / "browser_isolated.py").read_bytes()).hexdigest(),
                "media_asset_sha256": {name: hashlib.sha256((ROOT / "lab" / "fixtures" / name).read_bytes()).hexdigest()
                                       for name in ("controlled-audio.wav", "controlled-video.webm")},
                "source_worktree_dirty": None if git_status is None else bool(git_status),
                "dataset_origin": "controlled-browser-lab",
                "offline_replay_config": {"firewall.bypass_cidrs": []} if args.capture else None,
                "cache_isolation": "OS loopback-only network namespace; otherwise unsupported"}
    if out.exists():
        if not args.resume:
            parser.error("report directory exists; use --resume")
        saved = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        for key in ("run_id", "size", "seed", "browsers", "cohort", "axion_commit", "runner_sha256", "capture_module_sha256", "http2_module_sha256", "namespace_launcher_sha256", "media_asset_sha256", "capture_enabled", "axion_binary_sha256", "offline_replay_config"):
            if saved.get(key) != manifest[key]:
                parser.error("resume configuration differs: " + key)
        manifest = saved
    else:
        out.mkdir(parents=True)
        atomic_json(out / "manifest.json", manifest)
        atomic_json(out / "environment.json", {"python": platform.python_version(), "os": platform.platform(),
                    "playwright_requirement": "1.51.0", "timestamp": timestamp(), "capture": "loopback AF_PACKET" if args.capture else "unavailable"})
    try:
        records = asyncio.run(run_sessions(args, out, manifest))
        report(out, manifest, records)
    except (ImportError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        path = out / "browser-sessions.jsonl"
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
        report(out, manifest, records)
        parser.exit(1, f"Browser lab setup failed: {error}\n")
    print(f"Report: {out} ({len(records)} sessions)")


if __name__ == "__main__":
    main()
