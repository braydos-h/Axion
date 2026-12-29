#!/usr/bin/env python3
"""Collect passive, aggregate-only Axion operational measurements on Linux."""

import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


COUNTERS = (
    "packets_total", "bytes_total", "capture_drops", "kernel_capture_drops",
    "queue_drops", "parse_errors", "packet_truncations", "parser_truncations",
    "reassembly_truncations", "fragment_drops", "unsupported_frames",
    "budget_exhaustions", "detections_total", "flow_expirations",
)
FEEDBACK_KEYS = ("pending_review", "confirmed_false_positive", "dismissed")
MAX_DURATION = 7 * 24 * 3600
MAX_RESPONSE = 2 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def local_url(value):
    url = urlsplit(value)
    try:
        loopback = url.hostname == "localhost" or ipaddress.ip_address(url.hostname).is_loopback
        port = url.port
    except ValueError as error:
        raise argparse.ArgumentTypeError("use a loopback HTTP address and an explicit port") from error
    if (url.scheme != "http" or not loopback or not port or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        raise argparse.ArgumentTypeError("use a loopback HTTP address and an explicit port")
    return value.rstrip("/") + "/api/v1/system/operations"


def counters(value):
    return {key: count(value[key]) for key in COUNTERS}


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a nonnegative integer in counters")
    return value


def classification(value):
    return {
        "primary_protocols": {key: count(total) for key, total in value["primary_protocols"].items()},
        "unclassified": count(value["unclassified"]),
        "other_classified": count(value["other_classified"]),
    }


def live_sample(opener, endpoint, token, timeout):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    with opener.open(Request(endpoint, headers=headers), timeout=timeout) as response:
        payload = response.read(MAX_RESPONSE + 1)
    if len(payload) > MAX_RESPONSE:
        raise ValueError("operations response exceeds the size limit")
    response = json.loads(payload)
    if response["schema_version"] != 1:
        raise ValueError("unsupported operations schema")
    if (response["mode"] != "monitor" or response["enforcement_active"]
            or response["measurement_scope"] != "passive_live"):
        raise ValueError("a running passive monitor is required for live sampling")
    if not response["capture_running"] or response["capture_failed"]:
        raise ValueError("capture is stopped or failed")
    status = response["counters"]
    table = response["flow_table"]
    queue = response["capture_queue"]
    samples = response["samples"]
    point = samples[-1] if samples else {}
    return {
        "boot_id": response["boot_id"],
        "service_uptime_seconds": count(status["uptime_seconds"]),
        "counters": counters(status),
        "classification": classification(table["finalized_classification"]),
        "active_flows": count(table["active"]),
        "flow_capacity": count(table["capacity"]),
        "capacity_evictions": count(table["capacity_evictions"]),
        "capture_queue_capacity": count(queue["capacity"]),
        "capture_queue_high_water": count(queue["observed_high_water"]),
        "capture_queue_full_drops": count(queue["full_drops"]),
        "cpu_percent": point.get("cpu_percent"),
        "resident_bytes": point.get("resident_bytes"),
        "pps": point.get("pps"),
        "bps": point.get("bps"),
        "capacity_evictions_per_second": point.get("capacity_evictions_per_second"),
    }


def replay_sample(binary, capture, config, timeout):
    command = [binary, "--config", config, "inspect", "--pcap", capture, "--limit", "1", "--json"]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    with tempfile.TemporaryFile(dir=Path(config).parent) as output:
        process = subprocess.run(command, stdout=output, stderr=subprocess.DEVNULL,
                                 timeout=timeout, check=False)
        if process.returncode:
            raise ValueError(f"offline inspection exited with status {process.returncode}")
        if output.tell() > MAX_RESPONSE:
            raise ValueError("offline inspection response exceeds the size limit")
        output.seek(0)
        report = json.load(output)
    elapsed = time.monotonic() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = usage.ru_utime + usage.ru_stime - before.ru_utime - before.ru_stime
    metrics = counters(report["metrics"])
    return {
        "counters": metrics,
        "classification": classification(report["finalized_classification"]),
        "active_flows": count(report["metrics"]["active_flows"]),
        "inspect_wall_seconds": elapsed,
        "engine_processing_ms": count(report["processing_ms"]),
        "child_cpu_seconds": cpu,
        "child_peak_rss_bytes": usage.ru_maxrss * 1024,
    }


def feedback_summary(path):
    if path is None:
        return None
    with path.open("rb") as file:
        raw = file.read(4097)
    if len(raw) > 4096:
        raise ValueError("feedback count export exceeds the size limit")
    data = json.loads(raw)
    if set(data) != {"schema_version", *FEEDBACK_KEYS} or data["schema_version"] != 1:
        raise ValueError("expected a console feedback count export")
    return {key: count(data[key]) for key in FEEDBACK_KEYS}


def subtract(old, new):
    delta = {key: new.get(key, 0) - old.get(key, 0) for key in new.keys() | old.keys()}
    if any(value < 0 for value in delta.values()):
        raise ValueError("a cumulative counter reset during the run")
    return dict(sorted(delta.items()))


def write_json(path, data):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + "\n")
    pending.replace(path)


def run(args):
    token = os.environ.get("AXION_SOAK_TOKEN")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    feedback = feedback_summary(args.feedback)
    args.output.mkdir(mode=0o700, parents=True)
    started = time.monotonic()
    deadline = started + args.duration
    report = {
        "schema_version": 1,
        "origin": args.origin,
        "method": args.command,
        "requested_duration_seconds": args.duration,
        "minimum_packets": args.min_packets,
        "started_unix_ms": time.time_ns() // 1_000_000,
        "feedback": feedback,
    }
    peak = {}
    totals = Counter()
    protocols = Counter()
    classification_totals = Counter()
    first = last = None
    samples = 0
    failure = None
    try:
        with (args.output / "samples.jsonl").open("x") as stream:
            if args.command == "replay":
                config = args.output / "passive.toml"
                config.write_text('[general]\nmode = "monitor"\ndry_run = true\n[capture]\nbackend = "none"\n[api]\nenabled = false\n')
            while True:
                if args.command == "live":
                    point = live_sample(opener, args.url, token, args.timeout)
                    if first is not None and point["boot_id"] != first["boot_id"]:
                        raise ValueError("service restarted during the run")
                    if last is not None:
                        subtract(last["counters"], point["counters"])
                        subtract(last["classification"]["primary_protocols"],
                                 point["classification"]["primary_protocols"])
                        for key in ("capacity_evictions", "capture_queue_full_drops"):
                            if point[key] < last[key]:
                                raise ValueError(f"{key} reset during the run")
                        for key in ("unclassified", "other_classified"):
                            if point["classification"][key] < last["classification"][key]:
                                raise ValueError(f"{key} reset during the run")
                        if point["service_uptime_seconds"] < last["service_uptime_seconds"]:
                            raise ValueError("service uptime moved backwards")
                else:
                    point = replay_sample(args.axion, args.pcap, str(config), args.timeout)
                    totals.update(point["counters"])
                    protocols.update(point["classification"]["primary_protocols"])
                    classification_totals.update(
                        {key: point["classification"][key] for key in ("unclassified", "other_classified")}
                    )
                now = time.monotonic()
                elapsed = now - started
                if first is None and args.command == "live":
                    deadline = now + args.duration
                point["elapsed_seconds"] = elapsed
                for key in ("cpu_percent", "resident_bytes", "pps", "bps", "active_flows",
                            "child_peak_rss_bytes", "capture_queue_high_water"):
                    value = point.get(key)
                    if value is not None:
                        peak[key] = max(value, peak.get(key, value))
                stream.write(json.dumps(point, allow_nan=False) + "\n")
                stream.flush()
                first = point if first is None else first
                last = point
                samples += 1
                if now >= deadline:
                    break
                time.sleep(min(args.interval, max(0, deadline - time.monotonic())))
    except (OSError, URLError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        failure = str(error)
    except KeyboardInterrupt:
        failure = "interrupted by operator"

    observed = (last["elapsed_seconds"] if last else 0.0)
    if args.command == "live" and first is not None:
        observed -= first["elapsed_seconds"]
        totals.update(subtract(first["counters"], last["counters"]))
        protocols.update(subtract(first["classification"]["primary_protocols"],
                                  last["classification"]["primary_protocols"]))
        for key in ("unclassified", "other_classified"):
            classification_totals[key] = last["classification"][key] - first["classification"][key]
        report.update(
            service_uptime_start=first["service_uptime_seconds"],
            service_uptime_end=last["service_uptime_seconds"],
            capacity_evictions=last["capacity_evictions"] - first["capacity_evictions"],
            capture_queue_full_drops=last["capture_queue_full_drops"] - first["capture_queue_full_drops"],
        )
    if failure is None and observed < args.duration:
        failure = "observed duration fell short of the requested duration"
    if failure is None and totals["packets_total"] < args.min_packets:
        failure = "observed packets fell short of the configured minimum"
    report.update(
        complete=failure is None, error=failure, samples=samples,
        observed_duration_seconds=observed, peak_samples=peak, counters=dict(totals),
        finalized_classification={**classification_totals, "primary_protocols": dict(protocols)},
    )
    write_json(args.output / "summary.json", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if failure is None else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    replay = subparsers.add_parser("replay", help="repeat offline inspection using isolated Axion processes")
    replay.add_argument("--axion", default="target/release/axion")
    replay.add_argument("--pcap", required=True)
    replay.add_argument("--origin", required=True, choices=("synthetic", "laboratory", "offline-corpus"))
    live = subparsers.add_parser("live", help="read an existing passive daemon's loopback API")
    live.add_argument("--url", required=True, type=local_url)
    live.add_argument("--origin", required=True, choices=("laboratory", "real-network"))
    for subparser in (live, replay):
        subparser.add_argument("--duration", required=True, type=int, help="requested duration in seconds")
        subparser.add_argument("--interval", type=float, default=60, help="seconds between samples (replay also waits between runs)")
        subparser.add_argument("--timeout", type=float, default=20, help="per-request or per-inspection timeout")
        subparser.add_argument("--min-packets", type=int, default=1)
        subparser.add_argument("--output", required=True, type=Path, help="new private report directory")
        subparser.add_argument("--feedback", type=Path, help="optional console feedback count export")
    args = parser.parse_args()
    if not (1 <= args.duration <= MAX_DURATION and 1 <= args.interval <= 3600
            and 1 <= args.timeout <= 600 and args.min_packets >= 0):
        parser.error("duration must be 1–604800s, interval 1–3600s, timeout 1–600s and min-packets nonnegative")
    try:
        return run(args)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"soak: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
