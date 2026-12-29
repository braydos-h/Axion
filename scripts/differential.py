#!/usr/bin/env python3
"""Compare Axion offline capture results with independent reference engines."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sys
import tempfile

from dpi_diff.corpus import MANIFEST, ROOT, fixtures, locate, provenance
from dpi_diff.engines import Axion, ENGINES, EngineError
from dpi_diff.model import ALL_FIELDS, CATEGORIES, aggregate, baseline_regressions, compare, row


IMAGES = {
    "tshark": "axion-differential-tshark:4.4.19",
    "arkime": "ghcr.io/arkime/arkime/arkime@sha256:38d50d48c818f39c98c6d595e6c36db65e16198b935aee1cb07e19fe235f2007",
    "zeek": "docker.io/zeek/zeek@sha256:f01e6796502fb523b25868f659a7bc39cde680dc2d5224350f6702cfe20b189d",
    "suricata": "docker.io/jasonish/suricata@sha256:f8e7d04babeaab8bfac7e327b09e8f7471f144b0b205bfc503f7dd3130a6d2e7",
}
PROTOCOLS = sorted(set(ALL_FIELDS.values()))
FAILURE = "test_execution_failure"
HANDLED = (EngineError, OSError, ValueError, KeyError, TypeError)


def existing_executable(value):
    path = shutil.which(value)
    return str(Path(path).resolve()) if path else value


def options():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--axion", default=str(ROOT / "target/release/axion"), help="Path to the Axion binary")
    parser.add_argument("--engine", action="append", choices=ENGINES, help="Reference engine (repeatable, default: tshark)")
    parser.add_argument("--docker", action="append", choices=IMAGES, default=[], help="Use a pinned container (repeatable)")
    parser.add_argument("--protocol", action="append", choices=PROTOCOLS, help="Protocol category (repeatable)")
    parser.add_argument("--fixture", action="append", help="Manifest fixture ID (repeatable; overrides tier)")
    parser.add_argument("--tier", choices=("fast", "extended"), default="fast", help="Extended includes both fixture tiers")
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--list-fixtures", action="store_true")
    parser.add_argument("--cache", type=Path, default=ROOT / "target/differential-corpus")
    parser.add_argument("--download", action="store_true", help="Allow downloading uncached, checksum-pinned external fixtures")
    parser.add_argument("--baseline", type=Path, help="Reviewed baseline file. A match-count regression fails the run.")
    parser.add_argument("--require-pinned", action="store_true", help="Fail if an engine version differs from the manifest")
    parser.add_argument("--format", choices=("text", "json", "sanitized"), default="text")
    parser.add_argument("--report-dir", type=Path, help="Also save text, JSON and sanitized compatibility JSON here")
    parser.add_argument("--axion-output", choices=("json", "jsonl"), default="json")
    parser.add_argument("--timeout", type=int, default=90, help="Per-engine invocation timeout in seconds")
    for engine in ENGINES:
        parser.add_argument(f"--{engine}-bin", help=f"Path to the {engine} native executable")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.docker and not set(args.docker).issubset(args.engine or ["tshark"]):
        parser.error("--docker must name one of the selected reference engines")
    return parser, args


def render_text(report):
    lines = [
        "Axion parser differential report",
        f"Generated {report['generated_at']}",
        "Engines " + ", ".join(f"{engine} {version}" for engine, version in report["engines"].items()),
        "Fixtures " + ", ".join(f["id"] for f in report["corpus"]),
        "Totals " + ", ".join(f"{key}={value}" for key, value in report["totals"].items()),
        "",
    ]
    for item in report["fields"]:
        counts = ", ".join(f"{key}={value}" for key, value in item["counts"].items() if value)
        lines.append(f"{item['protocol']:15} {item['field']:26} {counts}")
    lines.append("")
    for r in report["results"]:
        if r["category"] != "match":
            unit = r["unit"] if r["unit"] is not None else "-"
            lines.append(
                f"{r['category']} {r['fixture']} {unit} {r['field']} {r['engine']} "
                f"expected={json.dumps(r['expected'])} actual={json.dumps(r['actual'])}"
                + (f" ({r['reason']})" if r["reason"] else "")
            )
    for r in report["regressions"]:
        lines.append(
            f"baseline regression {r['fixture']} {r['protocol']}.{r['field']} {r['engine']} "
            f"expected >= {r['minimum_matches']} matches, observed {r['observed_matches']}"
        )
    return "\n".join(lines) + "\n"


def evaluate(args, entries, selected, protocols, baseline):
    versions, results = {}, []
    engines = {
        engine: ENGINES[engine](
            existing_executable(getattr(args, f"{engine}_bin") or ENGINES[engine].executable),
            args.timeout, image=IMAGES[engine] if engine in args.docker else None,
        )
        for engine in selected
    }
    engines["axion"] = Axion(existing_executable(args.axion), args.timeout, output=args.axion_output)
    failed = set()
    work_root = ROOT / "target"
    work_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="diff-", dir=work_root) as temporary:
        work = Path(temporary)
        for engine, adapter in engines.items():
            try:
                versions[engine] = adapter.version(work)
                if args.require_pinned and engine != "axion":
                    pins = {entry["reference_versions"].get(engine) for entry in entries}
                    if pins != {versions[engine]}:
                        raise EngineError(f"Expected pinned version {sorted(map(str, pins))}, got {versions[engine]}")
            except HANDLED as e:
                results.append(row("(run)", None, "capture.version", engine, FAILURE, reason=str(e)))
                failed.add(engine)
        for entry in entries:
            fixture_id = entry["id"]
            try:
                capture = locate(entry, args.cache, args.download)
            except HANDLED as e:
                results.append(row(fixture_id, None, "capture.fixture", "corpus", FAILURE, reason=str(e)))
                continue
            runs = {}
            for engine, adapter in engines.items():
                if engine in failed:
                    continue
                excluded = entry.get("reference_exclusions", {}).get(engine)
                if excluded and excluded["version"] == versions[engine]:
                    results.append(row(
                        fixture_id, None, "capture.analysis", engine, "unsupported_field",
                        reason=excluded["reason"],
                    ))
                    continue
                cwd = work / fixture_id / engine
                cwd.mkdir(parents=True)
                try:
                    runs[engine] = adapter.inspect(capture, cwd)
                except HANDLED as e:
                    results.append(row(fixture_id, None, "capture.analysis", engine, FAILURE, reason=str(e)))
            if "axion" not in runs:
                continue
            axion = runs.pop("axion")
            results.extend(compare(entry, axion, runs, protocols, versions))
            for unit in sorted(axion.invalid_packets):
                results.append(row(
                    fixture_id, unit, "capture.parse_status", "axion",
                    "invalid_or_incomplete_capture", reason="Axion parser observed a malformed or truncated frame",
                ))
            if not any(
                item["fixture"] == fixture_id and item["category"] == "match"
                and item["engine"] in runs for item in results
            ):
                results.append(row(
                    fixture_id, None, "capture.analysis", "references", FAILURE,
                    reason="This fixture produced no matching observations for the selected protocols and engines",
                ))
    regressions = baseline_regressions(results, baseline)
    fields = aggregate(results)
    return {
        "schema_version": 1,
        "report_type": "axion-parser-compatibility",
        "sanitized": False,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engines": versions,
        "corpus": [provenance(entry) for entry in entries],
        "fields": fields,
        "totals": {category: sum(f["counts"][category] for f in fields) for category in CATEGORIES},
        "regressions": regressions,
        "baseline": {key: baseline[key] for key in ("label", "reviewed_at")} if baseline else None,
        "results": results,
    }


def main():
    parser, args = options()
    try:
        manifest = fixtures(args.manifest)
        if args.list_fixtures:
            print("\n".join(f"{item['id']} ({item['tier']}) {', '.join(item['protocols'])}" for item in manifest.values()))
            return 0
        chosen_protocols = set(args.protocol or PROTOCOLS)
        selected = list(dict.fromkeys(args.engine or ["tshark"]))
        if args.fixture:
            entries = [manifest[fixture] for fixture in dict.fromkeys(args.fixture)]
        else:
            entries = [entry for entry in manifest.values() if args.tier == "extended" or entry["tier"] == "fast"]
        entries = [entry for entry in entries if chosen_protocols.intersection(entry["protocols"])]
        if not entries:
            parser.error("No selected fixtures contain the selected protocols")
        baseline = json.loads(args.baseline.read_text()) if args.baseline else {}
        if baseline:
            if baseline["schema_version"] != 1 or not baseline["checks"]:
                parser.error("Invalid baseline schema or empty checks")
            fixture_ids = {entry["id"] for entry in entries}
            baseline["checks"] = [
                check for check in baseline["checks"]
                if check["fixture"] in fixture_ids and check["protocol"] in chosen_protocols
                and check["engine"] in [*selected, "manifest"]
            ]
            if not baseline["checks"]:
                parser.error("Selected fixtures, protocols and engines have no reviewed baseline checks")
    except HANDLED as e:
        parser.error(str(e))
    report = evaluate(args, entries, selected, chosen_protocols, baseline)
    sanitized = {key: value for key, value in report.items() if key != "results"} | {"sanitized": True}
    outputs = {
        "json": json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        "sanitized": json.dumps(sanitized, indent=2, ensure_ascii=False) + "\n",
        "text": render_text(report),
    }
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        for kind, path in {"text": "report.txt", "json": "report.json", "sanitized": "compatibility.json"}.items():
            (args.report_dir / path).write_text(outputs[kind])
    print(outputs[args.format], end="")
    return int(
        bool(report["totals"][FAILURE]) or bool(report["totals"]["confirmed_axion_discrepancy"])
        or bool(report["regressions"])
    )


if __name__ == "__main__":
    sys.exit(main())
