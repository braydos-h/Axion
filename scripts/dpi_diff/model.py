"""Comparison vocabulary and engine-independent observations."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
from ipaddress import ip_address


CATEGORIES = (
    "match",
    "confirmed_axion_discrepancy",
    "reference_engine_disagreement",
    "unsupported_field",
    "expected_semantic_difference",
    "invalid_or_incomplete_capture",
    "test_execution_failure",
)

PACKET_FIELDS = {
    "capture.captured_bytes": "capture",
    "capture.original_bytes": "capture",
    "capture.timestamp_ms": "capture",
    "ethernet.ethertype": "ethernet",
    "vlan.innermost_id": "vlan",
    "ip.src": "ip",
    "ip.dst": "ip",
    "ip.ttl": "ip",
    "ip.transport_protocol": "ip",
    "tcp.src_port": "tcp",
    "tcp.dst_port": "tcp",
    "tcp.sequence": "tcp",
    "tcp.acknowledgment": "tcp",
    "tcp.flags": "tcp",
    "udp.src_port": "udp",
    "udp.dst_port": "udp",
    "icmp.type": "icmp",
    "icmp.code": "icmp",
    "fragment.id": "fragmentation",
    "fragment.offset_bytes": "fragmentation",
    "fragment.more": "fragmentation",
}

FLOW_FIELDS = {
    "flow.present": "flow",
    "flow.packets": "flow",
    "flow.captured_bytes": "flow",
    "flow.started_ms": "flow",
    "dns.queries": "dns",
    "dns.answer_ips": "dns",
    "http.methods": "http",
    "http.hosts": "http",
    "tls.sni": "tls",
    "tls.ja3": "tls",
    "tls.ja3s": "tls",
    "tls.ja4": "tls",
    "quic.present": "quic",
    "quic.ja4": "quic",
    "socks.present": "proxy",
    "wireguard.present": "vpn",
    "ikev2.present": "vpn",
}
ALL_FIELDS = PACKET_FIELDS | FLOW_FIELDS

# These metrics have known, different units across the engines.
SEMANTICS = {
    ("zeek", "flow.captured_bytes"): "Zeek reports IP bytes and application bytes, not capture bytes",
    ("suricata", "flow.captured_bytes"): "Suricata EVE byte accounting is not capture-length accounting",
    ("arkime", "flow.captured_bytes"): "Arkime session bytes have engine-specific encapsulation accounting",
    ("arkime", "dns.answer_ips"): "Arkime aggregates DNS answer, authority and additional resource records",

}


def address(value):
    return str(ip_address(value))


def timestamp_ms(value):
    return int(Decimal(str(value)) * 1000)


def flow_key(protocol, src, sport, dst, dport):
    if protocol not in {"tcp", "udp"}:
        return None
    endpoints = sorted(((address(src), int(sport)), (address(dst), int(dport))))
    return f"{protocol} " + " ↔ ".join(f"[{ip}]:{port}" for ip, port in endpoints)


def name(value):
    return str(value).rstrip(".").lower()


def values(value):
    return value if isinstance(value, (list, tuple, set)) else [value]


def counter():
    return dict.fromkeys(CATEGORIES, 0)


@dataclass
class Observation:
    """Fields are keyed by capture ordinal or a canonical bidirectional tuple.

    An absent field in a supported capability is distinct from an unknown unit
    and from an engine that cannot emit the field at all.
    """

    supported: set = field(default_factory=set)
    packets: dict = field(default_factory=dict)
    flows: dict = field(default_factory=dict)
    limitations: dict = field(default_factory=dict)
    invalid_packets: set = field(default_factory=set)

    def flow(self, key):
        return self.flows.setdefault(key, {"flow.present": True})

    def add(self, key, field, incoming, normalize=str):
        if key is None:
            return
        items = {normalize(item) for item in values(incoming) if item is not None and item != ""}
        if items:
            self.flow(key).setdefault(field, set()).update(items)

    def limit(self, unit, field, reason):
        self.limitations[unit, field] = reason


def row(fixture, unit, field, engine, category, actual=None, expected=None, reason=None):
    if isinstance(actual, set):
        actual = sorted(actual)
    if isinstance(expected, set):
        expected = sorted(expected)
    return {
        "fixture": fixture,
        "unit": unit,
        "protocol": ALL_FIELDS.get(field, "capture"),
        "field": field,
        "engine": engine,
        "category": category,
        "actual": actual,
        "expected": expected,
        "reason": reason,
    }


def compare(fixture, axion, references, chosen_protocols, versions=None):
    results = []
    checks = {(c["unit"], c["field"]): c["value"] for c in fixture.get("expected_fields", [])}
    tags = set(fixture["protocols"])
    for level, fields in (("packets", PACKET_FIELDS), ("flows", FLOW_FIELDS)):
        ours = getattr(axion, level)
        data = {engine: getattr(obs, level) for engine, obs in references.items()}
        for field, protocol in fields.items():
            if protocol not in tags or protocol not in chosen_protocols:
                continue
            units = {unit for source in [ours, *data.values()] for unit, record in source.items() if field in record}
            units |= {unit for unit, field_name in checks if field_name == field}
            for engine, obs in references.items():
                semantic = SEMANTICS.get((engine, field))
                if field not in obs.supported or semantic:
                    results.append(row(
                        fixture["id"], level, field, engine,
                        "expected_semantic_difference" if semantic else "unsupported_field",
                        reason=semantic or "Reference adapter does not export an equivalent field",
                    ))
                    continue
                for unit in sorted(units, key=str):
                    actual = ours.get(unit, {}).get(field)
                    expected = data[engine].get(unit, {}).get(field)
                    if actual is None and expected is None:
                        continue
                    reason = axion.limitations.get((unit, field)) or obs.limitations.get((unit, field))
                    differences = fixture.get("known_reference_differences", [])
                    reviewed_difference = next((
                        difference for difference in differences
                        if difference["engine"] == engine and difference["version"] == (versions or {}).get(engine)
                        and difference["field"] == field and difference["unit"] == unit
                        and difference["actual"] == (sorted(actual) if isinstance(actual, set) else actual)
                        and difference["expected"] == (sorted(expected) if isinstance(expected, set) else expected)
                    ), None)
                    if reviewed_difference:
                        category, reason = "reference_engine_disagreement", reviewed_difference["reason"]
                    elif reason:
                        category = "expected_semantic_difference"
                    elif fixture.get("invalid", False) or unit in axion.invalid_packets or unit in obs.invalid_packets:
                        category = "invalid_or_incomplete_capture"
                    elif expected is None and unit not in data[engine]:
                        category, reason = "unsupported_field", "Reference engine did not emit this unit"
                    else:
                        other_values = [
                            source[unit][field] for label, source in data.items()
                            if label != engine and not SEMANTICS.get((label, field))
                            and unit in source and field in source[unit]
                        ]
                        ground_truth = checks.get((unit, field))
                        if ground_truth is not None and isinstance(expected, set):
                            ground_truth = set(ground_truth)
                        if actual == expected:
                            category = "match"
                        elif other_values and any(value != expected for value in other_values):
                            category = "reference_engine_disagreement"
                        elif (
                            expected is not None
                            and (field in PACKET_FIELDS or expected == ground_truth or other_values)
                        ):
                            category = "confirmed_axion_discrepancy"
                        else:
                            category, reason = "reference_engine_disagreement", "Mismatch lacks independent corroboration"
                    results.append(row(fixture["id"], unit, field, engine, category, actual, expected, reason))
            for unit, field_name in checks:
                if field_name != field:
                    continue
                actual = ours.get(unit, {}).get(field)
                expected = checks[unit, field]
                if isinstance(actual, set):
                    actual = sorted(actual)
                if isinstance(expected, list):
                    expected = sorted(expected)
                category = "match" if actual == expected else "confirmed_axion_discrepancy"
                results.append(row(fixture["id"], unit, field, "manifest", category, actual, expected))
    return results


def aggregate(results):
    totals = defaultdict(counter)
    for item in results:
        totals[item["protocol"], item["field"]][item["category"]] += 1
    return [
        {"protocol": proto, "field": field, "counts": totals[proto, field]}
        for proto, field in sorted(totals)
    ]


def baseline_regressions(results, baseline):
    """Require exact reviewed aggregate floors for stable selected checks."""
    seen = Counter(
        (r["fixture"], r["protocol"], r["field"], r["engine"], r["category"]) for r in results
    )
    observed = defaultdict(Counter)
    for r in results:
        observed[(r["fixture"], r["protocol"], r["field"], r["engine"])][r["category"]] += 1
    failed_engines = {
        r["engine"] for r in results if r["category"] == "test_execution_failure"
    }
    regressions = []
    for check in baseline.get("checks", []):
        prefix = tuple(check[key] for key in ("fixture", "protocol", "field", "engine"))
        count = seen[prefix + ("match",)]
        if count < check["minimum_matches"]:
            counts = observed.get(prefix, Counter())
            if prefix[3] in failed_engines:
                current = "test_execution_failure"
            else:
                current = next(
                    (category for category in (
                        "confirmed_axion_discrepancy",
                        "invalid_or_incomplete_capture",
                        "reference_engine_disagreement",
                        "expected_semantic_difference",
                        "unsupported_field",
                    ) if counts.get(category)),
                    "unsupported_field",
                )
            regressions.append({
                "fixture": prefix[0], "protocol": prefix[1], "field": prefix[2], "engine": prefix[3],
                "previous": "match", "current": current,
                "minimum_matches": check["minimum_matches"], "observed_matches": count,
            })
    return regressions
