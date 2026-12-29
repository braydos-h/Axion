"""Invoke independent engines on read-only captures and normalize output."""

import json
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from .model import FLOW_FIELDS, PACKET_FIELDS, Observation, address, flow_key, name, timestamp_ms, values


class EngineError(RuntimeError):
    pass


def run(args, cwd, timeout, container=None):
    command = list(map(str, args))
    try:
        result = subprocess.run(
            command, cwd=cwd, timeout=timeout, text=True, encoding="utf-8",
            errors="replace", capture_output=True, check=False,
        )
    except subprocess.TimeoutExpired:
        if container:
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=15, check=False)
        raise EngineError(f"Timed out after {timeout:g} seconds") from None
    except OSError as error:
        raise EngineError(f"Cannot start {command[0]}: {error.strerror}") from None
    if result.returncode:
        diagnostic = (result.stderr or result.stdout).strip().splitlines()
        raise EngineError(f"Exit {result.returncode}: " + " ".join(diagnostic[-4:])[:1000])
    return result


def json_lines(output):
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def documents(path):
    return json_lines(path.read_text()) if path.is_file() else []


class Engine:
    executable = ""
    version_args = ("--version",)
    image_entry = None

    def __init__(self, executable, timeout, image=None):
        self.binary = executable or self.executable
        self.timeout = timeout
        self.image = image

    def invoke(self, args, cwd, capture=None):
        if not self.image:
            return run([self.binary, *args], cwd, self.timeout)
        container = "axion-diff-" + uuid4().hex
        command = [
            "docker", "run", "--rm", "--name", container, "--network", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "2g", "--pids-limit", "128", "--cpus", "2",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--mount", f"type=bind,src={cwd},dst=/work", "--workdir", "/work",
            "--entrypoint", self.image_entry or self.executable,
        ]
        if capture:
            command += ["--mount", f"type=bind,src={capture},dst=/input.pcap,readonly"]
            args = ["/input.pcap" if value == str(capture) else value for value in args]
        return run([*command, self.image, *args], cwd, self.timeout, container)

    def version(self, cwd):
        result = self.invoke(list(self.version_args), cwd)
        version_text = result.stdout + "\n" + result.stderr
        version = re.search(r"\b\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.]+)?\b", version_text)
        if not version:
            raise EngineError("Could not identify the executable version")
        return version[0]


class Axion(Engine):
    executable = "axion"

    def __init__(self, *args, output="json", **kwargs):
        super().__init__(*args, **kwargs)
        self.output = output

    def inspect(self, capture, cwd):
        (cwd / "axion.toml").write_text("[firewall]\nbypass_cidrs = []\nbypass_tcp_ports = []\n")
        args = ["--config", "axion.toml", "inspect", "--pcap", str(capture)]
        report = json.loads(self.invoke([*args, "--limit", "100000", "--json"], cwd).stdout)
        records = report["flow_records"]
        if report["finalized_total"] != len(records) or report["finalized_dropped"]:
            raise EngineError("Axion flow export was capped or records were dropped")
        if self.output == "jsonl":
            lines = self.invoke([*args, "--limit", "100000", "--jsonl"], cwd)
            if json_lines(lines.stdout) != records:
                raise EngineError("JSON and JSONL finalized flow records disagree")
            records = json_lines(lines.stdout)
        packet_rows = json_lines(self.invoke([*args, "--packet-jsonl"], cwd).stdout)
        if len(packet_rows) != report["records"]:
            raise EngineError("Axion packet and flow inspections disagree on capture record count")
        obs = Observation(set(PACKET_FIELDS) | set(FLOW_FIELDS))
        for packet in packet_rows:
            unit = packet["ordinal"]
            obs.packets[unit] = packet["fields"]
            if packet["truncated"] or packet["status"] == "malformed":
                obs.invalid_packets.add(unit)
        seen = set()
        for record in records:
            r = record["snapshot"]
            key = flow_key(r["protocol"], r["client_ip"], r["client_port"], r["server_ip"], r["server_port"])
            if key is None:
                continue
            flow = obs.flow(key)
            if key in seen:
                for field in FLOW_FIELDS.keys() - {"flow.present"}:
                    obs.limit(key, field, "Multiple Axion flow instances share the five-tuple")
                continue
            seen.add(key)
            flow.update({
                "flow.packets": r["packets"],
                "flow.captured_bytes": r["total_bytes"],
                "flow.started_ms": r["started_ms"],
            })
            for field, source, normalize in [
                ("dns.queries", "dns_queries", name), ("dns.answer_ips", "dns_answer_ips", address),
                ("http.methods", "http_method", str), ("http.hosts", "http_host", name),
                ("tls.sni", "sni", name), ("tls.ja3", "tls_ja3", str), ("tls.ja3s", "tls_ja3s", str),
                ("tls.ja4", "tls_ja4", str), ("quic.ja4", "quic_ja4", str),
            ]:
                if r.get(source):
                    obs.add(key, field, r[source], normalize)
            protocols = set(r["detected_protocols"])
            if any(proto.startswith("socks") for proto in protocols):
                flow["socks.present"] = True
            for proto in ("quic", "wireguard", "ikev2"):
                if proto in protocols:
                    flow[f"{proto}.present"] = True
        return obs


class TShark(Engine):
    executable = "tshark"

    # TShark can emit multiple layers per frame. Packet metadata describes the
    # outermost IP layer, with the innermost VLAN tag in the Ethernet stack.
    fields = (
        "frame.number", "frame.cap_len", "frame.len", "frame.time_epoch", "frame.protocols",
        "eth.type", "vlan.etype", "vlan.id", "ip.src", "ip.dst", "ip.ttl", "ip.proto",
        "ipv6.src", "ipv6.dst", "ipv6.hlim", "ipv6.nxt", "ah.next_header",
        "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.ack_raw", "tcp.flags",
        "udp.srcport", "udp.dstport", "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code",
        "ip.id", "ip.frag_offset", "ip.flags.mf", "ipv6.fraghdr.ident", "ipv6.fraghdr.offset", "ipv6.fraghdr.more", "ipv6.fraghdr.nxt",
        "dns.qry.name", "dns.a", "dns.aaaa", "dns.resp.type", "dns.count.answers",
        "dns.count.auth_rr", "dns.count.add_rr", "http.request.method", "http.host",
        "tls.handshake.extensions_server_name", "tls.handshake.ja3", "tls.handshake.ja3s",
        "tls.handshake.ja4", "quic.version", "isakmp.version",
    )

    def inspect(self, capture, cwd):
        if not hasattr(self, "columns"):
            supported = set()
            for line in self.invoke(["-G", "fields"], cwd).stdout.splitlines():
                parts = line.split("\t")
                if len(parts) > 2 and parts[0] == "F":
                    supported.add(parts[2])
            self.columns = tuple(field for field in self.fields if field in supported)
        columns = self.columns
        required = {"frame.number", "frame.cap_len", "frame.len", "frame.time_epoch", "frame.protocols"}
        if not required.issubset(columns):
            raise EngineError("TShark field registry is incomplete")
        args = [
            "-n", "-2", "-o", "tcp.reassemble_out_of_order:TRUE", "-r", str(capture),
            "-T", "fields", "-E", "aggregator=|", "-E", "quote=d",
        ]
        for column in columns:
            args += ["-e", column]
        result = self.invoke(args, cwd, capture)
        return self.normalize(result.stdout, columns)

    @staticmethod
    def normalize(output, columns):
        import csv

        obs = Observation(set(PACKET_FIELDS) | {
            "flow.present", "flow.packets", "flow.captured_bytes", "flow.started_ms",
            "dns.queries", "dns.answer_ips", "http.methods", "http.hosts", "tls.sni",
            "quic.present", "socks.present", "wireguard.present", "ikev2.present",
        })
        for field in ("ja3", "ja3s", "ja4"):
            if f"tls.handshake.{field}" in columns:
                obs.supported.add(f"tls.{field}")
                if field == "ja4":
                    obs.supported.add("quic.ja4")
        fragment_pairs = set()
        for line in csv.reader(output.splitlines(), delimiter="\t"):
            if len(line) != len(columns):
                raise EngineError("Unexpected TShark field column count")
            record = dict(zip(columns, line))
            unit = int(record["frame.number"])

            def get(field, last=False):
                raw = record.get(field, "")
                return raw.split("|")[-1 if last else 0] if raw else None

            def copy(target, source, convert=lambda value: int(value, 0), last=False):
                value = get(source, last)
                if value is not None:
                    packet[target] = convert(value)

            layers = record["frame.protocols"].split(":")
            ipv6 = "ipv6" in layers and ("ip" not in layers or layers.index("ipv6") < layers.index("ip"))
            ip = "ipv6" if ipv6 else "ip"
            packet = {}
            obs.packets[unit] = packet
            copy("capture.captured_bytes", "frame.cap_len")
            copy("capture.original_bytes", "frame.len")
            copy("capture.timestamp_ms", "frame.time_epoch", timestamp_ms)
            copy("ethernet.ethertype", "vlan.etype" if get("vlan.etype") else "eth.type", last=True)
            copy("vlan.innermost_id", "vlan.id", last=True)
            copy("ip.src", f"{ip}.src", address)
            copy("ip.dst", f"{ip}.dst", address)
            copy("ip.ttl", "ipv6.hlim" if ipv6 else "ip.ttl")
            copy("ip.transport_protocol", "ipv6.nxt" if ipv6 else "ip.proto")
            more = get("ipv6.fraghdr.more" if ipv6 else "ip.flags.mf")
            offset = get("ipv6.fraghdr.offset" if ipv6 else "ip.frag_offset")
            more_fragments = more is not None and more.lower() in {"1", "true", "set"}
            is_fragment = more_fragments or bool(offset and int(offset, 0))
            if is_fragment:
                copy("fragment.id", "ipv6.fraghdr.ident" if ipv6 else "ip.id")
                copy("fragment.offset_bytes", "ipv6.fraghdr.offset" if ipv6 else "ip.frag_offset",
                     lambda value: int(value, 0) * 8)
                packet["fragment.more"] = more_fragments
                fragment_pairs.add(frozenset((packet.get("ip.src"), packet.get("ip.dst"))))
                obs.limit(unit, "ip.ttl", "Axion fragment observations do not expose hop limit")
                if ipv6:
                    copy("ip.transport_protocol", "ipv6.fraghdr.nxt")
            elif ipv6:
                if "tcp" in layers:
                    packet["ip.transport_protocol"] = 6
                elif "udp" in layers:
                    packet["ip.transport_protocol"] = 17
                elif "icmpv6" in layers:
                    packet["ip.transport_protocol"] = 58
                elif "ah" in layers:
                    copy("ip.transport_protocol", "ah.next_header", last=True)
            if packet.get("capture.captured_bytes", 0) < packet.get("capture.original_bytes", 0) or "_ws.malformed" in layers:
                obs.invalid_packets.add(unit)
            proto = "tcp" if get("tcp.srcport") else "udp" if get("udp.srcport") else None
            if not is_fragment:
                for target, source in (
                    ("tcp.src_port", "tcp.srcport"), ("tcp.dst_port", "tcp.dstport"),
                    ("tcp.sequence", "tcp.seq_raw"), ("tcp.acknowledgment", "tcp.ack_raw"),
                    ("tcp.flags", "tcp.flags"), ("udp.src_port", "udp.srcport"), ("udp.dst_port", "udp.dstport"),
                    ("icmp.type", "icmpv6.type" if ipv6 else "icmp.type"),
                    ("icmp.code", "icmpv6.code" if ipv6 else "icmp.code"),
                ):
                    copy(target, source, (lambda value: int(value, 0) & 0xff) if target == "tcp.flags" else (lambda value: int(value, 0)))
            if not proto or "ip.src" not in packet or "ip.dst" not in packet:
                continue
            key = flow_key(proto, packet["ip.src"], get(f"{proto}.srcport"), packet["ip.dst"], get(f"{proto}.dstport"))
            flow = obs.flow(key)
            flow["flow.packets"] = flow.get("flow.packets", 0) + 1
            flow["flow.captured_bytes"] = flow.get("flow.captured_bytes", 0) + packet["capture.captured_bytes"]
            flow.setdefault("flow.started_ms", packet["capture.timestamp_ms"])
            if is_fragment or frozenset((packet["ip.src"], packet["ip.dst"])) in fragment_pairs:
                for field in ("flow.packets", "flow.captured_bytes", "flow.started_ms"):
                    obs.limit(key, field, "Wire fragments and reassembled IP datagrams have different accounting")
            for target, source, convert in (
                ("dns.queries", "dns.qry.name", name), ("http.methods", "http.request.method", str),
                ("http.hosts", "http.host", name), ("tls.sni", "tls.handshake.extensions_server_name", name),
                ("tls.ja3", "tls.handshake.ja3", str), ("tls.ja3s", "tls.handshake.ja3s", str),
                ("quic.ja4" if proto == "udp" else "tls.ja4", "tls.handshake.ja4", str),
            ):
                if record.get(source):
                    obs.add(key, target, record[source].split("|"), convert)
            if record.get("dns.a") or record.get("dns.aaaa"):
                TShark.add_dns_answers(obs, key, record)
            for layer, field in (("quic", "quic.present"), ("socks", "socks.present"), ("wg", "wireguard.present")):
                if layer in layers:
                    flow[field] = True
            if get("isakmp.version") in {"0x20", "32"}:
                flow["ikev2.present"] = True
        return obs


    @staticmethod
    def add_dns_answers(obs, key, record):
        # Resource types follow wire order, but A and AAAA values are separate
        # flat columns. Walk all sections to consume each address in order and
        # retain only Answer-section records, as Axion's DNS export does.
        def column(field):
            value = record.get(field)
            return value.split("|") if value else []

        answer_counts = column("dns.count.answers")
        authority_counts = column("dns.count.auth_rr")
        additional_counts = column("dns.count.add_rr")
        types = column("dns.resp.type")
        addresses = {"1": iter(column("dns.a")), "28": iter(column("dns.aaaa"))}
        start = 0
        answers = []
        try:
            for count, authority, additional in zip(answer_counts, authority_counts, additional_counts, strict=True):
                answer_end = start + int(count)
                message_end = answer_end + int(authority) + int(additional)
                for index in range(start, message_end):
                    resource_type = types[index]
                    if resource_type in addresses:
                        ip = next(addresses[resource_type])
                        if index < answer_end:
                            answers.append(ip)
                start = message_end
            if start != len(types) or any(next(it, None) is not None for it in addresses.values()):
                raise ValueError("Incomplete DNS resource record projection")
        except (ValueError, IndexError, StopIteration):
            obs.limit(key, "dns.answer_ips", "TShark field export did not identify all DNS record sections")
            return
        obs.add(key, "dns.answer_ips", answers, address)


class Zeek(Engine):
    executable = "zeek"

    def inspect(self, capture, cwd):
        self.invoke(["-C", "-r", str(capture), "LogAscii::use_json=T"], cwd, capture)
        return self.normalize(cwd)

    @staticmethod
    def normalize(cwd):
        obs = Observation({
            "flow.present", "flow.packets", "flow.started_ms", "dns.queries",
            "dns.answer_ips", "http.methods", "http.hosts", "tls.sni", "quic.present",
        })
        keys = {}
        for conn in documents(cwd / "conn.log"):
            key = flow_key(conn["proto"], conn["id.orig_h"], conn["id.orig_p"], conn["id.resp_h"], conn["id.resp_p"])
            if key is None:
                continue
            keys[conn["uid"]] = key
            if key in obs.flows:
                for field in FLOW_FIELDS.keys() - {"flow.present"}:
                    obs.limit(key, field, "Zeek emitted more than one connection for this five-tuple")
                continue
            flow = obs.flow(key)
            if "orig_pkts" in conn and "resp_pkts" in conn:
                flow["flow.packets"] = conn["orig_pkts"] + conn["resp_pkts"]
            flow["flow.started_ms"] = timestamp_ms(conn["ts"])
        for log_name, mappings in {
            "dns": [("query", "dns.queries", name), ("answers", "dns.answer_ips", address)],
            "http": [("host", "http.hosts", name), ("method", "http.methods", str)],
            "ssl": [("server_name", "tls.sni", name)],
        }.items():
            for entry in documents(cwd / (log_name + ".log")):
                key = keys.get(entry.get("uid"))
                for source, field, normalize in mappings:
                    for value in values(entry.get(source, [])):
                        try:
                            obs.add(key, field, value, normalize)
                        except ValueError:
                            if field != "dns.answer_ips":
                                raise
        for entry in documents(cwd / "quic.log"):
            key = keys.get(entry.get("uid"))
            if key:
                obs.flow(key)["quic.present"] = True
        return obs


SURICATA_CONFIG = """%YAML 1.1
---
rule-files: []
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - flow
        - dns:
            version: 2
        - http:
            extended: yes
        - tls:
            extended: yes
app-layer:
  protocols:
    tls:
      enabled: yes
      ja3-fingerprints: yes
"""


class Suricata(Engine):
    executable = "suricata"
    version_args = ("-V",)

    def inspect(self, capture, cwd):
        (cwd / "suricata.yaml").write_text(SURICATA_CONFIG)
        self.invoke([
            "-c", "suricata.yaml", "-k", "none", "--runmode", "single", "-l", ".",
            "--disable-detection", "-r", str(capture),
        ], cwd, capture)
        if not (cwd / "eve.json").is_file():
            raise EngineError("Suricata did not generate an EVE log")
        return self.normalize(documents(cwd / "eve.json"))

    @staticmethod
    def normalize(entries):
        obs = Observation({
            "flow.present", "flow.packets", "dns.queries", "dns.answer_ips",
            "http.methods", "http.hosts", "tls.sni", "tls.ja3", "tls.ja3s",
            "quic.present",
        })
        ids = {}
        for r in entries:
            if not all(key in r for key in ("proto", "src_ip", "src_port", "dest_ip", "dest_port")):
                continue
            key = flow_key(r["proto"].lower(), r["src_ip"], r["src_port"], r["dest_ip"], r["dest_port"])
            if key is None:
                continue
            previous_id = ids.setdefault(key, r["flow_id"])
            if previous_id != r["flow_id"]:
                for field in FLOW_FIELDS.keys() - {"flow.present"}:
                    obs.limit(key, field, "Multiple Suricata flow instances share the five-tuple")
            flow = obs.flow(key)
            for event, source, target, normalize in [
                ("tls", "sni", "tls.sni", name), ("http", "hostname", "http.hosts", name),
                ("http", "http_method", "http.methods", str),
                ("dns", "rrname", "dns.queries", name),
            ]:
                if r["event_type"] == event:
                    obs.add(key, target, r[event].get(source), normalize)
            if r["event_type"] == "dns":
                for answer in r["dns"].get("answers", []):
                    if answer.get("rrtype") in {"A", "AAAA"}:
                        obs.add(key, "dns.answer_ips", answer.get("rdata"), address)
            if r["event_type"] == "tls":
                for field in ("ja3", "ja3s"):
                    obs.add(key, f"tls.{field}", (r["tls"].get(field) or {}).get("hash"))
            if r["event_type"] == "flow":
                flow["flow.packets"] = r["flow"]["pkts_toserver"] + r["flow"]["pkts_toclient"]
                if r.get("app_proto") == "quic":
                    flow["quic.present"] = True
        return obs


class Arkime(Engine):
    executable = "/opt/arkime/bin/capture"
    version_args = ("--version",)

    def inspect(self, capture, cwd):
        parser_dir = os.environ.get("AXION_DIFF_ARKIME_PARSERS", "/opt/arkime/parsers")
        if self.image:
            parser_dir = "/opt/arkime/parsers"
        elif not Path(parser_dir).is_dir():
            # Arkime still exits 0 and emits an empty sessions3 document when
            # its parser directory is missing. Never turn that into "no
            # observations" silently.
            raise EngineError(
                f"Arkime parser directory not found: {parser_dir}. "
                "Set AXION_DIFF_ARKIME_PARSERS to the installed parsers directory."
            )
        (cwd / "arkime.ini").write_text(
            "[default]\npcapDir=.\npacketThreads=1\ndnsOutputAnswers=true\n"
            f"parseDNSRecordAll=true\nparsersDir={parser_dir}\n"
        )
        result = self.invoke(["--tests", "--flush", "-c", "arkime.ini", "-n", "axion-diff", "-r", str(capture)], cwd, capture)
        marker = '{"sessions3":'
        start = result.stderr.find(marker)
        if start < 0:
            raise EngineError("Arkime capture did not emit a test session document")
        report, _ = json.JSONDecoder().raw_decode(result.stderr[start:])
        return self.normalize(report["sessions3"])

    @staticmethod
    def normalize(entries):
        obs = Observation({
            "flow.present", "flow.packets", "flow.started_ms", "dns.queries", "dns.answer_ips",
            "http.methods", "http.hosts", "tls.sni", "tls.ja3", "tls.ja3s", "tls.ja4",
            "quic.present", "socks.present", "ikev2.present",
        })
        for entry in entries:
            r = entry["body"]
            proto = {6: "tcp", 17: "udp"}.get(r["ipProtocol"])
            if not proto:
                continue
            src, dst = r["source"], r["destination"]
            key = flow_key(proto, src["ip"], src["port"], dst["ip"], dst["port"])
            if key in obs.flows:
                for field in FLOW_FIELDS.keys() - {"flow.present"}:
                    obs.limit(key, field, "Multiple Arkime session records share the five-tuple")
                continue
            flow = obs.flow(key)
            flow["flow.packets"] = src["packets"] + dst["packets"]
            flow["flow.started_ms"] = r["firstPacket"]
            protocols = set(r.get("protocol", []))
            for proto_name, field in (("quic", "quic.present"), ("socks", "socks.present"), ("ikev2", "ikev2.present")):
                if proto_name in protocols:
                    flow[field] = True
            for record in r.get("dns", []):
                obs.add(key, "dns.queries", record.get("queryHost"), name)
                for answer in record.get("answers", []):
                    if answer.get("type") in {"A", "AAAA"}:
                        obs.add(key, "dns.answer_ips", answer.get("ip"), address)
            http = r.get("http", {})
            if "http" in protocols and "tls" not in protocols:
                obs.add(key, "http.hosts", http.get("host"), name)
                obs.add(key, "http.methods", http.get("method"))
            if "tls" in protocols:
                # Arkime stores SNI in its shared host field.
                obs.add(key, "tls.sni", http.get("host"), name)
            for field in ("ja3", "ja3s", "ja4"):
                obs.add(key, f"tls.{field}", r.get("tls", {}).get(field))
        return obs


ENGINES = {"tshark": TShark, "arkime": Arkime, "zeek": Zeek, "suricata": Suricata}
