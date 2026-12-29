"""Deterministic comparison tests. Reference software is exercised by CI separately."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from dpi_diff.corpus import fixtures, locate
from dpi_diff.engines import Arkime, EngineError, Suricata, TShark, Zeek, run
from dpi_diff.model import Observation, baseline_regressions, compare, flow_key, timestamp_ms


FIXTURE = {"id": "case", "protocols": ["tls", "flow", "capture"]}
KEY = flow_key("tcp", "2001:0db8::1", 443, "192.0.2.8", 51000)


class ComparisonTests(unittest.TestCase):
    def test_direction_and_decimal_timestamp_resolution(self):
        self.assertEqual(KEY, flow_key("tcp", "192.0.2.8", 51000, "2001:db8::1", 443))
        self.assertEqual(timestamp_ms("1700000001.99999999"), 1700000001999)

    def test_equivalent_supported_assertions_use_independent_consensus(self):
        ours = Observation({"tls.ja4"})
        ours.add(KEY, "tls.ja4", "different")
        zeek = Observation({"tls.ja4"})
        arkime = Observation({"tls.ja4"})
        zeek.add(KEY, "tls.ja4", "a")
        arkime.add(KEY, "tls.ja4", "a")
        result = compare(FIXTURE, ours, {"zeek": zeek, "arkime": arkime}, {"tls"})
        observed = [r["category"] for r in result if r["field"] == "tls.ja4"]
        self.assertEqual(observed, ["confirmed_axion_discrepancy", "confirmed_axion_discrepancy"])
        arkime.flows[KEY]["tls.ja4"] = {"b"}
        result = compare(FIXTURE, ours, {"zeek": zeek, "arkime": arkime}, {"tls"})
        self.assertEqual(
            [r["category"] for r in result if r["field"] == "tls.ja4"],
            ["reference_engine_disagreement", "reference_engine_disagreement"],
        )

    def test_missing_capability_and_semantics(self):
        ours = Observation({"flow.captured_bytes", "tls.ja4"})
        ours.flow(KEY)["flow.captured_bytes"] = 27
        result = compare(FIXTURE, ours, {"zeek": Observation()}, {"tls", "flow"})
        self.assertIn("expected_semantic_difference", [r["category"] for r in result])
        self.assertIn("unsupported_field", [r["category"] for r in result])

    def test_invalid_frame_and_baseline_loss(self):
        ours = Observation({"capture.captured_bytes"}, {1: {"capture.captured_bytes": 10}}, invalid_packets={1})
        tshark = Observation({"capture.captured_bytes"}, {1: {"capture.captured_bytes": 12}})
        report = compare(FIXTURE, ours, {"tshark": tshark}, {"capture"})
        self.assertEqual(report[0]["category"], "invalid_or_incomplete_capture")
        baseline = {"checks": [{"fixture": "case", "protocol": "capture", "field": "capture.captured_bytes",
                                "engine": "tshark", "minimum_matches": 1}]}
        regressions = baseline_regressions(report, baseline)
        self.assertEqual(len(regressions), 1)
        self.assertEqual(regressions[0]["current"], "invalid_or_incomplete_capture")
        unsupported = compare(
            FIXTURE, Observation({"capture.captured_bytes"}),
            {"tshark": Observation({"capture.captured_bytes"})}, {"capture"},
        )
        missing = baseline_regressions(unsupported, baseline)
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["observed_matches"], 0)

    def test_engine_failure_is_not_a_match(self):
        with self.assertRaises(EngineError):
            run(["this-executable-is-not-installed-axion-diff"], None, 1)

    def test_local_fixtures_match_manifest(self):
        for fixture in fixtures().values():
            if fixture["source_repository"] == "local":
                self.assertTrue(locate(fixture, Path("not-used"), False).is_file())


class AdapterTests(unittest.TestCase):
    def test_tshark_packet_and_flow_views(self):
        columns = ("frame.number", "frame.cap_len", "frame.len", "frame.time_epoch", "frame.protocols",
                   "eth.type", "ip.src", "ip.dst", "ip.proto", "udp.srcport", "udp.dstport", "dns.qry.name")
        obs = TShark.normalize("1\t80\t80\t10.0001\teth:ip:udp:dns\t0x0800\t192.0.2.1\t192.0.2.2\t17\t51000\t53\tEXAMPLE.com.\n", columns)
        key = flow_key("udp", "192.0.2.1", 51000, "192.0.2.2", 53)
        self.assertEqual(obs.packets[1]["capture.captured_bytes"], 80)
        self.assertEqual(obs.flows[key]["dns.queries"], {"example.com"})

    def test_suricata_reversed_flow_and_fingerprint(self):
        obs = Suricata.normalize([{
            "src_ip": "2001:db8::1", "src_port": 443, "dest_ip": "192.0.2.8", "dest_port": 51000,
            "flow_id": 1, "event_type": "tls", "proto": "TCP", "tls": {"ja3s": {"hash": "hash"}},
        }])
        self.assertEqual(obs.flows[KEY]["tls.ja3s"], {"hash"})

    def test_arkime_missing_parser_directory_is_an_execution_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict("os.environ", {"AXION_DIFF_ARKIME_PARSERS": str(Path(directory) / "missing")}):
                with self.assertRaisesRegex(EngineError, "parser directory not found"):
                    Arkime("arkime-capture", 1).inspect(Path(directory) / "capture.pcap", Path(directory))

    def test_arkime_queries_use_question_name_only(self):
        obs = Arkime.normalize([{"body": {
            "ipProtocol": 6, "source": {"ip": "192.0.2.8", "port": 51000, "packets": 1},
            "destination": {"ip": "2001:0db8::1", "port": 443, "packets": 1}, "firstPacket": 2000,
            "dns": [{"queryHost": "www.example.com", "host": ["www.example.com", "authority.example.com"]}],
        }}])
        self.assertEqual(obs.flows[KEY]["dns.queries"], {"www.example.com"})
        self.assertEqual(obs.flows[KEY]["flow.packets"], 2)

    def test_zeek_answers_include_only_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "conn.log").write_text(
                '{"uid":"connection","proto":"tcp","ts":1,"id.orig_h":"192.0.2.8",'
                '"id.orig_p":51000,"id.resp_h":"2001:db8::1","id.resp_p":443}\n'
            )
            (root / "dns.log").write_text('{"uid":"connection","answers":["example.test","192.0.2.5"]}\n')
            obs = Zeek.normalize(root)
        self.assertEqual(obs.flows[KEY]["dns.answer_ips"], {"192.0.2.5"})


if __name__ == "__main__":
    unittest.main()
