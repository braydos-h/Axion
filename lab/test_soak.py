import argparse
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import soak


class SoakTest(unittest.TestCase):
    def test_only_loopback_endpoints(self):
        self.assertEqual(
            soak.local_url("http://[::1]:8787"),
            "http://[::1]:8787/api/v1/system/operations",
        )
        for url in ("https://localhost:8787", "http://10.0.0.1:8787",
                    "http://user:secret@127.0.0.1:8787", "http://127.0.0.1:8787/x"):
            with self.subTest(url=url), self.assertRaises(argparse.ArgumentTypeError):
                soak.local_url(url)

    def test_reports_counter_resets(self):
        self.assertEqual(soak.subtract({"dns": 10}, {"dns": 12, "http": 1}),
                         {"dns": 2, "http": 1})
        with self.assertRaisesRegex(ValueError, "reset"):
            soak.subtract({"dns": 10}, {"dns": 9})

    def test_passive_scope_and_feedback_privacy(self):
        def opener(payload):
            return Mock(open=Mock(return_value=io.BytesIO(json.dumps(payload).encode())))

        data = {
            "schema_version": 1, "mode": "monitor", "enforcement_active": False,
            "measurement_scope": "passive_live", "capture_running": True,
            "capture_failed": False, "boot_id": "one",
            "counters": {**dict.fromkeys(soak.COUNTERS, 0), "uptime_seconds": 1},
            "flow_table": {
                "active": 7, "capacity": 40, "capacity_evictions": 2,
                "finalized_classification": {
                    "primary_protocols": {"dns": 13}, "unclassified": 2, "other_classified": 0,
                },
            },
            "samples": [{"resident_bytes": 512, "pps": 25.5, "other": "ignored"}],
            "capture_queue": {"capacity": 32, "observed_high_water": 32, "full_drops": 1},
        }
        endpoint = soak.local_url("http://127.0.0.1:8787")
        sample = soak.live_sample(opener(data), endpoint, None, 1)
        self.assertEqual(sample["active_flows"], 7)
        self.assertEqual(sample["resident_bytes"], 512)
        self.assertNotIn("other", sample)
        for changes in ({"enforcement_active": True}, {"mode": "enforce"},
                        {"measurement_scope": "offline_replay"}, {"capture_failed": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                soak.live_sample(opener(data | changes), endpoint, None, 1)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "feedback.json"
            summary = dict.fromkeys(soak.FEEDBACK_KEYS, 2)
            path.write_text(json.dumps({"schema_version": 1, **summary}))
            self.assertEqual(soak.feedback_summary(path), summary)
            path.write_text(json.dumps({"schema_version": 1, **summary, "notes": ["private"]}))
            with self.assertRaises(ValueError):
                soak.feedback_summary(path)


if __name__ == "__main__":
    unittest.main()
