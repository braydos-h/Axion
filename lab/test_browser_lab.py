import asyncio
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.request
from unittest.mock import AsyncMock

import browser_lab as lab


class BrowserLabTest(unittest.TestCase):
    def test_schedule_reproducible_and_balanced(self):
        first = lab.schedule(100, 2027, ["chromium", "firefox"])
        self.assertEqual(first, lab.schedule(100, 2027, ["chromium", "firefox"]))
        self.assertNotEqual(first, lab.schedule(100, 2028, ["chromium", "firefox"]))
        self.assertEqual(len(set(first[:40])), 40)

    def test_origin_independently_records_requests_and_connections(self):
        origin = lab.Origin()
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.addCleanup(lab.close_servers, {"http": origin})
        session = "a" * 32
        origin.active_sessions.add(session)
        url = f"http://127.0.0.1:{origin.server_port}/json?sid={session}"
        with urllib.request.urlopen(url, timeout=5) as response:
            self.assertEqual(json.load(response), {"ok": True})
        event = origin.events[0]
        self.assertEqual(event["session_id"], session)
        self.assertEqual(event["http_version"], "HTTP/1.1")
        self.assertIsNone(event["tls_version"])
        self.assertEqual(event["status"], 200)
        self.assertNotIn("observed_classification", event)

    def test_invalid_session_rejected_without_recording(self):
        origin = lab.Origin()
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.addCleanup(lab.close_servers, {"http": origin})
        url = f"http://127.0.0.1:{origin.server_port}/json?sid=private"
        with self.assertRaises(urllib.error.HTTPError) as result:
            urllib.request.urlopen(url, timeout=5)
        result.exception.close()
        self.assertEqual(origin.events, [])

    def test_report_excludes_unsupported_and_leaves_accuracy_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            out = pathlib.Path(temp)
            manifest = {"run_id": "r1", "cohort": "held_out"}
            cases = [{"session_id": "s1", "scenario_id": "http3", "status": "unsupported",
                      "failure_or_exclusion_reason": lab.UNSUPPORTED["http3"]}]
            lab.report(out, manifest, cases)
            summary = json.loads((out / "browser-summary.json").read_text())
            self.assertEqual(summary["cohort"], "held_out")
            self.assertEqual(summary["excluded_sessions"], 1)
            self.assertIsNone(summary["protocol_accuracy"])
            self.assertIsNone(summary["flows_evaluated"])
            self.assertEqual(json.loads((out / "exclusions.json").read_text())[0]["status"], "unsupported")

    def test_navigation_failure_does_not_claim_success(self):
        page = AsyncMock()
        page.goto.return_value = None
        with self.assertRaisesRegex(RuntimeError, "initial navigation"):
            asyncio.run(lab.exercise(page, "https", "https://127.0.0.1", "a" * 32))

    def test_server_cleanup_even_if_creation_fails(self):
        from unittest.mock import patch
        fake = unittest.mock.Mock()
        with patch.object(lab, "Origin", side_effect=[fake, OSError("unavailable")]), \
             patch.object(lab.threading, "Thread") as thread, \
             patch.object(lab.subprocess, "run"):
            thread.return_value.start.return_value = None
            with tempfile.TemporaryDirectory() as temp, self.assertRaises(OSError):
                lab.make_servers(temp)
        fake.shutdown.assert_called_once()
        fake.server_close.assert_called_once()

    def test_suite_bounds_and_known_exclusions(self):
        self.assertEqual(lab.SIZES, {"smoke": 20, "small": 100, "standard": 1000, "extended": 10000})
        self.assertIn("http3", lab.UNSUPPORTED)
        self.assertNotIn("websocket", lab.UNSUPPORTED)
        self.assertTrue(set(lab.UNSUPPORTED).issubset(lab.SCENARIOS))


if __name__ == "__main__":
    unittest.main()
