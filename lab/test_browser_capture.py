import collections
import pathlib
import tempfile
import unittest
from types import SimpleNamespace

import browser_capture as capture


class CorrelationTests(unittest.TestCase):
    def test_handshake_and_both_fin_required_without_loss_or_reuse(self):
        c = object.__new__(capture.LoopbackCapture)
        c.partial = False
        c.reasons = set()
        c.seen = collections.defaultdict(set)
        c.client_syn_counts = collections.Counter({50000: 1})
        c.seen[50000] = {'client_syn', 'server_synack', 'client_fin', 'server_fin'}
        self.assertEqual(c.completeness(50000), 'complete')
        c.seen[50000].add('server_rst')
        self.assertEqual(c.completeness(50000), 'partial')
        c.seen[50000].remove('server_rst')
        c.client_syn_counts[50000] = 2
        self.assertEqual(c.completeness(50000), 'partial')
        c.client_syn_counts[50000] = 1
        c.partial = True
        self.assertEqual(c.completeness(50000), 'partial')

    def test_tuple_matching_uses_origin_labels_and_simulated_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / 'capture.pcap'
            p.write_bytes(b'controlled fixture, no payload in report')
            fake = SimpleNamespace(path=p, completeness=lambda peer: 'complete')
            record = {'session_id': 's1', 'status': 'completed', 'server_confirmed_outcome': True,
                      'expected_policy_outcome': 'allow',
                      'requests': [{'connection_id': '127.0.0.1:50000', 'server_port': 40000,
                                    'http_version': 'HTTP/1.1', 'tls_version': 'TLSv1.3'}]}
            flow = {'id': 17, 'client_ip': '127.0.0.1', 'client_port': 50000,
                    'server_ip': '127.0.0.1', 'server_port': 40000, 'protocol': 'tcp',
                    'detected_protocols': ['http1'], 'action': 'allow', 'started_ms': 100,
                    'findings': [{'protocol': 'http1', 'evidence_strength': 'deterministic_parser',
                                  'confidence': 0.9, 'time_first_seen_ms': 105}]}
            row, = capture.correlate(record, fake, {'flows': [flow]}, 'run')
            self.assertEqual(row['expected_protocol'], 'tls')  # independent server, not Axion
            self.assertEqual(row['observed_protocols'], ['http1'])
            self.assertIsNone(row['classification_confidence'])
            self.assertIsNone(row['finding_evidence_strength'])
            self.assertEqual(row['actual_enforcement_status'], 'not_measured')
            self.assertIsNone(row['actual_policy_decision'])
            self.assertEqual(row['policy_decision_source'], 'offline_simulated')
            self.assertEqual(row['simulated_policy_decision'], 'allow')
            self.assertEqual(row['capture_completeness'], 'complete')
            self.assertNotIn('payload', str(row))
            duplicate, = capture.correlate(record, fake, {'flows': [flow, flow]}, 'run')
            self.assertEqual(duplicate['correlation_status'], 'unmatched')
            self.assertEqual(duplicate['capture_completeness'], 'partial')
            self.assertIsNone(duplicate['observed_protocols'])
            record['server_confirmed_outcome'] = False
            incomplete, = capture.correlate(record, fake, {'flows': [flow]}, 'run')
            self.assertEqual(incomplete['capture_completeness'], 'partial')
            self.assertIsNotNone(incomplete['exclusion_reason'])
            missing, = capture.correlate(record, None, {'flows': []}, 'run')
            self.assertEqual(missing['capture_completeness'], 'unavailable')
            self.assertIsNone(missing['observed_protocols'])

    @unittest.skipUnless(__import__('os').name == 'posix', 'POSIX test executable required')
    def test_replay_output_is_bounded_and_truncation_fails_closed(self):
        import os
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            executable = pathlib.Path(tmp) / 'fake-axion'
            pcap = pathlib.Path(tmp) / 'capture.pcap'
            pcap.write_bytes(b'test')
            executable.write_text('#!/usr/bin/env python3\nprint("x" * 2048)\n')
            executable.chmod(0o700)
            with patch.object(capture, 'MAX_REPORT_BYTES', 1024):
                with self.assertRaisesRegex(ValueError, 'exceeds'):
                    capture.analyze(pcap, executable, 5)
            executable.write_text('#!/usr/bin/env python3\nprint(\'{"metrics":{"reassembly_truncations":1}}\')\n')
            with self.assertRaisesRegex(ValueError, 'truncated'):
                capture.analyze(pcap, executable, 5)

    def test_unsupported_ethernet_frames_do_not_create_tuples(self):
        self.assertIsNone(capture.tcp_tuple(b''))
        self.assertIsNone(capture.tcp_tuple(b'\0' * 80))


if __name__ == '__main__':
    unittest.main()
