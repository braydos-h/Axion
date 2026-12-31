"""Bounded loopback packet capture and conservative offline flow correlation.

Capture requires CAP_NET_RAW in the current network namespace. Never retain
packets in reports. Use an isolated user+network namespace for local runs.
"""
import collections
import hashlib
import json
import os
import pathlib
import socket
import struct
import subprocess
import tempfile
import threading
import time

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024


def tcp_tuple(frame):
    """Ethernet IPv4 TCP frame metadata, or None for unsupported frames."""
    if len(frame) < 54 or frame[12:14] != b'\x08\x00' or frame[23] != 6:
        return None
    iplen = (frame[14] & 15) * 4
    if iplen < 20 or len(frame) < 14 + iplen + 20:
        return None
    if int.from_bytes(frame[20:22], 'big') & 0x3fff:  # fragments unsupported
        return None
    tcp = 14 + iplen
    src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
    sport, dport = struct.unpack_from('!HH', frame, tcp)
    return src, sport, dst, dport, frame[tcp + 13]


class LoopbackCapture:
    def __init__(self, path, port):
        self.path = pathlib.Path(path)
        self.port = port
        self.stop_event = threading.Event()
        self.partial = False
        self.failure = None
        self.reasons = set()
        self.captured_frames = 0
        self.kernel_packets = None
        self.kernel_drops = None
        self.captured_bytes = 0
        self.seen = collections.defaultdict(set)
        self.client_syn_counts = collections.Counter()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        try:
            self.sock.bind(('lo', 0))
            self.sock.settimeout(0.1)
        except BaseException:
            self.sock.close()
            raise
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def _run(self):
        try:
            with self.path.open('wb') as out:
                out.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                written = 24
                while not self.stop_event.is_set():
                    try:
                        frame, addr = self.sock.recvfrom(262144)
                    except socket.timeout:
                        continue
                    # AF_PACKET loopback exposes outgoing and incoming copies.
                    if addr[2] != 4:
                        continue
                    # Fragments cannot be safely assigned to an origin port here.
                    # Mark the whole capture partial instead of silently dropping them.
                    if len(frame) >= 34 and frame[12:14] == b"\x08\x00" and frame[23] == 6 and int.from_bytes(frame[20:22], "big") & 0x3fff:
                        self.partial = True
                        self.reasons.add("unattributed IPv4 fragments")
                    item = tcp_tuple(frame)
                    if item is None or self.port not in (item[1], item[3]):
                        continue
                    src, sport, dst, dport, flags = item
                    peer = sport if dport == self.port else dport
                    if src != '127.0.0.1' or dst != '127.0.0.1':
                        continue
                    direction = 'client' if dport == self.port else 'server'
                    if flags & 2 and not flags & 16 and direction == 'client':
                        self.client_syn_counts[peer] += 1
                    if flags & 2:
                        self.seen[peer].add(direction + ('_synack' if flags & 16 else '_syn'))
                    if flags & 1:
                        self.seen[peer].add(direction + '_fin')
                    if flags & 4:
                        self.seen[peer].add(direction + '_rst')
                    cap = frame[:65535]
                    if len(cap) != len(frame) or written + 16 + len(cap) > MAX_CAPTURE_BYTES:
                        self.partial = True
                        self.reasons.add("snap length or capture byte limit exceeded")
                        continue
                    now = time.time_ns()
                    out.write(struct.pack('<IIII', now // 1_000_000_000, (now // 1000) % 1_000_000, len(cap), len(frame)))
                    out.write(cap)
                    written += 16 + len(cap)
                    self.captured_frames += 1
                    self.captured_bytes = written
        except (OSError, ValueError) as error:
            self.partial = True
            self.failure = str(error)[:200]
            self.reasons.add("capture read or write failed")

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            self.partial = True
            self.failure = 'capture thread did not stop'
            self.reasons.add('capture thread did not stop')
        try:
            stats = self.sock.getsockopt(263, 6, 8)  # SOL_PACKET/PACKET_STATISTICS
            self.kernel_packets, self.kernel_drops = struct.unpack('II', stats)
            if self.kernel_drops:
                self.partial = True
                self.reasons.add('kernel packet drops')
        except OSError:
            self.partial = True  # absence of loss accounting is not complete capture
            self.reasons.add("kernel loss accounting unavailable")
        self.sock.close()

    def incomplete_reasons(self, peer):
        flags = self.seen.get(peer, set())
        reasons = sorted(self.reasons)
        if not {'client_syn', 'server_synack'} <= flags:
            reasons.append('TCP handshake not fully captured')
        if self.client_syn_counts[peer] != 1:
            reasons.append('TCP tuple reuse or retransmitted SYN')
        if any(x.endswith('_rst') for x in flags):
            reasons.append('TCP reset observed')
        if not {'client_fin', 'server_fin'} <= flags:
            reasons.append('bidirectional TCP close not fully captured')
        if self.partial and not reasons:
            reasons.append('capture incomplete')
        return reasons

    def completeness(self, peer):
        return 'partial' if self.incomplete_reasons(peer) else 'complete'

    def metadata(self):
        return {'kernel_packets': self.kernel_packets, 'kernel_drops': self.kernel_drops,
                'captured_frames': self.captured_frames, 'captured_bytes': self.captured_bytes,
                'snaplen_bytes': 65535, 'limit_bytes': MAX_CAPTURE_BYTES,
                'partial_reasons': sorted(self.reasons)}


def analyze(path, binary, timeout):
    """Replay through Axion, aborting the child as soon as output exceeds its cap."""
    # Default Axion config intentionally bypasses loopback. Override only the
    # offline replay config; never change the live sensor or host settings.
    with tempfile.NamedTemporaryFile(mode='w', suffix='.toml') as config:
        config.write('[firewall]\nbypass_cidrs = []\n')
        config.flush()
        proc = subprocess.Popen([str(binary), '--config', config.name, 'inspect', '--pcap', str(path),
                                 '--json', '--limit', '100000'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        chunks = []
        size = 0
        exceeded = threading.Event()

        def read_bounded():
            nonlocal size
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    return
                size += len(chunk)
                if size > MAX_REPORT_BYTES:
                    exceeded.set()
                    proc.kill()
                    return
                chunks.append(chunk)

        reader = threading.Thread(target=read_bounded, daemon=True)
        reader.start()
        try:
            status = proc.wait(timeout=timeout)
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        finally:
            reader.join(timeout=3)
            proc.stdout.close()
        if reader.is_alive():
            raise ValueError('Axion report reader did not terminate')
        if exceeded.is_set():
            raise ValueError('Axion report exceeds 32 MiB limit')
        if status != 0:
            raise subprocess.CalledProcessError(status, proc.args)
        result = json.loads(b''.join(chunks))
    metrics = result.get('metrics', {})
    incomplete = any(metrics.get(name, 0) for name in ('packet_truncations', 'parser_truncations',
        'reassembly_truncations', 'budget_exhaustions', 'fragment_drops', 'ambiguities'))
    if result.get('finalized_dropped', 0) or incomplete:
        raise ValueError('Axion reports dropped flows, truncated inspection, ambiguity or exhausted budgets')
    return result


def correlate(record, capture, report, run_id):
    """Map each server-confirmed peer tuple to one capture-time Axion flow.

    No labels are inferred from Axion findings. A complete handshake and close,
    no capture loss, and a unique matching flow are mandatory for scoring.
    """
    rows = []
    events = record.get('requests', [])
    groups = collections.defaultdict(list)
    for event in events:
        groups[(event['connection_id'], event['server_port'])].append(event)
    snapshots = report.get('flows', [])
    digest = hashlib.sha256(capture.path.read_bytes()).hexdigest() if capture else None
    for (peer, server_port), requests in groups.items():
        peer_host, _, peer_port = peer.rpartition(':')
        try:
            peer_port = int(peer_port)
        except ValueError:
            continue
        matches = [f for f in snapshots if f.get('protocol') == 'tcp' and
                   {(f.get('client_ip'), f.get('client_port')), (f.get('server_ip'), f.get('server_port'))}
                   == {(peer_host, peer_port), ('127.0.0.1', server_port)}]
        versions = {e.get('tls_version') for e in requests}
        http = {e.get('http_version') for e in requests}
        expected = 'tls' if None not in versions and versions <= {'TLSv1.2', 'TLSv1.3'} else (
            'http1' if versions == {None} and http == {'HTTP/1.1'} else None)
        completeness = capture.completeness(peer_port) if capture else 'unavailable'
        if record.get('status') != 'completed' or not record.get('server_confirmed_outcome'):
            completeness = 'partial' if capture else 'unavailable'
        if len(matches) != 1:
            completeness = 'partial' if capture else 'unavailable'
        f = matches[0] if len(matches) == 1 else None
        findings = f.get('findings', []) if f else []
        finding = next((x for x in findings if x.get('protocol') == expected), None)
        duplicate_group = f'{run_id}:{peer}:{server_port}'
        capture_reasons = capture.incomplete_reasons(peer_port) if hasattr(capture, 'incomplete_reasons') else (['capture or replay unavailable'] if capture is None else [])
        if len(matches) != 1:
            capture_reasons.append('Axion flow match missing or ambiguous')
        if not record.get('server_confirmed_outcome') or record.get('status') != 'completed':
            capture_reasons.append('origin or browser did not confirm a successful session')
        row = {'flow_id': str(f['id']) if f else None,
               'source_capture_id': digest, 'duplicate_group': duplicate_group,
               'correlation_status': 'matched' if f else 'unmatched',
               'expected_protocol': expected, 'observed_protocols': f.get('detected_protocols', []) if f else None,
               'capture_completeness': completeness, 'expected_policy_outcome': record.get('expected_policy_outcome'),
               'actual_policy_decision': None, 'simulated_policy_decision': f.get('action') if f else None,
               'policy_decision_source': 'offline_simulated' if f else 'unavailable',
               'actual_enforcement_status': 'not_measured',
               'finding_evidence_strength': finding.get('evidence_strength') if finding else None,
               'classification_confidence': finding.get('confidence') if finding else None,
               'classification_time_ms': max(0, finding['time_first_seen_ms'] - f['started_ms'])
                    if finding and finding.get('time_first_seen_ms') and f.get('started_ms') else None,
               'exclusion_reason': None if expected and f and completeness == 'complete' and record.get('server_confirmed_outcome') else
                    ('origin protocol unavailable' if not expected else '; '.join(capture_reasons) or 'capture incomplete')}
        rows.append(row)
    return rows
