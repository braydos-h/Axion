import importlib.util
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest


@unittest.skipUnless(importlib.util.find_spec('h2'), 'pinned h2 dependency not installed')
class BrowserHTTP2Tests(unittest.TestCase):
    def test_tls_alpn_and_stream_are_verified_by_origin(self):
        from browser_h2 import HTTP2Origin
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import StreamEnded
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = pathlib.Path(tmp) / 'cert.pem', pathlib.Path(tmp) / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=localhost', '-keyout', str(key), '-out', str(cert)],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            origin = HTTP2Origin(str(cert), str(key))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            self.addCleanup(origin.server_close)
            self.addCleanup(origin.shutdown)
            sid = 'a' * 32
            with origin.lock:
                origin.active_sessions.add(sid)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.set_alpn_protocols(['h2'])
            with context.wrap_socket(socket.create_connection(('127.0.0.1', origin.server_port)), server_hostname='localhost') as client:
                self.assertEqual(client.selected_alpn_protocol(), 'h2')
                conn = H2Connection(config=H2Configuration(client_side=True, header_encoding='utf-8'))
                conn.initiate_connection()
                conn.send_headers(1, [(':method', 'GET'), (':scheme', 'https'), (':authority', 'localhost'),
                                      (':path', '/page?sid=' + sid)], end_stream=True)
                client.sendall(conn.data_to_send())
                while True:
                    events = conn.receive_data(client.recv(65535))
                    pending = conn.data_to_send()
                    if pending:
                        client.sendall(pending)
                    if any(isinstance(e, StreamEnded) for e in events):
                        break
            self.assertEqual(origin.events[0]['http_version'], 'HTTP/2')
            self.assertEqual(origin.events[0]['alpn'], 'h2')
            self.assertEqual(origin.events[0]['stream_id'], 1)
            self.assertEqual(origin.events[0]['status'], 200)


if __name__ == '__main__':
    unittest.main()
