"""Loopback-only HTTP/2 TLS origin for independently verified browser sessions."""
import socketserver
import ssl
import threading
from urllib.parse import parse_qs, urlsplit

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import RequestReceived, ConnectionTerminated


class HTTP2Origin(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, cert, key):
        super().__init__(('127.0.0.1', 0), HTTP2Handler)
        self.server_port = self.server_address[1]
        self.events = []
        self.active_sessions = set()
        self.lock = threading.Lock()
        self.request_slots = threading.BoundedSemaphore(64)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_alpn_protocols(['h2'])
        self.context.load_cert_chain(cert, key)

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        try:
            return self.context.wrap_socket(sock, server_side=True), address
        except Exception:
            sock.close()
            raise

    def process_request(self, request, client_address):
        if not self.request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()


class HTTP2Handler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.selected_alpn_protocol() != 'h2':
            return
        conn = H2Connection(config=H2Configuration(client_side=False, header_encoding='utf-8'))
        conn.initiate_connection()
        self.request.sendall(conn.data_to_send())
        try:
            while True:
                data = self.request.recv(65535)
                if not data:
                    break
                for event in conn.receive_data(data):
                    if isinstance(event, ConnectionTerminated):
                        return
                    if not isinstance(event, RequestReceived):
                        continue
                    headers = dict(event.headers)
                    parsed = urlsplit(headers.get(':path', ''))
                    sid = parse_qs(parsed.query).get('sid', [''])[0]
                    with self.server.lock:
                        valid = (len(sid) == 32 and sid in self.server.active_sessions and
                                 sum(e['session_id'] == sid for e in self.server.events) < 64)
                        if valid:
                            self.server.events.append({'session_id': sid, 'path': parsed.path,
                                'connection_id': '%s:%d' % self.client_address,
                                'server_port': self.server.server_port, 'stream_id': event.stream_id,
                                'http_version': 'HTTP/2', 'tls_version': self.request.version(),
                                'alpn': self.request.selected_alpn_protocol(), 'status': 200, 'received_bytes': 0})
                    payload = b'<!doctype html><title>Axion controlled HTTP/2 origin</title><p>ready</p>' if valid else b'forbidden'
                    conn.send_headers(event.stream_id, [(':status', '200' if valid else '403'),
                        ('content-type', 'text/html'), ('content-length', str(len(payload)))])
                    conn.send_data(event.stream_id, payload, end_stream=True)
                pending = conn.data_to_send()
                if pending:
                    self.request.sendall(pending)
        except (OSError, ssl.SSLError, ValueError):
            return
