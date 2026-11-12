import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from registry_bridge.errors import (
    AuthenticationFailed, Conflict, InvalidMessage, NotFound, RegistryError,
)
from registry_bridge.feeds import notify
from registry_bridge.feeds.message import canonical, integer

MAX_BODY = 1024 * 1024


class NotificationServer(ThreadingHTTPServer):
    """Loopback notification endpoint with idempotent, queryable receipts."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, store, *, window=notify.DEFAULT_REPLAY_WINDOW,
                 drain_limit=1000, now=time.time):
        integer(window, 'window', 0, 604800)
        self.store = store
        self.window = window
        self.drain_limit = drain_limit
        self.now = now
        self.lock = threading.Lock()
        super().__init__(address, NotificationHandler)

    def handle_error(self, request, client_address):
        # A counterparty that treats timeouts as losses disconnects mid-response;
        # persistence already happened, so broken pipes here are expected noise.
        pass


class NotificationHandler(BaseHTTPRequestHandler):
    server_version = 'RegistryBridge/1.0'
    protocol_version = 'HTTP/1.1'

    def log_message(self, format, *args):
        pass  # the audit chain is the access log; never log headers or bodies

    def _respond(self, status, value):
        payload = (canonical(value) + '\n').encode('utf-8')
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _error(self, status, exc):
        self._respond(status, {'ok': False, 'error': exc.as_dict()})

    def do_POST(self):
        if urlsplit(self.path).path != '/notifications':
            return self._error(404, NotFound('Unknown endpoint'))
        length = self.headers.get('Content-Length')
        try:
            size = int(length)
        except (TypeError, ValueError):
            return self._error(400, InvalidMessage('Content-Length header is required'))
        if size < 0 or size > MAX_BODY:
            return self._error(413, InvalidMessage('Notification body exceeds one MiB'))
        raw = self.rfile.read(size)
        if len(raw) != size:
            return self._error(400, InvalidMessage('Notification body is truncated'))
        with self.server.lock:
            try:
                result = notify.accept(
                    self.server.store, raw,
                    key_id=self.headers.get('X-Key-Id'),
                    sent_at=self.headers.get('X-Sent-At'),
                    signature=self.headers.get('X-Signature'),
                    window=self.server.window,
                    now=self.server.now(),
                    drain_limit=self.server.drain_limit,
                )
            except AuthenticationFailed as exc:
                return self._error(401, exc)
            except InvalidMessage as exc:
                return self._error(400, exc)
            except Conflict as exc:
                return self._error(409, exc)
            except RegistryError as exc:
                return self._error(500, exc)
        return self._respond(200, {'ok': True, 'result': result})

    def do_GET(self):
        segments = [unquote(part) for part in urlsplit(self.path).path.split('/') if part]
        if segments == ['healthz']:
            return self._respond(200, {'ok': True})
        if len(segments) == 3 and segments[0] == 'receipts':
            with self.server.lock:
                try:
                    result = notify.receipt(self.server.store, segments[1], segments[2])
                except NotFound as exc:
                    return self._error(404, exc)
                except RegistryError as exc:
                    return self._error(400, exc)
            return self._respond(200, {'ok': True, 'result': result})
        return self._error(404, NotFound('Unknown endpoint'))
