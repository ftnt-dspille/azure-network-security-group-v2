"""Test fixtures for the Azure Network Security Group v2 connector.

- Stubs the FortiSOAR connector SDK so the connector imports standalone.
- Registers the hyphenated connector directory as the importable package ``nsgv2``.
- Serves a FakeARM on a loopback ephemeral port. It answers the Entra ID token endpoint and replays,
  per test, the exchanges recorded in a live fixture (fixtures/live/...). Nothing leaves the machine.
"""

from __future__ import annotations

import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

CONNECTOR_DIR = Path(__file__).resolve().parent.parent
FIXTURES = CONNECTOR_DIR / 'fixtures'
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))  # fixtures/registry.py is imported as 'registry'
ZERO_GUID = '00000000-0000-0000-0000-000000000000'

# --- stub the FortiSOAR SDK so the connector imports standalone ----------------------------
if 'connectors' not in sys.modules:
    import logging

    class ConnectorError(Exception):
        pass

    class Connector:
        pass

    connectors = types.ModuleType('connectors')
    core = types.ModuleType('connectors.core')
    connector_mod = types.ModuleType('connectors.core.connector')
    connector_mod.ConnectorError = ConnectorError
    connector_mod.Connector = Connector
    connector_mod.get_logger = lambda name: logging.getLogger(name)
    connectors.__path__, core.__path__ = [], []
    core.connector = connector_mod
    connectors.core = core
    sys.modules.update({'connectors': connectors, 'connectors.core': core,
                        'connectors.core.connector': connector_mod})

if 'nsgv2' not in sys.modules:
    pkg = types.ModuleType('nsgv2')
    pkg.__path__ = [str(CONNECTOR_DIR)]
    sys.modules['nsgv2'] = pkg

from nsgv2 import connections  # noqa: E402
from nsgv2.connections import AzureNetworkSecurityGroupClient  # noqa: E402,F401


class FakeARM:
    """Loopback server: the token endpoint plus recorded ARM exchanges, in recorded order per route."""

    def __init__(self):
        self.routes = {}          # (method, path) -> list of (status, body), consumed in order
        self.token_responses = []  # list of (status, body) for token calls, consumed in order
        self.requests = []         # (method, path) of every call received
        self.bodies = []           # (method, path, parsed JSON body) of every call with a body
        self.token_hits = 0
        self.server = None
        self.base = None

    def load(self, arm_exchanges):
        self.routes, self.token_responses = {}, []
        for item in arm_exchanges:
            if item.get('token'):
                self.token_responses.append((item['status'], item['body']))
                continue
            key = (item['method'], item['path'])
            self.routes.setdefault(key, []).append((item['status'], item['body']))

    def answer(self, method, path):
        self.requests.append((method, path))
        if path.endswith('/oauth2/v2.0/token'):
            self.token_hits += 1
            if self.token_responses:
                return self.token_responses.pop(0) if len(self.token_responses) > 1 else self.token_responses[0]
            return 200, {'token_type': 'Bearer', 'expires_in': 3599, 'access_token': 'fake-token'}
        queue = self.routes.get((method, path))
        if not queue:
            return 599, {'error': {'code': 'NoRecordedExchange',
                                   'message': 'no recorded %s %s' % (method, path)}}
        return queue.pop(0) if len(queue) > 1 else queue[0]


STATE = FakeARM()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _serve(self, method):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b''
        path = urlparse(self.path).path
        if raw:
            try:
                parsed = json.loads(raw.decode())
            except ValueError:
                parsed = raw.decode(errors='replace')  # the token request is form-encoded
            STATE.bodies.append((method, path, parsed))
        status, body = STATE.answer(method, path)
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._serve('GET')

    def do_POST(self):
        self._serve('POST')

    def do_PUT(self):
        self._serve('PUT')

    def do_DELETE(self):
        self._serve('DELETE')

    def do_PATCH(self):
        self._serve('PATCH')


@pytest.fixture(scope='session', autouse=True)
def fake_server():
    server = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    STATE.server = server
    STATE.base = 'http://127.0.0.1:%d' % server.server_address[1]
    yield STATE
    server.shutdown()


@pytest.fixture
def replay(fake_server):
    """replay(fixture_path) loads a live fixture's recorded exchanges and returns a connector config."""
    def _load(arm_exchanges):
        connections._token_cache.clear()
        fake_server.load(arm_exchanges)
        fake_server.requests = []
        fake_server.bodies = []
        fake_server.token_hits = 0
        return config()
    return _load


def config(secret='secret-example'):
    return {
        'tenant_id': ZERO_GUID,
        'client_id': 'client-example',
        'client_secret': secret,
        'resource': STATE.base,
        'authority_host': STATE.base,
        'verify_ssl': True,
        'timeout': 10,
    }


def load_fixture(relative):
    return json.loads((FIXTURES / relative).read_text())


@pytest.fixture
def cfg(replay):
    """A configuration pointed at the FakeARM with no recorded exchanges (for validation-only tests)."""
    return replay([])
