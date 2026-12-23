"""Azure Resource Manager client for the Network Security Group connector.

Auth is an Entra ID app registration with the client-credentials grant
(tenant ID, client ID, client secret). The token is requested for the
ARM audience (https://management.azure.com/.default) and cached in-process
until shortly before expiry, so one configuration serves many operations
without a token request per call.

Every request goes to the configured management endpoint (default
https://management.azure.com) with the bearer token. A path that carries a
scheme, a host or a ".." segment is refused, so the token cannot be sent
to another host.
"""

from __future__ import annotations

import hashlib
import threading
import time
from urllib.parse import unquote, urlparse, urlsplit

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('azure-network-security-group-v2')

DEFAULT_RESOURCE = 'https://management.azure.com'
DEFAULT_AUTHORITY = 'https://login.microsoftonline.com'
ARM_SCOPE = 'https://management.azure.com/.default'
DEFAULT_TIMEOUT = 30
_TOKEN_REFRESH_MARGIN = 60  # seconds before expiry a cached token is stale

#: API versions the operations use (one per resource family).
API_NETWORK = '2024-05-01'
API_RESOURCES = '2021-04-01'
API_SUBSCRIPTIONS = '2022-12-01'

_token_cache: dict = {}
_token_lock = threading.Lock()
_recorder = None  # set by the capture tool: called with (method, url, params, body, response)


def set_recorder(fn):
    """Install (or clear with None) the exchange recorder used by the live capture tool."""
    global _recorder
    _recorder = fn


def override_base(value, default: str, label: str) -> str:
    """The base URL of an optional override field. Empty means the real service (``default``); anything else
    must be an http(s) URL with no credentials, query or fragment, so a mock server or proxy can stand in."""
    value = str(value or '').strip()
    if not value:
        return default
    try:
        parts = urlsplit(value)
        valid = (parts.scheme in ('http', 'https') and bool(parts.hostname) and not parts.username
                 and not parts.password and not parts.query and not parts.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise ConnectorError('%s must be an http or https URL without credentials, query or fragment: %r'
                             % (label, value))
    return value.rstrip('/')


def normalize_url(value: str, default: str) -> str:
    """A base URL with a scheme, no trailing slash. Plain http only for loopback."""
    value = (value or default).strip().rstrip('/')
    if not value.startswith(('http://', 'https://')):
        value = 'https://' + value
    parsed = urlparse(value)
    host = (parsed.hostname or '').lower()
    if parsed.scheme == 'http' and host not in ('127.0.0.1', 'localhost', '::1'):
        raise ConnectorError('Azure endpoint must use https')
    if not parsed.netloc:
        raise ConnectorError('Azure endpoint is not a valid URL')
    return value


def safe_path(endpoint: str) -> str:
    """A path on the management endpoint, or an error (no URL, no '..', no backslash)."""
    endpoint = str(endpoint or '').strip()
    if not endpoint:
        raise ConnectorError('Endpoint is required')
    path = endpoint.split('?')[0]
    decoded = path
    for _ in range(3):
        decoded = unquote(decoded)
    if urlparse(endpoint).scheme or urlparse(endpoint).netloc or '..' in decoded.split('/') or '\\' in decoded:
        raise ConnectorError('Endpoint must be a path on the management endpoint, for example '
                             '/subscriptions/<id>/resourceGroups?api-version=...; not a full URL')
    return endpoint if endpoint.startswith('/') else '/' + endpoint


def _error_text(response) -> str:
    """The ARM or Entra error as one line: 'code: message' (ARM) or 'error: description' (Entra)."""
    try:
        body = response.json()
    except ValueError:
        return (response.text or response.reason or '').strip()[:300]
    if isinstance(body, dict):
        error = body.get('error')
        if isinstance(error, dict):
            return '{0}: {1}'.format(error.get('code', ''), error.get('message', '')).strip(': ')
        if isinstance(error, str):
            return '{0}: {1}'.format(error, body.get('error_description', '')).strip(': ')
    return str(body)[:300]


class AzureNetworkSecurityGroupClient:
    """One connector configuration's view of Azure Resource Manager."""

    def __init__(self, config: dict, session=None):
        self.resource = normalize_url(config.get('resource'), DEFAULT_RESOURCE)
        self.authority = normalize_url(config.get('authority_host'), DEFAULT_AUTHORITY)
        # Optional overrides (empty = the real Azure hosts) so a mock server can stand in for demos and tests.
        self.resource = override_base(config.get('api_base_url'), self.resource, 'API base URL (override)')
        self.authority = override_base(config.get('auth_base_url'), self.authority, 'Authority base URL (override)')
        self.tenant_id = (config.get('tenant_id') or '').strip()
        self.client_id = (config.get('client_id') or '').strip()
        self.client_secret = config.get('client_secret') or ''
        self.verify_ssl = _bool_param(config.get('verify_ssl', True))
        self.timeout = float(config.get('timeout') or DEFAULT_TIMEOUT)
        self.session = session  # tests inject a session; live calls use requests directly
        self.recorder = _recorder
        if not self.tenant_id or not self.client_id or not self.client_secret:
            raise ConnectorError('Tenant ID, client ID and client secret are required')

    # -- token ------------------------------------------------------------
    def _cache_key(self):
        # The secret is part of the key (as a digest, never stored in clear): a configuration with the same
        # tenant and client but a wrong secret must be refused by Entra, not served another configuration's token.
        fingerprint = hashlib.sha256(self.client_secret.encode('utf-8')).hexdigest()
        return (self.authority, self.tenant_id, self.client_id, fingerprint)

    def get_token(self) -> str:
        with _token_lock:
            entry = _token_cache.get(self._cache_key())
            if entry and entry['expires_at'] - _TOKEN_REFRESH_MARGIN > time.time():
                return entry['token']
            url = '{0}/{1}/oauth2/v2.0/token'.format(self.authority, self.tenant_id)
            form = {'grant_type': 'client_credentials', 'client_id': self.client_id,
                    'client_secret': self.client_secret, 'scope': ARM_SCOPE}
            response = self._send('POST', url, data=form, headers={}, token_request=True)
            token = response.get('access_token')
            if not token:
                raise ConnectorError('Entra ID returned no access token')
            _token_cache[self._cache_key()] = {
                'token': token,
                'expires_at': time.time() + int(response.get('expires_in', 3600)),
            }
            return token

    # -- transport --------------------------------------------------------
    def _send(self, method, url, data=None, json_body=None, params=None, headers=None, token_request=False):
        kwargs = {'method': method, 'url': url, 'headers': headers or {}, 'params': params,
                  'timeout': self.timeout, 'verify': self.verify_ssl}
        if data is not None:
            kwargs['data'] = data
        if json_body is not None:
            kwargs['json'] = json_body
        try:
            if self.session is not None:
                response = self.session.request(**kwargs)
            else:
                response = requests.request(**kwargs)
        except requests.exceptions.SSLError:
            raise ConnectorError('An SSL error occurred while calling Azure')
        except requests.exceptions.Timeout:
            raise ConnectorError('The request to Azure timed out')
        except requests.exceptions.ConnectionError:
            raise ConnectorError('A connection error occurred while calling Azure')
        except requests.exceptions.RequestException:
            raise ConnectorError('There was an error while calling Azure')
        if self.recorder is not None:
            self.recorder(method, url, params, json_body, response)
        if not response.ok:
            detail = _error_text(response)
            if token_request:
                raise ConnectorError('Azure sign-in failed (HTTP {0}): {1}'.format(response.status_code, detail))
            raise ConnectorError('Azure returned HTTP {0} {1}'.format(response.status_code, detail))
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            return {'text': response.text}

    def request(self, method: str, path: str, params: dict | None = None, body=None) -> dict:
        """One ARM call with the bearer token. Returns the parsed JSON ({} for an empty body)."""
        path = safe_path(path)
        token = self.get_token()
        headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        return self._send(method.upper(), self.resource + path, params=params,
                          json_body=body, headers=headers)


def _bool_param(value) -> bool:
    if isinstance(value, bool):
        return value
    if value is None or value == '':
        return True
    return str(value).strip().lower() in ('true', '1', 'yes', 'on')
