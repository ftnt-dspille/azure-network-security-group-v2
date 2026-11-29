"""Capture live, sanitised fixtures for the Azure Network Security Group v2 connector.

Runs every operation against a real Azure subscription through the connector's own code, records
each Azure Resource Manager and Entra ID exchange, and writes:

- fixtures/live/<operation>.json          success mock: input, recorded exchanges, output
- fixtures/live/errors/<operation>.json   error mock: the live failure for a bad input
- fixtures/live/status/<code>.json        status-class error mocks (400, 401, 403, 404)

Secrets and real identifiers never reach the repository. The real subscription, tenant, resource
group, NSG names and display name are read from the environment and replaced by placeholders before
anything is written. Token responses are redacted before they are stored.

Usage (credentials from a gitignored env file, never printed):

    envrun <env-file> -- python tools/capture_nsg.py capture [--only <operation>]

Environment read at capture time (the NSG_LAB_ app values fall back to M365_TENANT_ID, M365_CLIENT_ID,
M365_CLIENT_SECRET when unset):
    NSG_LAB_TENANT_ID, NSG_LAB_CLIENT_ID, NSG_LAB_CLIENT_SECRET   app registration (client credentials)
    NSG_LAB_SUBSCRIPTION_ID, NSG_LAB_RESOURCE_GROUP, NSG_LAB_NSG_NAME, NSG_LAB_LOCATION
    NSG_LAB_TEST_NSG_NAME                                          NSG the scenario creates and deletes

The scenario creates one NSG, adds and deletes a rule on it, then deletes it. Nothing else is changed.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
import types
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

CONNECTOR_DIR = Path(__file__).resolve().parent.parent
FIXTURES = CONNECTOR_DIR / 'fixtures'
ZERO_GUID = '00000000-0000-0000-0000-000000000000'
UNKNOWN_SUBSCRIPTION = '11111111-2222-4333-8444-555555555555'

# --- the FortiSOAR SDK is not on this machine: stub it, as tests/conftest.py does -------------------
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

_PKG = 'nsgv2'
if _PKG not in sys.modules:
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = [str(CONNECTOR_DIR)]
    sys.modules[_PKG] = pkg

connections = importlib.import_module(_PKG + '.connections')
ops_mod = importlib.import_module(_PKG + '.operations')
connector_run = importlib.import_module(_PKG + '.connector').run_operation


GUID_RE = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')


def _map_guid(match):
    value = match.group(0)
    if value.lower() in (ZERO_GUID, UNKNOWN_SUBSCRIPTION):
        return value
    return str(uuid.uuid5(uuid.NAMESPACE_URL, 'nsg-fixture:' + value.lower()))


def _env(name, default=None, required=True):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit('missing environment variable ' + name)
    return value


class Lab:
    """The real values and the placeholders they are replaced with."""

    def __init__(self):
        self.tenant = _env('NSG_LAB_TENANT_ID', os.environ.get('M365_TENANT_ID'))
        self.client_id = _env('NSG_LAB_CLIENT_ID', os.environ.get('M365_CLIENT_ID'))
        self.client_secret = _env('NSG_LAB_CLIENT_SECRET', os.environ.get('M365_CLIENT_SECRET'))
        self.subscription = _env('NSG_LAB_SUBSCRIPTION_ID')
        self.resource_group = _env('NSG_LAB_RESOURCE_GROUP')
        self.nsg = _env('NSG_LAB_NSG_NAME')
        self.test_nsg = _env('NSG_LAB_TEST_NSG_NAME', self.nsg + '-capture')
        self.location = _env('NSG_LAB_LOCATION', 'eastus')
        self.display_name = None  # learned from the subscription

    def pairs(self):
        pairs = [
            (self.tenant, ZERO_GUID),
            (self.subscription, ZERO_GUID),
            (self.resource_group, 'rg-example-lab'),
            (self.test_nsg, 'nsg-example-created'),
            (self.nsg, 'nsg-example'),
        ]
        if self.display_name:
            pairs.append((self.display_name, 'Example subscription'))
        # longest first so a name that contains another is replaced whole
        return sorted([(a, b) for a, b in pairs if a], key=lambda p: -len(p[0]))

    def sanitise(self, value):
        text = json.dumps(value, sort_keys=True)
        for real, placeholder in self.pairs():
            text = text.replace(real, placeholder)
        text = re.sub(r'[a-z0-9-]+\.onmicrosoft\.com', 'contoso.onmicrosoft.com', text)
        # every other GUID (object IDs, resource GUIDs, correlation IDs) becomes a stable version-5 value
        text = GUID_RE.sub(_map_guid, text)
        return json.loads(text)


class Recorder:
    """Collects every exchange the operation makes; token bodies are redacted."""

    def __init__(self, lab):
        self.lab = lab
        self.exchanges = []

    def __call__(self, method, url, params, body, response):
        parsed = urlparse(url)
        query = dict(parse_qsl(parsed.query))
        if params:
            query.update(params)
        if parsed.path.endswith('/oauth2/v2.0/token'):
            if response.ok:
                payload = {'token_type': 'Bearer', 'expires_in': 3599, 'access_token': 'redacted'}
            else:
                payload = self._body(response)
            self.exchanges.append({'method': method, 'path': '/{tenant}/oauth2/v2.0/token', 'query': {},
                                   'status': response.status_code, 'body': payload, 'token': True})
            return
        self.exchanges.append({'method': method, 'path': parsed.path, 'query': query,
                               'status': response.status_code, 'body': self._body(response)})

    @staticmethod
    def _body(response):
        try:
            return response.json()
        except ValueError:
            return {'text': response.text}

    def sanitised(self):
        out = []
        for item in self.exchanges:
            body = self.lab.sanitise(item['body'])
            path = self.lab.sanitise(item['path'])
            query = self.lab.sanitise(item['query'])
            entry = {'method': item['method'], 'path': path, 'query': query, 'status': item['status'],
                     'body': body}
            if item.get('token'):
                entry['token'] = True
            out.append(entry)
        self.exchanges = []
        return out


def _client(lab, secret=None, recorder=None):
    config = {'tenant_id': lab.tenant, 'client_id': lab.client_id,
              'client_secret': secret or lab.client_secret,
              'resource': 'https://management.azure.com',
              'authority_host': 'https://login.microsoftonline.com', 'verify_ssl': True}
    connections.set_recorder(recorder)
    return config


def _run(lab, recorder, operation, params, secret=None):
    """Run one operation through the same dispatcher FortiSOAR calls, recording its exchanges.

    The token cache is cleared first so every run records its own token exchange (and a bad-secret
    run cannot reuse a good token cached under the same client ID).
    """
    connections._token_cache.clear()
    config = _client(lab, secret=secret, recorder=recorder)
    try:
        output = connector_run(operation, config, params)
        return output, None
    except Exception as error:  # the connector raises ConnectorError; keep the text
        return None, str(error)
    finally:
        connections.set_recorder(None)


def _rule(name, priority, source, port='*'):
    return {'name': name, 'priority': priority, 'direction': 'Inbound', 'access': 'Deny',
            'protocol': 'Tcp', 'source_address_prefix': source, 'destination_address_prefix': '*',
            'source_port_range': '*', 'destination_port_range': port,
            'description': 'Example rule'}


def scenario(lab):
    """Success scenario: (operation, input, variant) run in order. The test NSG is created and deleted.

    A variant names a second success mock for an operation that runs twice (the Delete Rules half of update).
    """
    sub, rg = lab.subscription, lab.resource_group
    return [
        ('health_check', {}, None),
        ('list_of_subscriptions', {}, None),
        ('get_subscription_info', {'subscription_id': sub}, None),
        ('list_of_locations', {'subscription_id': sub}, None),
        ('list_of_resource_groups', {'subscription_id': sub}, None),
        ('get_resource_group_info', {'subscription_id': sub, 'resource_group_name': rg}, None),
        ('list_of_network_security_groups', {'subscription_id': sub, 'resource_group_name': rg}, None),
        ('list_of_network_security_groups_only_names', {'subscription_id': sub, 'resource_group_name': rg}, None),
        ('get_network_security_group_info', {'subscription_id': sub, 'resource_group_name': rg,
                                             'nsg_name': lab.nsg}, None),
        ('list_of_rule_names_in_a_nsg', {'subscription_id': sub, 'resource_group_name': rg,
                                         'nsg_name': lab.nsg}, None),
        ('create_network_security_group', {'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': lab.test_nsg, 'location': lab.location,
                                           'security_rules': [_rule('block-example-range', 300,
                                                                    '203.0.113.0/24', '445')]}, None),
        ('update_network_security_group', {'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': lab.test_nsg,
                                           'operation_to_perform_on_network_security_group': 'Add Rules',
                                           'security_rules': [_rule('block-example-host', 290,
                                                                    '203.0.113.10')]}, None),
        ('update_network_security_group', {'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': lab.test_nsg,
                                           'operation_to_perform_on_network_security_group': 'Delete Rules',
                                           'rules_to_delete': ['block-example-host']}, 'delete-rules'),
        ('execute_api_request', {'endpoint': '/subscriptions/%s/resourceGroups/%s?api-version=2021-04-01'
                                 % (sub, rg), 'method': 'GET'}, None),
        ('delete_network_security_group', {'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': lab.test_nsg}, None),
    ]


def error_scenario(lab):
    """One bad call per operation. The live failure is the error mock. Bad-secret runs use a wrong secret."""
    sub, rg = lab.subscription, lab.resource_group
    missing = 'nsg-does-not-exist-example'
    # well-formed but not a subscription the app can see: Azure answers 403, not a malformed-id 400
    zero = UNKNOWN_SUBSCRIPTION
    return {
        'health_check': ({}, 'bad-secret'),
        'list_of_subscriptions': ({}, 'bad-secret'),
        'get_subscription_info': ({'subscription_id': zero}, None),
        'list_of_locations': ({'subscription_id': zero}, None),
        'list_of_resource_groups': ({'subscription_id': zero}, None),
        'get_resource_group_info': ({'subscription_id': sub, 'resource_group_name': 'rg-does-not-exist-example'}, None),
        'list_of_network_security_groups': ({'subscription_id': zero}, None),
        'list_of_network_security_groups_only_names': ({'subscription_id': zero, 'resource_group_name': rg}, None),
        'get_network_security_group_info': ({'subscription_id': sub, 'resource_group_name': rg,
                                             'nsg_name': missing}, None),
        'list_of_rule_names_in_a_nsg': ({'subscription_id': sub, 'resource_group_name': rg,
                                         'nsg_name': missing}, None),
        'create_network_security_group': ({'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': lab.test_nsg, 'location': 'nowhere-example'}, None),
        'update_network_security_group': ({'subscription_id': sub, 'resource_group_name': rg,
                                           'nsg_name': missing,
                                           'operation_to_perform_on_network_security_group': 'Add Rules',
                                           'security_rules': [_rule('x', 290, '203.0.113.10')]}, None),
        'delete_network_security_group': ({'subscription_id': zero, 'resource_group_name': rg,
                                           'nsg_name': lab.nsg}, None),
        'execute_api_request': ({'endpoint': '/subscriptions/%s/resourceGroups?api-version=1999-01-01'
                                 % sub, 'method': 'GET'}, None),
    }


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w') as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write('\n')


def capture(only=None):
    lab = Lab()
    # learn the display name first so every later response is sanitised with it
    rec = Recorder(lab)
    out, err = _run(lab, rec, 'get_subscription_info', {'subscription_id': lab.subscription})
    if err:
        sys.exit('cannot read the subscription: ' + err)
    lab.display_name = out.get('displayName')
    rec.exchanges = []

    for operation, params, variant in scenario(lab):
        if only and operation != only:
            continue
        rec = Recorder(lab)
        output, err = _run(lab, rec, operation, params)
        if err:
            sys.exit('live run failed for %s: %s' % (operation, lab.sanitise(err)))
        name = operation + ('__' + variant.replace('-', '_') if variant else '')
        _write(FIXTURES / 'live' / (name + '.json'), {
            'source': 'live', 'operation': operation, 'variant': variant,
            'input': lab.sanitise(params), 'arm': rec.sanitised(), 'output': lab.sanitise(output)})
        print('captured', name)

    for operation, (params, secret) in error_scenario(lab).items():
        if only and operation != only:
            continue
        rec = Recorder(lab)
        output, err = _run(lab, rec, operation, params, secret=secret)
        if err is None:
            sys.exit('expected a live failure for %s but it succeeded' % operation)
        exchanges = rec.sanitised()
        status = next((e['status'] for e in reversed(exchanges) if e['status'] >= 400), None)
        _write(FIXTURES / 'live' / 'errors' / (operation + '.json'), {
            'source': 'live', 'operation': operation, 'input': lab.sanitise(params),
            'arm': exchanges, 'error': lab.sanitise(err), 'status': status})
        if status and str(status) in ('400', '401', '403', '404') and not (FIXTURES / 'live' / 'status' / (str(status) + '.json')).exists():
            _write(FIXTURES / 'live' / 'status' / (str(status) + '.json'), {
                'source': 'live', 'operation': operation, 'arm': exchanges, 'error': lab.sanitise(err),
                'status': status})
        print('error mock', operation, status)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('command', choices=['capture'])
    parser.add_argument('--only', help='capture one operation (success and error) only')
    args = parser.parse_args()
    capture(only=args.only)
