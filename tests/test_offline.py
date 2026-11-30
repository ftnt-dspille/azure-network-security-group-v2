"""Offline tests for the Azure Network Security Group v2 connector (loopback FakeARM, no network).

Every success and error mock is replayed through the real connector code: the recorded Azure
exchanges answer the calls, and the output must equal the live capture.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from conftest import CONNECTOR_DIR, FIXTURES, ZERO_GUID, config, load_fixture
from nsgv2 import connections

from nsgv2 import connections
from nsgv2.connections import AzureNetworkSecurityGroupClient, safe_path
from nsgv2.connector import run_operation
from nsgv2.operations import _arm_rule, operations
from nsgv2.typed import OPERATION_MODELS
from connectors.core.connector import ConnectorError

LIVE = FIXTURES / 'live'
SUCCESS = sorted(p for p in LIVE.glob('*.json'))
ERRORS = sorted((LIVE / 'errors').glob('*.json'))

SUB = ZERO_GUID
RG = 'rg-example-lab'
NSG = 'nsg-example'
TEST_NSG = 'nsg-example-created'


def _rule(name, priority, source='203.0.113.10', direction='Inbound', access='Deny'):
    return {'name': name, 'priority': priority, 'direction': direction, 'access': access,
            'protocol': 'Tcp', 'source_address_prefix': source, 'destination_address_prefix': '*',
            'source_port_range': '*', 'destination_port_range': '445'}


# --- wiring -------------------------------------------------------------------

def test_info_json_and_operations_agree():
    info = json.loads((CONNECTOR_DIR / 'info.json').read_text())
    declared = {op['operation'] for op in info['operations']}
    assert declared == set(operations), 'info.json and operations.py disagree'
    assert info['name'] == 'azure-network-security-group-v2'
    assert info['version'].split('.')[0] == '2'


def test_client_boundary_methods_exist():
    """Every client method the operations call exists on the class (AST check; mocks hide renames)."""
    tree = ast.parse((CONNECTOR_DIR / 'operations.py').read_text())
    called = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and isinstance(node.func.value, ast.Call) and isinstance(node.func.value.func, ast.Name) \
                and node.func.value.func.id == '_client':
            called.add(node.func.attr)
    assert called, 'no client calls found'
    missing = sorted(c for c in called if not callable(getattr(AzureNetworkSecurityGroupClient, c, None)))
    assert not missing, 'operations.py calls missing client methods: %s' % missing


def test_connector_uses_the_same_op_names_as_info():
    info = json.loads((CONNECTOR_DIR / 'info.json').read_text())
    assert [op['operation'] for op in info['operations']] == list(operations)


# --- every success mock replays to its live output ------------------------------

@pytest.mark.parametrize('path', SUCCESS, ids=lambda p: p.stem)
def test_success_mock_replays_to_live_output(path, replay):
    data = json.loads(path.read_text())
    cfg = replay(data['arm'])
    output = run_operation(data['operation'], cfg, data['input'])
    assert output == data['output']


@pytest.mark.parametrize('path', SUCCESS, ids=lambda p: p.stem)
def test_success_output_validates_against_its_model(path):
    data = json.loads(path.read_text())
    _, model_out = OPERATION_MODELS[data['operation']]
    model_out.model_validate(data['output'])


# --- every error mock replays to its live error ---------------------------------

@pytest.mark.parametrize('path', ERRORS, ids=lambda p: p.stem)
def test_error_mock_replays_to_live_error(path, replay):
    data = json.loads(path.read_text())
    cfg = replay(data['arm'])
    # the bad-secret runs are the ones whose token exchange failed; they carry their own config secret
    with pytest.raises(ConnectorError) as raised:
        run_operation(data['operation'], cfg, data['input'])
    assert str(raised.value) == data['error']


@pytest.mark.parametrize('code', ['400', '401', '403', '404'])
def test_status_mock_is_a_live_failure(code, replay):
    data = load_fixture('live/status/%s.json' % code)
    assert data['source'] == 'live'
    failing = [e for e in data['arm'] if e['status'] == int(code)]
    assert failing, 'no recorded exchange with status %s' % code
    cfg = replay(data['arm'])
    client = AzureNetworkSecurityGroupClient(cfg)
    exchange = failing[-1]
    with pytest.raises(ConnectorError) as raised:
        if exchange.get('token'):
            client.get_token()
        else:
            client.request(exchange['method'], exchange['path'], params=exchange['query'])
    assert str(raised.value) == data['error']


def test_429_mock_is_synthetic_and_documented():
    from registry import SYNTHETIC_STATUS
    data = load_fixture('synthetic/status/429.json')
    assert data['source'] == 'synthetic'
    assert data['status'] == 429
    assert '429' in SYNTHETIC_STATUS


# --- behaviour beyond the mocks ---------------------------------------------------

def test_token_is_cached_across_operations(replay):
    from conftest import STATE
    data = load_fixture('live/list_of_subscriptions.json')
    cfg = replay(data['arm'])
    run_operation('list_of_subscriptions', cfg, {})
    run_operation('list_of_subscriptions', cfg, {})
    assert STATE.token_hits == 1, 'the second operation must reuse the cached token'


def test_a_different_secret_never_reuses_a_cached_token(replay):
    from conftest import AzureNetworkSecurityGroupClient
    data = load_fixture('live/list_of_subscriptions.json')
    cfg = replay(data['arm'])
    run_operation('list_of_subscriptions', cfg, {})  # caches the token for the configured secret
    other = AzureNetworkSecurityGroupClient(dict(cfg, client_secret='not-the-real-secret'))
    real = AzureNetworkSecurityGroupClient(cfg)
    assert other._cache_key() != real._cache_key(), 'a wrong secret must not share the cached token'
    assert 'secret-example' not in repr(list(connections._token_cache)), 'the cache holds a digest, not the secret'


def test_add_rule_refuses_a_taken_name_without_writing(replay):
    data = load_fixture('live/update_network_security_group.json')
    cfg = replay(data['arm'])
    rule = _rule('block-example-range', 280, '198.51.100.7')  # the rule already in the NSG
    with pytest.raises(ConnectorError, match='already exists'):
        run_operation('update_network_security_group', cfg, {
            'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG,
            'operation_to_perform_on_network_security_group': 'Add Rules', 'security_rules': [rule]})
    from conftest import STATE
    assert not [m for m, _, _ in STATE.bodies if m == 'PUT']


def test_add_rule_refuses_a_taken_priority(replay):
    data = load_fixture('live/update_network_security_group.json')
    cfg = replay(data['arm'])
    rule = _rule('another-name', 300, '198.51.100.7')  # priority 300 is taken by the existing rule
    with pytest.raises(ConnectorError, match='Priority 300'):
        run_operation('update_network_security_group', cfg, {
            'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG,
            'operation_to_perform_on_network_security_group': 'Add Rules', 'security_rules': [rule]})


def test_add_rule_keeps_existing_rules_in_the_put(replay):
    data = load_fixture('live/update_network_security_group.json')
    cfg = replay(data['arm'])
    run_operation('update_network_security_group', cfg, {
        'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG,
        'operation_to_perform_on_network_security_group': 'Add Rules',
        'security_rules': [_rule('block-example-other', 290, '198.51.100.7')]})
    from conftest import STATE
    puts = [b for m, _, b in STATE.bodies if m == 'PUT']
    assert len(puts) == 1
    names = [r['name'] for r in puts[0]['properties']['securityRules']]
    assert 'block-example-range' in names and 'block-example-other' in names


def test_delete_rules_refuses_an_unknown_name_without_writing(replay):
    data = load_fixture('live/update_network_security_group__delete_rules.json')
    cfg = replay(data['arm'])
    with pytest.raises(ConnectorError, match='Rules not found'):
        run_operation('update_network_security_group', cfg, {
            'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG,
            'operation_to_perform_on_network_security_group': 'Delete Rules',
            'rules_to_delete': ['never-existed']})
    from conftest import STATE
    assert not [m for m, _, _ in STATE.bodies if m == 'PUT']


def test_rule_with_one_or_many_prefixes_uses_singular_or_plural_fields():
    single = _arm_rule({'name': 'a', 'priority': 200, 'direction': 'Inbound', 'access': 'Deny',
                        'protocol': 'Tcp', 'source_address_prefix': ['203.0.113.10'],
                        'destination_address_prefix': '*', 'source_port_range': '*',
                        'destination_port_range': '445'})
    assert single['properties']['sourceAddressPrefix'] == '203.0.113.10'
    many = _arm_rule({'name': 'b', 'priority': 201, 'direction': 'Inbound', 'access': 'Deny',
                      'protocol': 'Tcp', 'source_address_prefix': ['203.0.113.10', '203.0.113.11'],
                      'destination_address_prefix': '*', 'source_port_range': '*',
                      'destination_port_range': ['445', '3389']})
    assert many['properties']['sourceAddressPrefixes'] == ['203.0.113.10', '203.0.113.11']
    assert many['properties']['destinationPortRanges'] == ['445', '3389']


def test_invalid_input_is_refused_before_any_call(cfg):
    with pytest.raises(ConnectorError, match='Invalid input'):
        run_operation('create_network_security_group', cfg, {
            'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG, 'location': 'eastus',
            'security_rules': [{'name': 'x', 'priority': 50, 'direction': 'Inbound', 'access': 'Deny'}]})


def test_missing_required_input_is_refused(cfg):
    with pytest.raises(ConnectorError, match='Invalid input for get_network_security_group_info'):
        run_operation('get_network_security_group_info', cfg, {'subscription_id': SUB})


def test_json_text_fields_are_decoded(cfg):
    from nsgv2.typed.models import NsgCreateInput
    parsed = NsgCreateInput.model_validate({
        'subscription_id': SUB, 'resource_group_name': RG, 'nsg_name': TEST_NSG, 'location': 'eastus',
        'security_rules': '[{"name": "a", "priority": 200, "direction": "Inbound", "access": "Deny"}]'})
    assert parsed.security_rules[0].name == 'a'


def test_unknown_operation_is_refused(cfg):
    with pytest.raises(ConnectorError, match='Unknown operation'):
        run_operation('not_an_operation', cfg, {})


def test_missing_secret_is_refused():
    with pytest.raises(ConnectorError, match='client secret are required'):
        AzureNetworkSecurityGroupClient(config(secret=''))


@pytest.mark.parametrize('endpoint', [
    'https://management.azure.com/subscriptions',
    '//evil.example.com/subscriptions',
    '/subscriptions/../../etc',
    '/subscriptions\\x',
    '',
])
def test_safe_path_refuses_urls_and_traversal(endpoint):
    with pytest.raises(ConnectorError):
        safe_path(endpoint)


def test_safe_path_accepts_a_management_path():
    assert safe_path('subscriptions/x/resourceGroups?api-version=2021-04-01') == \
        '/subscriptions/x/resourceGroups?api-version=2021-04-01'


def test_execute_api_request_refuses_a_full_url(cfg):
    with pytest.raises(ConnectorError):
        run_operation('execute_api_request', cfg, {'endpoint': 'https://example.com/x', 'method': 'GET'})


def test_health_check_reports_connected(replay):
    data = load_fixture('live/health_check.json')
    cfg = replay(data['arm'])
    result = run_operation('health_check', cfg, {})
    assert result == {'connected': True, 'subscription_count': data['output']['subscription_count']}


OPERATION_NAMES = [
    'health_check', 'list_of_subscriptions', 'get_subscription_info', 'list_of_resource_groups',
    'get_resource_group_info', 'list_of_locations', 'create_network_security_group',
    'update_network_security_group', 'delete_network_security_group', 'list_of_network_security_groups',
    'list_of_network_security_groups_only_names', 'get_network_security_group_info',
    'list_of_rule_names_in_a_nsg', 'execute_api_request',
]


@pytest.mark.parametrize('operation', OPERATION_NAMES)
def test_operation_is_dispatched_and_replays_its_live_output(operation, replay):
    """Each operation runs through the dispatcher (validation, handler, output model) on its live mock."""
    assert operation in operations and operation in OPERATION_MODELS
    mocks = sorted((LIVE_DIR).glob(operation + '.json')) + sorted(LIVE_DIR.glob(operation + '__*.json'))
    assert mocks, 'no live success mock for ' + operation
    for path in mocks:
        data = json.loads(path.read_text())
        cfg = replay(data['arm'])
        assert run_operation(operation, cfg, data['input']) == data['output']


LIVE_DIR = FIXTURES / 'live'


def test_numeric_ports_from_the_platform_are_sent_as_strings():
    """FortiSOAR can deliver port 445 as a number; the ARM body must carry the string."""
    rule = _arm_rule({'name': 'p', 'priority': 210, 'direction': 'Inbound', 'access': 'Deny',
                      'protocol': 'Tcp', 'source_address_prefix': '203.0.113.10',
                      'destination_address_prefix': '*', 'source_port_range': '*',
                      'destination_port_range': 445})
    assert rule['properties']['destinationPortRange'] == '445'
    from nsgv2.typed.models import SecurityRule
    assert SecurityRule.model_validate({'name': 'q', 'priority': 211, 'direction': 'Inbound', 'access': 'Deny',
                                        'destination_port_range': [445, '3389']}).destination_port_range == [445, '3389']
