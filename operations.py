"""Operation handlers for the Azure Network Security Group v2 connector.

Each handler takes the validated input dict (see typed/models.py) and returns a plain dict. The
dispatcher in connector.py validates input and output against OPERATION_MODELS, so a handler that
drifts from its contract fails in the offline tests, not in a playbook.
"""

from __future__ import annotations

from urllib.parse import quote

from connectors.core.connector import ConnectorError

from .connections import API_NETWORK, API_RESOURCES, API_SUBSCRIPTIONS, AzureNetworkSecurityGroupClient

NETWORK_PROVIDER = 'Microsoft.Network'


def _client(config):
    return AzureNetworkSecurityGroupClient(config)


def _sub_path(subscription_id):
    return '/subscriptions/' + quote(subscription_id, safe='')


def _rg_path(subscription_id, resource_group_name):
    return '{0}/resourceGroups/{1}'.format(_sub_path(subscription_id), quote(resource_group_name, safe=''))


def _nsg_path(subscription_id, resource_group_name, nsg_name):
    return '{0}/providers/{1}/networkSecurityGroups/{2}'.format(
        _rg_path(subscription_id, resource_group_name), NETWORK_PROVIDER, quote(nsg_name, safe=''))


def _nsg_query(nsg_path):
    return '{0}?api-version={1}'.format(nsg_path, API_NETWORK)


# --- rule building ------------------------------------------------------------

def _text(value):
    """ARM wants strings: FortiSOAR may deliver a port 445 as the number 445."""
    if isinstance(value, list):
        return [str(item) for item in value]
    return str(value)


def _set_address(props, singular, plural, value):
    """ARM takes one value in the singular field or several in the plural field."""
    value = _text(value)
    if isinstance(value, list):
        if len(value) == 1:
            props[singular] = value[0]
        else:
            props[plural] = list(value)
    else:
        props[singular] = value


def _arm_rule(rule):
    """A validated SecurityRule dict as the ARM securityRules entry."""
    props = {
        'protocol': rule['protocol'],
        'access': rule['access'],
        'direction': rule['direction'],
        'priority': rule['priority'],
    }
    _set_address(props, 'sourceAddressPrefix', 'sourceAddressPrefixes', rule['source_address_prefix'])
    _set_address(props, 'destinationAddressPrefix', 'destinationAddressPrefixes',
                 rule['destination_address_prefix'])
    _set_address(props, 'sourcePortRange', 'sourcePortRanges', rule['source_port_range'])
    _set_address(props, 'destinationPortRange', 'destinationPortRanges', rule['destination_port_range'])
    if rule.get('description'):
        props['description'] = rule['description']
    return {'name': rule['name'], 'properties': props}


def _check_no_clash(new_rules, existing_rules):
    """Refuse a rule whose name or priority (per direction) is already taken, before ARM does."""
    taken_names = {r.get('name') for r in existing_rules}
    taken_priorities = {(r.get('properties', {}).get('direction'), r.get('properties', {}).get('priority'))
                        for r in existing_rules}
    seen_names, seen_priorities = set(), set()
    for rule in new_rules:
        key = (rule['direction'], rule['priority'])
        if rule['name'] in taken_names or rule['name'] in seen_names:
            raise ConnectorError('A rule named "{0}" already exists in this Network Security Group'
                                 .format(rule['name']))
        if key in taken_priorities or key in seen_priorities:
            raise ConnectorError('Priority {0} is already used by another {1} rule'
                                 .format(rule['priority'], rule['direction']))
        seen_names.add(rule['name'])
        seen_priorities.add(key)


def _rule_names(nsg):
    return [r.get('name') for r in (nsg.get('properties', {}).get('securityRules') or []) if r.get('name')]


# --- health and subscriptions --------------------------------------------------

def list_of_subscriptions(config, params, **_):
    raw = _client(config).request('GET', '/subscriptions?api-version=' + API_SUBSCRIPTIONS)
    subs = [{'subscription_id': item.get('subscriptionId'),
             'display_name': item.get('displayName'),
             'state': item.get('state'),
             'tenant_id': item.get('tenantId')}
            for item in raw.get('value', []) if item.get('subscriptionId')]
    return {'subscriptions': subs, 'count': len(subs)}


def health_check(config, params=None, **_):
    subs = list_of_subscriptions(config, {})
    return {'connected': True, 'subscription_count': subs['count']}


def get_subscription_info(config, params, **_):
    raw = _client(config).request('GET', '{0}?api-version={1}'.format(
        _sub_path(params['subscription_id']), API_SUBSCRIPTIONS))
    return {'subscriptionId': raw.get('subscriptionId'), 'displayName': raw.get('displayName'),
            'state': raw.get('state'), 'tenantId': raw.get('tenantId')}


def list_of_locations(config, params, **_):
    raw = _client(config).request('GET', '{0}/locations?api-version={1}'.format(
        _sub_path(params['subscription_id']), API_SUBSCRIPTIONS))
    names = [item.get('name') for item in raw.get('value', []) if item.get('name')]
    return {'locations': names, 'count': len(names)}


# --- resource groups -----------------------------------------------------------

def list_of_resource_groups(config, params, **_):
    raw = _client(config).request('GET', '{0}/resourcegroups?api-version={1}'.format(
        _sub_path(params['subscription_id']), API_RESOURCES))
    groups = [{'id': g.get('id'), 'name': g.get('name'), 'location': g.get('location'), 'tags': g.get('tags')}
              for g in raw.get('value', [])]
    return {'resource_groups': groups, 'count': len(groups)}


def get_resource_group_info(config, params, **_):
    raw = _client(config).request('GET', '{0}?api-version={1}'.format(
        _rg_path(params['subscription_id'], params['resource_group_name']), API_RESOURCES))
    return {'id': raw.get('id'), 'name': raw.get('name'), 'location': raw.get('location'),
            'tags': raw.get('tags')}


# --- network security groups ---------------------------------------------------

def _list_nsgs(config, subscription_id, resource_group_name):
    base = _sub_path(subscription_id)
    if resource_group_name:
        base = _rg_path(subscription_id, resource_group_name)
    return _client(config).request(
        'GET', '{0}/providers/{1}/networkSecurityGroups?api-version={2}'.format(base, NETWORK_PROVIDER, API_NETWORK))


def list_of_network_security_groups(config, params, **_):
    raw = _list_nsgs(config, params['subscription_id'], params.get('resource_group_name'))
    nsgs = raw.get('value', [])
    return {'network_security_groups': nsgs, 'count': len(nsgs)}


def list_of_network_security_groups_only_names(config, params, **_):
    raw = _list_nsgs(config, params['subscription_id'], params.get('resource_group_name'))
    names = [n.get('name') for n in raw.get('value', []) if n.get('name')]
    return {'names': names, 'count': len(names)}


def get_network_security_group_info(config, params, **_):
    return _client(config).request('GET', _nsg_query(_nsg_path(
        params['subscription_id'], params['resource_group_name'], params['nsg_name'])))


def list_of_rule_names_in_a_nsg(config, params, **_):
    nsg = get_network_security_group_info(config, params)
    names = _rule_names(nsg)
    return {'rule_names': names, 'count': len(names)}


def create_network_security_group(config, params, **_):
    rules = [_arm_rule(r) for r in params.get('security_rules', [])]
    _check_no_clash(params.get('security_rules', []), [])
    body = {'location': params['location'], 'properties': {'securityRules': rules}}
    if params.get('tags'):
        body['tags'] = params['tags']
    path = _nsg_path(params['subscription_id'], params['resource_group_name'], params['nsg_name'])
    return _client(config).request('PUT', _nsg_query(path), body=body)


def update_network_security_group(config, params, **_):
    client = _client(config)
    path = _nsg_path(params['subscription_id'], params['resource_group_name'], params['nsg_name'])
    current = client.request('GET', _nsg_query(path))
    existing = list(current.get('properties', {}).get('securityRules') or [])
    operation = params['operation_to_perform_on_network_security_group']
    if operation == 'Delete Rules':
        wanted = list(params.get('rules_to_delete') or [])
        if not wanted:
            raise ConnectorError('Delete Rules needs at least one rule name in rules_to_delete')
        missing = [name for name in wanted if name not in _rule_names(current)]
        if missing:
            raise ConnectorError('Rules not found in this Network Security Group: ' + ', '.join(missing))
        remaining = [r for r in existing if r.get('name') not in wanted]
    else:
        new_rules = params.get('security_rules') or []
        if not new_rules:
            raise ConnectorError('Add Rules needs at least one rule in security_rules')
        _check_no_clash(new_rules, existing)
        remaining = existing + [_arm_rule(r) for r in new_rules]
    body = {'location': current.get('location'), 'properties': {'securityRules': remaining}}
    if current.get('tags'):
        body['tags'] = current['tags']
    return client.request('PUT', _nsg_query(path), body=body)


def delete_network_security_group(config, params, **_):
    """Delete after a read: ARM answers a DELETE on a missing NSG with success, so the read is the check."""
    client = _client(config)
    path = _nsg_path(params['subscription_id'], params['resource_group_name'], params['nsg_name'])
    client.request('GET', _nsg_query(path))  # raises the Azure 404 when the NSG is not there
    client.request('DELETE', _nsg_query(path))
    return {'deleted': True, 'nsg_name': params['nsg_name'],
            'result': '{0} deleted'.format(params['nsg_name'])}


def execute_api_request(config, params, **_):
    """Any management endpoint with the connector's own token (generic escape hatch)."""
    response = _client(config).request(
        params.get('method') or 'GET', params['endpoint'],
        params=params.get('query_params') or None, body=params.get('request_body'))
    return {'response': response}


#: operation name -> handler. Keep in step with info.json (the coverage test enforces it).
operations = {
    'health_check': health_check,
    'list_of_subscriptions': list_of_subscriptions,
    'get_subscription_info': get_subscription_info,
    'list_of_resource_groups': list_of_resource_groups,
    'get_resource_group_info': get_resource_group_info,
    'list_of_locations': list_of_locations,
    'create_network_security_group': create_network_security_group,
    'update_network_security_group': update_network_security_group,
    'delete_network_security_group': delete_network_security_group,
    'list_of_network_security_groups': list_of_network_security_groups,
    'list_of_network_security_groups_only_names': list_of_network_security_groups_only_names,
    'get_network_security_group_info': get_network_security_group_info,
    'list_of_rule_names_in_a_nsg': list_of_rule_names_in_a_nsg,
    'execute_api_request': execute_api_request,
}
