"""Pydantic models for every Network Security Group operation: the input a playbook sends and the
output it gets back.

``OPERATION_MODELS`` maps each operation to ``(InputModel, OutputModel)``. The operations return plain
dicts that these models validate; output models allow extra keys so an ARM field added later does not
break a playbook.
"""
from __future__ import annotations

import json
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Model(BaseModel):
    model_config = ConfigDict(extra="allow")


def _decode_json(value):
    """Playbook text fields may carry JSON; decode a string, leave anything else alone."""
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            return value
    return value


# --- shared shapes -------------------------------------------------------------

Direction = Literal["Inbound", "Outbound"]
Access = Literal["Allow", "Deny"]
Protocol = Literal["Tcp", "Udp", "Icmp", "Esp", "Ah", "*"]


class SecurityRule(_Model):
    """One security rule as a playbook sends it. Address and port fields take one value or a list."""
    name: str = Field(min_length=1, max_length=80)
    priority: int = Field(ge=100, le=4096)
    direction: Direction
    access: Access
    protocol: Protocol = "*"
    source_address_prefix: Union[str, list[str]] = "*"
    destination_address_prefix: Union[str, list[str]] = "*"
    # FortiSOAR can deliver a numeric-looking text value as a number, so ports accept ints too
    source_port_range: Union[str, int, list[Union[str, int]]] = "*"
    destination_port_range: Union[str, int, list[Union[str, int]]] = "*"
    description: Optional[str] = None


# --- inputs -------------------------------------------------------------------

class NoInput(_Model):
    """Operations that take no parameters."""


class SubscriptionInput(_Model):
    subscription_id: str = Field(min_length=1, description="Subscription GUID.")


class ResourceGroupInput(_Model):
    subscription_id: str = Field(min_length=1)
    resource_group_name: str = Field(min_length=1, max_length=90)


class NsgListInput(_Model):
    subscription_id: str = Field(min_length=1)
    resource_group_name: Optional[str] = Field(default=None, description="Empty lists the whole subscription.")


class NsgInput(_Model):
    subscription_id: str = Field(min_length=1)
    resource_group_name: str = Field(min_length=1, max_length=90)
    nsg_name: str = Field(min_length=1, max_length=80)


class NsgCreateInput(_Model):
    subscription_id: str = Field(min_length=1)
    resource_group_name: str = Field(min_length=1, max_length=90)
    nsg_name: str = Field(min_length=1, max_length=80)
    location: str = Field(min_length=1)
    security_rules: list[SecurityRule] = []
    tags: Optional[dict[str, str]] = None

    _json_fields = field_validator("security_rules", "tags", mode="before")(_decode_json)


class NsgUpdateInput(_Model):
    subscription_id: str = Field(min_length=1)
    resource_group_name: str = Field(min_length=1, max_length=90)
    nsg_name: str = Field(min_length=1, max_length=80)
    operation_to_perform_on_network_security_group: Literal["Add Rules", "Delete Rules"]
    security_rules: list[SecurityRule] = []
    rules_to_delete: list[str] = []

    _json_fields = field_validator("security_rules", "rules_to_delete", mode="before")(_decode_json)


class ApiRequestInput(_Model):
    endpoint: str = Field(min_length=1, description="Path on the management endpoint, with api-version.")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    query_params: Optional[dict[str, Any]] = None
    request_body: Optional[dict[str, Any]] = None

    _json_fields = field_validator("query_params", "request_body", mode="before")(_decode_json)


# --- outputs ------------------------------------------------------------------

class HealthOutput(_Model):
    connected: bool
    subscription_count: int


class Subscription(_Model):
    subscription_id: str
    display_name: Optional[str] = None
    state: Optional[str] = None
    tenant_id: Optional[str] = None


class SubscriptionsOutput(_Model):
    subscriptions: list[Subscription] = []
    count: int


class SubscriptionDetail(_Model):
    subscriptionId: str
    displayName: Optional[str] = None
    state: Optional[str] = None
    tenantId: Optional[str] = None


class ResourceGroup(_Model):
    id: str
    name: str
    location: Optional[str] = None
    tags: Optional[dict[str, str]] = None


class ResourceGroupsOutput(_Model):
    resource_groups: list[ResourceGroup] = []
    count: int


class LocationsOutput(_Model):
    locations: list[str] = []
    count: int


class NetworkSecurityGroup(_Model):
    id: str
    name: str
    type: Optional[str] = None
    location: Optional[str] = None
    etag: Optional[str] = None
    tags: Optional[dict[str, str]] = None
    properties: dict[str, Any] = {}


class NsgListOutput(_Model):
    network_security_groups: list[NetworkSecurityGroup] = []
    count: int


class NsgNamesOutput(_Model):
    names: list[str] = []
    count: int


class RuleNamesOutput(_Model):
    rule_names: list[str] = []
    count: int


class DeleteNsgOutput(_Model):
    deleted: bool
    nsg_name: str
    result: str


class ApiRequestOutput(_Model):
    response: Optional[Any] = None


# --- registry -----------------------------------------------------------------

OPERATION_MODELS: dict[str, tuple[type[BaseModel], type[BaseModel]]] = {
    "health_check": (NoInput, HealthOutput),
    "list_of_subscriptions": (NoInput, SubscriptionsOutput),
    "get_subscription_info": (SubscriptionInput, SubscriptionDetail),
    "list_of_resource_groups": (SubscriptionInput, ResourceGroupsOutput),
    "get_resource_group_info": (ResourceGroupInput, ResourceGroup),
    "list_of_locations": (SubscriptionInput, LocationsOutput),
    "create_network_security_group": (NsgCreateInput, NetworkSecurityGroup),
    "update_network_security_group": (NsgUpdateInput, NetworkSecurityGroup),
    "delete_network_security_group": (NsgInput, DeleteNsgOutput),
    "list_of_network_security_groups": (NsgListInput, NsgListOutput),
    "list_of_network_security_groups_only_names": (NsgListInput, NsgNamesOutput),
    "get_network_security_group_info": (NsgInput, NetworkSecurityGroup),
    "list_of_rule_names_in_a_nsg": (NsgInput, RuleNamesOutput),
    "execute_api_request": (ApiRequestInput, ApiRequestOutput),
}
