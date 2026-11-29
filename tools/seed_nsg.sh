#!/usr/bin/env bash
# Seed a test resource group with a Network Security Group and three placeholder rules.
#
# Placeholder data only (TEST-NET ranges). Idempotent: re-running updates the NSG in place.
# Requires an az CLI login with rights to create resource groups and NSGs in the subscription.
#
# Usage:
#   NSG_SEED_SUBSCRIPTION=<subscription-id> \
#   NSG_SEED_RESOURCE_GROUP=<resource-group> \
#   NSG_SEED_NSG=<nsg-name> \
#   NSG_SEED_LOCATION=eastus \
#   tools/seed_nsg.sh
set -euo pipefail

SUB="${NSG_SEED_SUBSCRIPTION:?set NSG_SEED_SUBSCRIPTION to the subscription ID}"
RG="${NSG_SEED_RESOURCE_GROUP:?set NSG_SEED_RESOURCE_GROUP}"
NSG="${NSG_SEED_NSG:?set NSG_SEED_NSG}"
LOC="${NSG_SEED_LOCATION:-eastus}"

az account set --subscription "$SUB"
az group create --name "$RG" --location "$LOC" --output none

az network nsg create --resource-group "$RG" --name "$NSG" --location "$LOC" --output none

# allow HTTPS from anywhere (priority 100), allow SSH only from a management range (110), deny Telnet (120)
az network nsg rule create --resource-group "$RG" --nsg-name "$NSG" --name allow-https-inbound \
  --priority 100 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes Internet --destination-port-ranges 443 --output none
az network nsg rule create --resource-group "$RG" --nsg-name "$NSG" --name allow-ssh-mgmt \
  --priority 110 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes 198.51.100.0/24 --destination-port-ranges 22 --output none
az network nsg rule create --resource-group "$RG" --nsg-name "$NSG" --name deny-telnet \
  --priority 120 --direction Inbound --access Deny --protocol Tcp \
  --source-address-prefixes '*' --destination-port-ranges 23 --output none

az network nsg rule list --resource-group "$RG" --nsg-name "$NSG" --query "[].{name:name,priority:priority}" -o table
