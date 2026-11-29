# Azure Network Security Group v2 - FortiSOAR connector

A FortiSOAR connector for Azure Network Security Groups (NSG). It lists subscriptions, resource groups
and locations; creates, reads, updates (adds or deletes security rules), lists and deletes Network
Security Groups; lists rule names; and calls any Azure Resource Manager endpoint with the connector's own
token.

Version 2.0.1 is the next major version of the stock "Azure Network Security Group" connector (1.2.0). It
installs alongside the stock connector (different name).

## What changed from 1.x

- Every operation has pydantic input and output models (`typed/models.py`). A playbook sends a value the
  model rejects and gets a clear `Invalid input` error before any call reaches Azure.
- Client-credentials authentication only (tenant ID, client ID, client secret). The delegated
  (on-behalf-of-user) option is gone; it needed a redirect and a user consent step that a playbook cannot
  complete.
- Subscriptions are addressed by GUID. The stock connector accepted a display name and looked it up.
- Security rules are passed as a list (`security_rules`), the same shape for create and add. The stock
  single-rule form is gone.
- `Update Network Security Group` refuses a rule whose name or priority is already taken, before the PUT,
  so a playbook sees the conflict instead of a partial update. `Delete Rules` refuses names that are not
  in the NSG.
- `Delete Network Security Group` reads the NSG first. Azure answers a DELETE on a missing NSG with
  success, so without the read a typo would report a deletion that never happened.
- New: `Execute API Request` (any management endpoint, the connector's token) and `Health Check`.

## Operations

| Operation | Azure call | Live-tested on 8.0.1 |
|---|---|---|
| Health Check | list subscriptions | yes |
| List of Subscriptions | GET /subscriptions | yes |
| Get Subscription Info | GET /subscriptions/{id} | yes |
| List of Locations | GET /subscriptions/{id}/locations | yes |
| List of Resource Groups | GET /subscriptions/{id}/resourcegroups | yes |
| Get Resource Group Info | GET /subscriptions/{id}/resourcegroups/{rg} | yes |
| Create Network Security Group | PUT networkSecurityGroups/{nsg} | yes |
| Update Network Security Group (Add Rules, Delete Rules) | GET then PUT networkSecurityGroups/{nsg} | yes (both modes) |
| Delete Network Security Group | GET then DELETE networkSecurityGroups/{nsg} | yes |
| List of Network Security Groups | GET networkSecurityGroups (RG or subscription) | yes |
| List of Network Security Group Names | as above, names only | yes |
| Get Network Security Group Info | GET networkSecurityGroups/{nsg} | yes |
| List of Rule Names in a Network Security Group | GET networkSecurityGroups/{nsg} | yes |
| Execute API Request | any path on the management endpoint | yes (GET, POST, PUT, PATCH and DELETE) |

Every operation has a live success mock and a live error mock under `fixtures/live/`. The 400, 401, 403
and 404 status mocks are live. The 429 status mock is synthetic (see below).

### Not live-tested

- **429 (throttling).** Azure Resource Manager throttling cannot be provoked on demand. The mock in
  `fixtures/synthetic/status/429.json` follows the documented `TooManyRequests` shape and is marked
  synthetic.
- **Delete is asynchronous in Azure.** The connector returns once Azure accepts the delete (HTTP 202). A
  playbook that creates a rule right after deleting the NSG should check the NSG first.

## Configuration

| Field | Value |
|---|---|
| Directory (tenant) ID | `<tenant-id>` |
| Application (client) ID | `<client-id>` |
| Client Secret | the app's secret value |
| Management Endpoint | `https://management.azure.com` (default) |
| Entra ID Authority | `https://login.microsoftonline.com` (default) |
| Verify SSL | on |
| Timeout (seconds) | 30 |

The app registration needs **Network Contributor** on each resource group the playbooks manage. The
subscription-level reads (Get Subscription Info, List of Locations, List of Resource Groups) succeeded in
the lab with that role alone; no subscription-scope role was added.

## Setting up a test environment

Reproduce the live test setup with the Azure CLI. Use placeholders in angle brackets; never commit real
IDs or secrets.

```bash
az login
az account set --subscription <subscription-id>

# 1. App registration for the connector (single tenant) and its client secret
az ad app create --display-name <app-display-name> --sign-in-audience AzureADMyOrg
az ad app credential reset --id <client-id> --append --display-name nsg-connector   # note the password once
az ad sp create --id <client-id>

# 2. Least role: Network Contributor on the NSG resource group only
az role assignment create --assignee <client-id> --role "Network Contributor" \
  --scope /subscriptions/<subscription-id>/resourceGroups/<resource-group>

# 3. Seed the resource group, NSG and placeholder rules (idempotent)
NSG_SEED_SUBSCRIPTION=<subscription-id> NSG_SEED_RESOURCE_GROUP=<resource-group> \
NSG_SEED_NSG=<nsg-name> NSG_SEED_LOCATION=eastus tools/seed_nsg.sh
```

Then configure the connector (FortiSOAR > Connectors > Azure Network Security Group v2) with the table
above, and run the health check.

**Capture the live mocks.** `tools/capture_nsg.py` runs every operation against the lab through the
connector's own code, records each Azure exchange, sanitises the result and writes `fixtures/live/`. It
reads its values from the environment:

```bash
export NSG_LAB_TENANT_ID=<tenant-id> NSG_LAB_CLIENT_ID=<client-id> NSG_LAB_CLIENT_SECRET=<client-secret>
export NSG_LAB_SUBSCRIPTION_ID=<subscription-id> NSG_LAB_RESOURCE_GROUP=<resource-group> \
       NSG_LAB_NSG_NAME=<nsg-name> NSG_LAB_TEST_NSG_NAME=<nsg-name>-capture NSG_LAB_LOCATION=eastus
python tools/capture_nsg.py capture
```

The scenario creates one NSG, adds and deletes a rule on it, deletes it, and makes one bad call per
operation for the error mocks. Nothing else is changed. Real subscription, tenant, resource group and NSG
names are replaced before anything is written.

**Playbooks.** `playbooks/playbooks.yaml` holds four use-case playbooks: NSG Inventory Check, NSG Block
Source IP, NSG Roll Back IP Block, and NSG Provision and Retire. The block and roll-back pair adds a deny
rule for one source address at a free priority (default 200), then removes it.

## Tests

```
pytest tests          # offline: a loopback fake replays the recorded Azure exchanges; no network
```

`tests/test_offline.py` replays every success and error mock through the real dispatcher and checks the
output against the live capture. `tests/test_operation_coverage.py` fails if an operation lacks a model,
a success mock, an error mock, or an offline test; if a declared parameter does not match its model; or if
a fixture carries an identifier that was not sanitised.

## Packaging

`scripts/package.sh` builds `dist/azure-network-security-group-v2-<version>.tgz`. The bundle excludes the
tests, tools, fixtures and this README.

### Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No Azure call.
- `make seed`: NSG_SEED_* names from the environment; creates or updates the lab NSG and writes `scratch/seed.json`.
- `make warm INSTANCE=<alias>`: writes `.cache/fsr_reference.db`, the box's catalog copy for the playbook compile.
- `make live INSTANCE=<alias>`: installs the staged connector if the box does not serve it, compiles and deploys
  the playbooks, runs every operation and branch in `live.yaml`, and writes `docs/live-record.json`. Add
  `LIVE_ENV=<envrun file>` for credentials and `PYFSR="-e /path/to/pyfsr"` for a local pyfsr build.
