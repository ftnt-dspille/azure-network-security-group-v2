# Release notes

## 2.0.4

- Optional base-URL override fields (leave empty for the real service; set to a mock server for demos and tests). With the fields empty nothing changes.

## 2.0.3

Sample playbooks now cover every operation: 7 per-operation playbooks were added beside the existing use-case playbooks. Each one takes its operation's parameters as typed inputs, makes one connector call and returns a summary. The sample collection is renamed to "Sample - Azure Network Security Group v2 - 2.0.3".

No connector code changed. Verification: offline tests and compile/validate. The new playbooks have not been run against a live box.

Every operation now declares an output_schema: a blanked sample of its recorded response, so the shelf quality grade counts all 14 operations. Samples come from the recorded success mocks (the "output" of each capture). No connector code changed.

## 2.0.2

- Fix: the token cache is keyed by the client secret as well as the tenant and client ID (as a SHA-256 digest; the secret is never stored). A configuration with a wrong secret used to reuse another configuration's still-valid token and succeed.

## 2.0.1

Next major version of the stock Azure Network Security Group connector (1.2.0), installed alongside it.

- Pydantic input and output models for all 14 operations (`typed/models.py`).
- Client-credentials authentication (tenant ID, client ID, client secret). The delegated option is removed.
- Subscriptions are addressed by GUID; security rules are passed as a list for create and add.
- Update refuses a rule whose name or priority is already taken before the write; Delete Network Security Group reads the NSG first.
- New operations: Execute API Request (any management endpoint with the connector's token) and Health Check.

Verification: every operation ran live on FortiSOAR 8.0.1 against an Azure subscription. The success and error mocks in `fixtures/live/` are captured from those runs and sanitised. The 429 status mock is synthetic. Use-case playbooks run live with every branch.
