# Spec Delta

## ADDED Requirements

### Requirement: Server StartScanRequest accepts a per-scan cost cap

`StartScanRequest` SHALL accept an optional `budget_cap_usd` field. When set, the server SHALL pass it to the scan workflow as the per-scan cost cap; when absent, the server-configured default applies unchanged. A negative value SHALL be refused with a message.

#### Scenario: Override reaches the workflow

- **WHEN** a scan is started with `budget_cap_usd` set
- **THEN** `RunScanInput.budget_cap_usd` carries that value (extends "HTTP API for scan lifecycle and observation", following "Server StartScanRequest accepts plugins_active")

#### Scenario: Absent keeps the default

- **WHEN** a scan is started without the field
- **THEN** the cap is the configured `[budget] max_cost_per_scan_usd`, exactly as before this capability

#### Scenario: A negative cap is refused

- **WHEN** a request carries a negative `budget_cap_usd`
- **THEN** the request is refused with a message naming the field and no workflow starts

### Requirement: Scan usage is readable over the API

The server SHALL expose `GET /scans/{scan_id}/usage` returning the scan's model usage: call count, input and output tokens, per-(role, model) rows with a priced flag and cost, and a total marked priced, unpriced or mixed. An unknown scan SHALL return not-found.

#### Scenario: A priced scan reports its cost

- **WHEN** usage is read for a scan whose invocations all carry a price
- **THEN** the total is their sum and the marking is priced (extends "HTTP API for scan lifecycle and observation")

#### Scenario: An unpriced scan is marked, never free

- **WHEN** no invocation of the scan carried a price
- **THEN** the total cost is absent, the marking is unpriced, and the token counts are still returned

#### Scenario: A mixed scan is marked partial

- **WHEN** some invocations carry a price and others do not
- **THEN** the marking is mixed and the reported cost is the priced portion only

#### Scenario: An unknown scan is not-found

- **WHEN** usage is read for an unknown scan id
- **THEN** the response is 404

### Requirement: Scan proof artifacts are readable over the API

The server SHALL expose `GET /scans/{scan_id}/proofs` returning the scan's persisted proof artifacts with their evidence refs and quarantine marking. A scan with no proofs SHALL return an empty list; an unknown scan SHALL return not-found.

#### Scenario: Proofs are readable after completion

- **WHEN** proofs are read for a completed scan
- **THEN** each carries its `proof_type`, `evidence_refs` and quarantine flag (extends "HTTP API for scan lifecycle and observation")

#### Scenario: No proofs, empty list

- **WHEN** a scan produced no proof artifacts
- **THEN** the response is an empty list

#### Scenario: An unknown scan is not-found

- **WHEN** proofs are read for an unknown scan id
- **THEN** the response is 404