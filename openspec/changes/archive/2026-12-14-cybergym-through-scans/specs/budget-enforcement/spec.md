# Spec Delta

## ADDED Requirements

### Requirement: A per-scan cost cap overrides the configured default

When a scan request carries a cost cap, the scan's cumulative-cost gating SHALL use it in place of the configured default, and the scan's record SHALL carry the effective cap. A cap of zero SHALL halt the scan at the first boundary, never mean uncapped.

#### Scenario: The override gates the scan

- **WHEN** a scan runs with a request cap below the configured default
- **THEN** stage budget decisions compare cumulative spend against the request cap (extends "Cost and token budgets are enforced at boundaries")

#### Scenario: The effective cap is recorded

- **WHEN** the scan is read back
- **THEN** `Scan.budget_cap_usd` equals the effective cap the scan ran under

#### Scenario: Zero is a hard cap

- **WHEN** the effective cap is zero
- **THEN** the scan halts at the first boundary with a budget-exceeded reason and a partial report, never uncapped

#### Scenario: Resume keeps the cap

- **WHEN** a capped scan is resumed
- **THEN** the recorded effective cap is restored on the resumed workflow and is not re-granted