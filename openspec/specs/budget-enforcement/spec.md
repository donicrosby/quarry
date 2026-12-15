# budget-enforcement Specification

## Purpose

A scan must not spend without bound. Cost and token budgets are checked at activity
boundaries, and when a budget is reached the scan halts gracefully at the next boundary
and still produces a partial report rather than aborting. An unset budget means uncapped;
benchmark runs always set one.

## Requirements

### Requirement: Cost and token budgets are enforced at boundaries

The scan SHALL check cumulative estimated cost and token usage against the configured
budget at activity boundaries. An unset budget SHALL mean uncapped.

#### Scenario: Budget is checked at each boundary

- **WHEN** an activity boundary is reached during a budgeted scan
- **THEN** cumulative cost is compared against the budget before continuing

#### Scenario: Unset budget is uncapped

- **WHEN** no budget is configured
- **THEN** the scan is not cost-limited

### Requirement: Graceful halt with a partial report

When the budget is reached the scan SHALL halt at the next boundary, record a
budget-exceeded reason, proceed to the terminal coverage and report stages, and emit a
partial report rather than failing.

#### Scenario: Reaching the budget produces a partial report

- **WHEN** cumulative cost reaches the budget mid-scan
- **THEN** the scan stops advancing new work and still renders a report of what it found

### Requirement: Separate atomic probe and model budget counters per scan

Budget enforcement SHALL maintain two atomic counters per scan in the SQLite persistence store: a probe counter and a model counter. Each SHALL decrement atomically (UPDATE … SET value = value - 1 RETURNING value); gating SHALL fire when the post-decrement value is negative, with the counter restored via INCR. Unlimited counters SHALL require explicit opt-in (`unlimited: true`); a zero cap SHALL NOT silently mean unlimited.

#### Scenario: probe-counter-decrements-atomically

- **WHEN** a deterministic evaluator is invoked during the corroboration cascade
- **THEN** the per-scan probe counter decrements atomically via a single SQL UPDATE … RETURNING
- **AND** the post-decrement value is visible to all concurrent cascade evaluations for the same scan

#### Scenario: model-counter-decrements-atomically

- **WHEN** a paid debater call is invoked during the corroboration cascade
- **THEN** the per-scan model counter decrements atomically via a single SQL UPDATE … RETURNING

#### Scenario: probe-counter-exhaustion-gates-oracle-step

- **WHEN** the probe counter's post-decrement value is negative (counter was zero before decrement)
- **THEN** the probe step is gated (skipped) and the counter is restored with INCR
- **AND** the skip does not affect the model budget counter

#### Scenario: model-counter-exhaustion-records-outcome

- **WHEN** the model counter's post-decrement value is negative (counter was zero before decrement)
- **THEN** the finding records `cascade_outcome: budget_exhausted` with `CredibilityLevel.CONTESTED`
- **AND** the counter is restored with INCR
- **AND** the scan continues to produce a partial report rather than aborting

#### Scenario: counters-are-configured-with-defaults

- **WHEN** no explicit probe or model budget is configured for a scan
- **THEN** default caps are applied (probe: 20, model: 5 per scan)
- **AND** a zero cap does NOT mean unlimited unless `unlimited: true` is explicitly set per counter

#### Scenario: counter-initialization-at-scan-start

- **WHEN** a scan is initialized
- **THEN** probe and model counters are seeded to their configured caps in the SQLite persistence store
- **AND** counter initialization is idempotent across scan resume (restored from persisted state, not re-granted)

#### Scenario: counter-persistence-survives-scan-resume

- **WHEN** a scan is resumed after a Temporal workflow failure or restart
- **THEN** the probe and model counters are read from the persisted SQLite state, not re-initialized
- **AND** the model budget cap is not re-granted on resume (hard ceiling preserved)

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
