# coverage-ledger-and-gapfill Specification

## Purpose

A scan must be honest about what it did and did not examine. The coverage ledger records
which scope units and vulnerability classes were covered and which were skipped, and the
gapfill edge turns under-covered cells back into hunt tasks so the loop can close its own
gaps. Coverage is reported so a reader can judge completeness.

## Requirements

### Requirement: Coverage ledger records covered and skipped units

The pipeline SHALL build a `CoverageLedger` recording, in agentic-task / scope-unit terms,
which `(scope, vuln_class)` cells were covered and which were skipped, and SHALL surface
this in the report.

#### Scenario: Skipped coverage is visible

- **WHEN** a scan skips a scope unit or class
- **THEN** the coverage ledger and report record it as skipped rather than omitting it

### Requirement: Gapfill re-queues under-covered cells

After a round's validation, under-covered `(scope, vuln_class)` cells SHALL be emitted as
`AgentTask`s with `source="gapfill"` for the next round. Gapfill SHALL only emit tasks; the
re-hunt happens in the following round and its candidates SHALL pass through validation.

#### Scenario: Under-covered cell becomes a gapfill task

- **WHEN** a round completes with an under-covered focused cell
- **THEN** a `source="gapfill"` task for that cell is emitted for the next round

#### Scenario: Gapfill findings are validated

- **WHEN** a gapfill task produces a candidate in a later round
- **THEN** that candidate is processed by validation like any other

### Requirement: Proactive production-file coverage guarantee

The coverage ledger SHALL account for every first-party production source file
in scope, so that no such file is left unexamined by any downstream stage. Files
excluded by scope, focus, or the production-code boundary (tests, vendored,
generated, build/config) SHALL be recorded as intentionally excluded rather than
silently omitted. A file that is neither covered by an investigation nor recorded
as excluded SHALL be surfaced as a coverage gap.

#### Scenario: Unassigned production file surfaces as a gap

- **WHEN** a production source file in scope is covered by no investigation
- **THEN** it is surfaced as a coverage gap for gapfill to pick up

#### Scenario: Excluded file is recorded, not dropped

- **WHEN** a file is excluded by the production-code boundary
- **THEN** it is recorded as intentionally excluded rather than counted as
  covered or silently omitted

### Requirement: Gapfill injects unconstrained exploratory investigations

The gapfill planner SHALL inject a bounded, configurable fraction of
unconstrained exploratory investigations — either an adversarial sweep of an area
the threat model marks safe, or open-ended exploration of a source location with
no supplied context — to hedge against tunnel vision from the threat model.

#### Scenario: A gapfill pass includes an exploratory investigation

- **WHEN** the gapfill planner produces investigations for a pass and the
  injection fraction fires
- **THEN** at least one investigation is unconstrained and carries no
  threat-model-derived context

### Requirement: Tier-aware coverage threshold with terminal uncovered state

A coverage ledger cell SHALL be marked covered only when it has an occupant with `grounded=True` OR `credibility_prior >= 0.9` (the STRONG tier factor) OR `corroborated=True`. A cell whose sole occupants are all discounted and that has been hunted once without producing a corroborated finding SHALL be recorded as `terminal_uncovered`, excluded from further gapfill re-hunts.

#### Scenario: low-tier-uncorroborated-leaves-cell-uncovered

- **WHEN** a `(scope, vuln_class)` cell's only finding is a low-tier uncorroborated model judgment
- **THEN** the cell remains uncovered in the coverage ledger
- **AND** it is eligible for one gapfill re-hunt

#### Scenario: tool-grounded-marks-cell-covered

- **WHEN** a cell contains a tool-grounded finding (grounded=True)
- **THEN** the cell is marked covered regardless of the originating model's tier

#### Scenario: corroborated-low-tier-counts-covered

- **WHEN** a previously low-tier uncorroborated finding is corroborated by the cascade
- **THEN** its cell is retroactively marked covered
- **AND** the coverage ledger records `corroboration_promotion: true` on the cell event

#### Scenario: frontier-or-strong-tier-judgment-counts-covered

- **WHEN** a cell's only finding is a model judgment with credibility prior ≥ 0.9 (frontier or strong tier)
- **THEN** the cell is marked covered
- **AND** the tier is recorded in the coverage event for audit

#### Scenario: exhausted-gapfill-marks-terminal-uncovered

- **WHEN** a cell remains uncovered after one gapfill re-hunt produces no new corroborated finding
- **THEN** the cell is recorded as `terminal_uncovered` in the coverage ledger
- **AND** subsequent gapfill rounds skip the cell
- **AND** the terminal state is visible in the coverage report for audit

### Requirement: CoverageLedger carries version stamps

The `CoverageLedger` schema SHALL gain `scan_ordinal` and `artifact_version` fields
so every persisted ledger is uniquely versioned and diffable. The
`build_coverage_ledger_activity` SHALL set these stamps when persisting.

#### Scenario: ledger_version_increments_per_round

- **WHEN** the coverage ledger is rebuilt at the end of each hunt round
- **THEN** the new ledger carries a higher `artifact_version` than the previous
  round's ledger for the same scan

#### Scenario: ledger_stamps_round_trip

- **WHEN** a coverage ledger is written to and read back from the artifact store
- **THEN** `scan_ordinal` and `artifact_version` are preserved exactly

### Requirement: Gapfill distinguishes class gaps from module gaps

Gapfill SHALL compute class gaps with `class_coverage_state`: a requested class
with zero candidates, or with candidates but no surviving candidate (no final
finding and no needs-proof retention). For each class gap, gapfill SHALL emit
one class-scoped re-hunt task ahead of model-proposed and exploratory
investigations, at most once per requested class per scan. Module gaps SHALL
keep model-proposed investigations.

#### Scenario: Zero-candidate class is re-hunted without a model proposal

- **WHEN** `gapfill_impl` runs with `class_gaps` naming a requested class C, a
  ledger whose requested classes include C, and a model client that proposes no
  gaps
- **THEN** it returns a re-hunt task with `vuln_class=C` and `source="gapfill"`
  even though the model proposed nothing

#### Scenario: Hunted class with no candidate in any scope is a class gap

- **WHEN** `class_coverage_state` reads a class C that was hunted in some scopes
  (tasks exist) but produced no candidate in any
- **THEN** C's record shows `candidate_count == 0`, and `class_rehunt_gaps`
  names C as a class gap

#### Scenario: All-refuted class is a class gap

- **WHEN** `class_coverage_state` reads a class C whose candidates were all
  refuted or dropped — no final finding of C and no needs-proof retention of C
- **THEN** C's record shows `candidate_count > 0` and `surviving_count == 0`,
  and `class_rehunt_gaps` names C as a class gap

#### Scenario: Class re-hunts order ahead of free-form investigations

- **WHEN** a gapfill pass carries a class gap and
  `exploratory_injection_fraction` > 0 with gap paths available
- **THEN** the returned list places the class re-hunt task before every
  exploratory investigation

#### Scenario: Module gaps keep model-proposed investigations

- **WHEN** gapfill runs with no class gaps and the model proposes a module gap
- **THEN** the model-proposed task is emitted as before and no class re-hunt
  task is added

#### Scenario: A class is re-hunted at most once per scan

- **WHEN** a task with the re-hunt deterministic id for class C already exists
  in `existing_tasks` and C is still a class gap
- **THEN** `gapfill_impl` emits no second re-hunt for C

#### Scenario: Already-hunted class-wide cell is not re-queued

- **WHEN** a task with cell key `(".", C, "gapfill")` already appears among the
  existing tasks' `cell_key`s
- **THEN** `class_rehunt_gaps` excludes C, so no task that `dedup_new_tasks`
  would drop is emitted

#### Scenario: Terminal class-wide cell blocks the re-hunt

- **WHEN** the ledger records the class-wide cell `(".", C)` as
  `terminal_uncovered` and a re-hunt for C would be emitted
- **THEN** the terminal-cell filter drops it and gapfill returns no re-hunt
  for C

#### Scenario: No class gap when every class has a surviving candidate

- **WHEN** every requested class has at least one final finding or needs-proof
  retention
- **THEN** `class_rehunt_gaps` returns no classes and no `gapfill.class_rehunt`
  event is appended

### Requirement: Zero-candidate class floor

After any non-budget loop stop the workflow SHALL read `class_coverage_state`
and run one forced round: mint a forced task for each zero-candidate class that
no earlier decision skips (not excluded, no re-hunt task, class-wide cell not
`terminal_uncovered`), and drive any minted-but-unhunted re-hunt. Each
zero-candidate class SHALL get a `class_coverage_floor` event and, if still at
zero, a class-level `skipped_items` row. At most `forced_class_hunt_max_rounds`
rounds SHALL run (default 1).

#### Scenario: Zero-candidate class gets one forced pass after the loop

- **WHEN** the loop stops on convergence, finding plateau, or round cap with
  requested class C at zero candidates, no re-hunt task for C, C not excluded
  by a `vuln_class` scope exclusion, and C's class-wide cell not
  `terminal_uncovered`
- **THEN** the workflow persists one forced task for C before the forced round
  hunts it, and appends a `class_coverage_floor` event naming C

#### Scenario: Never-hunted requested class is forced

- **WHEN** the loop stops on a reason other than budget (or its body never ran)
  and requested class C has no hunt task at all, no re-hunt task for C, and is
  not excluded by a `vuln_class` scope exclusion
- **THEN** the floor forces it, because its `candidate_count` is zero

#### Scenario: All classes covered — no forced pass, no event

- **WHEN** every requested class has at least one candidate at loop end
- **THEN** no forced task is minted, no forced round runs, and no
  `class_coverage_floor` event is appended

#### Scenario: Forced pass still yields zero — honest row

- **WHEN** the forced round completes and class C still has zero candidates
- **THEN** the ledger carries a class-level `CoverageGap` row with
  `vuln_class=C` and reason `forced_hunt_exhausted`, the report renders it under
  `### Skipped coverage`, and the coverage section does not print
  "Full coverage"

#### Scenario: Budget stop — no forced pass, honest row

- **WHEN** the loop stops on budget with class C at zero candidates, no re-hunt
  task for C, C not excluded by a `vuln_class` scope exclusion, and C's
  class-wide cell not `terminal_uncovered`
- **THEN** no forced task is minted, the class-level row's reason is
  `forced_hunt_skipped_budget`, and the event's outcome is
  `forced_hunt_skipped_budget`

#### Scenario: Re-hunted class is not forced again

- **WHEN** a re-hunt task for class C was hunted and C is still at zero
  candidates at loop end
- **THEN** the floor mints no forced task for C and the class-level row's reason
  is `class_rehunt_exhausted`

#### Scenario: Minted-but-unhunted re-hunt is driven by the forced round

- **WHEN** the loop stops on finding plateau or round cap with a re-hunt task
  for class C minted but never hunted, and C still at zero candidates
- **THEN** the forced round hunts that re-hunt task itself (same deterministic
  id, `source="gapfill"`), no forced task is minted for C, and if C is still at
  zero after the round the class-level row's reason is `class_rehunt_exhausted`

#### Scenario: Budget stop leaves a minted re-hunt unhunted, honestly

- **WHEN** the loop stops on budget with a re-hunt task for class C minted but
  never hunted, and C at zero candidates
- **THEN** no forced round runs, the class-level row's reason is
  `class_rehunt_unhunted`, and the event's outcome is `class_rehunt_unhunted`

#### Scenario: Never-hunted task row does not claim a hunt

- **WHEN** a persisted task was never hunted before the loop ended and its class
  has no candidate
- **THEN** its per-task skipped row's reason names that the task was not hunted,
  not "no finding from hunt agent"

#### Scenario: Round cap does not swallow the floor

- **WHEN** the loop stops at `round_cap` with an unhandled zero-candidate class
- **THEN** the forced round still runs, outside `max_coverage_rounds`

#### Scenario: Excluded class is not forced

- **WHEN** class C is excluded by a `vuln_class` scope exclusion
- **THEN** no forced task is minted for C and the class-level row's reason is
  `excluded_by_scope`

#### Scenario: Terminal class-wide cell is not forced

- **WHEN** credibility is enabled, requested class C is at zero candidates with
  no re-hunt task for C, C is not excluded by a `vuln_class` scope exclusion,
  and C's class-wide cell `(".", C)` is `terminal_uncovered`
- **THEN** the floor mints no forced task for C and the class-level row's
  reason is `terminal_uncovered`

#### Scenario: Credibility enabled — discounted-only class is not at zero

- **WHEN** class C's only candidates are discounted model judgments and
  credibility is enabled
- **THEN** `candidate_count > 0`, no forced pass fires, and the tier mechanism
  owns the cell's covered state

#### Scenario: Credibility disabled — zero class still forced

- **WHEN** credibility is disabled and class C is at zero candidates at loop
  end
- **THEN** the floor fires exactly as with credibility enabled (no terminal
  cells exist to skip)

#### Scenario: Resume across the forced round

- **WHEN** a scan resumes after forced tasks were persisted but before the
  forced round completed
- **THEN** the persisted forced tasks reload, the floor mints no duplicate task
  for the same class (same deterministic id), a driven minted-but-unhunted
  re-hunt reloads with its own id and is not re-emitted, and the forced round's
  workflow history replays deterministically
