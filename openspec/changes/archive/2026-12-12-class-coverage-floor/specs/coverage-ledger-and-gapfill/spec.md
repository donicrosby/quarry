## ADDED Requirements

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
