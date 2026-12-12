## ADDED Requirements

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
