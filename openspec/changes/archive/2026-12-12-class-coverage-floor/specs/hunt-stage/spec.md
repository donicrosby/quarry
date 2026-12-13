## ADDED Requirements

### Requirement: Class-scoped forced hunt pass

A forced hunt task SHALL carry the target class, `scope="."`,
`source="forced-class-hunt"` (a new `AgentTask.source` value), and the
deterministic id `sha256("forced-class-hunt|<scan_id>|<class>")[:32]`. The hunt
SHALL render the class's prompt template through `hunt_impl`'s per-class
routing. Its candidates SHALL take the forced round's normal dedup and
validation path with no priority boost. Each requested class SHALL be forced at
most once per scan.

#### Scenario: Forced task shape and template

- **WHEN** `build_forced_class_hunt_tasks` mints a task for class C and
  `hunt_impl` runs it with a mock model client
- **THEN** the task carries `vuln_class=C`, `scope="."`,
  `source="forced-class-hunt"`, `task_name="forced-class-hunt-<class>"`, and the
  deterministic id, and the recorded invocation's `prompt_template_id` names
  C's template (`hunt/<class>`, or the generic `hunt/hunt` fallback for a class
  without one)

#### Scenario: Forced candidates are ordinary candidates

- **WHEN** the forced round hunts the task and it produces candidates for C
- **THEN** the candidates pass the same DEDUP and AGENTIC_VALIDATE path as
  hunt-agent candidates, with no priority boost, and carry
  `metadata.hunt_task_id` equal to the forced task's id

#### Scenario: Default knob runs one forced round

- **WHEN** `forced_class_hunt_max_rounds=1` and the forced hunt fails or yields
  nothing
- **THEN** exactly one forced round runs, no retry round follows, and the class
  is marked honestly in the coverage accounting

#### Scenario: Failed forced hunt retries only within the knob

- **WHEN** `forced_class_hunt_max_rounds=2` and the first forced hunt fails
- **THEN** a second forced round re-hunts the same task id, and no new task is
  minted for C

#### Scenario: Forced source reaches persistence and cell computation

- **WHEN** a forced task is persisted and reloaded, and the final ledger's cells
  are computed
- **THEN** its `source` round-trips through `save_agent_task` /
  `load_agent_tasks`, and `compute_cell_coverage` does not mark its cell
  gapfill-hunted
