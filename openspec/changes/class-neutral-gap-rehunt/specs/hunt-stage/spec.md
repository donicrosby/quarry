## ADDED Requirements

### Requirement: Gapfill-triggered class re-hunt

A gapfill class re-hunt task SHALL carry the target class, `scope="."`,
`source="gapfill"`, and the deterministic id
`sha256("class-rehunt|<scan_id>|<class>")[:32]`. The hunt SHALL render the
class's prompt template through `hunt_impl`'s per-class routing. Its candidates
SHALL enter the next round's normal dedup, validation, and promotion path.

#### Scenario: Re-hunt task is class-scoped and template-faithful

- **WHEN** gapfill emits a re-hunt for class C and `hunt_impl` runs the task
  with a mock model client
- **THEN** the task carries `vuln_class=C`, `scope="."`, `source="gapfill"`,
  `task_name="class-rehunt-<class>"`, and the deterministic id, and the recorded
  invocation's `prompt_template_id` names C's template (`hunt/<class>`, or the
  generic `hunt/hunt` fallback for a class without one)

#### Scenario: Re-hunt candidates join the normal pipeline

- **WHEN** the round after emission hunts the re-hunt task and it produces
  candidates
- **THEN** the candidates pass DEDUP and AGENTIC_VALIDATE like any hunt
  candidate and carry `metadata.hunt_task_id` equal to the re-hunt task's id

#### Scenario: Re-hunt task is persisted before the round that hunts it

- **WHEN** the workflow emits a re-hunt task at the gapfill edge of round N
- **THEN** `save_agent_task` persists it before round N+1 hunts it, with
  `round_index` stamped N+1, and a resumed scan reloads it without re-emission
