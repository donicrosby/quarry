# hunt-stage Specification

## Purpose

The hunt stage is where candidate findings come from: one hunter agent per
(vulnerability class, scope), run in parallel under a concurrency bound, each proposing
candidate findings with evidence. Out-of-focus and out-of-scope work is dropped in code
before fan-out, so the hunt only spends model budget where it is authorized to look.

## Requirements

### Requirement: One hunter per class and scope

The hunt stage SHALL run one hunter agent per `AgentTask` (a vulnerability class and
scope), producing `CandidateFinding`s with evidence.

#### Scenario: Hunter emits candidates

- **WHEN** a hunter completes a task and finds a suspected vulnerability
- **THEN** it emits a `CandidateFinding` carrying its evidence and location

### Requirement: Bounded parallel fan-out

Hunters SHALL run in parallel bounded by a configured concurrency limit
(`hunt_max_concurrent`), and each hunter SHALL be bounded by `hunt_max_iterations`.

#### Scenario: Concurrency is capped

- **WHEN** more hunt tasks exist than the concurrency limit
- **THEN** no more than the limit run at once

### Requirement: Focus and exclusion drops before fan-out

Tasks outside the resolved focus set or matching a scope exclusion SHALL be dropped
deterministically in code before hunters are launched, independent of any prompt
instruction.

#### Scenario: Out-of-focus task is dropped

- **WHEN** a task's vulnerability class is not in the resolved focus set
- **THEN** no hunter is launched for it

#### Scenario: Excluded scope is not hunted

- **WHEN** a task targets a scope-excluded path
- **THEN** the task is dropped before fan-out

### Requirement: Candidates carry their source

Every candidate SHALL be attributable to the task that produced it, including whether that
task came from recon, gapfill, or reachability feedback.

#### Scenario: Candidate traces to its task source

- **WHEN** a candidate is produced
- **THEN** it records the `source` of the task that generated it

### Requirement: Sink-first evidence path

A candidate finding SHALL carry an ordered evidence path whose first element is
the sink — the flaw's primary location — followed by the intermediate steps back
toward the attacker-controlled source. Each element SHALL be a repo-relative
`path:line` locator citing code the hunter read.

#### Scenario: Sink is first in the ordered path

- **WHEN** a hunter emits a candidate for a source-to-sink flaw
- **THEN** the first element of its ordered evidence path is the sink location
  and later elements trace back toward the source

#### Scenario: No fabricated locators

- **WHEN** a hunter cannot read a file it would need to cite in the evidence path
- **THEN** it omits that candidate rather than inventing a locator or line

### Requirement: Unconstrained exploratory investigations

The hunt stage SHALL support assigning a hunter an unconstrained exploratory
investigation: a minimal, open-ended task that instructs the hunter to explore a
named file or directory and disregard current threat-model assumptions of
safety, without a specific vulnerability class or supplied context.

#### Scenario: Exploratory task ignores safety assumptions

- **WHEN** a hunter is assigned an unconstrained exploratory investigation for
  an area the threat model marks low-risk
- **THEN** the hunter treats that area's inputs and boundaries as untrusted and
  audits it fresh

### Requirement: Every vulnerability class is huntable

Hunt SHALL have a prompt template under `prompts/hunt/` for every member of the `VulnerabilityClass` enum. The currently-missing classes xxe, file_upload, and csrf SHALL be added so the enum is fully covered.

#### Scenario: Enum-to-template completeness

- **WHEN** the hunt prompt registry is enumerated against `VulnerabilityClass`
- **THEN** every member resolves to a template (no class is silently unhuntable)

#### Scenario: New templates render

- **WHEN** the xxe, file_upload, and csrf hunt templates are rendered with the standard hunt context
- **THEN** rendering succeeds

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
