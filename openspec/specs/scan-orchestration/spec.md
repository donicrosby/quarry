# scan-orchestration Specification

## Purpose

A scan is a durable, resumable workflow rather than a script: `RunScanWorkflow`
orchestrates the pipeline while all side effects live in activities, so a scan survives
process restarts, can be cancelled and resumed without duplicating work, and replays
deterministically. This capability defines the stage model, the workflow/activity split,
and the resume, cancel, and retry contracts.

## Requirements

### Requirement: Durable workflow orchestration

The scan SHALL run as a durable Temporal workflow (`RunScanWorkflow`). The workflow SHALL
orchestrate stages only; it SHALL NOT perform I/O, call models, or run shell commands
directly. All side effects SHALL execute in activities.

#### Scenario: Workflow performs no I/O

- **WHEN** the workflow body executes
- **THEN** every model call, file access, network call, and database write happens inside
  an activity, not in workflow code

### Requirement: Canonical stage order

The workflow SHALL advance through a defined stage order (`CREATED`, `SNAPSHOT`, `RECON`,
`HUNT`, `VALIDATION`, `AGENTIC_VALIDATE`, `GAPFILL`, `DEDUP`, `PROVE`, `TRACER`,
`COVERAGE`, `REPORT`, `INTEGRATING`, `COMPLETED`) as recorded in `COMPLETED_STAGE_ORDER`,
with an optional preceding clone step when a repository URL is supplied. `COVERAGE` and
`REPORT` SHALL be terminal, running once after the hunt loop halts.

#### Scenario: Stages complete in order

- **WHEN** a scan runs to completion
- **THEN** each stage's completion is recorded in the defined order and the scan ends in
  `COMPLETED`

#### Scenario: Report runs once

- **WHEN** the hunt loop halts after any number of rounds
- **THEN** `COVERAGE` and `REPORT` each execute exactly once

### Requirement: State is persisted before advancing

Before advancing past a stage the workflow SHALL persist scan state through the
`persist-scan-state` activity, so a completed stage is durably recorded.

#### Scenario: Completed stage is durable

- **WHEN** a stage finishes and the worker restarts
- **THEN** the completed stage is recovered from persisted state, not re-derived

### Requirement: Resume does not duplicate work

A scan SHALL be resumable from its last persisted stage. Resuming SHALL NOT re-run stages
that already completed nor emit duplicate findings, and SHALL be rejected for a scan that
is already completed.

#### Scenario: Resume continues from checkpoint

- **WHEN** a scan is resumed after failing mid-pipeline
- **THEN** it continues from the last completed stage without repeating earlier stages

#### Scenario: Completed scan cannot be resumed

- **WHEN** resume is requested for a scan already in `COMPLETED`
- **THEN** the request is rejected

### Requirement: Cancellation is recorded

A running scan SHALL be cancellable, and cancellation SHALL persist a cancelled status.
Cancelling an already-completed or already-cancelled scan SHALL be rejected.

#### Scenario: Cancel persists cancelled status

- **WHEN** a running scan is cancelled
- **THEN** the scan's persisted status becomes cancelled

### Requirement: Bounded, replay-safe retries

Activities SHALL run under a bounded per-run retry policy resolved from configuration.
Retry and timeout behavior SHALL live outside workflow code so workflow replay stays
deterministic.

#### Scenario: Replay is deterministic

- **WHEN** a workflow that experienced retries is replayed
- **THEN** replay reproduces the same stage decisions

### Requirement: Stage concurrency bounds are configurable

The workflow SHALL bound concurrent activity dispatch within each stage: hunt tasks
under `hunt_max_concurrent`, candidate validations under `validate_max_concurrent`,
per-finding traces under `trace_max_concurrent`, per-finding calibrations under
`calibrate_max_concurrent`, and per-class dynamic-validation inventory work under
`dynamic_validate_max_concurrent`. Each bound SHALL resolve from `scan_defaults`
configuration and SHALL be enforced by a semaphore in the workflow.

#### Scenario: Validate candidates run concurrently under a cap

- **WHEN** the AGENTIC_VALIDATE stage holds more eligible candidates than
  `validate_max_concurrent`
- **THEN** no more than that many candidate validations are dispatched at once, and
  total model invocations for the stage are unchanged from the serial behavior

#### Scenario: Inventory classes overlap

- **WHEN** the pre-hunt inventory chain runs for more than one vulnerability class
  with `dynamic_validate_max_concurrent` greater than one
- **THEN** work for different classes overlaps in time and candidates from different
  classes are not re-registered

### Requirement: Stage fan-out failure isolation

A single candidate validation, trace, or calibration failure SHALL NOT fail the scan.
The stage SHALL record the failure as an event naming the affected finding and
continue with the remaining work.

#### Scenario: Validation failure does not fail the scan

- **WHEN** a candidate validation activity raises while others are in flight
- **THEN** the scan records `validate.failed` for that candidate and every other
  eligible candidate still receives a verdict

#### Scenario: Trace failure does not affect sibling findings

- **WHEN** a per-finding trace raises
- **THEN** the scan records `tracer.failed` for that finding and the remaining
  findings receive their reachability verdicts

### Requirement: Deterministic stage event ordering

For gathered fan-out work the workflow SHALL emit per-item lifecycle events
(`finding.validated`, `tracer.verdict`, `finding.calibrated`) in input order of the
corresponding items, not in completion order, so workflow replay and event-stream
consumers stay deterministic.

#### Scenario: Validated events follow candidate order

- **WHEN** three candidates validated out of completion order
- **THEN** their `finding.validated` events are appended in candidate input order

#### Scenario: Tracer verdicts follow finding order

- **WHEN** traces for several findings complete out of order
- **THEN** `tracer.verdict` events are appended in finding input order

### Requirement: Cold-start resume from handoff artifacts

The scan workflow SHALL support resuming a hunt from handoff artifacts alone. When
a scan enters the HUNT stage and detects a prior hunt round that produced handoff
artifacts but did not reach completion, it SHALL load the latest ArchitectureDoc,
CoverageLedger, and HuntHandoff from the artifact store and resume without
re-covering completed scope units or re-emitting findings that were already produced. Artifact lookup SHALL be scoped to the current `scan_id`.

#### Scenario: cold_start_resume_from_artifacts

- **WHEN** a scan workflow resumes after the worker was killed mid-hunt and the
  last successful stage checkpoint is RECON (hunt produced artifacts but did not
  checkpoint completion)
- **THEN** the workflow loads the latest handoff artifacts, identifies covered
  units and existing findings, and launches only the pending hunt tasks

#### Scenario: cold_start_respects_covered_units

- **WHEN** a hunt resumes from handoff artifacts and the HuntHandoff lists scope
  units already covered
- **THEN** no hunter task is emitted for those units

#### Scenario: cold_start_preserves_open_hypotheses

- **WHEN** a hunt resumes from a HuntHandoff that records open hypotheses
- **THEN** those hypotheses are available to the resumed hunt agents as context

#### Scenario: findings_recorded_before_interruption_survive_resume

- **WHEN** a hunt round recorded candidate findings before the workflow was killed
- **THEN** after cold-start resume those findings remain present and none are silently dropped

#### Scenario: clean_start_when_no_prior_artifacts

- **WHEN** a scan enters HUNT for the first time with no existing handoff artifacts
- **THEN** the hunt starts from scratch with all tasks emitted from the
  ArchitectureDoc as normal

### Requirement: Workflow ids say what a run is

Workflow ids SHALL name the run: `quarry-scan-{scan id}` for scans and diff scans,
`quarry-test-{label}-{scan id}` for benchmark runs (the label per
`benchmarking-and-evaluation` › `Benchmark runs carry their task label`), and the
base id plus `-resume-{uuid}` for a resumed run. Endpoints SHALL resolve a scan's
current run through its recorded workflow id, never assuming the scan id is the
workflow id; a scan recorded without one SHALL still be addressed by its scan id.

#### Scenario: Full scan started through the API

- **WHEN** a scan is started with `POST /scans`
- **THEN** the workflow is reachable as `quarry-scan-{scan id}`
  (`get_workflow_handle(...).describe()` resolves) and the scan row's `metadata`
  records that workflow id

#### Scenario: Diff scan

- **WHEN** a diff scan is started with `POST /scans/diff`
- **THEN** its workflow id is `quarry-scan-{scan id}` and the scan row's `metadata`
  records it

#### Scenario: Resume reaches the resumed run

- **WHEN** a scan is resumed with `POST /scans/{scan id}/resume`, then its status is
  streamed and it is cancelled
- **THEN** the resumed workflow id is the base id plus `-resume-{uuid}`, the scan
  row's `metadata` records it, `GET /scans/{scan id}/status` reports the resumed
  run's stage, and `POST /scans/{scan id}/cancel` reaches the resumed run

#### Scenario: A scan recorded before this change is still addressed

- **WHEN** a scan recorded before this change (a bare-UUID workflow id, no recorded
  workflow id) has its status streamed or is cancelled
- **THEN** the endpoints address the scan id as the workflow id, exactly as before

#### Scenario: The workflow derives the scan id from a prefixed id

- **WHEN** `RunScanWorkflow` starts with a prefixed workflow id and no
  `RunScanInput.scan_id`
- **THEN** it derives the scan id from the workflow id, and artifacts, events and
  per-agent logs are keyed by that scan id, not by the prefixed workflow id

#### Scenario: The inverse leaves unknown ids unchanged

- **WHEN** the scan-id inverse is applied to a bare UUID or to a string carrying none
  of the known prefixes
- **THEN** it returns the input unchanged

#### Scenario: Resolution before the scan row exists

- **WHEN** the current-run resolution is asked for a scan id that has no scan row yet
- **THEN** it returns the computable first id `quarry-scan-{scan id}`

### Requirement: A started scan may enable the prove loop

A start-scan request SHALL carry an optional `proof_enabled` flag whose unset
default derives from the request's image target: on when the request names one,
off otherwise. An explicit true or false SHALL override the derivation both
ways. The server SHALL pass the resolved boolean into the run and record it on
the scan; a resumed run SHALL restore it from that record, and a scan recorded
without it SHALL resolve by the same rule from its image target.

#### Scenario: Unset with an image target proves

- **WHEN** a scan is started with an image target and no `proof_enabled`
- **THEN** the run input carries `proof_enabled=True`, the resolved value is
  recorded on the scan, and the PROVE stage runs its proof attempts

#### Scenario: Unset without an image target skips PROVE

- **WHEN** a scan is started without an image target and no `proof_enabled`
- **THEN** the run input carries `proof_enabled=False`, the PROVE stage runs no
  proof attempts and stays skipped-but-persisted, and its `prove.completed`
  event reports zero findings attempted and no proof artifacts, exactly as
  today

#### Scenario: An explicit false overrides the image target

- **WHEN** a scan names an image target and its request carries
  `proof_enabled=false`
- **THEN** the run input carries `proof_enabled=False` and the PROVE stage
  stays skipped

#### Scenario: An explicit true without an image target runs the generic loop

- **WHEN** a scan names no image target and its request carries
  `proof_enabled=true`
- **THEN** the generic prove loop runs for the findings it serves, and every
  `memory_safety` finding stays `needs_proof` with a recorded reason and no
  proof attempt (`route_memory_safety`)

#### Scenario: The resolved value is recorded and restored on resume

- **WHEN** a scan started with an image target and an explicit
  `proof_enabled=false` is resumed
- **THEN** the rebuilt run input restores `proof_enabled=False` from the scan's
  record, the way the per-scan cost cap is restored, and the PROVE stage stays
  skipped

#### Scenario: A scan recorded without the value derives from its image target

- **WHEN** a scan started before this change, whose record carries no
  `proof_enabled`, is resumed
- **THEN** the rebuilt run input resolves by the same rule: `proof_enabled=True`
  when the scan names an image target, false otherwise
