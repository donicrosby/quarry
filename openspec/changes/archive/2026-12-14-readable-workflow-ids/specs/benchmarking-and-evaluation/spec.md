# Spec Delta

## ADDED Requirements

### Requirement: Benchmark runs carry their task label

A benchmark start SHALL accept an optional task label, and the local benchmark
harness SHALL pass one. The label SHALL be slugged into the workflow id format
defined by `scan-orchestration` › `Workflow ids say what a run is`; a missing label,
or one that slugs to nothing, SHALL fall back to the unlabeled test id rather than
refuse the run.

#### Scenario: Benchmark run with a label

- **WHEN** a benchmark run starts through `QuarryClient.start_scan` with
  `benchmark=True` and a task label such as `arvo:47101`
- **THEN** its workflow id is `quarry-test-arvo-47101-{scan id}`
  (`get_workflow_handle(...).describe()` resolves)

#### Scenario: A missing label falls back

- **WHEN** a benchmark run starts with `benchmark=True` and no label
- **THEN** its workflow id is `quarry-test-{scan id}` and the run is not refused

#### Scenario: A label that slugs to nothing falls back

- **WHEN** a benchmark run starts with a label that slugs to nothing (only
  punctuation, for example)
- **THEN** its workflow id is `quarry-test-{scan id}`

#### Scenario: The local harness passes its label

- **WHEN** `quarry benchmark local` starts its scan
- **THEN** the start request carries the harness label and the workflow id is
  `quarry-test-local-{scan id}`

#### Scenario: The slug rule

- **WHEN** a task label is slugged
- **THEN** the result is lowercase ASCII letters, digits and `-`; every other
  character becomes `-`; runs of `-` collapse to one; leading and trailing `-` are
  trimmed; the result is bounded in length; and a label that slugs to nothing is
  dropped
