# Spec Delta

## ADDED Requirements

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
