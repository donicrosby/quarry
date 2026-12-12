# integrations-and-event-sinks Specification

## Purpose

Findings reach external systems (ticketing, chat) through finding sinks and lifecycle
hooks, without the pipeline knowing the vendor. Delivery is off and dry-run by default,
filtered by event type and severity, idempotent so a retry does not double-post, redacted
before egress, and inert during benchmark runs.

## Requirements

### Requirement: Disabled and dry-run by default

Integrations SHALL be disabled by default, and enabling one SHALL default to dry-run;
real delivery SHALL require explicit enablement and a resolvable secret reference.

#### Scenario: Default is no external call

- **WHEN** integrations are not explicitly enabled
- **THEN** no external delivery is attempted

#### Scenario: Enabled integration is dry-run until configured for real delivery

- **WHEN** an integration is enabled without explicit real-delivery config
- **THEN** it produces a dry-run payload rather than posting externally

### Requirement: Event-type and severity filtering

A hook SHALL be invoked only for the event types it subscribes to, and delivery SHALL be
gated by a per-integration severity threshold.

#### Scenario: Below-threshold finding is not delivered

- **WHEN** a finding's severity is below the integration's threshold
- **THEN** it is not delivered

### Requirement: Idempotent delivery

Delivery SHALL be idempotent, keyed by scan id, sink/hook name, and finding fingerprint,
so a retry does not produce a duplicate external artifact.

#### Scenario: Retry does not double-post

- **WHEN** delivery is retried for an already-delivered finding
- **THEN** no duplicate external item is created

### Requirement: Redaction before egress and no secret passing

Integration payloads SHALL be scrubbed before egress, and secrets SHALL NOT be passed to
an integration; only external references SHALL be stored back.

#### Scenario: Payload is scrubbed

- **WHEN** a payload is prepared for delivery
- **THEN** it is passed through redaction first

### Requirement: Integration failure is not scan failure; inert in benchmarks

A delivery failure SHALL be recorded, not raised, and SHALL NOT fail the scan.
Integrations SHALL be forced off during benchmark runs.

#### Scenario: Delivery error is recorded

- **WHEN** a real delivery fails
- **THEN** the failure is recorded and the scan continues

#### Scenario: Benchmarks send nothing

- **WHEN** a benchmark run executes
- **THEN** no integration is dispatched

### Requirement: SARIF 2.1.0 export as a FindingSink

Quarry SHALL provide a FindingSink that serializes findings as a SARIF v2.1.0 log file
per the OASIS SARIF specification. Severity SHALL map to SARIF `result.level`, source
locations SHALL populate `result.locations[].physicalLocation`, and finding fingerprints
SHALL populate `result.partialFingerprints`.

#### Scenario: sarif-export-produces-valid-sarif-log

- **WHEN** a scan completes and findings are delivered through the SARIF sink
- **THEN** the output artifact is a valid SARIF v2.1.0 JSON document with `runs[0].results[]` populated

#### Scenario: severity-maps-to-sarif-level

- **WHEN** a finding has severity `critical`
- **THEN** the SARIF result level is `error`; severity `high` maps to `error`; `medium` to `warning`; `low` and `info` to `note`

#### Scenario: source-location-populates-physicallocation

- **WHEN** a finding carries a source-location file path and line range
- **THEN** the SARIF result includes `locations[0].physicalLocation` with `artifactLocation.uri` and `region.startLine`

#### Scenario: fingerprint-populates-partialfingerprints

- **WHEN** a finding has a stable fingerprint
- **THEN** the SARIF result carries `partialFingerprints.quarryFingerprint` set to that fingerprint value

#### Scenario: dry-run-sarif-sink-produces-dry-run-payload

- **WHEN** the SARIF sink is invoked with dry-run enabled
- **THEN** the `IntegrationRun` records `DRY_RUN` status and a dry-run SARIF payload artifact is written for inspection, with no external delivery attempted (JiraDryRunSink/SlackDryRunSink precedent: dry-run writes a payload artifact, never an external side effect)

#### Scenario: empty-findings-produce-valid-empty-sarif

- **WHEN** the SARIF log is built from zero findings
- **THEN** the SARIF log is still valid (empty `results[]` array, `tool.driver` metadata present)

### Requirement: Reusable GitHub Action for Quarry SARIF scanning

Quarry SHALL ship a reusable GitHub Action workflow that runs a Quarry scan against the
calling repository, invokes the SARIF sink, and uploads the SARIF artifact via
`github/codeql-action/upload-sarif`. The action SHALL accept a Quarry configuration
reference and an optional severity threshold as inputs.

#### Scenario: github-action-runs-quarry-and-uploads-sarif

- **WHEN** the reusable workflow is invoked from a GitHub Actions job with a valid quarry config
- **THEN** Quarry runs a scan, produces a SARIF artifact, and uploads it to GitHub Code Scanning

#### Scenario: github-action-respects-severity-threshold

- **WHEN** the action input `severity_threshold` is set to `high`
- **THEN** only findings at or above `high` severity appear in the uploaded SARIF results

#### Scenario: github-action-surfaces-scan-failure

- **WHEN** the Quarry scan fails (non-zero exit)
- **THEN** the workflow job fails and no SARIF upload is attempted

### Requirement: GitLab CI/CD component for Quarry SAST scanning

Quarry SHALL ship a GitLab CI/CD component that runs a Quarry scan in a GitLab pipeline,
produces a SARIF artifact, and publishes it via `artifacts:reports:sarif` for GitLab
security-findings ingestion (SAST report type by default). The
component SHALL accept a Quarry configuration reference and an optional severity
threshold as inputs, mirroring the GitHub Action contract.

#### Scenario: gitlab-component-runs-quarry-and-publishes-sarif

- **WHEN** the component is included in a GitLab pipeline with a valid quarry config
- **THEN** Quarry runs a scan, produces a SARIF artifact, and publishes it as an `artifacts:reports:sarif` artifact

#### Scenario: gitlab-component-respects-severity-threshold

- **WHEN** the component input `severity_threshold` is set to `high`
- **THEN** only findings at or above `high` severity appear in the SARIF report artifact

#### Scenario: gitlab-component-surfaces-scan-failure

- **WHEN** the Quarry scan fails (non-zero exit)
- **THEN** the pipeline job fails and no findings are ingested by GitLab (a `reports:sarif` artifact may still be uploaded, but GitLab ingests findings only from successful jobs)
