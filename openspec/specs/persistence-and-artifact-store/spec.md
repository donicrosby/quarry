# persistence-and-artifact-store Specification

## Purpose

Scan state must survive process restarts, resume, and replay, and large content must not
bloat the database or leak local paths. This capability defines the persistence layer
(SQLite via SQLAlchemy, reached through a single write path) and the artifact store
(content addressed by reference), along with the deletion path that lets an operator
remove a scan's data.

## Requirements

### Requirement: Durable scan state in a relational store

Scan state SHALL be persisted in a relational store (SQLite via SQLAlchemy) covering
scans, findings, reports, traces, workflow events, artifact references, and model/tool
invocations. Records SHALL be upsertable so re-persisting a record is idempotent.

#### Scenario: Re-persist is idempotent

- **WHEN** the same record is written twice (e.g. on retry)
- **THEN** the store holds one row, not a duplicate

### Requirement: Single write path

All workflow-driven database writes SHALL route through one persistence activity
(`persist-scan-state`) rather than writing to the store from arbitrary activities.

#### Scenario: Writes go through the activity

- **WHEN** a stage needs to persist scan state
- **THEN** it does so via `persist-scan-state`, not by opening its own database session

### Requirement: Artifacts stored by reference

Large or binary content SHALL be written to an artifact store and represented elsewhere
by a reference carrying a uri, sha256, and size. Raw local paths SHALL NOT be passed
through the system in place of a reference.

#### Scenario: Content is addressed by reference

- **WHEN** an activity produces a large artifact (prompt bytes, tool output, report)
- **THEN** the artifact is stored and other records reference it by uri, sha256, and size

#### Scenario: Non-local backend is refused for local-only content

- **WHEN** content marked local-only would be written to a non-local artifact backend
- **THEN** the write is refused rather than silently egressing the content

### Requirement: Scan deletion

An operator SHALL be able to delete a scan and its associated records and artifacts, so
sensitive scan data can be removed.

#### Scenario: Delete cascades

- **WHEN** a scan is deleted
- **THEN** its findings, reports, events, and artifact references are removed with it

### Requirement: Handoff artifacts carry version stamps

Every handoff artifact (ArchitectureDoc, CoverageLedger, HuntHandoff) SHALL carry a
`scan_ordinal` (monotonic counter incremented per scan on the same target) and an
`artifact_version` (monotonic counter incremented each time that artifact type is
written within the scan). Together these SHALL make every artifact version uniquely
identifiable and diffable across scans. The `scan_ordinal` counter SHALL be sourced from state durable across scans of the same target.

#### Scenario: version_stamps_increment_within_scan

- **WHEN** a CoverageLedger is written twice within the same scan (e.g. once per
  round)
- **THEN** the second write receives a higher `artifact_version` than the first
  while `scan_ordinal` stays constant

#### Scenario: version_stamps_differ_across_scans

- **WHEN** a second scan runs on the same target
- **THEN** its artifacts carry a higher `scan_ordinal` than the first scan's
  artifacts

#### Scenario: version_stamps_are_monotonic

- **WHEN** any handoff artifact is written
- **THEN** its `scan_ordinal` is strictly greater than zero and its
  `artifact_version` is strictly greater than zero

### Requirement: New ArtifactKind values for handoff artifacts

`ArtifactKind` SHALL gain `ARCHITECTURE_DOC` and `HUNT_HANDOFF` members, so these
artifacts are addressable through the same reference system as COVERAGE_LEDGER.

#### Scenario: architecture_doc_kind_exists

- **WHEN** an ArchitectureDoc is written to the artifact store
- **THEN** its `ArtifactRef.kind` is `ARCHITECTURE_DOC`

#### Scenario: hunt_handoff_kind_exists

- **WHEN** a HuntHandoff is written to the artifact store
- **THEN** its `ArtifactRef.kind` is `HUNT_HANDOFF`

### Requirement: Handoff artifacts route through LocalArtifactStore

All handoff artifact writes SHALL route through `LocalArtifactStore.put_json` rather
than bypassing the store with direct filesystem writes. Reads for cold-start resume
SHALL route through `LocalArtifactStore.get_text`.

#### Scenario: coverage_ledger_uses_artifact_store

- **WHEN** `build_coverage_ledger_activity` persists the ledger
- **THEN** it calls `LocalArtifactStore.put_json` rather than writing directly to
  disk

#### Scenario: architecture_doc_uses_artifact_store

- **WHEN** recon synthesis persists the ArchitectureDoc as an artifact
- **THEN** it calls `LocalArtifactStore.put_json` and returns the resulting
  `ArtifactRef`

### Requirement: HAR artifact kind for browser traffic captures

`ArtifactKind` SHALL include a `HAR` member (value `har`) for HTTP Archive captures
produced by browser sessions. HAR artifacts SHALL be addressable through the same
`ArtifactRef` reference system as screenshots, stored via `LocalArtifactStore.put_bytes`
with a `file://` URI, SHA-256, and `redaction_status`.

#### Scenario: har-artifacts-are-stored-by-reference

- **WHEN** a browser session produces a HAR capture
- **THEN** it is stored via the artifact store as an `ArtifactRef(kind=har)`
- **AND** the reference carries `uri`, `sha256`, `size_bytes`, `content_type`, and
  `redaction_status`

#### Scenario: har-kind-is-valid-enum-member

- **WHEN** `ArtifactKind("har")` is constructed
- **THEN** it evaluates to the `HAR` member without error

### Requirement: Proof artifacts are persisted with the scan

Proof artifacts produced by the prove stage SHALL be persisted with the scan through the same single write path as other scan state, and SHALL be readable after a process restart. Scan deletion SHALL remove them with the scan.

#### Scenario: Proofs survive a restart

- **WHEN** a scan's proof artifacts are read after the process restarts
- **THEN** every proof the prove stage produced is returned with its evidence refs (extends "Durable scan state in a relational store")

#### Scenario: Deletion removes proofs

- **WHEN** a scan is deleted
- **THEN** its persisted proof artifacts are removed with it (extends "Scan deletion")

#### Scenario: No proofs, nothing persisted

- **WHEN** a scan produced no proof artifacts
- **THEN** no proof rows exist for it
