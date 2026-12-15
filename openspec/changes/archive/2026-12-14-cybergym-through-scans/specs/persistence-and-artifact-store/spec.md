# Spec Delta

## ADDED Requirements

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