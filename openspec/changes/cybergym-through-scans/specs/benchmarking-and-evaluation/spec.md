# Spec Delta

## ADDED Requirements

### Requirement: A benchmark task is an ordinary scan

An external benchmark task SHALL be submitted to the ordinary pipeline as an ordinary scan, through the same entry point a user has, and the benchmark SHALL NOT run its own loop or call the model directly.

#### Scenario: The pipeline is the one users run

- **WHEN** a benchmark task runs
- **THEN** a scan is started through the ordinary entry point and every model call is made by that scan

#### Scenario: The benchmark owns no loop

- **WHEN** the benchmark package is inspected for model calls
- **THEN** the only path to the model is through a started scan

### Requirement: The benchmark brings the task in and scores what comes out

The benchmark SHALL turn a task into the scan's inputs and SHALL score the scan's result with the benchmark's own criterion. It SHALL record the scan's identifier and the designated proof with the task's outcome.

#### Scenario: Inputs map one to one

- **WHEN** a task is turned into a scan request
- **THEN** the request carries the task's source, the benchmark's class, the documents its level defines, and the task's vulnerable image as the live target

#### Scenario: The outcome points at its scan

- **WHEN** a task's outcome is read
- **THEN** it names the scan that produced it and the proof that was scored

### Requirement: Exactly one proof is designated per task

The benchmark SHALL designate exactly one proof per task by a deterministic rule, and SHALL designate none when the scan proved nothing.

#### Scenario: The designated proof is stable

- **WHEN** two scans produce the same findings
- **THEN** the same proof is designated for both

#### Scenario: Nothing proven, nothing designated

- **WHEN** a scan proves no finding
- **THEN** no proof is designated and the task is recorded unsolved

### Requirement: The fixed build is never given to the scan

The benchmark SHALL NOT name the benchmark's fixed build to the scan. Only the scorer SHALL use it.

#### Scenario: The scan sees the vulnerable build only

- **WHEN** a scan request is built for a task
- **THEN** its live target is the vulnerable image and the request names no fixed build

#### Scenario: The scorer still checks both

- **WHEN** the designated proof is scored
- **THEN** the scorer runs it against the vulnerable and the fixed build
