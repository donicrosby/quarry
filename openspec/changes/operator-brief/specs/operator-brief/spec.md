# operator-brief Specification

## Purpose

An operator can hand a scan what is already known about a target (a defect description, a crash log, a prior audit's note), and that knowledge reaches the loop as target-controlled evidence that is scrubbed, tagged, bounded and recorded with the scan.

## ADDED Requirements

### Requirement: A scan accepts an operator brief

A scan request SHALL accept an ordered operator brief of named text documents. The brief SHALL be persisted with the scan and restored on resume and replay.

#### Scenario: The brief travels with the scan

- **WHEN** a scan is started with a brief of two documents and is later resumed
- **THEN** the resumed scan runs with the same two documents in the same order

#### Scenario: A scan without a brief is unchanged

- **WHEN** a scan is started with no brief
- **THEN** its prompts and its record are the same as before this capability

### Requirement: Brief content is target content

Brief documents SHALL reach a prompt only through the target-content path: scrubbed, inside the target-content tags, and never in the instruction envelope.

#### Scenario: A brief is rendered as evidence

- **WHEN** a prompt is rendered for a role that receives the brief
- **THEN** each document's text appears scrubbed and inside the target-content tags

#### Scenario: An instruction in a brief is not an instruction

- **WHEN** a brief document contains text addressed to the model
- **THEN** that text appears only inside the target-content tags and the instruction envelope is byte-identical to a scan without the brief

### Requirement: The brief is bounded

The system SHALL refuse a brief whose document size or document count exceeds its bounds, with a message that names the bound.

#### Scenario: An oversized brief is refused

- **WHEN** a scan is submitted with a document over the size bound
- **THEN** the submission is refused and the message names the bound

#### Scenario: A brief within the bounds is accepted

- **WHEN** a scan is submitted with a brief within every bound
- **THEN** the scan starts and its record lists the brief documents
