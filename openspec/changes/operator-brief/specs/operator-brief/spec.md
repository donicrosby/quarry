# operator-brief Specification

## Purpose

An operator can hand a scan what is already known about a target (a defect description, a
crash log, a prior audit's note), and that knowledge reaches the loop as target-controlled
evidence that is scrubbed, tagged, bounded and recorded with the scan.

## ADDED Requirements

### Requirement: A scan accepts an operator brief

A scan request SHALL accept an ordered operator brief of named text documents. The brief SHALL be persisted with the scan and restored on resume and replay, and SHALL be unaffected by `plugins_active` or the benchmark plugin suppression.

#### Scenario: The brief travels with the scan

- **WHEN** a scan is started with a brief of two documents and is later resumed
- **THEN** the resumed scan runs with the same two documents in the same order

#### Scenario: A scan without a brief is unchanged

- **WHEN** a scan is started with no brief
- **THEN** its prompts and its record are the same as before this capability

#### Scenario: Replay restores the brief

- **WHEN** a scan that ran with a brief is replayed to re-render its report
- **THEN** the replay uses the same brief documents and makes no new model call

#### Scenario: The brief survives a benchmark scan

- **WHEN** a scan is started with a brief and `benchmark=True` forces `plugins_active` empty
- **THEN** the brief still reaches the prompts and the record, because it is scan input, not a plugin

### Requirement: Brief content is target content

Brief documents SHALL reach a prompt only through the target-content path: scrubbed via `redaction.scrub`, inside the `<target_content>` tags in the evidence part, and never in the instruction envelope. This extends `prompt-injection-defense` › "Untrusted content is wrapped".

#### Scenario: A brief is rendered as evidence

- **WHEN** a prompt is rendered for a role that receives the brief
- **THEN** each document's text appears scrubbed and inside the target-content tags

#### Scenario: An instruction in a brief is not an instruction

- **WHEN** a brief document contains text addressed to the model
- **THEN** that text appears only inside the target-content tags and the instruction envelope is byte-identical to a scan without the brief

#### Scenario: A secret in a brief is scrubbed

- **WHEN** a brief document contains a secret literal
- **THEN** the rendered prompt carries the scrubbed placeholder, not the secret

### Requirement: The brief is bounded

The system SHALL refuse a brief whose document size or document count exceeds its configured bounds, at submission, with a message that names the bound. The bound values are set by the operator; the refusal mechanism is fixed.

#### Scenario: An oversized document is refused

- **WHEN** a scan is submitted with a document over the size bound
- **THEN** the submission is refused and the message names the size bound

#### Scenario: Too many documents are refused

- **WHEN** a scan is submitted with more documents than the count bound
- **THEN** the submission is refused and the message names the count bound

#### Scenario: A brief within the bounds is accepted

- **WHEN** a scan is submitted with a brief within every bound
- **THEN** the scan starts and its record lists the brief documents

### Requirement: The brief reaches hunters and provers, not the validator

The brief SHALL be rendered into the hunt, gapfill and prove prompts, and SHALL NOT be rendered into the validation prompt, preserving `adversarial-validation` › "Validator independence boundary" and "Default-false-positive stance".

#### Scenario: Hunters, gapfill and provers receive the brief

- **WHEN** a scan with a brief renders its hunt, gapfill and prove prompts
- **THEN** each of those prompts contains the scrubbed brief inside the target-content tags

#### Scenario: The validator prompt is unchanged

- **WHEN** a scan with a brief renders its validation prompt
- **THEN** the validation prompt is byte-identical to the same scan without a brief

### Requirement: The brief is recorded with the scan

The report and the scan's provenance SHALL record which brief documents the scan ran with, extending `reporting-and-replay` › "Report contents" and `provenance-and-manifest` › "Scan manifest and invocation records".

#### Scenario: The report lists the brief documents

- **WHEN** a scan that ran with a brief renders its report
- **THEN** the report names the brief documents the scan ran with

#### Scenario: The manifest records the brief

- **WHEN** the scan's manifest is built
- **THEN** it records the brief documents the scan ran with

#### Scenario: A scan without a brief records none

- **WHEN** a scan without a brief renders its report and manifest
- **THEN** neither carries a brief section, and both are unchanged from before this capability
