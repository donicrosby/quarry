# crash-input-proofs Specification

## Purpose

A memory-safety finding is proven by a crashing input: the ordinary prove loop writes an input, runs it against the scan's image target, sees the result and iterates within its budget, and the input that crashed the target stays with the finding as its proof.

## ADDED Requirements

### Requirement: The prove loop can run an input against the image target

The prove loop SHALL be able to write a candidate input as a file artifact through its tools and to run it against the scan's image target, and the result of the run SHALL return to the loop before its next turn.

#### Scenario: The loop sees the result of a run

- **WHEN** the prove loop runs a candidate input against the image target
- **THEN** the exit code and the bounded output of that run are available to the loop's next turn

#### Scenario: The loop gets no shell

- **WHEN** the prove loop is given its tools for a memory-safety finding
- **THEN** no tool executes a shell command in the target

### Requirement: A crash is neither clean nor limited

The system SHALL classify a run as clean, crashed, or limited by time, memory or output, and SHALL treat only a crash as evidence.

#### Scenario: A crashing input is a crash

- **WHEN** a run exits in a way that is neither clean nor a limit
- **THEN** the run is classified as crashed and its capture is kept

#### Scenario: A limited run is not a crash

- **WHEN** a run is stopped by its time, memory or output limit
- **THEN** the run is classified as limited and is not evidence of a crash

### Requirement: The crashing input stays with the finding

A memory-safety finding SHALL carry the input that crashed the target and the capture of that run among its proof artifacts, and SHALL NOT be reported as proven without them.

#### Scenario: A proven finding carries its input

- **WHEN** a memory-safety finding is promoted as proven
- **THEN** its proof artifacts include the crashing input and the run's capture

#### Scenario: No crash, no proof

- **WHEN** a memory-safety finding has no run classified as crashed
- **THEN** it is not promoted as proven

### Requirement: Runs per finding are bounded

The system SHALL cap the number of runs per finding. The cap SHALL be a scan default, and a run SHALL NOT start once the cap is reached.

#### Scenario: The cap holds

- **WHEN** a finding has used its cap of runs
- **THEN** no further run starts for it and the loop ends with the evidence it has
