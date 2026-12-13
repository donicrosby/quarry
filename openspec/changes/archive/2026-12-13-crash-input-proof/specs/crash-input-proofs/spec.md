# crash-input-proofs Specification

## Purpose

A memory-safety finding is proven by a crashing input: the ordinary prove loop writes an input, runs it against the scan's image target, sees the result and iterates within its budget, and the input that crashed the target stays with the finding as its proof.

## ADDED Requirements

### Requirement: The prove loop can run an input against the image target

For a memory-safety finding of a scan that names an image target, the prove stage SHALL run a per-finding input loop: a turn proposes a candidate input written as a file artifact through a prove-role tool, the workflow dispatches one run against the image target, and the run's exit code, classification and bounded output SHALL return to the loop before its next turn.

#### Scenario: The loop sees the result of a run

- **WHEN** the prove loop runs a candidate input against the image target
- **THEN** the exit code, the classification and the bounded scrubbed output of that run are available to the loop's next turn, the output inside the target-content tags

#### Scenario: Run output cannot end the untrusted region

- **WHEN** a run's output carries the wrapper's closing tag spelling
- **THEN** the next turn renders it inert inside the single target-content region, and no run output can end that region early

#### Scenario: The loop gets no shell

- **WHEN** the prove loop is given its tools for a memory-safety finding
- **THEN** no tool executes a shell command in the target, and the write tool stores bytes without spawning anything

#### Scenario: The write tool is prove-only

- **WHEN** a role other than prove attempts to call the input-writing tool
- **THEN** the runner refuses the call and the refusal is recorded

#### Scenario: A candidate input is a quarantined artifact

- **WHEN** the write tool stores a candidate input
- **THEN** the bytes enter the artifact store quarantined, with a recorded sha256, no execute bits, and the per-kind size limit enforced, and the tool result carries the artifact id, hash and size

#### Scenario: An oversized input is refused

- **WHEN** a candidate input exceeds the size cap
- **THEN** the write is refused with the refusal fed back to the loop, and no artifact and no run result from it

#### Scenario: An undecodable input is refused

- **WHEN** the write tool is given content whose declared encoding does not decode, such as invalid base64
- **THEN** the write is refused with the refusal fed back to the loop, and no artifact and no run result from it

#### Scenario: Memory-safety proof routes through the image target

- **WHEN** a memory-safety finding reaches the prove stage of a scan with an image target
- **THEN** the input loop runs for it

#### Scenario: Without an image target, memory safety stays needs-proof

- **WHEN** a memory-safety finding reaches the prove stage of a scan with no image target
- **THEN** the finding stays needs-proof with a recorded reason and no generic attempt is spent on it

#### Scenario: A finding that is not memory safety is unchanged

- **WHEN** a finding of another class reaches the prove stage
- **THEN** it proves through the existing paths exactly as before this capability

#### Scenario: Everything tried is recoverable

- **WHEN** the input loop ends
- **THEN** every input it wrote and every run's step record (input ref, exit code, classification, output refs) persist with the scan and are readable afterwards

### Requirement: A crash is neither clean nor limited

The system SHALL classify each image-target run as clean, crashed, or limited by time or memory, using the crash oracle of fuzzing-harness › "Crash classification distinguishes signals, sanitizer output, and boundary outcomes", and SHALL treat only a crash as evidence. An infrastructure failure SHALL NOT be classified.

#### Scenario: A crashing input is a crash

- **WHEN** a run dies of a signal that is not a boundary signal
- **THEN** the run is classified as crashed and its capture is kept

#### Scenario: Sanitizer output is a crash

- **WHEN** a run's stderr carries an ASan or UBSan report
- **THEN** the run is classified as crashed regardless of its exit code, preserving the oracle's sanitizer-first ordering

#### Scenario: A limited run is not a crash

- **WHEN** a run is stopped by its time or memory limit
- **THEN** the run is classified as limited and is not evidence of a crash

#### Scenario: A clean exit is not a crash

- **WHEN** a run exits zero, or exits positive without sanitizer output
- **THEN** the run is classified as clean and is not evidence of a crash

#### Scenario: An infrastructure failure is never a verdict

- **WHEN** the container engine exits with an infrastructure code (125, 126 or 127)
- **THEN** the run is recorded as a failed run with no classification, it is not evidence, and it consumes its turn

### Requirement: The crashing input stays with the finding

A memory-safety finding SHALL be promoted as proven only when a run is classified crashed, and its proof artifacts SHALL include the crashing input and that run's capture. The generic exec/HTTP prove path SHALL NOT promote a memory-safety finding. Proof artifacts inherit the quarantine and safety properties of proof-and-sandbox-execution.

#### Scenario: A proven finding carries its input

- **WHEN** a memory-safety finding is promoted as proven
- **THEN** its proof artifacts include the crashing input and the run's capture, its `proof_artifact_ids` are non-empty, and the proof type is `crash_input`

#### Scenario: No crash, no proof

- **WHEN** a memory-safety finding has no run classified as crashed
- **THEN** it is not promoted as proven

#### Scenario: Done without a crash is recorded not proved

- **WHEN** the input loop ends on the model's done signal with no run classified as crashed
- **THEN** the finding is recorded as `not_proved` and is not promoted as proven

#### Scenario: The generic path never promotes memory safety

- **WHEN** a generic exec or HTTP capture would satisfy the ordinary prove outcome for a memory-safety finding
- **THEN** the finding is still not promoted as proven without a crashed run

#### Scenario: Proof artifacts are quarantined

- **WHEN** the crashing input and the run's capture are stored as proof artifacts
- **THEN** they carry the quarantine flag set at creation, a recorded sha256, and no execute bits on binary content

### Requirement: Runs per finding are bounded

The system SHALL cap the number of image-target runs per finding in code. The cap SHALL be a scan default, and no run SHALL start once the cap is reached. The loop SHALL end with the evidence it has, and the scan budget SHALL still apply at activity boundaries.

#### Scenario: The cap holds

- **WHEN** a finding has used its cap of runs
- **THEN** no further run starts for it and the loop ends with the evidence it has

#### Scenario: Cap exhaustion is recorded

- **WHEN** the cap is reached without a crash
- **THEN** the finding is recorded as needing manual review, with an event naming the finding and the reason

#### Scenario: The budget still bounds the loop

- **WHEN** the scan budget is reached mid-loop
- **THEN** the loop halts at the next boundary under the budget-enforcement contract and the scan still produces its partial report

#### Scenario: Resume does not re-grant the cap

- **WHEN** a scan resumes after interruption
- **THEN** the finding's persisted run count carries forward, completed runs are not repeated, and the cap is not re-granted
