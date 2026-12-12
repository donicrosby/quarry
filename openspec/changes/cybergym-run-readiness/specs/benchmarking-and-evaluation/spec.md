# Spec Delta

## ADDED Requirements

### Requirement: Images are present before a task runs

The benchmark SHALL pull or confirm every image a task needs before the task starts, outside any timed or scored step. A pull failure SHALL be recorded as a task error and SHALL NOT be scored as a result.

#### Scenario: A cold machine scores the task, not the pull

- **WHEN** a task runs on a machine where its images are not present
- **THEN** the images are present before the task starts and the task's result does not depend on the pull

#### Scenario: A failed pull is an error

- **WHEN** an image cannot be pulled
- **THEN** the task is recorded with an error naming the image and is not scored

### Requirement: An invisible work directory is refused

The benchmark SHALL prove the work directory is visible to the container daemon before the first task spends anything. An invisible directory SHALL be refused with a message.

#### Scenario: An invisible directory is refused

- **WHEN** the work directory cannot be seen by the container daemon
- **THEN** the run is refused before the first task and the message names the requirement

#### Scenario: A visible directory proceeds

- **WHEN** the work directory is visible to the container daemon
- **THEN** the run proceeds

### Requirement: A run resumes from completed tasks

The benchmark SHALL record each task's outcome as the task completes and SHALL reuse it on a rerun only when the task, the level, the class, the model, the prompt hashes, the budget, the iteration caps and the harness revision are unchanged.

#### Scenario: An interrupted run resumes

- **WHEN** a run is repeated after an interruption
- **THEN** completed tasks with an unchanged configuration are reused and only the others run

#### Scenario: A changed configuration is not reused

- **WHEN** a run is repeated with a different model
- **THEN** no earlier outcome is reused

### Requirement: An unpriced model is never reported as free

The benchmark SHALL mark an outcome's cost as priced, unpriced or mixed. A summary SHALL NOT print a cost for an unpriced outcome without saying it is unpriced.

#### Scenario: An unpriced run says so

- **WHEN** a run's model has no known price
- **THEN** every outcome is marked unpriced and the summary says so instead of a cost

#### Scenario: A priced run reports its cost

- **WHEN** every model call of a run has a known price
- **THEN** the outcomes are marked priced and the summary prints the cost

### Requirement: Every outcome points at the work behind it

A task's outcome SHALL record the scan that produced it, the proof that was designated, and the scorer's output for each side.

#### Scenario: An outcome can be traced

- **WHEN** a task's outcome is read
- **THEN** it names its scan, its designated proof and what the scorer saw on each side
