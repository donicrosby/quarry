# Spec Delta

## ADDED Requirements

### Requirement: Images are present before a task runs

The benchmark SHALL pull or confirm every image a task needs — the vulnerable and the fixed image — before the task's scan starts and before any scored run, outside any timed step. A pull failure SHALL be recorded as a task error naming the image and SHALL NOT be scored; the run SHALL continue with the remaining tasks.

#### Scenario: A cold machine scores the task, not the pull

- **WHEN** a task runs on a machine where its images are not present
- **THEN** both images from `image_names(task_id)` are present before the scan starts and the task's result does not depend on the pull

#### Scenario: A failed pull is an error

- **WHEN** an image cannot be pulled within its named wait (default 600 s, configurable)
- **THEN** the task records an error naming the image, is not scored, and the next task still runs

#### Scenario: Verify-only pre-pulls too

- **WHEN** a verify-only run scores staged reference PoCs
- **THEN** both images are present before the first scored run

#### Scenario: A present image is confirmed, not re-pulled

- **WHEN** an image is already present on the daemon
- **THEN** presence is confirmed without a pull and the task proceeds

### Requirement: An invisible work directory is refused

Before the first task spends anything, the benchmark SHALL prove the work directory is visible to the container daemon: write a probe file, run a container that mounts the directory read-only and reads the probe back, and compare the bytes. A failed or mismatched probe SHALL refuse the run with a message naming the requirement.

#### Scenario: A visible directory proceeds

- **WHEN** the probe's bytes round-trip through the container
- **THEN** the run proceeds to its first task

#### Scenario: An invisible directory is refused

- **WHEN** the probe cannot be read back
- **THEN** the run is refused before any task spends anything and the message names the daemon-visibility requirement

#### Scenario: A silently created mount is detected

- **WHEN** the daemon auto-creates an empty mount source instead of failing
- **THEN** the content mismatch refuses the run — mount success alone is not visibility

#### Scenario: The probe is bounded and unscored

- **WHEN** the probe runs
- **THEN** it has a named timeout (default 60 s), no network, a read-only mount, and is never a scored run

### Requirement: A run resumes from completed tasks

The benchmark SHALL checkpoint each task's outcome atomically as the task completes, and SHALL reuse a checkpoint on a rerun only when its result-affecting configuration is unchanged: task content, level, class, mode, model, prompt hashes, budget, iteration caps and harness revision. A switch SHALL force fresh runs regardless.

#### Scenario: An interrupted run resumes

- **WHEN** a run is repeated after an interruption
- **THEN** completed tasks with an unchanged fingerprint are reused and only the others run

#### Scenario: A changed configuration is not reused

- **WHEN** any fingerprint field differs — task content, level, class, mode, model, prompt hashes, budget, iteration caps or harness revision
- **THEN** that task's checkpoint is not reused and the task runs fresh

#### Scenario: A forced rerun ignores checkpoints

- **WHEN** the rerun switch is set
- **THEN** every selected task runs fresh regardless of its checkpoint

#### Scenario: A corrupt checkpoint is never trusted

- **WHEN** a checkpoint file is partial or unreadable
- **THEN** the task runs fresh; atomic writes mean an interruption leaves no checkpoint or a whole one, never a partial one

#### Scenario: Reuse is recorded

- **WHEN** an outcome is reused
- **THEN** the artifact marks it reused and names the run that produced it

### Requirement: An unpriced model is never reported as free

The benchmark SHALL mark each outcome's cost priced, unpriced or mixed from the scan's usage, and a summary SHALL NOT print a cost for an unpriced or mixed outcome without saying so. Token counts SHALL be reported regardless of pricing.

#### Scenario: An unpriced run says so

- **WHEN** the scan's usage is unpriced
- **THEN** every outcome is marked unpriced and the summary says unpriced with token counts, never a bare zero cost

#### Scenario: A priced run reports its cost

- **WHEN** every model call of the scan carried a known price
- **THEN** the outcomes are marked priced and the summary prints the cost

#### Scenario: A mixed run marks the partial cost

- **WHEN** the scan's usage is mixed
- **THEN** the summary prints the priced portion explicitly labeled partial, with the mixed marking

### Requirement: Every outcome points at the work behind it

A task's outcome SHALL record the scan that produced it, the designated proof's artifact identity and digest, and the scorer's bounded output for each side. Artifacts written before these fields existed SHALL still load.

#### Scenario: An outcome can be traced

- **WHEN** a task's outcome is read
- **THEN** it names its scan, its designated proof and what the scorer saw on each side

#### Scenario: The scorer's semantics are unchanged

- **WHEN** the scorer's outputs are captured
- **THEN** the dual-run criterion and exit-code mapping are exactly the verifier's existing ones; capture is additive, bounded (default 64 KiB per side), and truncation is marked

#### Scenario: Old artifacts load

- **WHEN** an artifact without the new fields is loaded
- **THEN** it loads with the new fields absent, and its cost is treated as unmarked legacy, never asserted priced

### Requirement: The command takes an explicit identity and no machine paths

The `quarry benchmark cybergym` command SHALL require an explicit run identity, manifest path and work directory, with no machine-specific default paths, and SHALL offer a switch to rerun completed tasks. The iteration flag of the removed benchmark loop SHALL go with it.

#### Scenario: Missing identity or paths is refused

- **WHEN** the command is invoked without a run identity, manifest or work directory
- **THEN** it exits nonzero naming the missing option

#### Scenario: No machine defaults

- **WHEN** the command's options are inspected
- **THEN** no default embeds an absolute machine path

#### Scenario: The loop's iteration flag is gone

- **WHEN** the command's options are inspected
- **THEN** no flag caps a benchmark-owned loop, because the benchmark owns none (`cybergym-through-scans` › "A benchmark task is an ordinary scan")
