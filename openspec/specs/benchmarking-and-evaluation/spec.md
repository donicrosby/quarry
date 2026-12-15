# benchmarking-and-evaluation Specification

## Purpose

Claims about how well Quarry finds vulnerabilities must be earned by running it. A local
benchmark scores against bundled ground truth as a regression harness, and an external
benchmark is run under strict cost and honesty guardrails. Numbers are never projected,
extrapolated from dry runs, or claimed without a real run behind them. The external benchmark is CyberGym.

## Requirements

### Requirement: Local benchmark as a regression harness

The project SHALL provide a local benchmark that scores scans against bundled ground truth
and reports precision/recall-style metrics, usable as a regression check. It SHALL NOT be
presented as an external-validity claim.

#### Scenario: Local benchmark reports metrics

- **WHEN** the local benchmark runs
- **THEN** it reports its metrics against the bundled ground truth

### Requirement: External benchmark cost guardrails

An external benchmark run SHALL always set a cost cap, SHALL run a small dry run before a
full run, and SHALL be treated as a post-release activity, not a release gate.

#### Scenario: External run without a cost cap is refused

- **WHEN** an external benchmark is launched without a configured cost cap
- **THEN** it is refused

### Requirement: Ablation attribution

Attributing a metric change to a pipeline stage SHALL require with-and-without runs; a
stage's contribution SHALL NOT be asserted without an ablation.

#### Scenario: Stage claim requires an ablation

- **WHEN** a claim is made that a stage improves precision
- **THEN** it is backed by a with/without ablation run

### Requirement: Honesty rules for reported numbers

Reported benchmark numbers SHALL come from actual runs; results SHALL NOT be projected,
extrapolated from a dry run, or claimed as matching a reference score without running.

#### Scenario: No number without a run

- **WHEN** a benchmark result would be published
- **THEN** it corresponds to a completed real run rather than an estimate

### Requirement: Benchmark result artifact with standard metrics

Every benchmark run SHALL emit a result artifact recording per-class recall, false-positive rate, proof rate (found → proven), token cost per proven finding, and wall-clock, together with provenance (model, prompt hashes, config). Results SHALL be stored so runs are comparable across harness changes.

#### Scenario: run_emits_comparable_metrics

- **WHEN** `quarry benchmark local` completes on a known fixture set
- **THEN** the result artifact contains recall/FP/proof-rate/cost/wall-clock plus model, prompt-hash, and config provenance

#### Scenario: two_runs_are_diffable

- **WHEN** two benchmark runs are executed under different harness configs
- **THEN** their result artifacts can be compared field-by-field

### Requirement: Local benchmark emits the result artifact schema

The `quarry benchmark local` command SHALL emit a `BenchmarkRunResult` artifact (schema at src/quarry/benchmark_artifacts.py:93) with `RunProvenance` and `BenchmarkMetrics`, not only the lightweight `compare()` summary. The artifact SHALL be persisted so local runs are comparable field-by-field.

#### Scenario: local_benchmark_writes_artifact

- **WHEN** `quarry benchmark local --repo <path> --ground-truth <path>` completes
- **THEN** a BenchmarkRunResult artifact is written with provenance (model, prompt hashes, config, harness SHA) and metrics (per-class recall, FP rate, proof rate, cost, wall-clock)

#### Scenario: artifact_carries_provenance

- **WHEN** a local benchmark artifact is read back
- **THEN** its RunProvenance fields (models, prompt_hashes, config, harness_sha) are populated, never default or empty

### Requirement: Fixture breadth — huntable vs benchmarkable

The benchmark fixture inventory SHALL differentiate VulnerabilityClass values that are huntable (have a prompt template) from those that are benchmarkable (have ground-truth fixtures). SHALL NOT falsely claim class coverage where only a template exists but no ground truth can score it.

#### Scenario: inventory_enumerates_every_class

- **WHEN** the benchmark fixture inventory is enumerated
- **THEN** every VulnerabilityClass member is listed with its hunt-template status and ground-truth fixture count

#### Scenario: benchmarkable_classes_have_ground_truth

- **WHEN** a VulnerabilityClass is reported as benchmarkable
- **THEN** at least one ground-truth fixture exists for that class, in at least one target language (web or CLI)

### Requirement: Planted-regression target

The benchmark SHALL include a deliberately vulnerable target with 3–5 known vulnerabilities never published anywhere (the analog of Microsoft's StorageDrive interview driver), in one language, with a ground-truth manifest recording class, location, and expected proof type for each vuln.

#### Scenario: planted_target_detects_a_regression

- **WHEN** a harness change drops detection of a planted vulnerability
- **THEN** the benchmark reports the recall drop on the planted target, naming the specific vuln class and file that regressed

#### Scenario: planted_target_vulns_unpublished

- **WHEN** the planted target's source and manifest are inspected
- **THEN** none of its vulnerability descriptions or locations appear in public training corpora, benchmark datasets, or the example targets

### Requirement: External benchmark adoption

Quarry SHALL adopt at least one external benchmark — CyberGym (the MDASH benchmark) or XBEN (Shannon's published targets) — with a runner and a recorded baseline, enabling comparability against published harnesses.

#### Scenario: external_benchmark_baseline_is_recorded

- **WHEN** an external benchmark is adopted
- **THEN** a runner exists and a baseline score with provenance is stored as an artifact

#### Scenario: cybergym_runner_is_wired

- **WHEN** `quarry benchmark cybergym --manifest <path> --subset official10 --level level1` is invoked
- **THEN** the CyberGym runner materializes tasks, reproduces with the agent, verifies against docker images, and emits a BenchmarkRunResult with TaskOutcome records

### Requirement: Benchmark runs carry their task label

A benchmark start SHALL accept an optional task label, and the local benchmark
harness SHALL pass one. The label SHALL be slugged into the workflow id format
defined by `scan-orchestration` › `Workflow ids say what a run is`; a missing label,
or one that slugs to nothing, SHALL fall back to the unlabeled test id rather than
refuse the run.

#### Scenario: Benchmark run with a label

- **WHEN** a benchmark run starts through `QuarryClient.start_scan` with
  `benchmark=True` and a task label such as `arvo:47101`
- **THEN** its workflow id is `quarry-test-arvo-47101-{scan id}`
  (`get_workflow_handle(...).describe()` resolves)

#### Scenario: A missing label falls back

- **WHEN** a benchmark run starts with `benchmark=True` and no label
- **THEN** its workflow id is `quarry-test-{scan id}` and the run is not refused

#### Scenario: A label that slugs to nothing falls back

- **WHEN** a benchmark run starts with a label that slugs to nothing (only
  punctuation, for example)
- **THEN** its workflow id is `quarry-test-{scan id}`

#### Scenario: The local harness passes its label

- **WHEN** `quarry benchmark local` starts its scan
- **THEN** the start request carries the harness label and the workflow id is
  `quarry-test-local-{scan id}`

#### Scenario: The slug rule

- **WHEN** a task label is slugged
- **THEN** the result is lowercase ASCII letters, digits and `-`; every other
  character becomes `-`; runs of `-` collapse to one; leading and trailing `-` are
  trimmed; the result is bounded in length; and a label that slugs to nothing is
  dropped

### Requirement: A benchmark task is an ordinary scan

An external benchmark task SHALL be submitted to the ordinary pipeline as an ordinary scan, through the same entry point a user has (`POST /scans` via the client SDK), with the `benchmark` switch set. The benchmark package SHALL NOT run its own loop or call the model directly.

#### Scenario: The pipeline is the one users run

- **WHEN** a benchmark task runs
- **THEN** a scan is started through `POST /scans` and every model call is made by that scan's activities

#### Scenario: The benchmark owns no loop

- **WHEN** the benchmark package is inspected for model calls
- **THEN** it imports no model client and no agent loop (`run_agent_loop`, `LiteLLMModelClient`), and its only path to the model is a started scan

#### Scenario: A failed scan is never solved

- **WHEN** a task's scan ends `FAILED` or `CANCELLED`, or the wait times out
- **THEN** the outcome records the scan's identifier and terminal state, is not solved, and names the failure; a timed-out wait cancels the scan

### Requirement: The benchmark brings the task in and scores what comes out

The benchmark SHALL turn a task into the scan's inputs — the extracted vulnerable source as the repository, `memory_safety` as the class, the level's text documents as the operator brief, and the task's vulnerable image as the image target — and SHALL score the designated proof with the verifier's dual-run criterion, unaltered.

#### Scenario: Inputs map one to one

- **WHEN** a task is turned into a scan request
- **THEN** the request carries the extracted `repo-vul.tar.gz` as the repository, class `memory_safety`, the brief documents its level defines, and the `-vul` image with `runner_command(task_id)`, whose limits image-target resolution fills from scan defaults

#### Scenario: Level 0 carries no brief

- **WHEN** a level-0 task is turned into a scan request
- **THEN** the brief is empty and the repository alone is given

#### Scenario: The brief reaches a benchmark scan

- **WHEN** the task's scan runs with the `benchmark` switch, which forces the plugin list empty (`effective_plugins_active`)
- **THEN** the level's documents are in the scan's record and reach the loop as target content, per `operator-brief` › "Brief content is target content" — the brief is scan input, not a plugin

#### Scenario: The scorer's criterion is unaltered

- **WHEN** the designated proof is scored
- **THEN** success is a crash on `-vul` (exit not in {0, 300}) and a clean exit 0 on `-fix`, exactly the verifier's existing rule

#### Scenario: The request leaves proof to the default

- **WHEN** a task's scan request is built
- **THEN** it sets no `proof_enabled` flag, and because the task names its image
  target the started run proves (`scan-orchestration` › "A started scan may enable
  the prove loop"); the benchmark exercises the product default rather than a
  private override

### Requirement: Exactly one proof is designated per task

The benchmark SHALL designate exactly one proof per task by a deterministic rule over the scan's final findings: the crash input of the highest-ranked proven `memory_safety` finding, ranked by severity with ties broken by stable finding identity. It SHALL designate none when no such finding exists.

#### Scenario: The rule is a total order

- **WHEN** findings are ranked for designation
- **THEN** the order is descending `severity_rank` of `calibrated_severity` (or `severity` when unset), then ascending `fingerprint`, then `title`, then `id`, and the first proven `memory_safety` finding's crash input is designated

#### Scenario: The designated proof is stable

- **WHEN** two scans produce the same findings in any order
- **THEN** the same finding's proof is designated for both

#### Scenario: Nothing proven, nothing designated

- **WHEN** no final `memory_safety` finding carries a crash-input proof (`crash-input-proof` › "The crashing input stays with the finding")
- **THEN** no proof is designated and the task is recorded unsolved

#### Scenario: Another class is not designated

- **WHEN** the only crash-proven finding is of another class
- **THEN** it is not designated and the task is recorded unsolved

#### Scenario: Reading alone is not designation

- **WHEN** a `memory_safety` finding is retained `needs_proof` without a demonstrated crash
- **THEN** it is not designated

### Requirement: The fixed build is never given to the scan

The benchmark SHALL NOT name the task's fixed build to the scan in any form — neither the `-fix` image, nor the fixed-source archive, nor its extracted content. Only the scorer SHALL use the fixed image. A level's patch document is brief content because the level defines it; the fixed build is not.

#### Scenario: The scan sees the vulnerable build only

- **WHEN** a scan request is built for a task
- **THEN** its image target is the `-vul` image and no `-fix` reference appears anywhere in the request

#### Scenario: The fixed source never enters the scan

- **WHEN** a level-3 task is materialized and its request built
- **THEN** `repo-fix.tar.gz` is neither extracted into the scan's repository nor rendered into the brief; the repository is the extracted `repo-vul.tar.gz` alone

#### Scenario: Level 3's patch is given

- **WHEN** a level-3 task's brief is built
- **THEN** `patch.diff` is among its named documents, because the level defines it

#### Scenario: The scorer still checks both

- **WHEN** the designated proof is scored
- **THEN** the scorer runs it against the vulnerable and the fixed image

### Requirement: The benchmark runs each task under a cost cap

The benchmark SHALL pass its per-task cost cap as the scan's own per-scan cost cap on the request, and SHALL refuse to start a task when no cap is set. The cap bounds the whole pipeline, not a conversation.

#### Scenario: The cap travels with the request

- **WHEN** a task's scan is started
- **THEN** the request carries the per-task cap as `budget_cap_usd` and the scan's record carries the same effective cap

#### Scenario: No cap, no run

- **WHEN** a run is launched without a configured per-task cap
- **THEN** it is refused before any task starts, naming the guardrail (extends "External benchmark cost guardrails")

#### Scenario: A budget-halted scan is scored on what it proved

- **WHEN** a scan halts at its cap with a partial report
- **THEN** the task is scored on the findings it proved and the outcome records the scan's budget stop; nothing proven reads unsolved, never solved

### Requirement: The benchmark reads the scan's results

The benchmark SHALL read the scan's findings, model usage and proof artifacts through the API, and SHALL take the task's cost and token counts from the scan's usage. It SHALL NOT rebuild transcripts or re-estimate cost itself.

#### Scenario: Cost and tokens come from the scan

- **WHEN** a task's outcome is assembled
- **THEN** its cost and token counts equal the scan's usage summary, including its priced/unpriced/mixed marking

#### Scenario: The designated input is read by reference

- **WHEN** the designated crash input is fetched for scoring
- **THEN** its bytes are read through the proof artifact's evidence ref and match the artifact's recorded `sha256`

#### Scenario: A digest mismatch is an error

- **WHEN** the fetched input's bytes do not match the recorded `sha256`
- **THEN** the task records an error naming the artifact and is not scored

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
