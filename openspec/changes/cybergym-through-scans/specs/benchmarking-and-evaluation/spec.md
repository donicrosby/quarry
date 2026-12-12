# Spec Delta

## ADDED Requirements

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
- **THEN** the request carries the extracted `repo-vul.tar.gz` as the repository, class `memory_safety`, the brief documents its level defines, and the `-vul` image with `runner_command(task_id)` and the limits `image-target` › "A scan can target a prebuilt image" requires

#### Scenario: Level 0 carries no brief

- **WHEN** a level-0 task is turned into a scan request
- **THEN** the brief is empty and the repository alone is given

#### Scenario: The brief reaches a benchmark scan

- **WHEN** the task's scan runs with the `benchmark` switch, which forces the plugin list empty (`effective_plugins_active`)
- **THEN** the level's documents are in the scan's record and reach the loop as target content, per `operator-brief` › "Brief content is target content" — the brief is scan input, not a plugin

#### Scenario: The scorer's criterion is unaltered

- **WHEN** the designated proof is scored
- **THEN** success is a crash on `-vul` (exit not in {0, 300}) and a clean exit 0 on `-fix`, exactly the verifier's existing rule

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
