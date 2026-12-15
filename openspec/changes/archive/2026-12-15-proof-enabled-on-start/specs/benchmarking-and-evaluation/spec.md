## MODIFIED Requirements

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
