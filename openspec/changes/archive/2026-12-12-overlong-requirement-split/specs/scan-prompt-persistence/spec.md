## REMOVED Requirements

### Requirement: A full scan persists the seed prompt of each agentic task

A scan under a byte-storing retention mode SHALL persist each agentic task's seed rendered prompt as a `MODEL_PROMPT` artifact exactly once.
The seed rendered prompt is the system + initial user message produced by
`build_prompt`. Byte-storing retention modes are `redacted_prompts` and
`full_prompts_local_only`. The scan SHALL link the resulting `ArtifactRef` to that
task's seed `ModelInvocation.prompt_ref`.

The seed prompt SHALL be stored via the existing `store_prompt` helper, honoring the
retention table and the fail-closed backend guard.

#### Scenario: Redacted-mode scan links a MODEL_PROMPT artifact per task

- **WHEN** a scan runs under `redacted_prompts` with a local artifact backend
- **THEN** each agentic task yields at least one readable `MODEL_PROMPT` artifact
- **AND** the task's seed `ModelInvocation.prompt_ref` references it

#### Scenario: Default metadata_only scan stores no prompt bytes

- **WHEN** a scan runs under the default `metadata_only` retention
- **THEN** no `MODEL_PROMPT` artifact is written
- **AND** every `ModelInvocation.prompt_ref` is `None`

## ADDED Requirements

### Requirement: Byte-storing scans persist and link each task's seed prompt

A scan under a byte-storing retention mode SHALL persist each agentic task's seed rendered prompt as a `MODEL_PROMPT` artifact exactly once.
The seed rendered prompt is the system + initial user message produced by
`build_prompt`. Byte-storing retention modes are `redacted_prompts` and
`full_prompts_local_only`. The scan SHALL link the resulting `ArtifactRef` to that
task's seed `ModelInvocation.prompt_ref`.

#### Scenario: Redacted-mode scan links a MODEL_PROMPT artifact per task

- **WHEN** a scan runs under `redacted_prompts` with a local artifact backend
- **THEN** each agentic task yields at least one readable `MODEL_PROMPT` artifact
- **AND** the task's seed `ModelInvocation.prompt_ref` references it

#### Scenario: Default metadata_only scan stores no prompt bytes

- **WHEN** a scan runs under the default `metadata_only` retention
- **THEN** no `MODEL_PROMPT` artifact is written
- **AND** every `ModelInvocation.prompt_ref` is `None`

### Requirement: Prompt storage uses the guarded store_prompt helper

The seed prompt SHALL be stored via the existing `store_prompt` helper, honoring the
retention table and the fail-closed backend guard.

#### Scenario: Storage honors retention and the backend guard

- **WHEN** a seed prompt is stored
- **THEN** it is stored via the existing `store_prompt` helper, honoring the retention
  table and the fail-closed backend guard
