## REMOVED Requirements

### Requirement: Loop invocations carry per-part provenance hashes

A `ModelInvocation` minted from within `run_agent_loop` SHALL carry the ADR-019
per-part provenance derived from the activity's rendered prompt: `template_sha256`,
`system_prompt_hash`, `developer_prompt_hash` (when present), `user_prompt_hash`,
`evidence_hashes`, and the template id/version.

These values describe the rendered prompt template that seeded the loop and are
constant for the loop's lifetime; the loop SHALL stamp them on every turn's request
so each turn's invocation is verifiable, even though the conversation history grows.

The activity SHALL supply this provenance to `run_agent_loop` from the
`RenderedPrompt` it already produced via `build_prompt`; the loop SHALL NOT recompute
prompt hashes.

#### Scenario: Loop invocation records the rendered prompt's per-part hashes

- **WHEN** an agentic activity runs `run_agent_loop` with the provenance from its
  `RenderedPrompt`
- **THEN** each resulting `ModelInvocation` has `template_sha256` equal to the
  rendered template's sha256
- **AND** `system_prompt_hash` equals the rendered prompt's `system` part hash
- **AND** `user_prompt_hash` equals the sha256 of the initial user message
- **AND** `evidence_hashes` equals the rendered prompt's evidence hashes

#### Scenario: Provenance is verifiable

- **WHEN** a loop-sourced `ModelInvocation` is checked with `verify_invocation`
  against the rendered prompt's expected system hash and template sha
- **THEN** verification passes (the recorded hashes are non-empty and match)

## ADDED Requirements

### Requirement: Loop invocations carry rendered-prompt provenance

A `ModelInvocation` minted from within `run_agent_loop` SHALL carry the ADR-019
per-part provenance derived from the activity's rendered prompt: `template_sha256`,
`system_prompt_hash`, `developer_prompt_hash` (when present), `user_prompt_hash`,
`evidence_hashes`, and the template id/version.

#### Scenario: Loop invocation records the rendered prompt's per-part hashes

- **WHEN** an agentic activity runs `run_agent_loop` with the provenance from its
  `RenderedPrompt`
- **THEN** each resulting `ModelInvocation` has `template_sha256` equal to the
  rendered template's sha256
- **AND** `system_prompt_hash` equals the rendered prompt's `system` part hash
- **AND** `user_prompt_hash` equals the sha256 of the initial user message
- **AND** `evidence_hashes` equals the rendered prompt's evidence hashes

### Requirement: Provenance is constant and stamped on every turn

The per-part provenance values describe the rendered prompt template that seeded the
loop and are constant for the loop's lifetime; the loop SHALL stamp them on every
turn's request so each turn's invocation is verifiable, even though the conversation
history grows.

#### Scenario: Provenance is verifiable

- **WHEN** a loop-sourced `ModelInvocation` is checked with `verify_invocation`
  against the rendered prompt's expected system hash and template sha
- **THEN** verification passes (the recorded hashes are non-empty and match)

### Requirement: Provenance is supplied by the activity, not recomputed

The activity SHALL supply the per-part provenance to `run_agent_loop` from the
`RenderedPrompt` it already produced via `build_prompt`; the loop SHALL NOT recompute
prompt hashes.

#### Scenario: Activity supplies provenance from the rendered prompt

- **WHEN** an agentic activity calls `run_agent_loop`
- **THEN** it supplies the provenance from the `RenderedPrompt` it already produced via
  `build_prompt`, and the loop does not recompute prompt hashes
