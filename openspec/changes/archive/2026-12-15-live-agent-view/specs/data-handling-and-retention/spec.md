# Spec Delta

## ADDED Requirements

### Requirement: Retained reasoning is scrubbed model output

Reasoning text is model output, not prompt bytes: the prompt retention modes SHALL NOT
gate its recording, and the prompt-byte rules of `model-prompt-storage` SHALL remain
unchanged. Reasoning SHALL reach the per-agent log only through the redaction
chokepoint, and no unscrubbed reasoning SHALL be stored or served.

#### Scenario: Clean reasoning is retained

- **WHEN** reasoning carries no secret (loop test with a mock client)
- **THEN** the stored record carries it verbatim within the character cap

#### Scenario: Secret-looking reasoning is scrubbed

- **WHEN** reasoning contains a secret literal (loop test with a mock client)
- **THEN** the stored record carries the redaction placeholder, never the literal

#### Scenario: Prompt retention is unchanged

- **WHEN** retention is `metadata_only` (retention test)
- **THEN** reasoning is still recorded and no prompt bytes are stored
