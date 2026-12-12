## REMOVED Requirements

### Requirement: Malformed output is repaired, not crashed

When model output fails schema parsing the loop SHALL re-prompt for repair up to a bounded
number of retries that do NOT consume the iteration budget, and SHALL stop with
`schema_rejected` on exhaustion. A non-parse provider failure (timeout, error) SHALL burn
an iteration with corrective feedback rather than crashing the activity. This repair path exists
because open models served via OpenAI-compatible endpoints (e.g. Qwen, DeepSeek, Kimi via Chutes)
routinely emit prose-wrapped or truncated JSON.

#### Scenario: Prose-wrapped JSON is repaired

- **WHEN** a model returns malformed or prose-wrapped JSON
- **THEN** the loop re-prompts for a schema-valid response without advancing the iteration
  counter

#### Scenario: Repair exhaustion stops cleanly

- **WHEN** repair retries are exhausted
- **THEN** the loop returns `stop_reason="schema_rejected"` rather than raising

## ADDED Requirements

### Requirement: Malformed model output is repaired within bounded retries

When model output fails schema parsing the loop SHALL re-prompt for repair up to a
bounded number of retries that do NOT consume the iteration budget, and SHALL stop
with `schema_rejected` on exhaustion. This repair path exists because open models
served via OpenAI-compatible endpoints (e.g. Qwen, DeepSeek, Kimi via Chutes) routinely
emit prose-wrapped or truncated JSON.

#### Scenario: Prose-wrapped JSON is repaired

- **WHEN** a model returns malformed or prose-wrapped JSON
- **THEN** the loop re-prompts for a schema-valid response without advancing the iteration
  counter

#### Scenario: Repair exhaustion stops cleanly

- **WHEN** repair retries are exhausted
- **THEN** the loop returns `stop_reason="schema_rejected"` rather than raising

### Requirement: Non-parse provider failures burn an iteration

A non-parse provider failure (timeout, error) SHALL burn an iteration with corrective
feedback rather than crashing the activity.

#### Scenario: Provider failure burns an iteration, not the activity

- **WHEN** a provider call fails with a timeout or error that is not a schema-parse failure
- **THEN** the loop burns an iteration with corrective feedback rather than crashing the
  activity
