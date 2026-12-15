# Spec Delta

## MODIFIED Requirements

### Requirement: Log entry schema

Each line SHALL carry `instance_id`, an ISO 8601 UTC `timestamp`, an `event`
(`tool_call`, `tool_result`, `model_call`, `stop`), `iteration`, and a `replay` flag.
A `tool_call` SHALL carry the tool name, redacted inputs, optional `tool_call_id`;
its `tool_result` the scrubbed output, the same id, optional `ok`. A `model_call`
SHALL carry `model_invocation_id` and optional scrubbed `reasoning_text`. A `stop`
SHALL record the terminal state. Records without the new fields SHALL stay valid.

#### Scenario: Tool call is recorded with redacted args

- **WHEN** the loop executes a tool call
- **THEN** a `tool_call` JSONL line is appended with the tool name and inputs passed
  through the same redaction chokepoint used for event payloads

#### Scenario: Tool result is recorded with scrubbed output

- **WHEN** a tool returns output
- **THEN** a `tool_result` JSONL line is appended with the scrubbed output text

#### Scenario: Model call carries invocation cross-reference

- **WHEN** the loop completes a model turn
- **THEN** a `model_call` JSONL line is appended carrying `model_invocation_id`

#### Scenario: Stop reason is always the last line

- **WHEN** the loop terminates for any stop reason
- **THEN** a `stop` JSONL line is appended as the final line, recording
  `stop_reason`, `iterations_used`, and `total_cost`

#### Scenario: A call and its result share one id

- **WHEN** the loop dispatches a tool call (loop test with a mock client)
- **THEN** the `tool_call` line and its `tool_result` line carry the same non-empty
  `tool_call_id`, and the result's `ok` flag records success or failure

#### Scenario: A record without the new fields still parses

- **WHEN** a log line carries no `tool_call_id`, no `ok`, and no `reasoning_text`
  (schema test against an old-format line)
- **THEN** it parses as a valid record and serializes without the absent fields

## ADDED Requirements

### Requirement: Provider reasoning is captured into the agent log

`ModelResponse` SHALL carry an optional reasoning text, filled by the provider client
from the response's reasoning channel; `MockModelClient` SHALL be able to return one.
The loop SHALL write it on the `model_call` record, scrubbed through `scrub()` and cut
to a per-record character cap with a truncation marker. A provider that returns no
reasoning SHALL write no reasoning field, and the loop's behavior SHALL otherwise be
unchanged.

#### Scenario: Reasoning reaches the log

- **WHEN** a mock client returns reasoning text alongside a turn (loop test with a
  mock client)
- **THEN** the `model_call` line carries it as `reasoning_text`

#### Scenario: No reasoning writes nothing

- **WHEN** the provider returns no reasoning (loop test with a mock client)
- **THEN** the `model_call` line carries no `reasoning_text` field, byte-identical to
  a record written before this change

#### Scenario: Over-cap reasoning is truncated, never dropped

- **WHEN** the reasoning text exceeds the character cap (loop test with a mock client)
- **THEN** the stored text is `text[:cap] + marker` — the first cap characters plus
  the truncation marker, stored length cap + marker — and the record is still written

#### Scenario: Capture changes no loop behavior

- **WHEN** the same run happens with and without reasoning (loop test with a mock
  client)
- **THEN** the stop reason, iteration count, and tool dispatch are identical
