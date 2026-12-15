# agent-harness Specification

## Purpose

Every agentic stage (recon, hunt, validate, gapfill, prove, trace, dynamic-validate,
live-recon, exploit) runs on one shared multi-turn engine, `run_agent_loop`, rather than
bespoke per-stage loops. Centralizing the loop is what makes caps, guards, scrubbing, and
stop reasons uniform and auditable. The loop runs only inside activities, never in
workflow code.

## Requirements

### Requirement: Single agent loop for all stages

All agentic stages SHALL execute through `run_agent_loop`. The loop SHALL run inside
activities only, never in Temporal workflow code.

#### Scenario: Loop runs in an activity

- **WHEN** an agentic stage needs to reason and call tools
- **THEN** it invokes `run_agent_loop` from within an activity, not from workflow code

### Requirement: Bounded by explicit stop reasons

The loop SHALL terminate with exactly one stop reason from the closed set:
`final_answer`, `max_iterations`, `budget_exceeded`, `guard_triggered`,
`reasoning_rejected`, `schema_rejected`, or `tool_call_cap`. Iteration count, per-role
tool-call cap, and cost budget SHALL each bound the loop.

#### Scenario: Iteration cap halts the loop

- **WHEN** the loop reaches `max_iterations` without a final answer
- **THEN** it returns with `stop_reason="max_iterations"`

#### Scenario: Budget exhaustion halts the loop

- **WHEN** cumulative cost reaches the role's budget during the loop
- **THEN** it returns with `stop_reason="budget_exceeded"`

#### Scenario: Tool-call cap halts the loop

- **WHEN** issued tool calls reach the per-role `tool_call_cap`
- **THEN** it returns with `stop_reason="tool_call_cap"`

### Requirement: Tool results are scrubbed and wrapped

Tool results returned into the loop SHALL be passed through the redaction chokepoint and
wrapped as untrusted target content before re-entering a model turn.

#### Scenario: Tool output is untrusted content

- **WHEN** a tool returns output that re-enters the model
- **THEN** it is scrubbed and wrapped as target content, never as instruction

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

### Requirement: Per-agent durable execution log

Every invocation of `run_agent_loop` given an artifact store reference SHALL produce
an append-only JSONL log at `agents/<scan_id>/<role>/<instance_id>.jsonl`, written
through the artifact store via a new `append_bytes` store operation (O_APPEND line
writes in `LocalArtifactStore`) under a new `ArtifactKind.AGENT_LOG` member. A
missing or unavailable store SHALL cause the loop to skip logging rather than fail.

#### Scenario: Log is written to artifact store

- **WHEN** an activity calls `run_agent_loop` with an `agent_instance_id` and an
  artifact store reference
- **THEN** each tool dispatch, tool result, model call, and the final stop reason
  are appended as JSONL lines to `agents/<scan_id>/<role>/<instance_id>.jsonl`

#### Scenario: Missing store is silently skipped

- **WHEN** an activity calls `run_agent_loop` without an artifact store reference
- **THEN** the loop runs normally and no log file is written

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

### Requirement: Deterministic instance ID survives replay

The instance ID SHALL be `<role>-<task_id_prefix_8>`: the first 8 chars of the
`AgentTask.id` UUID. `scan_id` scopes the artifact path, so distinct scans never
share a log file. The same task replayed with the same inputs yields the same
instance ID and appends to the same file. Writes SHALL be append-only: a replay
SHALL NOT truncate or overwrite existing lines, and its lines SHALL carry
`replay: true`.

#### Scenario: Same task produces same instance ID

- **WHEN** a hunt task with `scan_id="s1"` and `task_id="abc12345-..."` runs, then
  is replayed with the same `scan_id` and `task_id`
- **THEN** both runs append to `agents/s1/hunt/hunt-abc12345.jsonl`

#### Scenario: Replay never truncates

- **WHEN** a replay appends to an existing log file
- **THEN** the file contains all lines from both the original run and the replay,
  with no lines removed or overwritten

### Requirement: HuntHandoff records per-round hunt state

The harness SHALL produce a `HuntHandoff` artifact at the end of every hunt round,
recording which scope units were covered, which candidate findings were produced,
which tasks are pending for the next round, and any unproven hypotheses. A fresh
agent instance SHALL be able to resume the hunt from the handoff alone.

#### Scenario: hunt_handoff_produced_per_round

- **WHEN** a hunt round completes (any number of hunter tasks, including zero candidates)
- **THEN** a `HuntHandoff` artifact is written to the artifact store with the round's
  covered units, findings, pending tasks, and open hypotheses

#### Scenario: hunt_handoff_carries_round_identity

- **WHEN** a `HuntHandoff` is persisted
- **THEN** it records the scan id, workspace id, round number, and the stage
  (`HUNT`) that produced it

#### Scenario: fresh_agent_cold_starts_from_handoff

- **WHEN** a hunt is resumed and the workflow loads the latest `HuntHandoff` from
  the artifact store
- **THEN** the agent receives the covered units and pending tasks from the handoff,
  and does not re-cover already-completed scope units

### Requirement: Handoff artifacts are the cold-start contract

The ArchitectureDoc, CoverageLedger, and HuntHandoff SHALL together form the
cold-start contract: a fresh agent process given only these three artifacts (plus
the scan id) SHALL be able to resume a hunt without access to Temporal workflow
state, in-memory data structures, or prior conversation history.

#### Scenario: three_artifacts_sufficient_for_resume

- **WHEN** a fresh agent process loads ArchitectureDoc, CoverageLedger, and
  HuntHandoff from the artifact store for a given scan
- **THEN** it can determine which scope units were covered, which findings exist,
  and what tasks remain, without any other input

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
