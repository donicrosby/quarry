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

### Requirement: A timeout retries once at a doubled deadline

A model-call timeout SHALL be retried at most once per turn, with the turn deadline
doubled for that one attempt, by a policy that lives only in the LiteLLM client's
dispatch path. A timeout that survives SHALL reach `run_agent_loop` as a provider
failure and burn an iteration with corrective feedback. Client and loop retries
SHALL NOT multiply: at most two attempts per turn time out. Other transient
failures keep their existing retry counts.

#### Scenario: Timeout then success on the doubled cap

- **WHEN** the first attempt times out at the resolved deadline and the second
  attempt succeeds at double the deadline (a fake `litellm.completion`, counted)
- **THEN** the turn returns its response in one iteration with no burn

#### Scenario: Two timeouts burn the iteration

- **WHEN** both attempts time out
- **THEN** exactly two attempts were made (the fake counted), and the iteration
  burns with corrective feedback exactly as the non-parse provider failure
  requirement says

#### Scenario: A 429 keeps today's retry count

- **WHEN** the provider persistently raises `RateLimitError`
- **THEN** the attempt count is unchanged from the pre-change client (three
  attempts per shape, two shapes), and no timeout doubling applies

#### Scenario: The fallback does not fire on a timeout

- **WHEN** the structured attempt times out
- **THEN** the unstructured fallback is not attempted; the timeout policy owns
  the retry

### Requirement: Streamed completions aggregate into one response

The LiteLLM client SHALL request streamed completions and aggregate content,
reasoning and tool-call deltas into the same `ModelResponse` the loop consumes
today. The `ModelClient` protocol SHALL NOT change, and `MockModelClient` SHALL
keep backing every test.

#### Scenario: Three content chunks

- **WHEN** a stream yields three content chunks (a fake `litellm.completion`
  returning a chunk iterator)
- **THEN** one `ModelResponse` carries the concatenated content

#### Scenario: Reasoning arrives in deltas

- **WHEN** reasoning arrives across deltas
- **THEN** the aggregated completion's reasoning field carries all of it in order
  (the aggregation function driven directly with fake chunks)

#### Scenario: Tool-call deltas assemble whole

- **WHEN** tool calls arrive as indexed deltas
- **THEN** the aggregated tool calls are whole — id, name and arguments assembled
  by index

#### Scenario: A non-streaming provider error is unchanged

- **WHEN** the provider raises a call-time error unrelated to streaming (auth or
  bad request)
- **THEN** the fallback and propagation behavior is unchanged from the pre-change
  client

### Requirement: Two deadlines bound a streamed turn

A streamed turn SHALL be bounded by an idle deadline between chunks and a total
turn deadline, both named settings. When either fires, the stream SHALL be aborted
and closed and the turn SHALL fail as a timeout under the timeout retry policy —
never a hang, never a leaked connection.

#### Scenario: A stream completes within both deadlines

- **WHEN** chunks keep arriving and the turn finishes inside both deadlines
- **THEN** the response returns normally and the stream is closed

#### Scenario: Idle silence aborts the stream

- **WHEN** a stream stops mid-way for longer than the idle deadline (a fake stream
  blocked on an event, its close recorded)
- **THEN** the stream is aborted and closed and the turn fails as a timeout

#### Scenario: The total deadline aborts a producing stream

- **WHEN** a stream is still producing at the total deadline
- **THEN** it is aborted and closed and the turn fails as a timeout

#### Scenario: The first chunk waits under the total deadline

- **WHEN** no chunk has arrived yet
- **THEN** the idle deadline does not fire; the total deadline alone bounds the wait

#### Scenario: A deadline failure retries under the policy

- **WHEN** a deadline fires
- **THEN** the failure is a timeout under the retry policy — one doubled retry,
  then the iteration burn

### Requirement: Every request carries an explicit output budget

Every model request SHALL carry an explicit output budget (`max_tokens` on the
wire), resolved per role in the existing shape from a named setting whose shared
default leaves headroom above the role's reasoning distribution. The budget SHALL
be recorded on the invocation record, and a completion cut at the budget
(`finish_reason=length`) SHALL carry the distinct outcome marker `truncated`.

#### Scenario: A request without an override carries the default

- **WHEN** a role configures no output budget (a fake `litellm.completion`
  capturing the request params)
- **THEN** the request carries `max_tokens` equal to the shared default
  `DEFAULT_MAX_OUTPUT_TOKENS` (8192), and the invocation record carries the same
  budget

#### Scenario: A per-role override replaces the default

- **WHEN** the role sets an explicit output budget
- **THEN** the request carries that value, resolved in the same per-role shape as
  the turn deadline

#### Scenario: Reasoning that exhausts the budget is never unrecorded

- **WHEN** a reasoning-heavy turn runs under the default budget (a fake whose
  reasoning usage sits within, then above, the budget)
- **THEN** the turn returns complete-and-parsed when the completion finishes
  within the budget, or truncated-and-marked when the provider cuts it at the
  budget (`finish_reason=length`, empty or partial content); either way the
  invocation record carries the budget, the tokens and cost, and the outcome —
  never an unrecorded call

#### Scenario: Truncation is its own class, not an unknown parse failure

- **WHEN** a response with `finish_reason=length` fails to parse
- **THEN** its record's outcome is `truncated` with the finish reason recorded,
  never `malformed` of unknown cause

### Requirement: Empty content is its own repair case

When a provider reply carries no message content, the loop SHALL re-prompt with
feedback that names the empty reply and directs the model to put the JSON answer
in the message content rather than the reasoning, instead of the generic
schema-repair text. The repair SHALL use the same bounded parse-retry counter as
other parse failures, unchanged in count, halting `schema_rejected` on exhaustion.

#### Scenario: An empty first answer followed by a valid one

- **WHEN** the first call returns empty content and the next returns schema-valid
  JSON (a fake client counted)
- **THEN** exactly one repair re-prompt happens without advancing the iteration
  counter, and its feedback is the prompt registry's empty-content template
  naming the empty reply

#### Scenario: The retry counter stays bounded

- **WHEN** every call returns empty content
- **THEN** the loop re-prompts exactly `max_parse_retries` times (the pre-change
  bound, 2) and halts `schema_rejected` — the empty case adds no retries

#### Scenario: A truncated empty reply is marked and repaired

- **WHEN** the reply is empty with `finish_reason=length`
- **THEN** the invocation record's outcome is `truncated`, and the repair
  feedback still names the empty reply

#### Scenario: The repair warning counts attempts within the bound

- **WHEN** persistent empty content drives the bounded repair with the loop's
  warning log captured
- **THEN** the warning names the empty case and labels the attempt
  `n/max_parse_retries` with `n` starting at 1 on the first repair and never
  exceeding `max_parse_retries` (no `3/2`-style label above the bound at the
  default of 2)
