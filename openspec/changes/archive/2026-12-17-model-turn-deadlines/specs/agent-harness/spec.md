## ADDED Requirements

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
