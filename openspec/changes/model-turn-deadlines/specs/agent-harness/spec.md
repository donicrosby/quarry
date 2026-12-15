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
