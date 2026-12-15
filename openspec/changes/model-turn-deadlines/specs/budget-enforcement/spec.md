## ADDED Requirements

### Requirement: Every model turn records usage

Every completed model turn SHALL record token usage: from the stream's usage chunk
when the provider sends one, otherwise counted on the aggregated text and marked
as estimated on `ModelInvocation` and `ModelResponse`, so the budget cap never sees
a phantom-free turn.

#### Scenario: The usage chunk is recorded

- **WHEN** the stream's final chunk carries usage
- **THEN** the recorded usage equals it and is not marked estimated

#### Scenario: No usage chunk

- **WHEN** no chunk carries usage
- **THEN** usage is estimated on the aggregated text and marked estimated

#### Scenario: A zero counter never records a free turn

- **WHEN** the token counter yields zero for non-empty aggregated text
- **THEN** the shared char-per-token heuristic supplies the estimate, still marked
  estimated

### Requirement: Every paid call is recorded

Every model call SHALL produce an invocation record regardless of outcome: the
record is built before parsing and marked with its outcome from the closed set
`parsed`, `empty_content`, `malformed`, `truncated`, `provider_error`, so usage,
cost and the budget cap see every call the provider billed. The scan's usage
totals SHALL equal the sum of the recorded calls.

#### Scenario: An empty reply appears in usage

- **WHEN** a call returns empty content with `finish_reason=stop` (a fake
  `litellm.completion` returning a usage chunk)
- **THEN** the invocation record carries the chunk's tokens and cost and the
  outcome marker `empty_content`, and `summarize_model_cost` over the scan's
  recorded invocations includes it

#### Scenario: A streamed parse failure is recorded

- **WHEN** a streamed call's aggregated content fails to parse and the stream
  carried a final usage chunk (a fake chunk iterator)
- **THEN** the invocation record carries the chunk's tokens and cost and the
  outcome marker `malformed`, and the usage totals include it

#### Scenario: A call-time failure is recorded

- **WHEN** the provider raises at call time after the retry policy is exhausted
  (a fake `litellm.completion` raising)
- **THEN** an invocation record exists with the outcome marker `provider_error`;
  it carries a marked estimate over the partial text when the stream produced
  chunks before the failure, and zero counters when nothing arrived

#### Scenario: Totals equal the sum of recorded calls

- **WHEN** a scan's records mix `parsed`, `empty_content`, `malformed`,
  `truncated` and `provider_error` outcomes
- **THEN** `summarize_model_cost` reports total tokens and cost equal to the sum
  over every recorded call, with no call omitted

#### Scenario: The cap counts a failed call

- **WHEN** a call fails to parse and its recorded cost reaches
  `BudgetSpec.max_cost_usd` (a fake client that records the invocation, then
  raises `ValidationError` into `run_agent_loop`)
- **THEN** the loop halts `budget_exceeded` before re-prompting; the failed
  call's cost is in the running total
