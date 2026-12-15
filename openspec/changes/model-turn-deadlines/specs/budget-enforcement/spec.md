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
