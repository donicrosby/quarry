## REMOVED Requirements

### Requirement: Agentic corroboration of a candidate against the live target

An agent in the `dynamic_validate` role SHALL corroborate a validated candidate
finding against the authorized live target by driving the `http_request` tool inside
`run_agent_loop`, and SHALL emit a live verdict (corroborated / not-corroborated /
inconclusive) derived from the observed responses.

The agent SHALL be prompted by a per-vulnerability-class dynamic-validation template
(keyed by the candidate's `vuln_class`, mirroring the hunt prompt family), so live
validation is available for every agentic class rather than a hand-coded subset.

#### Scenario: A live-corroborated candidate is marked corroborated

- **WHEN** the dynamic-validation agent sends requests that demonstrate the candidate
  behavior on the live target
- **THEN** the finding records a `corroborated` live verdict
- **AND** the request/response pairs are captured as evidence artifacts linked to the
  finding

#### Scenario: A candidate the live target refutes is not corroborated

- **WHEN** the agent's requests do not reproduce the candidate behavior
- **THEN** the finding records a `not_corroborated` (or `inconclusive`) live verdict
  rather than being dropped or promoted silently

#### Scenario: Per-class prompt selection

- **WHEN** the candidate's `vuln_class` has a dynamic-validation template
- **THEN** that template drives the loop; classes without a specific template fall
  back to a generic dynamic-validation template

## ADDED Requirements

### Requirement: Live corroboration of validated candidates

An agent in the `dynamic_validate` role SHALL corroborate a validated candidate
finding against the authorized live target by driving the `http_request` tool inside
`run_agent_loop`, and SHALL emit a live verdict (corroborated / not-corroborated /
inconclusive) derived from the observed responses.

#### Scenario: A live-corroborated candidate is marked corroborated

- **WHEN** the dynamic-validation agent sends requests that demonstrate the candidate
  behavior on the live target
- **THEN** the finding records a `corroborated` live verdict
- **AND** the request/response pairs are captured as evidence artifacts linked to the
  finding

#### Scenario: A candidate the live target refutes is not corroborated

- **WHEN** the agent's requests do not reproduce the candidate behavior
- **THEN** the finding records a `not_corroborated` (or `inconclusive`) live verdict
  rather than being dropped or promoted silently

### Requirement: Per-class dynamic-validation prompting

The agent SHALL be prompted by a per-vulnerability-class dynamic-validation template
(keyed by the candidate's `vuln_class`, mirroring the hunt prompt family), so live
validation is available for every agentic class rather than a hand-coded subset.

#### Scenario: Per-class prompt selection

- **WHEN** the candidate's `vuln_class` has a dynamic-validation template
- **THEN** that template drives the loop; classes without a specific template fall
  back to a generic dynamic-validation template
