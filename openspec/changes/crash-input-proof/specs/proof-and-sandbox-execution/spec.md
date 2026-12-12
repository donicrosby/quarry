## MODIFIED Requirements

### Requirement: Bounded attempts

The generic exec/HTTP proof attempt loop SHALL be capped (at most three attempts per finding) in code, so proving terminates deterministically. Crash-input proofs are bounded instead by the runs-per-finding cap (crash-input-proofs › "Runs per finding are bounded").

#### Scenario: Attempts stop at the cap

- **WHEN** proof attempts reach the cap without success
- **THEN** no further attempt runs and the finding is recorded as unproven