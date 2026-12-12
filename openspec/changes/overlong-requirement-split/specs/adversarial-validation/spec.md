## REMOVED Requirements

### Requirement: Negative-constraint checklist verdict

The validator SHALL evaluate each candidate against a fixed, itemized catalogue
of false-positive constraints (including at least: reliance on hypothetical
caller misuse; missing defense-in-depth / hygiene only; pedantic linting of safe
standard APIs; stretching a finding past a working mitigation; source-coherence /
anti-hallucination checks that every cited file and location exists; and
trust-boundary tracing that untrusted data actually reaches the sink). The
verdict SHALL be recorded as a checklist with one outcome per constraint.

#### Scenario: Nonexistent cited location fails coherence

- **WHEN** a candidate cites a file or location that does not exist in the
  repository
- **THEN** the source-coherence constraint is marked failed and the candidate is
  rejected

#### Scenario: Unreached sink fails trust-boundary tracing

- **WHEN** no path is shown from untrusted input to the cited sink
- **THEN** the trust-boundary constraint is marked failed and the candidate is
  rejected

## ADDED Requirements

### Requirement: Fixed catalogue of false-positive constraints

The validator SHALL evaluate each candidate against a fixed, itemized catalogue of
false-positive constraints, including at least the constraints enumerated in the
scenario below.

#### Scenario: Catalogue includes the minimum constraint set

- **WHEN** the false-positive constraint catalogue is defined
- **THEN** it includes at least: reliance on hypothetical caller misuse; missing
  defense-in-depth / hygiene only; pedantic linting of safe standard APIs; stretching
  a finding past a working mitigation; source-coherence / anti-hallucination checks
  that every cited file and location exists; and trust-boundary tracing that untrusted
  data actually reaches the sink

### Requirement: Checklist verdict records one outcome per constraint

The verdict SHALL be recorded as a checklist with one outcome per constraint.

#### Scenario: Nonexistent cited location fails coherence

- **WHEN** a candidate cites a file or location that does not exist in the
  repository
- **THEN** the source-coherence constraint is marked failed and the candidate is
  rejected

#### Scenario: Unreached sink fails trust-boundary tracing

- **WHEN** no path is shown from untrusted input to the cited sink
- **THEN** the trust-boundary constraint is marked failed and the candidate is
  rejected
