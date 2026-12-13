# Spec Delta

## ADDED Requirements

### Requirement: memory_safety vulnerability class

`memory_safety` SHALL be a recognized `VulnerabilityClass` covering memory-safety defects (buffer overflow, use-after-free, uninitialized reads) in systems-language targets, focusable and subtractable like any class. It extends `vuln-class-focus` › "Focus resolution precedence" and "Invalid focus fails fast".

#### Scenario: memory-safety-is-focusable

- **WHEN** an operator passes `--focus memory_safety`
- **THEN** the scan hunts only memory-safety candidates

#### Scenario: memory-safety-is-listed-in-valid-classes

- **WHEN** an invalid focus value is rejected
- **THEN** `memory_safety` appears in the list of valid classes

#### Scenario: memory-safety-is-scope-excludable

- **WHEN** a scope exclusion of kind `vuln_class` names `memory_safety`
- **THEN** memory-safety work is dropped after focus resolution

#### Scenario: default-all-includes-memory-safety

- **WHEN** no focus is specified anywhere
- **THEN** `memory_safety` is among the in-scope classes, as the default is all classes

#### Scenario: an-unknown-class-is-still-rejected

- **WHEN** a focus value is not a known vulnerability class
- **THEN** the scan fails fast and lists the valid classes, now including `memory_safety`
