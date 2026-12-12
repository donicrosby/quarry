# memory-safety-findings Specification

## Purpose

Memory-safety defects in systems-language targets are found, validated and scored as an ordinary vulnerability class, so the same loop that hunts web classes can be handed memory-safety work, and nothing changes for scans that do not ask for it.

## ADDED Requirements

### Requirement: Memory safety is an ordinary vulnerability class

The system SHALL treat memory safety as a `VulnerabilityClass`, selectable anywhere a class is selected, and the hunt fan-out SHALL emit a memory-safety task for a scan that selects the class, under the same bounds as any class.

#### Scenario: A focused scan hunts memory safety

- **WHEN** a scan selects `memory_safety` for a repository
- **THEN** the hunt fan-out emits memory-safety tasks that render the memory-safety hunt template

#### Scenario: An unselected class changes nothing

- **WHEN** a scan does not select `memory_safety`
- **THEN** no memory-safety task is emitted and the hunt proceeds as before

### Requirement: Systems-language targets are first-class

A repository whose primary language is C or C++ SHALL be recon'ed and hunted without web-target assumptions, and a memory-safety candidate SHALL carry an evidence path that points at source lines.

#### Scenario: A C project is hunted

- **WHEN** a scan runs over a repository whose primary language is C
- **THEN** recon produces its architecture and the hunter's candidates cite source files and lines

#### Scenario: A candidate without a source location is not promoted

- **WHEN** a memory-safety candidate carries no source location in its evidence path
- **THEN** validation does not promote it

### Requirement: A memory-safety finding is not proven by reading alone

The system SHALL mark a memory-safety candidate `needs_proof` unless a crash demonstrates it, and SHALL NOT report it as proven on static analysis alone.

#### Scenario: Reading alone stays needs-proof

- **WHEN** a validator accepts a memory-safety candidate on static evidence only
- **THEN** the candidate is retained as `needs_proof` and is not promoted as proven

#### Scenario: A demonstrated crash promotes it

- **WHEN** a memory-safety candidate is backed by a demonstrated crash
- **THEN** it may be promoted to proven
