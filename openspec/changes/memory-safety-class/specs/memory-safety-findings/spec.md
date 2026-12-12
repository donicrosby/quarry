# memory-safety-findings Specification

## Purpose

Memory-safety defects in systems-language targets are found, validated and scored as an
ordinary vulnerability class, so the same loop that hunts web classes can be handed
memory-safety work, and nothing changes for scans whose resolved focus excludes it.

## ADDED Requirements

### Requirement: Memory safety is an ordinary vulnerability class

The system SHALL provide `memory_safety` as a `VulnerabilityClass` for memory-safety defects in systems-language targets. The hunt fan-out SHALL emit a `memory_safety` task for a scan that selects the class, under the same bounds as any class, rendering the memory-safety hunt template. Selection SHALL follow `vuln-class-focus` › "memory_safety vulnerability class".

#### Scenario: A focused scan hunts memory safety

- **WHEN** a scan selects `memory_safety` for a repository
- **THEN** the hunt fan-out emits one `memory_safety` task per (class, scope) that renders `prompts/hunt/memory_safety.1.0.0.j2`, bounded by `hunt_max_concurrent` and `hunt_max_iterations` like any class

#### Scenario: An unselected class changes nothing

- **WHEN** a scan's resolved focus excludes `memory_safety`
- **THEN** no memory-safety task is emitted and the hunt proceeds exactly as before this capability

#### Scenario: The bug kind stays prose

- **WHEN** a hunter finds a use-after-free or a buffer overflow
- **THEN** the finding's `vuln_class` is `memory_safety` and the bug kind appears in the title and hypothesis, not as a separate enum member

#### Scenario: The class resolves to a hunt template

- **WHEN** the hunt prompt registry is enumerated against `VulnerabilityClass`
- **THEN** `memory_safety` resolves to a dedicated template, satisfying `hunt-stage` › "Every vulnerability class is huntable" rather than silently falling back to the generic hunt template

### Requirement: Systems-language targets are first-class

A repository whose primary language is C or C++ SHALL be recon'ed and hunted without web-target assumptions, and a memory-safety candidate SHALL carry an ordered, sink-first evidence path of repo-relative source locators. Recon SHALL remain language-agnostic per `recon-and-architecture` › "Agentic architecture mapping".

#### Scenario: A C project is recon'ed and hunted

- **WHEN** a scan runs over a repository whose primary language is C
- **THEN** recon produces an `ArchitectureDoc` (with build commands detected from `Makefile`/`CMakeLists.txt`) and emits `memory_safety` tasks, and the hunter's candidates cite source files and lines

#### Scenario: A candidate without a source location is not promoted

- **WHEN** a memory-safety candidate carries no source locator in its evidence path
- **THEN** validation does not promote it

#### Scenario: No fabricated locators

- **WHEN** the hunter cannot read a file it would need to cite in the evidence path
- **THEN** it omits that candidate rather than inventing a locator or line, per `hunt-stage` › "Sink-first evidence path"

### Requirement: A memory-safety finding is not proven by reading alone

The system SHALL retain a memory-safety candidate as `needs_proof` unless a crash demonstrates it, and SHALL NOT promote or report it as proven on static analysis alone. This specializes `adversarial-validation` › "Four-way verdict"; the crash criterion is `crash-input-proof` › "A crash is neither clean nor limited".

#### Scenario: Reading alone stays needs-proof

- **WHEN** a validator returns `validated` for a memory-safety candidate on static evidence only
- **THEN** the candidate is retained as `needs_proof` and is not promoted as proven

#### Scenario: A demonstrated crash promotes it

- **WHEN** a memory-safety candidate is backed by a demonstrated crash per `crash-input-proof` › "The crashing input stays with the finding"
- **THEN** it may be promoted to a proven final finding

#### Scenario: An unproven candidate keeps its raw severity

- **WHEN** a memory-safety candidate is retained `needs_proof`
- **THEN** it keeps the hunter's raw severity and is surfaced as needing proof, and calibration does not run on it (calibration runs on promotion)

#### Scenario: No crash, no proven report

- **WHEN** a memory-safety candidate has no demonstrated crash
- **THEN** the report does not list it as a proven final finding
