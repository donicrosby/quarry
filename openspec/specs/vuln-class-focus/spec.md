# vuln-class-focus Specification

## Purpose

An operator can narrow a scan to specific vulnerability classes, and that scoping is a
correctness control, not a hint: `resolve_focus` computes the effective class set from a
fixed precedence and the pipeline drops out-of-focus work in code before fan-out. An empty
resolved set is an error, not a silent no-op.

## Requirements

### Requirement: Focus resolution precedence

`resolve_focus` SHALL compute the effective vulnerability-class set by precedence: an
explicit CLI focus, then a TUI selection, then the configured default classes, then all
classes. Scope exclusions SHALL be subtracted after focus.

#### Scenario: CLI focus overrides config

- **WHEN** both a CLI focus and a config default are present
- **THEN** the CLI focus is used

#### Scenario: Default is all classes

- **WHEN** no focus is specified anywhere
- **THEN** all vulnerability classes are in scope

### Requirement: Invalid focus fails fast

An unknown vulnerability-class name SHALL be rejected with the list of valid classes, and
an empty resolved focus set SHALL be a startup error rather than a scan that hunts nothing.

#### Scenario: Unknown class is rejected

- **WHEN** a focus value is not a known vulnerability class
- **THEN** the scan fails fast and lists the valid classes

#### Scenario: Empty resolved set errors

- **WHEN** focus resolution yields an empty set
- **THEN** startup fails rather than running an empty scan

### Requirement: Focus enforced in code, not only in prompt

The resolved focus SHALL be enforced by dropping out-of-focus tasks in workflow code
before fan-out; the prompt focus line SHALL be advisory only.

#### Scenario: Out-of-focus work never runs

- **WHEN** the model proposes an out-of-focus class
- **THEN** the code guard drops it regardless of the prompt

### Requirement: tempfile_race vulnerability class

`tempfile_race` SHALL be a recognized `VulnerabilityClass` covering unsafe creation of temporary files in shared directories: predictable names in `/tmp` or `/var/tmp`, deprecated tempfile APIs (`tempfile.mktemp()`, `os.tmpnam()`, `tmpnam()`), and TOCTOU windows where an attacker can pre-plant a file between name generation and open.

#### Scenario: tempfile-race-is-focusable

- **WHEN** an operator passes `--focus tempfile_race`
- **THEN** the scan hunts only tempfile-race candidates

#### Scenario: tempfile-race-is-listed-in-valid-classes

- **WHEN** an invalid focus value is rejected
- **THEN** `tempfile_race` appears in the list of valid classes

### Requirement: terminal_escape vulnerability class

`terminal_escape` SHALL be a recognized `VulnerabilityClass` covering attacker-controlled input echoed to a terminal device (stdout/stderr) without ANSI/terminal-control-sequence sanitization, allowing cursor manipulation, screen clearing, or escape-sequence injection.

#### Scenario: terminal-escape-is-focusable

- **WHEN** an operator passes `--focus terminal_escape`
- **THEN** the scan hunts only terminal-escape candidates

#### Scenario: terminal-escape-is-listed-in-valid-classes

- **WHEN** an invalid focus value is rejected
- **THEN** `terminal_escape` appears in the list of valid classes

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
