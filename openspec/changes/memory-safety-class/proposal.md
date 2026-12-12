# Proposal

## Why

Quarry hunts twenty-one vulnerability classes, and every one of them is a web or application class. It has no slate for memory-safety bugs (buffer overflows, use-after-free, uninitialized reads), so a C or C++ target with a known memory-safety defect is work the loop cannot be handed. Memory-safety defects become an ordinary class, so the same loop that hunts web classes can be handed this work too.

## What Changes

- A new `VulnerabilityClass` member, `memory_safety`, selectable anywhere a class is: profiles, focus, scope exclusions, the benchmark inventory.
- Hunting: a memory-safety hunt template for C and C++ targets, and a hunt fan-out that emits `memory_safety` tasks like any other class.
- Recon and evidence: a repository whose primary language is C or C++ is a first-class target; a memory-safety candidate's evidence path points at source lines.
- Validation and calibration: a memory-safety candidate is `needs_proof` unless a crash proves it; the class inherits the existing fail-safe severity posture (raw severity retained while unproven, no new per-class default).
- `quarry benchmark inventory` reports the class as huntable (it has a template) and not benchmarkable until a ground-truth fixture exists.

## Capabilities

### New Capabilities

`memory-safety-findings`: memory-safety defects are found, validated and scored as an ordinary class.

### Modified Capabilities

`vuln-class-focus` gains an ADDED "memory_safety vulnerability class" requirement (the selection/focus/exclusion contract), matching the established per-class pattern of `tempfile_race` and `terminal_escape`. The class identity, systems-language evidence contract and crash-gated proof posture stay in `memory-safety-findings`; they cite `hunt-stage` › "Every vulnerability class is huntable" and `adversarial-validation` › "Four-way verdict" rather than restating them.

## Non-goals

- A bug-kind taxonomy in the enum. Overflow, use-after-free and the rest stay in the finding's title and hypothesis.
- Language-specific rules beyond C and C++. Other systems languages fall back to the generic template.
- Fuzzing, binary analysis, crash deduplication.
- Proving a memory-safety finding (the `crash-input-proof` change) and an operator-supplied description of the defect (the `operator-brief` change).

## Impact

- **Schema**: one additive enum member. A scan that records the class does not load on a build without it.
- **Tests**: anything that counts classes or templates is derived from the enum where it can be; a test that hard-codes a count is updated with the class.
- **Cost**: a scan whose resolved focus excludes the class behaves exactly as today. Adding the member places it in the default all-classes focus (as `tempfile_race`/`terminal_escape` did), so a default scan gains the class and its hunter cost.
