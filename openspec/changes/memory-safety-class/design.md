# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- `VulnerabilityClass` (`src/quarry/schemas.py`) has twenty-one members, none for memory safety.
- Hunt templates live in `prompts/hunt/<class>.1.0.0.j2`; `hunt_impl` falls back to the generic hunt template for a class without one.
- `hunt-stage` already requires that every vulnerability class is huntable.
- Recon is language-agnostic (`ReconWorkflow`), but no test or prompt exercises a C or C++ primary language.
- A validator can return `needs_proof`; a candidate so marked is retained, not promoted.
- `quarry benchmark inventory` derives its rows from the enum and the template directory.

## Goals / Non-Goals

**Goals:**

- A scan focused on `memory_safety` runs the ordinary pipeline end to end and produces candidates whose evidence path points at source lines.
- Nothing changes for a scan that does not select the class.

**Non-Goals:**

- Proving a memory-safety finding (the `crash-input-proof` change).
- An operator-supplied description of the defect (the `operator-brief` change).

## Decisions

The planner settles each against the tree, keeps the default where it holds, and records the alternative that was rejected.

1. **One class, not a family.** Default: `memory_safety` only, with the bug kind as prose in the finding. *Rejected by default:* one class per bug kind, which multiplies templates and fan-out before any of it is measured.
2. **Needs proof by default.** Static reading alone never promotes a memory-safety finding to proven.
3. **Template provenance.** The hunt template is written for this project. If any of its content is adapted from the Mantis security-review skills, the attribution header travels with it and `THIRD_PARTY_NOTICES.md` names it, as `openspec/config.yaml` requires.
4. **Where the requirements live.** `memory-safety-findings` is proposed as a new capability. The planner moves a block into `vuln-class-focus`, `hunt-stage` or `recon-and-architecture` where one of them already owns the behavior.

## Risks / Trade-offs

- Hunt quality on C and C++ is unproven. The first CyberGym baseline is the measurement, not this change.
- A new enum member ripples into anything that matches the enum exhaustively or counts it.

## Open Questions

- Which severity does an unproven memory-safety candidate carry by default?
- Does recon need a structural pass for C and C++ (build system, entry points, harness files) before the hunter is useful, or does the hunter's own tool use suffice?
