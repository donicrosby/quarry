# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- The scan request (`StartScanRequest` in `src/quarry_server/schemas.py`) carries the repository, the target URL, the classes and the switches. Nothing carries operator knowledge.
- Target-controlled content reaches a prompt through one chokepoint: the prompt builder scrubs it and wraps it as target content, and the instruction envelope never holds it.
- Knowledge-base notes are injected into the hunt, gapfill and validate prompts by the context-injector seam (`src/quarry_plugins/context/kb_context.py`).
- A prompt that places untrusted text outside the target-content tags breaks a rule the agent harness already states.

## Goals / Non-Goals

**Goals:**

- What the operator knows reaches the roles that can use it, as evidence the model may weigh and never as an instruction it must follow.
- The brief is part of the scan's record. A rerun or a replay runs with the same brief.

**Non-Goals:**

- Deciding whether a brief is true.
- Per-role selection of documents.

## Decisions

1. **Brief documents are target-controlled content whoever supplied them.** An operator may paste a description from a bug tracker or a dataset. *Rejected:* trusting operator-supplied text as instructions.
2. **Bounded by default.** A size bound per document and a bound on the count, refused at submission with a message naming the bound. The planner picks the defaults and records them.
3. **One seam.** The brief is injected where knowledge-base context is injected today, through the same scrub and tag path. *Rejected:* a second prompt-assembly path for the brief.
4. **Stored on the scan.** The brief travels with the scan's persisted input and appears in its provenance.

## Risks / Trade-offs

- A long brief costs context on every turn that receives it. The bound is the control.
- A brief that names a defect steers the hunter toward it. That is the purpose, and the reason a run's provenance must show the brief.

## Open Questions

- Which roles receive the brief: hunt and prove only, or validation and gapfill too?
- Does the prove prompt's `description` variable take the brief, or is the brief separate context beside it?
