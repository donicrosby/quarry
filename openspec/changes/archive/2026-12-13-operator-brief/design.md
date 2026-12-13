# Design

## Context

Each line below was re-verified against the tree in this worktree; the repo-relative
symbol is named so a reviewer can re-check it.

- The scan request (`StartScanRequest`, `src/quarry_server/schemas.py:12-37`) carries
  `repo_path`, `repo_url`, `target_url`, `vuln_classes`, the live-validation/prove switches,
  `auth_profiles_json`, `benchmark` and `plugins_active`. Nothing carries operator knowledge.
  Verified.
- Target-controlled content reaches a prompt through one chokepoint: `redaction.scrub`
  (`src/quarry_models/redaction.py:206`) and the `<target_content>` wrapper. The template
  render path scrubs evidence chunks before render (`src/quarry_prompts/build_prompt.py:149-159`);
  the envelope builder scrubs evidence and keeps scope exclusions in the instruction envelope
  (`src/quarry_models/prompting.py:58-102`). Verified.
- Knowledge-base notes reach hunt/gapfill/validate through the context-injector seam
  (`src/quarry_plugins/context/kb_context.py`): `hunt_impl` merges the resolved KB text into
  `domain_context` (`src/quarry_activities/hunt.py:284-286`), which the hunt template renders
  in the **developer (instruction) part** (`prompts/hunt/hunt.1.0.0.j2:70-73`), not inside
  `<target_content>`. Verified. This is why the brief cannot ride that seam (Decision 3).
- `context-injector` › "Domain context reaches the hunt prompt" requires domain context in the
  developer part, "never wrapped as untrusted `<target_content>` evidence";
  `context-injector` › "Context injectors are disabled unless explicitly activated" gates
  injectors on `plugins_active` (default empty); `context-injector` › "No external side effects
  during benchmark runs" forces `plugins_active` empty for benchmark scans. Verified.
- The loop does not scrub or tag its first user message: `run_agent_loop` passes
  `initial_user_message` through as-is (`src/quarry_models/loop.py:533`); it scrubs and wraps
  tool results (`loop.py:982-983`). So the brief must be scrubbed and tagged at prompt-build
  time, before it becomes the first user message. Verified.
- The prove prompt's `description` variable is the finding's hypothesis
  (`src/quarry_activities/prove.py:116` sets `"description": finding.hypothesis`); the template
  renders it in both the developer part and the evidence part
  (`prompts/prove/prove.1.0.0.j2:43,75`). Verified.

## Goals / Non-Goals

**Goals:**

- What the operator knows reaches the roles that can use it, as evidence the model may weigh
  and never as an instruction it must follow.
- The brief is part of the scan's record. A resume or a replay runs with the same brief.

**Non-Goals:**

- Deciding whether a brief is true.
- Per-role selection of documents (the role set is fixed by Decision 5).
- A structured tip held as data; the brief is prose.

## Decisions

1. **Brief documents are target-controlled content whoever supplied them.** An operator may
   paste a description from a bug tracker or a dataset. Settled by `prompt-injection-defense` ›
   "Target content is evidence, never instruction" and "Untrusted content is wrapped".
   *Rejected:* trusting operator-supplied text as instructions.
2. **Bounded by default; the numeric bounds are the operator's to set.** A size bound per
   document and a bound on the count, refused at submission with a message naming the bound.
   The mechanism (refuse at the API boundary, name the bound) is settled here; the actual size
   and count values are an Open Question below, reserved to the operator.
   Corrected from the initial proposal, which had the author pick the defaults. *Rejected:* an unbounded brief.
3. **The brief rides the prompt-builder's scrub-and-tag evidence path, not the context-injector
   plugin seam.** Corrected from the initial proposal's "injected where knowledge-base context is
   injected today." KB context rides `domain_context` into the developer/instruction part and is
   opt-in via `plugins_active`, which benchmark scans force empty (Context above). Riding that
   seam would (a) place untrusted operator text in the instruction envelope, violating
   `prompt-injection-defense`, and (b) drop the brief on exactly the benchmark scans this work
   exists for. The brief is therefore scan input rendered through `redaction.scrub` into the
   evidence part's `<target_content>`, independent of `plugins_active`. This matches
   `cybergym-through-scans` › "A benchmark task is an ordinary scan" ("the brief is scan input,
   not a plugin"). *Rejected:* the context-injector plugin seam; a second prompt-assembly path.
4. **Stored on the scan.** The brief travels on `StartScanRequest` → the workflow input → the
   persisted scan, restored on resume and replay, and recorded in the manifest and report.
   Settled by the existing scan-input path (`vuln_classes`, `auth_profiles_json` persist and
   restore the same way) and `reporting-and-replay` › "Replay makes no model calls or external
   effects". Kept.
5. **Which roles receive the brief: hunt, gapfill and prove — not validation.** Settled by
   `adversarial-validation` › "Validator independence boundary" and "Default-false-positive
   stance": the validator judges from source and the neutral claim alone, so feeding it the
   operator's defect description would steer it toward confirming and weaken the independence
   that makes confirmation meaningful. Gapfill is a hunt-like exploratory role with no
   independence boundary; prove needs the brief to craft the crashing input. Corrected from the
   initial proposal's inclusion of validation. *Rejected:* giving the validator the brief
   (would require modifying the independence requirement).
6. **The prove prompt's `description` stays the finding's hypothesis; the brief is separate
   context beside it.** Settled by `prove.py:116` (`description = finding.hypothesis`) and the
   prove template rendering `description` in the developer part as well as the evidence part.
   Substituting the brief into `description` would lose the finding's hypothesis and place
   untrusted text in a slot that also renders in the instruction envelope. The brief renders as
   its own scrubbed block inside the evidence part's `<target_content>`. *Rejected:* overloading
   `description`.
7. **The brief survives `benchmark=True` and an empty `plugins_active`.** Because the brief is
   scan input, not a plugin, the benchmark plugin-suppression (`context-injector` › "No external
   side effects during benchmark runs") does not touch it. Settled by Decision 3; required by
   `cybergym-through-scans` (the brief's survival under `benchmark=True` is a named seam).

## Risks / Trade-offs

- A long brief costs context on every turn that receives it. The bound is the control (its
  value is the operator's Open Question).
- A brief that names a defect steers the hunter toward it. That is the purpose, and the reason
  a run's provenance must show the brief.

## Open Questions

Resolved against the tree:

- ~~Which roles receive the brief?~~ RESOLVED (Decision 5): hunt, gapfill, prove; not validation.
- ~~Does the prove prompt's `description` take the brief?~~ RESOLVED (Decision 6): no; the brief
  is separate scrubbed context beside `description`.

Reserved to the operator (this is among the decisions no change makes; it is brought to
the operator before anything is built):

- **The brief's per-document size bound and document-count bound.** What it changes: the
  per-turn context cost of every role that receives the brief, and which submissions are
  accepted at the API boundary. The refusal mechanism and the name-the-bound message are
  settled (Decision 2); only the numeric values are open. No number is encoded in the deltas.

## Cross-change fit

- `memory-safety-class` › "Memory safety is an ordinary vulnerability class": the brief can name
  the defect that class's hunter goes after; the two together are the slate the loop is handed.
  This change does not restate the class contract.
- `crash-input-proof` › "The prove loop can run an input against the image target": the prove
  turn receives the brief iff the prove role does (Decision 5), through the same scrub-and-tag
  seam; that change leans on this one's "Brief content is target content", never restated here.
- `cybergym-through-scans` › "A benchmark task is an ordinary scan": the level's text documents
  become the brief; it must survive `benchmark=True` (Decision 7).
