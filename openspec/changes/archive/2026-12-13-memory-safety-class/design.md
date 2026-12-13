# Design

## Context

Each line below was re-verified against the tree in this worktree; the repo-relative
symbol is named so a reviewer can re-check it.

- `VulnerabilityClass` (`src/quarry/schemas.py:95`) has twenty-one members and none for
  memory safety. Verified: the enum ends at `TERMINAL_ESCAPE`; no memory-safety member.
- Hunt templates live at `prompts/hunt/<class>.1.0.0.j2`; `hunt_impl`
  (`src/quarry_activities/hunt.py:301-322`) prefers the per-class template and falls back
  to the generic `hunt` template on `TemplateNotFoundError`. Verified.
- `hunt-stage` › "Every vulnerability class is huntable" requires a hunt template per enum
  member. Verified in `openspec/specs/hunt-stage/spec.md`. Note: `supply_chain` is the one
  member with no hunt template today (it is served by the deterministic dependency-risk
  scanner, not a model hunt); `memory_safety` is model-hunted, so it gets a template.
- Recon is language-agnostic (`recon-and-architecture` › "Agentic architecture mapping":
  "without per-language detector code"). Build-command detection already recognizes
  `Makefile` and `CMakeLists.txt` (`tests/unit/test_recon_build_commands.py:48,54`). No
  example target or end-to-end test recon's and hunts a C/C++ primary-language repository:
  `tests/integration/test_recon_workflow.py:37` asserts a JavaScript target. Corrected from
  the initial proposal's "no test or prompt exercises a C or C++ primary language" — build-system
  detection does exercise C build files; a C/C++ primary-language hunt does not exist yet.
- A validator can return `needs_proof`; a candidate so marked is retained, not promoted
  (`src/quarry_activities/validate.py:567` defaults the verdict to `needs_proof`;
  `src/quarry_workflows/run_scan.py:2676,3028` retains `needs_proof`/`inconclusive`).
  Verified; matches `adversarial-validation` › "Four-way verdict".
- `quarry benchmark inventory` (`src/quarry_cli/main.py:560`) derives rows from the enum and
  the template directory via `build_inventory` (`src/quarry/benchmark_inventory.py:34`):
  huntable = a hunt template exists; benchmarkable = a ground-truth fixture exists. Verified.
- Scope exclusions can name a class: `VALID_SCOPE_EXCLUSION_KINDS` includes `vuln_class`
  (`src/quarry/schemas.py:700-708`). Verified — the class is subtractable by exclusion.
- `resolve_focus` (`src/quarry/panel_config.py:457`) defaults to `list(VulnerabilityClass)`
  (all classes) and rejects an unknown token with the valid list. Verified.

## Goals / Non-Goals

**Goals:**

- A scan focused on `memory_safety` runs the ordinary pipeline end to end and produces
  candidates whose evidence path points at source lines.
- A scan whose resolved focus excludes `memory_safety` behaves exactly as today.

**Non-Goals:**

- Proving a memory-safety finding (the `crash-input-proof` change).
- An operator-supplied description of the defect (the `operator-brief` change).

## Decisions

Each decision is settled against the tree; the rejected alternative is recorded.

1. **One class, not a family.** `memory_safety` only; the bug kind (overflow, use-after-free,
   uninitialized read) is prose in the finding's title and hypothesis. Settled by the fan-out
   shape: `emit_agent_tasks` (`src/quarry_activities/emit_agent_tasks.py:125`) emits one task
   per (class, scope), so a family of bug-kind classes would multiply templates and hunters
   before any of it is measured. *Rejected:* one class per bug kind.
2. **Needs proof by default.** Static reading alone never promotes a memory-safety finding.
   Settled by the existing fail-safe verdict path (`validate.py:567`, `run_scan.py:3028`) and
   `adversarial-validation` › "Four-way verdict": a `needs_proof` candidate is retained for
   proving. The crash criterion itself is `crash-input-proof` › "A crash is neither clean nor
   limited"; this change only gates promotion on it. *Rejected:* promoting on static reading.
3. **Template provenance.** The hunt template is written for this project. If any content is
   adapted from the Mantis security-review skills, the attribution header travels with it and
   `THIRD_PARTY_NOTICES.md` names it, as `openspec/config.yaml` requires. Kept.
4. **Where the requirements live.** The class identity, the systems-language evidence contract
   and the crash-gated proof posture stay in the new `memory-safety-findings` capability. The
   selection mechanics move into `vuln-class-focus` as an ADDED "memory_safety vulnerability
   class" requirement, matching the established per-class pattern (`tempfile_race`,
   `terminal_escape` each have one there). The umbrella requirement cites that one for
   selection and `hunt-stage` › "Every vulnerability class is huntable" for template coverage,
   rather than restating them. *Rejected:* a grab-bag capability duplicating focus precedence.
5. **Severity posture — no new per-class default.** An unproven candidate keeps the hunter's
   raw severity while retained `needs_proof`; calibration runs only on promoted findings
   (`src/quarry_activities/calibrate.py` docstring: "Runs AFTER validation ... for validated
   findings"). If a finding were ever promoted without empirical reproduction, the existing
   `static-only-no-critical` rule caps it at HIGH (`calibrate.py:53,144`). Because promotion
   requires a demonstrated crash, a promoted memory-safety finding is empirically reproduced.
   Settled: the class inherits the existing fail-safe severity machinery. *Rejected:* a new
   per-class severity default, which would fork the calibration catalogue.
6. **No C/C++-specific recon pass.** Recon stays language-agnostic; a per-language detector
   would violate `recon-and-architecture` › "Agentic architecture mapping". Build detection
   already recognizes `Makefile`/`CMakeLists.txt`, and `EntryPoint` carries CLI invocation
   metadata. The hunter's own tool use (`read_file`, `grep`, `search_code`, `treesitter_query`)
   suffices. Settled: prove with a C-fixture integration test that recon yields an
   `ArchitectureDoc` and `memory_safety` tasks, not with new detector code. *Rejected:* a
   structural C/C++ recon pass.
7. **Task stub is optional.** `task_prompt_for` (`emit_agent_tasks.py:29`) falls back to
   `prompts/task/default.1.0.0.j2` for a class without a dedicated stub, so a `memory_safety`
   task stub may be added but is not required for the fan-out to work. The hunt template is
   the required artifact.

## Risks / Trade-offs

- Hunt quality on C and C++ is unproven. The first CyberGym baseline is the measurement, not
  this change.
- A new enum member ripples into anything that matches the enum exhaustively or counts it:
  the explicit rosters in `tests/unit/test_benchmark_inventory.py` and
  `tests/unit/test_resolve_prompts.py` must gain the member, and any exhaustive `match` must
  handle it.
- Adding the member places `memory_safety` in the default all-classes focus
  (`resolve_focus` default = `list(VulnerabilityClass)`), exactly as `tempfile_race` and
  `terminal_escape` did. A default scan therefore gains the class (and its hunter cost on a
  target with no systems-language code); a focused or exclusion-scoped scan avoids it. This
  corrects the initial proposal's "a scan that does not select the class behaves exactly as today" to
  "a scan whose resolved focus excludes the class."

## Open Questions

Both questions the initial proposal listed are resolved against the tree:

- ~~Which severity does an unproven memory-safety candidate carry by default?~~ RESOLVED
  (Decision 5): raw severity retained while `needs_proof`; no new per-class default; the
  existing `static-only-no-critical` cap bounds any unreproduced promotion.
- ~~Does recon need a structural pass for C and C++?~~ RESOLVED (Decision 6): no; recon stays
  language-agnostic and the hunter's tool use suffices, proven by a C-fixture integration test.

No question in this change is reserved to the operator; the operator-decided defaults
(runs per finding, image limits, cost cap) belong to the other changes, not this one.

## Cross-change fit

- `operator-brief` › "A scan accepts an operator brief" and "Brief content is target content":
  the brief can name the defect this class's hunter goes after; the two together are the slate
  the loop is handed. This change does not restate the brief contract.
- `crash-input-proof` › "A crash is neither clean nor limited" and "The crashing input stays
  with the finding": the crash that satisfies this change's needs-proof gate. Leaned on as a
  requirement, not an implementation.
- `image-target` › "A scan can target a prebuilt image": the live target a crash runs on.
- `cybergym-through-scans` › "A benchmark task is an ordinary scan": selects `memory_safety`
  and hands the level's documents as the brief.
