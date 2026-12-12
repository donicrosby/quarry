# Proposal: Split the six overlong main-spec requirements

## Why

Six main specs each carry one requirement whose prose exceeds the ~500-character limit
the store enforces, so `validate --specs --strict` fails on exactly those six
requirements and a clean `validate --all --strict` is impossible until they are
restated. The fix is to split each overlong requirement into a small set of
property-named requirements whose bodies stay under the limit, moving enumerations and
examples into scenarios, without adding, dropping, or re-meaning any obligation.

## What Changes

One change, `overlong-requirement-split`, carrying a `## REMOVED Requirements` +
`## ADDED Requirements` delta for each of six capabilities. Each overlong requirement is
removed whole (header, prose, every scenario, copied verbatim from the main spec) and
replaced by two to four requirements named for the property they guarantee:

| Capability | Removed requirement | Replacement requirements |
|---|---|---|
| adversarial-validation | Negative-constraint checklist verdict | Fixed catalogue of false-positive constraints; Checklist verdict records one outcome per constraint |
| agent-harness | Malformed output is repaired, not crashed | Malformed model output is repaired within bounded retries; Non-parse provider failures burn an iteration |
| agentic-dynamic-validation | Agentic corroboration of a candidate against the live target | Live corroboration of validated candidates; Per-class dynamic-validation prompting |
| coverage-loop-early-stop | Rising-bar finding-yield stop criterion | Finding-yield plateau stops the coverage loop; Round yield is measured as the deduplicated-finding delta; Yield bar rises with the accumulated finding count; Yield stop is additive to the existing stop criteria |
| loop-invocation-provenance | Loop invocations carry per-part provenance hashes | Loop invocations carry rendered-prompt provenance; Provenance is constant and stamped on every turn; Provenance is supplied by the activity, not recomputed |
| scan-prompt-persistence | A full scan persists the seed prompt of each agentic task | Byte-storing scans persist and link each task's seed prompt; Prompt storage uses the guarded store_prompt helper |

All fourteen existing scenarios are carried verbatim under the requirement that keeps
their subject. Six new scenarios carry moved enumerations and give a testable case to
obligations that otherwise had none. Every replacement body is at most 411 characters
and states its SHALL / SHALL NOT obligations. Original sentences are kept word-for-word;
the only body edits are three clarifications of a dangling pronoun antecedent, recorded
in `design.md`. No code changes; no behavior changes.

## Impact

- Specs: the six capabilities above. After the change is archived through the CLI,
  `validate --specs --strict` passes all six and no other spec is touched.
- No source, test, prompt, or config changes.
- The open-model attribution in the agent-harness repair rationale (Qwen, DeepSeek,
  Kimi via Chutes) is preserved verbatim, as the store's rules require.

## Sweep of the old requirement names

`git grep -n` for each old header's distinctive words across `openspec/`, `src/`,
`tests/`, `docs/`, `prompts/`. Every hit and its disposition. Archived changes are cited
by change-id (their directories are historical records and are never edited).

### Negative-constraint checklist verdict
- `openspec/specs/adversarial-validation/spec.md` — the requirement itself; REMOVED here.
- `src/quarry_models/checklist.py:1` — module docstring names the old header. Spec-only
  change cannot edit source; left unchanged and reported as a deviation.
- Archived `candidate-precision-and-calibration` delta/design/tasks — historical; unchanged.
- Generic "checklist verdict" prose (archived tasks, `src/quarry_models/checklist.py:23`,
  `tests/unit/test_checklist_verdict.py:1`) does not name the header; unchanged.

### Malformed output is repaired, not crashed
- `openspec/specs/agent-harness/spec.md` — the requirement itself; REMOVED here.
- No other hit. The active `per-agent-durable-logs` change references the `agent-harness`
  capability generically (ADDED requirements), not this header; unaffected.

### Agentic corroboration of a candidate against the live target
- `openspec/specs/agentic-dynamic-validation/spec.md` — the requirement itself; REMOVED here.
- Same file, Purpose ("that agentic corroboration") — descriptive concept reference; the
  replacement still defines live corroboration, so it remains true; unchanged.
- Archived `agentic-dynamic-validation` design/spec — historical; unchanged.

### Rising-bar finding-yield stop criterion
- `openspec/specs/coverage-loop-early-stop/spec.md` — the requirement itself; REMOVED here.
- Same file, Purpose and the neighbouring requirements "Configurable yield threshold with
  disable", "Finding-plateau stop reason is observable", "Deterministic stop evaluation"
  ("the rising-bar stop criterion", "the rising-bar criterion", "the yield-bar
  computation") — descriptive concept references, not header citations. The rising-bar
  criterion remains defined by the four replacement requirements, so these stay true;
  no MODIFIED block is needed and they are left unchanged.
- `docs/config-inventory.md:208` and `docs/decisions/adr-022-iterative-coverage-loop.md:71`
  — describe the rising-bar early stop / amendment; the behavior is unchanged, so they
  remain true; unchanged.
- `src/quarry/panel_config.py:232`, `src/quarry_workflows/run_scan.py:390,1232,1407`,
  `src/quarry_workflows/coverage_loop.py:117,122` — code comments describing the rising-bar
  rule; behavior unchanged, remain true; spec-only change leaves them unchanged.
- `tests/unit/test_coverage_loop_yield_bar.py:1` — test docstring pins the old header
  verbatim. Spec-only change cannot edit tests; left unchanged and reported as a deviation.
- `tests/integration/test_iterative_coverage_loop.py:590`,
  `tests/unit/test_coverage_yield_threshold_config.py:1`,
  `tests/unit/test_finding_plateau_reporting.py:1` — name the concept or sibling
  requirements/change, not this header; unchanged.
- Archived `coverage-loop-rising-bar-stop` proposal/spec/tasks — historical; unchanged.

### Loop invocations carry per-part provenance hashes
- `openspec/specs/loop-invocation-provenance/spec.md` — the requirement itself; REMOVED here.
- `docs/prompt-registry.md:21` ("the per-part provenance hashes are always written") —
  descriptive; the hashes are still carried, remains true; unchanged.
- `openspec/specs/agentic-dynamic-validation/spec.md:70` — a scenario THEN referencing
  "non-empty per-part provenance hashes" (the hashes, not this header); remains true; unchanged.
- Archived `loop-path-prompt-provenance` and `agentic-dynamic-validation` deltas —
  historical; unchanged.

### A full scan persists the seed prompt of each agentic task
- `openspec/specs/scan-prompt-persistence/spec.md` — the requirement itself; REMOVED here.
- Archived `full-scan-prompt-storage` delta — historical; unchanged.

## Non-goals

- No code or test edits. Two docstrings still name an old header verbatim
  (`src/quarry_models/checklist.py:1`, `tests/unit/test_coverage_loop_yield_bar.py:1`);
  they are reported as deviations and left for a later code change, since this change is
  spec-only.
- No rewrite of concept-level references that remain true after the split (the
  "rising-bar" descriptions in neighbouring requirements, docs, and code comments, and the
  "agentic corroboration" / "per-part provenance hashes" prose above).
- No archive here; the change is archived through the CLI when it lands.