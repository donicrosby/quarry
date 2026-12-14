# Tasks

## 1. Spec authoring (landed with the spec commit)

- [x] 1.1 Author the change through the pinned CLI (`openspec new change
  readable-workflow-ids`; each artifact at the path its `instructions` returns): the
  two deltas, the proposal and the design. Proof: the files exist under
  `openspec/changes/readable-workflow-ids/`; both deltas are `## ADDED Requirements`,
  and each names the other's requirement.

## 2. Spec verification (landed with the spec commit)

- [x] 2.1 Strict validate and gate: `validate readable-workflow-ids --strict` prints
  the change valid with no `✗` and no `would refuse`; `bash scripts/openspec-validate.sh`
  prints `openspec: OK`. Proof: the validate and gate output in the evidence bundle.
- [x] 2.2 Prove the fold in a scratch copy outside the worktree (clock pinned to UTC):
  archive with the pinned CLI, then `validate --specs --strict` clean; each new
  requirement appears exactly once in its capability and nothing else changed. Proof:
  the fold rehearsal logged in the evidence bundle.

## 3. Build (test-first)

- [x] 3.1 Failing tests first, red on the pre-change tree (the red proof): unit tests
  for the id functions and integration tests for the start sites, resume→status→cancel,
  the old scan, and the inverse. Proof: the red run recorded; green after the build.
- [x] 3.2 The pure id module `src/quarry_workflows/ids.py`: `scan_workflow_id`,
  `test_workflow_id`, `resume_workflow_id`, `without_resume_suffix`,
  `scan_id_from_workflow_id`, `slugify_label`. Proof: unit tests for the formats, the
  slug rule, and the inverse on prefixed, resumed, bare and foreign ids.
- [x] 3.3 The three start sites use the format functions (`start_scan`,
  `start_diff_scan`, `resume_scan` in `src/quarry_server/routers/scans.py`). Proof:
  integration tests describe `quarry-scan-` / `quarry-test-` handles after
  `POST /scans`, `POST /scans/diff`, and a benchmark start.
- [x] 3.4 Record the current workflow id: `workflow.info().workflow_id` in the
  `create_scan_if_missing` metadata of `run_scan.py` and `diff_scan.py`; the resume
  handler records the resumed id via `update_scan_metadata`. Proof: tests assert the
  scan row's `metadata["workflow_id"]`.
- [x] 3.5 One resolution path for status and cancel (`_current_workflow_id` in
  `src/quarry_server/routers/scans.py`). Proof: the resume→status→cancel integration
  test reaches the resumed run; the old-scan test still addresses the scan id.
- [x] 3.6 The workflow fallback derives the scan id through the inverse
  (`src/quarry_workflows/run_scan.py:597`). Proof: a direct-start test with a prefixed
  workflow id and no `RunScanInput.scan_id` keys artifacts by the derived scan id.
- [x] 3.7 The label on the request and the client: `StartScanRequest.benchmark_label`
  and `QuarryClient.start_scan(benchmark_label=...)`. Proof: tests assert the field
  round-trips and the id carries the slug; a missing label falls back, never refuses.
- [x] 3.8 The harness passes its label: `quarry benchmark local` sends
  `benchmark_label="local"`. Proof: a test asserts the start request carries the label;
  the id's formation from a label is proven on the server path (a benchmark start's
  handle is `quarry-test-{label}-{scan id}`).
- [x] 3.9 Whole suites green: all of `tests/unit` and `tests/golden`, then all of
  `tests/integration` serially, on the build tip; counts recorded. Proof: the full-suite
  output.

## 4. Review

- [x] 4.1 Independent review of the spec passes.
  Review record: the spec review requested one change (the design must state the
  benchmark flag's second effect); an independent second review passed on the fixed tip.
- [x] 4.2 Independent review of the build passes.
  Review record: the build review passed on the build tip with nits only (one proof
  sentence overstated, reworded above; a design-documented status window before a
  labeled run's first persist; one load-sensitive timing test in an untouched file).

## 5. Landing

- [x] 5.1 Archive through the CLI: `validate readable-workflow-ids --strict`, then
  `archive readable-workflow-ids --yes` (clock pinned to UTC);
  `bash scripts/openspec-validate.sh` prints `openspec: OK`; each new requirement
  appears exactly once in its capability. Proof: the archive line and the gate output.
  Landing record: strict validate clean; archived as `2026-12-14-readable-workflow-ids`
  (two requirements added, one to each capability); the gate output is in the landing's
  evidence.
- [x] 5.2 The instruction-file row named in design.md is applied under the approval
  flow for instruction files. Proof: the commit that adds the row, or a deviation note.
  Landing record: the row is applied under "Temporal rules" in the commit that follows
  the archive commit.
