# Tasks: versioned-handoff-artifacts

## 1. Schema changes (pure data, no behaviour change)

- [x] 1.1 Add `HuntHandoff` Pydantic model to `src/quarry/schemas.py` with fields: — reconciled: schemas.py:1684 HuntHandoff frozen with all 13 fields; _empty_strings factories
  `id`, `scan_id`, `workspace_id`, `round_number`, `stage` (literal `"HUNT"`),
  `covered_scope_units`, `candidate_finding_ids`, `pending_task_ids`,
  `pending_task_count`,
  `open_hypotheses`, `scan_ordinal`, `artifact_version`, `created_at`.
  Use `ConfigDict(frozen=True)`. Add `_empty_*` factory helpers per existing
  convention.
  - [x] Verify: `uv run python -c "from quarry.schemas import HuntHandoff; print(HuntHandoff.model_json_schema())"` exits 0. — reconciled: python -c schema dump exit 0; 13 properties

- [x] 1.2 Add `scan_ordinal: int` and `artifact_version: int` fields to — reconciled: schemas.py:1354 CoverageLedger, :1680 ArchitectureDoc; both default 1
  `ArchitectureDoc` and `CoverageLedger`, defaulting to `1` so existing
  serialised records remain valid.
  - [x] Verify: unit test confirms `ArchitectureDoc(..., scan_ordinal=1, artifact_version=1)` round-trips through `model_dump_json` + `model_validate_json`. — reconciled: test_architecture_doc_and_ledger_stamps_round_trip passed

- [x] 1.3 Add `ARCHITECTURE_DOC = "architecture_doc"` and — reconciled: schemas.py:220-221 ArtifactKind.ARCHITECTURE_DOC/HUNT_HANDOFF defined
  `HUNT_HANDOFF = "hunt_handoff"` to `ArtifactKind` enum.
  - [x] Verify: `ArtifactKind.ARCHITECTURE_DOC` and `ArtifactKind.HUNT_HANDOFF` resolve. — reconciled: test_artifact_kinds_resolve passed; values architecture_doc/hunt_handoff

## 2. CoverageLedger routed through LocalArtifactStore

- [x] 2.1 Replace the direct `ledger_path.write_bytes(data)` in — reconciled: coverage.py:392 write_coverage_artifact -> LocalArtifactStore.put_json; ledger stamps
  `write_coverage_artifact` (`src/quarry_activities/coverage.py:258`) with a
  call to `LocalArtifactStore.put_json`. Pass `scan_ordinal` and
  `artifact_version` from the ledger. Rerouting the function also covers the
  second call site (`src/quarry_workflows/run_scan.py:3188`, local run path).
  - [x] Verify: existing coverage unit tests (`tests/unit/test_coverage*.py`) pass. — reconciled: tests/unit/test_coverage*.py: 72 passed

## 3. ArchitectureDoc to artifact store

- [x] 3.1 In recon synthesis (`src/quarry_activities/recon_synthesis.py`), after — reconciled: recon_synthesis.py:233 put_json ARCHITECTURE_DOC; artifact_ref_json in output
  building the ArchitectureDoc, persist it via `LocalArtifactStore.put_json` and
  return the `ArtifactRef` in the synthesis output.
  - [x] Verify: recon integration test confirms artifact file exists on disk after — reconciled: test_recon_synthesis_persists_versioned_architecture_doc_artifact passed
    synthesis.

- [x] 3.2 Widen `recon_synthesis_activity` (`src/quarry_activities/recon_synthesis.py:145`, — reconciled: recon_synthesis.py returns ReconSynthesisOutput; recon.py + run_scan.py unwrap it
  currently `-> ArchitectureDoc`) to also return the ArchitectureDoc `ArtifactRef`
  (result wrapper or tuple), updating the recon workflow call sites accordingly.
  - [x] Verify: `uv run pyright` clean on the amended activity and its callers. — reconciled: uv run pyright: 0 errors, 0 warnings

## 4. HuntHandoff production activity

- [x] 4.1 Create `write_handoff_artifacts` activity in a new or existing activity — reconciled: handoff.py:78 write_handoff_artifacts persists all three via LocalArtifactStore.put_json
  module (`src/quarry_activities/handoff.py`). It receives scan state (scan_id,
  workspace_id, round_number, covered units, existing findings, pending tasks,
  open hypotheses), builds three versioned artifacts, and persists each via
  `LocalArtifactStore.put_json`.
  - [x] Verify: unit test writes all three artifacts and confirms they appear on — reconciled: test_write_handoff_persists_all_three_with_stamps passed; kinds asserted
    disk with correct `ArtifactKind`.

- [x] 4.2 Wire `write_handoff_artifacts` into `RunScanWorkflow` at the end of each — reconciled: run_scan.py:2369 _write_round_handoff per round, before the HUNT stage checkpoint
  HUNT stage pass, after hunters complete but before advancing to the next stage.
  - [x] Verify: integration test confirms `HuntHandoff` artifact exists after a — reconciled: test_cold_start_resume passed; asserts hunt-handoff.json exists after scan
    scan completes HUNT.

## 5. Cold-start resume in RunScanWorkflow

- [x] 5.1 At HUNT stage entry, check for existing handoff artifacts in the — reconciled: run_scan.py:1200 resume loads artifacts, filters covered units, emits pending tasks
  artifact store. If `HuntHandoff` exists and the scan is a resume (not a fresh
  start), load ArchitectureDoc, CoverageLedger, and HuntHandoff; compute the
  set of already-covered scope units; emit only pending tasks.
  - [x] Verify: integration test kills a scan during HUNT, resumes it, and — reconciled: test_cold_start_resume passed; round.started task_count=0, skipped_covered_tasks=2
    confirms no duplicate hunter tasks are emitted.

- [x] 5.2 Emit a `hunt.resumed_from_artifacts` workflow event when cold-start — reconciled: run_scan.py:3975 event carries artifact_version, scan_ordinal, covered_units
  resume is triggered, carrying the `artifact_version` and `scan_ordinal` of the
  artifacts used.
  - [x] Verify: event appears in scan event stream after resume. — reconciled: test_cold_start_resume asserts the event and its payload (hypotheses=1)

## 6. Integration and regression gates

- [ ] 6.1 Add an integration test (`tests/integration/test_cold_start_resume.py`) — NOT DONE: test asserts no lost findings and no re-hunt; no duplicate-findings assertion
  that starts a scan, cancels it during HUNT, and resumes it from artifacts,
  asserting no duplicate findings, no lost findings recorded before the kill,
  and that covered units are not re-hunted.
  - [x] Verify: `uv run pytest tests/integration/test_cold_start_resume.py -v` green. — reconciled: 1 passed in 27.89s

- [x] 6.2 Run the full CI-equivalent gate battery: — reconciled: ruff/format/pyright clean; 3034 unit/golden passed; integration 316 passed, 8 RLIMIT_NPROC env-fail
  `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`,
  `uv run pytest -x -q`. Confirm zero regressions against the ~1850-test suite.
  - [ ] Verify: all gates green, `openspec validate versioned-handoff-artifacts --strict` exit 0. — NOT DONE: integration suite not all green; 8 sandbox tests fail on RLIMIT_NPROC=64 in this container

## 7. OpenSpec validation

- [x] 7.1 `npx openspec validate versioned-handoff-artifacts --strict` — clean exit. — reconciled: CLI 2.2.0 exit 0; 'Change versioned-handoff-artifacts is valid'; 0 warnings
  - [x] Verify: exit code 0, summary "Change 'versioned-handoff-artifacts' is valid." — reconciled: exit 0 with 'Change versioned-handoff-artifacts is valid'

## Notes

- The `scan_ordinal` counter is scoped to the target; `artifact_version` is scoped
  to (scan, artifact_type). Both start at 1. `scan_ordinal` SHALL be sourced from
  state durable across scans of the same target (persisted scan metadata or a DB
  sequence keyed by target identity) — per-scan workflow state cannot satisfy
  cross-scan monotonicity. `artifact_version` may be sourced from scan metadata
  or workflow state.
- Existing `CoverageLedger` records without `scan_ordinal`/`artifact_version`
  fields deserialise fine because Pydantic ignores extra fields on read and the
  new fields default to 1.
- Rejected from scope: git-diff adapter for artifact comparison (version stamps
  make this possible but it is deferred to a follow-up change).