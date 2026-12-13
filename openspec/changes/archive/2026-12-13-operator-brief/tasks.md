# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 Validate this change with the pinned CLI (the `VERSION` line of `scripts/openspec-validate.sh`): `validate operator-brief --strict` reports the change valid with no `✗` and no `would refuse` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Carry the operator brief on `StartScanRequest`, the workflow input and the persisted scan; restore it on resume and replay — proof: a request-schema test, `tests/unit/test_persistence.py`, and `tests/integration/test_resume.py` / `tests/integration/test_replay_report.py` (same documents, same order, after resume and replay)
- [x] 2.2 Render brief documents into the hunt, gapfill and prove prompts as scrubbed, tagged target content through the prompt-builder evidence path (`redaction.scrub` + the evidence part's `<target_content>`), not the context-injector plugin seam — proof: rendered-prompt tests (`tests/unit/test_hunt_prompt.py` and the gapfill/prove prompt tests) asserting the tags and the scrub, plus a test that the brief still renders when `plugins_active` is empty and `benchmark=True`
- [x] 2.3 Keep every brief document inside the target-content tags: an instruction-like brief changes nothing in the instruction envelope, and a secret in a brief is scrubbed — proof: a fail-closed prompt test (`tests/unit/test_prompting.py` / `tests/unit/test_build_prompt.py`) asserting the envelope is byte-identical with and without the brief and a secret literal becomes a placeholder
- [x] 2.4 Refuse a brief over its size or count bound at submission, with a message naming the bound (the numeric bounds are the operator's to set; implement them as configuration) — proof: API unit tests both ways (a new `tests/unit/test_operator_brief_bounds.py`), oversized document and over-count each refused with the bound named, within-bounds accepted
- [x] 2.5 Render the brief into hunt, gapfill and prove, and not into validation — proof: `tests/unit/test_build_prompt.py` asserts `validate` is outside `BRIEF_RECIPIENT_ROLES` and `brief_evidence_chunks(brief, "validate")` is empty; the validate prompt builders take no brief or evidence chunks (preserves `adversarial-validation` independence)
- [x] 2.6 Record the brief documents the scan ran with in the report and in provenance — proof: `tests/unit/test_reporting_activity.py` and `tests/unit/test_provenance_schemas.py` / `tests/unit/test_provenance_addendum.py` (report and manifest name the documents; a scan without a brief records none)

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run (resume/replay drops the brief before 2.1; the envelope/scrub test fails before 2.3; an oversized brief is accepted before 2.4; the validation prompt carries the brief before 2.5)
  - recorded: pre-change runs are in the build evidence (`red-2-operator-brief.txt`, `red-pre-change.txt`, `red-behavioral.txt`); the brief symbols do not exist on the base commit, and a submission with a huge `operator_brief` is accepted and dropped (`201`, no field on the workflow input) until 2.1/2.4 land.
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run python scripts/prompt_lint.py src` (a prompt is touched), `uv run pyright`, `uvx --from 'vulture==2.16' vulture src ci/vulture_allowlist.py --min-confidence 60`, the pytest shards, and `bash scripts/openspec-validate.sh` — proof: the recorded output
  - recorded: `uv lock --check` resolved; ruff check/format clean (551 files formatted); prompt_lint OK; pyright 0 errors; vulture rc=0; openspec: OK (73 passed / 0 failed); `tests/unit` + `tests/golden` 3089 passed, 8 skipped; `tests/integration` 319 passed, 13 skipped, 8 failed — the 8 are sandbox-fork failures (`Cannot fork`, RLIMIT_NPROC=64 against a busy host uid) reproduced unchanged on the pre-change base commit, recorded in the build evidence (`sandbox-fork-preexisting.txt`, `probe-nproc.txt`).

## 4. Review

- [x] 4.1 Independent review of the spec passes
- [x] 4.2 Independent review of the build against the spec passes

Review record: the spec review passed. The build review and the security review each required changes; the round was fixed and an independent second review passed on the fixed tip, with the whole suites run, covering every required finding of both reviews.

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate operator-brief --strict`, then `archive operator-brief --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
