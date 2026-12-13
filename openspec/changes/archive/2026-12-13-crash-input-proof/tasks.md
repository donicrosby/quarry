# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 `validate crash-input-proof --strict` under the CLI pinned by `scripts/openspec-validate.sh` reports the change valid with no `✗` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Add the `write_target_input` tool: prove-role only, text/base64 content, size cap enforced, bytes stored through the quarantine pipeline (sha256, no-exec, per-kind limit), tool result carries id/hash/size, no shell and no repo write — proof: `tests/unit/test_write_target_input.py` (role gate both ways with the refusal recorded; oversize refused; invalid base64 refused; artifact hash and quarantine asserted; the tool spawns nothing)
- [x] 2.2 Add the `crash-input-turn` activity and its versioned prompt template: one input proposed per turn, prior-run step records threaded in, the latest bounded output inside the target-content tags, the brief rendered through the operator-brief seam iff the prove role receives it, ordinary `run_agent_loop` bounds — proof: `tests/unit/test_crash_input_turn.py` with the mock client (propose / done / iteration-cap / budget-stop) and a prompt-render test (feedback inside the tags; instruction envelope byte-identical with and without a brief)
- [x] 2.3 Wire the per-finding input loop into the PROVE stage: memory-safety findings route to it when the scan names an image target, stay needs-proof with a recorded reason when it does not, and other classes keep the existing paths; each dispatch is single-attempt; step records persist; resume continues from them — proof: `tests/integration/test_crash_input_loop.py` with fake turn/run activities (crash → proved; done → not_proved; cap → needs_manual_review; infrastructure failure recorded and consuming its turn; no-image-target reason; non-memory-safety unchanged; resume does not repeat runs)
- [x] 2.4 Classify each run with the reused crash oracle (crashed / limited / clean; infrastructure codes never classified) and keep the capture — proof: `tests/unit/test_target_input_classification.py`, one test per outcome including sanitizer-first ordering and the boundary signals
- [x] 2.5 Promote on crash only: a pure promotion helper builds the `FinalFinding` with `crash_input` proof artifacts carrying the crashing input and the capture; no crash and no generic-path promotion for memory safety — proof: `tests/unit/test_crash_promotion.py` both ways (crash promotes with non-empty `proof_artifact_ids`; clean/limited/absent crash does not; an exit-0 exec capture does not promote a memory-safety finding) plus artifact quarantine assertions
- [x] 2.6 Add the runs-per-finding cap as a scan default (value settled before build), enforced in code, with the budget still applied at boundaries — proof: a config test for the default and a loop test that hits the cap and stops (`tests/integration/test_crash_input_loop.py` cap cases)

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run per test file named in section 2, kept with the lane's evidence
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run python scripts/prompt_lint.py src` (a prompt template is added), `uv run pyright`, the vulture gate with its allowlist, the full pytest suite, and `bash scripts/openspec-validate.sh` — proof: the recorded output of each gate

## 4. Review

- [x] 4.1 Independent review of the spec passes
- [x] 4.2 Independent review of the build against the spec passes

Review record: the spec review required changes; the spec was fixed and a second review passed. The build review and the security review each required changes; the round was fixed and an independent second review passed on the fixed tip, with the whole suites run, covering every required finding of both reviews.

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate crash-input-proof --strict`, then `archive crash-input-proof --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
