# Tasks

## 1. Author and verify the spec

- [x] 1.1 Flesh out this change against the tree: re-verify every line the design cites, settle each decision and each open question, and expand the deltas — proof: the files in this change directory, each cited symbol present in `src/` or `tests/`
- [x] 1.2 `validate image-target --strict` under the CLI pinned by `scripts/openspec-validate.sh` reports the change valid with no `✗` — proof: the validator's output line for this change
- [x] 1.3 `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the gate's output on the authored tree
- [x] 1.4 Prove the fold in a scratch copy outside the worktree: archive this change with the pinned CLI, then `validate --specs --strict` clean; each new requirement appears exactly once and nothing else changed — proof: the recorded scratch-fold output

## 2. Build

- [x] 2.1 Add `ImageTargetSpec` (image reference, run command with exactly one `{input}` placeholder, time/memory/output limits, network posture defaulting off) to `StartScanRequest`, `RunScanInput` and the persisted scan record, with scan-defaults knobs for the limits (values settled before build) — proof: `tests/unit/test_image_target_spec.py` (required fields; exactly-one placeholder both ways; time limit within 1–60 s; a missing bound refused with a message naming it; network default false) and a request→workflow-input→persistence round-trip test
- [x] 2.2 Add the `ensure-target-image` activity (inspect, pull when missing, record the digest actually used) and dispatch it at scan start before the first model activity; a pull failure fails the scan naming the image; a resumed scan re-confirms presence — proof: `tests/unit/test_ensure_target_image.py` with a fake container-engine runner, one test per outcome (present / pulled / pull-failure / infrastructure-error), plus the stage tests there asserting the ensure activity, its recorded digest and its event precede the caller's first timed step and a failed pull writes no finding or result, and a router test resuming a scan whose persisted record carries an image target (`tests/unit/test_scans_router.py`)
- [x] 2.3 Prove staging-root visibility with the bounded marker probe before the first input run; an invisible root fails the scan naming the requirement — proof: `tests/unit/test_staging_visibility.py` (marker read back passes; unreadable marker refused with the message; probe argv asserted fixed, network-less, read-only, timed)
- [x] 2.4 Add the `target-input-run` activity: fixed vector with entrypoint override and placeholder substitution, read-only input mount, network off unless the recorded opt-in attaches a destination-set policy, memory cap, time limit with container kill, output bound with truncation recorded, scrubbed and quarantined stream artifacts, infrastructure codes never an outcome — proof: `tests/unit/test_target_input_run.py`, one test per control asserting the container invocation, each with its refusal or failure twin where the control is missing
- [x] 2.5 Record the image reference and the digest actually used with the scan through the single persist path — proof: `tests/integration/test_image_target_provenance.py` (reference + image digest + repo digest when present, readable from the persisted scan)
- [x] 2.6 Expose the image target on the CLI and client SDK surface — proof: `tests/unit/test_cli_image_target.py` (flag → request field; absence leaves the request unchanged) and a client round-trip test
- [x] 2.7 Run one input against a real image, gated on the daemon and the image being present — proof: `tests/integration/test_image_target_real.py`, whose skip condition names both gates (no daemon, or image absent) and which never pulls in CI

## 3. Verify

- [x] 3.1 Red proof: each new test fails before the change it pins and passes after — proof: the recorded failing run per test file named in section 2, kept with the lane's evidence
- [x] 3.2 Gate battery green on the branch: `uv lock --check`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`, the vulture gate with its allowlist, the full pytest suite, and `bash scripts/openspec-validate.sh` — proof: the recorded output of each gate

## 4. Review

- [x] 4.1 Independent review of the spec passes
- [x] 4.2 Independent review of the build against the spec passes

Review record: the spec review required changes; the spec was fixed and a second review passed. The build review and the security review each required changes; the round was fixed and an independent second review passed on the fixed tip, with the whole suites run, covering every required finding of both reviews.

## 5. Archive

- [x] 5.1 Archive through the CLI (`validate image-target --strict`, then `archive image-target --yes`) — performed by the landing, which ticks the review and archive boxes once both verdicts are PASS
