# Tasks

## 1. Spec

- [x] 1.1 Deltas written: `scan-orchestration` ADDED "A started scan may enable the prove loop"; `benchmarking-and-evaluation` MODIFIED "The benchmark brings the task in and scores what comes out" (byte-faithful carry plus one scenario)
- [x] 1.2 `bash scripts/openspec-validate.sh` → `openspec: OK`; `validate proof-enabled-on-start --strict` → valid

## 2. Build

- [x] 2.1 `StartScanRequest.proof_enabled: bool | None = None`, beside `live_prove_enabled` — proof: a request-schema test (unset is None; explicit true and false accepted)
- [x] 2.2 The start resolves the flag — unset derives from the request's image target (on with one, off without), an explicit value overrides both ways — passes the resolved boolean into `RunScanInput` and records the resolved boolean on the scan — proof: the request model's test (`test_the_start_request_leaves_proof_unset_and_accepts_overrides`) for the unset and explicit-override shapes, and the router tests `test_start_scan_without_the_flag_or_image_target_derives_proof_off` and `test_an_unset_flag_with_an_image_target_derives_proof_on` for the derivation, each asserting the run input and the scan's record
- [x] 2.3 The resume restores the recorded boolean the way the per-scan cost cap is restored; a scan recorded without one resolves by the same rule from the scan's image target — proof: resume tests (a recorded value restores over derivation; no record + image target → true; no record + no image target → false)
- [x] 2.4 `QuarryClient.start_scan(proof_enabled=...)` sends the field only when explicitly set — proof: a client test (true sends true; false sends false; unset omits the field)
- [x] 2.5 The benchmark's `build_scan_request` leaves `proof_enabled` unset, so the task's image target derives proof on — proof: a scan-request test asserting the request carries no prove flag, in the pattern of `tests/unit/test_cybergym_scan_request.py`
- [x] 2.6 The four default cases at the stage: resolved true runs PROVE; resolved false skips PROVE but persists it with zero findings attempted; explicit true without an image target runs the generic loop while `memory_safety` findings stay `needs_proof` with a recorded reason and no attempt — proof: workflow tests in the pattern of `tests/integration/test_prove_stage.py`

## 3. Review

- [x] 3.1 Independent review of the spec and its build against the deltas passes (whole suites, both security checks, tasks-vs-diff both ways) — review passed on the assembled tip (spec, amendment and both builds reviewed together; the outcome and its evidence are recorded on the review card)

## 4. Archive

- [ ] 4.1 `validate proof-enabled-on-start --strict` → valid; `archive proof-enabled-on-start --yes`; `bash scripts/openspec-validate.sh` → `openspec: OK`
