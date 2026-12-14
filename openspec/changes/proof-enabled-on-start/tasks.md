# Tasks

## 1. Author and verify the spec

- [x] 1.1 The two deltas: `scan-orchestration` (ADDED "A started scan may enable the prove
  loop") and `benchmarking-and-evaluation` (MODIFIED "The benchmark brings the task in and
  scores what comes out", full requirement carried plus one scenario) — proof: the delta
  files in this change directory; the MODIFIED block is a faithful copy of the current
  requirement plus the one added scenario
- [x] 1.2 `validate proof-enabled-on-start --strict` prints `Change 'proof-enabled-on-start'
  is valid`, and `bash scripts/openspec-validate.sh` prints `openspec: OK` — proof: the
  validator's output line for this change and the gate's output on the authored tree

## 2. Build

- [x] 2.1 `StartScanRequest.proof_enabled: bool = False`, beside `live_prove_enabled` —
  proof: a request-schema test (default false; explicit true accepted)
- [x] 2.2 The start passes `proof_enabled=body.proof_enabled` into `RunScanInput` and records
  the flag on the scan; an image target alone does not set it — proof: a router test
  asserting the run input carries the flag and the scan's record holds it, and an
  image-target-only request leaves it false
- [x] 2.3 The resume restores the flag from the scan's record; a scan recorded without it
  stays off — proof: a resume test (recorded true restores true; no record stays false)
- [x] 2.4 `QuarryClient.start_scan(proof_enabled=...)` sends the field only when true —
  proof: a client test (true sends the field; false or absent omits it)
- [x] 2.5 The benchmark's `build_scan_request` sets `proof_enabled=True` — proof: a
  scan-request test asserting the flag, in the pattern of `tests/unit/test_cybergym_scan_request.py`

## 3. Review

- [ ] 3.1 Independent review of the spec and its build against the deltas passes — proof:
  the review's recorded outcome

## 4. Archive

- [ ] 4.1 Archive through the CLI (`validate proof-enabled-on-start --strict`, then
  `archive proof-enabled-on-start --yes`) — performed by the landing, which ticks the review
  and archive boxes once the review's outcome is PASS
