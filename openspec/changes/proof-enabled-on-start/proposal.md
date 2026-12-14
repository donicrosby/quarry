# Proposal

## Why

The prove loop is built and specified, but no entry point can turn it on.
`RunScanInput.proof_enabled` (`src/quarry_workflows/run_scan.py:502`) defaults false and
gates the whole PROVE stage: the stage body runs only `if scan_input.proof_enabled`
(`:3556`), and when the flag is false the stage does no proof work yet is still persisted
as completed (`:4059`), its `prove.completed` event reporting zero findings attempted
(`:4065`). `StartScanRequest` (`src/quarry_server/schemas.py:16`) carries
`live_prove_enabled` but no `proof_enabled`, and neither the router's start
(`src/quarry_server/routers/scans.py:134`) nor its resume (`:241`) passes the flag, so every
API-started scan skips PROVE. The CyberGym benchmark designates the crash input the prove
loop produces (`benchmarking-and-evaluation` › "Exactly one proof is designated per task");
with PROVE unreachable it can never designate a proof, so no task can be scored solved.

## What Changes

- `StartScanRequest` gains an optional `proof_enabled` flag, default false, so a request
  without it behaves exactly as today (PROVE skipped and persisted as skipped).
- The start passes the flag into `RunScanInput` and records it on the scan; the resume
  restores it from that record, the way the per-scan cost cap is restored
  (`routers/scans.py:265`). A scan recorded without the flag stays off on resume.
- The client SDK sends the field only when true, so older servers stay compatible.
- The benchmark's task scan request sets the flag, because its designated proof is the
  crash input the prove loop produces.
- The flag is the sole authority: naming an image target alone does not switch on
  model-driven proof.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `scan-orchestration`: a requirement is added for the request-level prove gate (extends
  the stage model and the resume contract).
- `benchmarking-and-evaluation`: "The benchmark brings the task in and scores what comes
  out" gains the scenario that the task's request enables proof.

## Non-goals

- Changing what the PROVE stage does once enabled; the crash-input loop
  (`crash-input-proofs`) is unchanged.
- A server-config default that turns proof on for every scan.
- Auto-enabling proof whenever an image target is present.
- A CLI switch for proof; the request field is the surface this change adds.

## Impact

- **API**: `StartScanRequest` gains one optional boolean. Existing requests are unchanged
  and keep today's behavior.
- **Benchmark**: a task's scan now runs PROVE, so a proven memory-safety finding can be
  designated and scored. Cost stays bounded by the per-task cap already on the request.
- **Resume**: a resumed scan keeps the flag it was started with; scans recorded before
  this change stay off.
