# Proposal

## Why

The prove loop is built and specified, but no entry point can turn it on.
`RunScanInput.proof_enabled` exists and gates the PROVE stage
(`src/quarry_workflows/run_scan.py:3556`), yet `StartScanRequest` has no such
field, the start endpoint never sets it, the CLI and client cannot pass it, and
the benchmark's request builder does not set it. Every scan started through the
API today skips PROVE: the stage is persisted as skipped and the crash-input
loop never runs. The benchmark's dual-run scorer therefore has no proven
crash-input proof to designate, and every task reads unsolved even when the
scan found the bug. This is a wiring defect, not a design choice: the flag was
added with the loop and no entry point was ever wired to it.

The default derives from the image target. A scan that names one has already
named the confined local run the loop performs — a local container against the
pinned digest, network off by default — so proof is the honest default for it;
a scan without one keeps today's behavior. An explicit flag overrides both
ways, and the request is the place the choice lives, the same place the
live-validation flags already live (`live_prove_enabled`).

The defect is the missing wire, not the loop's design. The loop, its guards and
its budget behavior are already specified (`crash-input-proofs`) and built;
this change connects the request to the existing gate and sets its default.

## What Changes

- `StartScanRequest` gains an optional tri-state `proof_enabled`
  (`bool | None`, default unset). Unset derives from the image target: on when
  the request names one, off otherwise; an explicit true or false overrides the
  derivation both ways.
- The start resolves the flag once, passes the resolved boolean into
  `RunScanInput` and records it on the scan; the resume restores it from that
  record, the way the per-scan cost cap is restored
  (`src/quarry_server/routers/scans.py:265`). A scan recorded without it
  resolves by the same rule from its image target.
- The client SDK sends the field only when explicitly set, so an unset request
  omits it and the server derives, and an explicit false survives the wire.
- The benchmark's task scan request leaves the flag unset: every task names an
  image target, so the product default turns proof on and the benchmark
  exercises that default rather than a private override.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `scan-orchestration`: a requirement is added for the request-level prove gate
  whose unset default derives from the image target (extends the stage model
  and the resume contract).
- `benchmarking-and-evaluation`: "The benchmark brings the task in and scores
  what comes out" gains the scenario that the task's request leaves the flag
  unset and the run proves through the derived default.

## Non-goals

- Changing what the PROVE stage does once enabled; the crash-input loop
  (`crash-input-proofs`) is unchanged.
- A server-config default that turns proof on for every scan.
- Removing the operator's override: an explicit false keeps proof off even
  when the request names an image target.
- A CLI switch for proof; the request field is the surface this change adds.

## Impact

- API: `StartScanRequest` gains one optional tri-state field. A request without
  it keeps today's behavior when it names no image target; a request that names
  one now proves by default.
- Benchmark: a task's scan runs PROVE through the derived default, so a proven
  memory-safety finding can be designated and scored. Cost stays bounded by the
  per-task cap already on the request.
- Resume: a resumed scan keeps the resolved value it was started with; a scan
  recorded before this change resolves from its image target.
