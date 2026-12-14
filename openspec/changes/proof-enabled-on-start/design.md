# Design

## Context

Re-verified against the tree this change is cut from; each line below was read in the
source, with the file and line that settles it.

- `RunScanInput.proof_enabled` (`src/quarry_workflows/run_scan.py:502`, default false) gates
  the PROVE stage: the stage body runs only `if scan_input.proof_enabled` (`:3556`). The
  stage is persisted as completed either way (`_persist_scan_stage(..., "PROVE")`, `:4059`),
  and its `prove.completed` event reports zero findings attempted when the flag is false
  (`:4065`). So "off" today means skipped-but-persisted, not absent.
- No entry point sets it: `StartScanRequest` (`src/quarry_server/schemas.py:16`) has
  `live_prove_enabled` (`:38`) but no `proof_enabled`; the start builds `RunScanInput`
  without it (`src/quarry_server/routers/scans.py:134`) and the resume rebuilds without it
  (`:241`), so both default false.
- The resume already restores a per-scan setting from the scan's record:
  `budget_cap_usd=scan.budget_cap_usd` (`:265`). The flag follows that pattern.
- The client SDK already sends an optional field only when set (`benchmark_label`,
  `src/quarry_client/client.py:83`); the flag follows that pattern for older-server
  compatibility.
- The benchmark's request builder (`build_scan_request`, `src/quarry_benchmark/runner.py:71`)
  already sets `benchmark=True` and the per-task `budget_cap_usd` (`:101-102`); it sets the
  flag the same way.

## Alternatives weighed

1. **A server-config default** — a `quarry.toml` setting turns proof on for every scan.
   Rejected: it changes the behavior of every existing scan and deployment, and the
   operator who starts a scan, not the server's config, should decide whether to spend
   model turns on proof. A remote benchmark client cannot set another server's config.
2. **Auto-enable whenever an image target is present.** Rejected: an image target alone
   must not switch on model-driven proof. A scan may name an image target for a timed run
   without wanting the agentic prove loop; coupling the two removes the operator's choice
   and silently raises cost. This mirrors the existing rule that `target_url` presence
   alone must not enable live validation (`src/quarry_server/schemas.py:35`).
3. **A request flag (chosen).** The operator who starts a scan decides; a request without
   it behaves exactly as today. The benchmark names what it needs on the request, as it
   already does the cost cap, so the product gains one optional field and the benchmark
   sets it.

## Decision

The flag is an optional `proof_enabled` on `StartScanRequest`, default false. The start
passes it into the run and records it on the scan; the resume restores it from that record
(a scan recorded without it stays off); the client sends it only when true; the benchmark's
request sets it. The flag is the sole authority — an image target alone does not enable
proof.

## Fits with

- `crash-input-proofs` › "The prove loop can run an input against the image target": this
  change makes that loop reachable from an API-started scan; it does not change the loop.
- `benchmarking-and-evaluation` › "Exactly one proof is designated per task": designation
  reads the crash input the prove loop produces, which is unreachable while PROVE is
  skipped.
