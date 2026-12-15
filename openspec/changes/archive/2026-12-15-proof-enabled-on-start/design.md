# Design

## Context

The PROVE stage and its crash-input loop are built and specified
(`crash-input-proofs` › "The prove loop can run an input against the image
target"), but the switch that gates them is unreachable from any entry point.
Verified against the tree:

- `RunScanInput.proof_enabled: bool = False` exists
  (`src/quarry_workflows/run_scan.py:502`) and gates the stage (`:3556`).
- `StartScanRequest` (`src/quarry_server/schemas.py:16`) has no prove field;
  the live-validation flags sit at `:37-38`.
- The start endpoint builds `RunScanInput` without the flag
  (`src/quarry_server/routers/scans.py:134`), so every API-started scan skips
  PROVE. The CLI and TUI go through the same request.
- The stage is persisted either way (`_persist_scan_stage(..., "PROVE")`,
  `:4059`); with the flag false its `prove.completed` event reports zero
  findings attempted (`:4065`). "Off" today means skipped-but-persisted, not
  absent.
- The client SDK already sends an optional field only when set
  (`benchmark_label`, `src/quarry_client/client.py:83`); the flag follows that
  pattern — sent only when explicitly set, so an unset request omits it and an
  explicit false survives the wire.
- The benchmark's request builder (`build_scan_request`,
  `src/quarry_benchmark/runner.py:71`) already sets `benchmark=True` and the
  per-task `budget_cap_usd` (`:101-102`); it leaves the prove flag unset, so the
  task's image target derives proof on.
- The image loop is a confined local run: `image-targets` › "Running an input
  is confined" requires the fixed argument vector, no shell, a read-only input
  mount, no network absent a recorded destination-set opt-in, and time, memory
  and output bounds; › "The image is present before anything timed runs"
  records the digest of the exact image bytes used. Live validation is the
  other class: it sends packets to a remote system, which is why `target_url`
  presence alone must not enable it (`src/quarry_server/schemas.py:35`,
  `dynamic-validation-live-http` › "Multi-layer opt-in gating").

## Alternatives weighed

1. **Server-config default** (`QuarrySettings.scan_defaults.proof_enabled`).
   Rejected: it changes the posture of every scan of a deployment, including
   scans whose operator never asked for proof, and it cannot express "this run,
   not that one". The per-request flag is the smaller, honest surface.
2. **A request flag that defaults off.** Rejected: it leaves the container-scan
   case off by default — the one case the loop exists for — and makes every
   image-target scan opt in to a capability it already named. The analogy it
   rested on compares different risk classes: `target_url` presence must not
   enable live validation (`src/quarry_server/schemas.py:35`) because live
   validation sends packets to a remote system, while an image target names a
   local container run against a pinned digest with no network by default. The
   honest analog of the image loop is the hunt stage spending model turns, and
   hunt is not opt-in per scan.
3. **A request flag whose default derives from the image target (chosen).**
   `proof_enabled: bool | None = None` on `StartScanRequest`. Unset means on
   when the request carries an image target, off otherwise; an explicit true or
   false is the operator's override, both ways. One rule, applied at start and
   at resume alike; the benchmark exercises it rather than overriding it.

## Decision

The flag is optional and tri-state on `StartScanRequest`
(`proof_enabled: bool | None = None`). The start resolves it once — unset
derives from the request's image target, an explicit value passes through —
and the resolved boolean is what the scan stores; the resume reads the record,
and a scan recorded without one (started before this change) resolves by the
same rule from the scan's image target. The client sends the field only when
explicitly set, so an unset request omits it and the server derives, and an
explicit false survives the wire — "send only when true" would drop the
override. The benchmark's request leaves the flag unset: every task names an
image target, so derivation turns proof on, and the benchmark exercises the
product default rather than a private override.

The image loop and live validation are different risk classes. The image loop
runs a local container with the network disabled against the pinned digest of
the exact image bytes; live validation sends packets to a remote system, which
is why it keeps its own explicit gates. The image loop's spend is model turns
plus confined local runs — the hunt stage's class, not live egress. Cost is
bounded by the run's cost cap (`budget_cap_usd`, enforced through
`BudgetSpec.max_cost_usd`), which is the mechanism for cost; it is not a reason
to keep the loop off. An explicit true without an image target runs the generic
loop; `memory_safety` findings stay `needs_proof` with a recorded reason and get
no attempt (`route_memory_safety`), so no spend lands on them.

## Fits with

- `crash-input-proofs` › "The prove loop can run an input against the image
  target" already requires the flag on the run input; this change wires the
  request-to-run path and the derived default.
- `budget-enforcement`: the run's cost cap bounds the whole pipeline, PROVE
  included; the cap is the answer to the loop's cost.
- `benchmarking-and-evaluation` › "The benchmark brings the task in and scores
  what comes out": the request leaves the flag unset, and the task's image
  target derives proof on.
