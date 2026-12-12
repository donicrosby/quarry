# Proposal

## Why

The prove loop proposes command specs and HTTP specs. Neither expresses "feed these bytes to that harness and observe the crash": a command spec hands the model a command, and an HTTP spec needs a URL. For a memory-safety finding the proof is a crashing input. The prove stage gains that proof: write a candidate input, run it on the scan's image target under the target's fixed command, see the result, iterate within a capped budget, and keep the input that crashed as the finding's proof.

## What Changes

- A prove-role tool writes a candidate input as a quarantined file artifact (text or base64 bytes, size-capped). No tool hands the model a shell or a command inside the target.
- For a memory-safety finding of a scan that names an image target, the prove stage runs a per-finding input loop: a turn activity proposes one input, the workflow dispatches one run against the image target, and the run's exit code, classification and bounded output return to the next turn — the propose→dispatch shape the exploitation chain already uses, applied to proof.
- A run is classified clean, crashed, or limited by time, memory or output, reusing the crash oracle the fuzzing harness already ships; only a crash is evidence, and an infrastructure failure is never an outcome.
- A crashed run promotes the finding: its proof artifacts carry the crashing input and the run's capture. No crash, no proven promotion — on any path.
- The number of runs per finding is capped in code as a scan default; the generic exec/HTTP attempt loop keeps its own three-attempt cap.

## Capabilities

### New Capabilities

`crash-input-proofs`: a memory-safety finding is proven by a crashing input.

### Modified Capabilities

`proof-and-sandbox-execution`: "Bounded attempts" is scoped to the generic exec/HTTP attempt loop, because crash-input proofs are bounded by the runs-per-finding cap instead. The scenario carries forward unchanged.

## Non-goals

- Fuzzing campaigns and coverage-guided mutation (the deterministic fuzz activity owns those).
- Crash triage: deduplicating or classifying crash types across runs.
- Debugging symbols, stack unwinding, source-level crash attribution.
- Making the loop good at this. The benchmark measures that, and later improvements land in the loop.

## Impact

- **Safety**: a model-written input runs inside the target's image, under the image target's confinement (`image-target` › "Running an input is confined"); the model controls bytes only, never the command.
- **Cost**: each run is bounded by the target's limits and counted against the per-finding cap; the scan budget still applies at activity boundaries.
- **Compatibility**: findings that are not memory safety prove as before; the generic attempt loop and the HTTP live tracks are untouched.
