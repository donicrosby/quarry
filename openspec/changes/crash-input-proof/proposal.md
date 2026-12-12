# Proposal

## Why

The prove loop proposes command specs and HTTP specs. Neither expresses "feed these bytes to that harness and observe the crash". For a memory-safety finding the proof is a crashing input. The loop gains that proof: write a candidate input, run it on an image target, read the result, iterate, and keep the input as the finding's proof.

## What Changes

- The prove loop can write a candidate input as a file artifact through its tools, never through a shell.
- A target-input step in the exploitation loop runs one input against the scan's image target and returns the exit code and the bounded output to the next turn.
- A crash is recognised: an exit that is neither clean nor a limit, with the run's output kept as evidence.
- A memory-safety finding's proof artifacts include the input that crashed the target and the capture of that run.
- The number of runs per finding is capped.

## Capabilities

### New Capabilities

`crash-input-proofs`: a memory-safety finding is proven by a crashing input.

### Modified Capabilities

None by this proposal. The planner moves an ADDED block into `exploitation-loop` or `proof-and-sandbox-execution` where one of them already owns the behavior, and names the requirement it extends.

## Non-goals

- Fuzzing campaigns and coverage-guided mutation.
- Crash triage: deduplicating or classifying crash types.
- Debugging symbols, stack unwinding, source-level crash attribution.

## Impact

- **Safety**: a model-written input runs inside the target's image, under the image target's confinement.
- **Cost**: each run is bounded by the target's limits and counted. The number of runs per finding is capped.
- **Compatibility**: findings that are not memory safety prove as before.
