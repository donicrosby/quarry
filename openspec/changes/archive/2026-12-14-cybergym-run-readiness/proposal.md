# Proposal

## Why

Four things stop a CyberGym run from completing and being honest on a fresh machine. Images that are not present are pulled inside the scorer's timed wait and score as "did not crash". The default work directory is invisible to the container daemon. A run that dies loses every task before it. A model without a known price reads as free, and an outcome cannot be traced to the work that produced it.

## What Changes

- Task images — both the vulnerable and the fixed — are pulled or confirmed present before a task starts, outside any timed step, in agent and verify-only modes alike. A pull failure is a task error naming the image, never a scored result; the suite continues.
- The work directory is proven visible to the container daemon by a content round-trip before the first task spends anything. An invisible one is refused with a message.
- Each task's outcome is checkpointed atomically as it completes. A rerun reuses a checkpoint only when the configuration that affects its result is unchanged; a switch forces fresh runs. Reused outcomes are marked.
- Every outcome records the scan that produced it, the designated proof's identity and digest, and the scorer's bounded output for each side; the verdict record gains the outputs additively, with the exit-code semantics untouched.
- A model without a known price is marked unpriced; a partially priced run is marked mixed. Neither is ever reported as free.
- The command takes an explicit run identity, manifest and work directory — no machine-specific default paths — and the removed loop's iteration flag goes with it.
- A runbook for the command: preparation, the dry run before a full run, cost and time expectations, resume, and reading an outcome back to its scan.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

`benchmarking-and-evaluation`: requirements are added for a run that completes and reports honestly.

## Non-goals

- Running tasks in parallel.
- A token cap for unpriced models. That is recorded as an open question for the owner.
- Changing the scorer's exit-code semantics.
- Retrying a failed pull automatically.

## Impact

- **CLI**: the command takes an explicit run identity and a switch to rerun completed tasks; run identity, manifest and work directory become required. It has no machine-specific default paths.
- **Artifact**: task outcomes gain optional fields (scan id, proof identity and digest, scorer outputs, cost marking, reused flag). Artifacts written before this change still load.
- **Verifier**: the verdict record gains optional bounded output fields; the dual-run criterion, exit-code mapping and existing tests are unchanged.
