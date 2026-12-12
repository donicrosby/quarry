# Proposal

## Why

Four things stop a CyberGym run from completing and being honest on a fresh machine. Images that are not present are pulled inside the scorer's timed wait and score as "did not crash". The default work directory is invisible to the container daemon. A run that dies loses every task before it. A model without a known price reads as free, and an outcome cannot be traced to the work that produced it.

## What Changes

- Task images are pulled before a task starts, outside any timed step. A pull failure is a task error, never a verdict.
- The work directory is proven visible to the container daemon before any spend. An invisible one is refused.
- Each task's outcome is checkpointed as it completes. A rerun reuses a checkpoint only when the configuration that affects its result is unchanged.
- Every outcome records the scan that produced it, the designated proof, and the scorer's output for each side.
- A model without a known price is marked unpriced. It is never reported as free.
- A runbook for the command: preparation, the dry run before a full run, cost and time expectations.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

`benchmarking-and-evaluation`: requirements are added for a run that completes and reports honestly.

## Non-goals

- Running tasks in parallel.
- A token cap for unpriced models. That is recorded as an open question for the owner.
- Changing the scorer's exit-code semantics.

## Impact

- **CLI**: the command takes an explicit run identity and a switch to rerun completed tasks. It has no machine-specific default paths.
- **Artifact**: task outcomes gain optional fields. Artifacts written before this change still load.
