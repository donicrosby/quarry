# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- The prove loop returns `ProveResponse` (`src/quarry_activities/prove.py`): a verdict with proposed command specs and HTTP specs. It performs no live I/O itself. The workflow dispatches what it proposes.
- The exploitation loop (`_exploit_class_chain` in `src/quarry_workflows/run_scan.py`) already alternates model turns with executed HTTP steps and returns each capture to the next turn.
- Dispatch-only tools are registered in the tool registry and guarded by the runner (`_DYNAMIC_TOOLS` in `src/quarry_tools/runner.py`).
- `FinalFinding` carries `proof_artifact_ids`.
- A target built for fuzzing can carry its own answers: a reference input, and the project's source history. Only the exit code and the bounded output of the run command leave the container.

## Goals / Non-Goals

**Goals:**

- The ordinary prove loop can iterate on an input until it crashes the target or runs out of its budget.
- What the loop did is recoverable afterwards: every input it tried and every result it saw.

**Non-Goals:**

- Making the loop good at this. The benchmark measures that, and later improvements land in the loop.

## Decisions

1. **Feedback inside the loop, through the existing chain.** A target-input step is one more step kind beside the HTTP step. *Rejected:* a feedback round only between prove attempts. One shot per attempt cannot iterate on bytes.
2. **Inputs are artifacts.** The loop writes a candidate through a tool that stores it as a file artifact. No tool hands the model a shell.
3. **Crash means neither clean nor limited.** The run's outcome is clean, crashed, or limited by time, memory or output.
4. **Capped runs per finding.** The cap is a scan default. The planner records the default and the reasoning.

## Risks / Trade-offs

- The target image can hold answers. The step returns only the exit code and the bounded output of the run command. The planner records what a harness can print and what, if anything, must be stripped.
- Every run is wall-clock on the scan. The cap and the target's time limit bound it.

## Open Questions

- Does the capture return to the prove loop as a tool result, or through the exploitation chain's step record?
- Is the crash-input proof a new proof kind beside the command and HTTP specs, or a command spec that names the image target?
