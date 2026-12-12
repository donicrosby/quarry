# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- The scorer waits a fixed time for each run (`src/quarry_benchmark/verifier.py`). A missing image is pulled by the container engine inside that wait, and a wait that times out is scored as "did not crash".
- The runner never pulls. Its only preflight is that a daemon answers (`docker_available` in `src/quarry_benchmark/runner.py`).
- The command's default paths (`src/quarry_cli/main.py`) are absolute paths of one machine.
- The container daemon that runs the scorer's containers may not see the path a run writes to. A mount from an unseen path fails.
- The result artifact is written once, after the last task.
- A completion without a known price carries no cost (`src/quarry_models/litellm_client.py`), and the loop adds nothing to its spend total for it (`src/quarry_models/loop.py`).

## Goals / Non-Goals

**Goals:**

- On a machine with no cached image, a run completes and every task's result is about the task.
- A rerun after an interruption pays only for what is missing.
- A reader of the artifact can open the scan behind any outcome.

**Non-Goals:**

- Retrying a failed pull automatically.

## Decisions

1. **Present before started.** Every image a task needs is pulled, or confirmed present, before the task starts. The planner records the pull's own wait and what a failure records.
2. **Visibility is proven, not assumed.** The runner shows the daemon a file in the work directory before the first task. *Rejected:* documenting which paths work.
3. **A checkpoint names what it depends on.** Task, level, class, model, prompt hashes, budget, iteration caps and harness revision. Any difference and the checkpoint is not reused.
4. **Unpriced is a state.** An outcome says priced, unpriced or mixed. A summary never prints a cost for an unpriced outcome without saying so.

## Risks / Trade-offs

- Pulling first moves the wait to the start of a run, where it is visible.

## Open Questions

- When the model is unpriced, should a token cap stand in for the cost cap? The owner decides. This change only requires the honest marking.
