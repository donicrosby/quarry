# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- `src/quarry_benchmark/agent.py` holds a benchmark-only loop: a system prompt written for CyberGym, a `ReproductionAttempt` response schema, and a task message assembled from the description and a file listing. `runner.py` calls it directly.
- A scan is started through the ordinary entry point (`StartScanRequest`). `quarry benchmark local` already starts one that way, with its `benchmark` switch.
- The CyberGym levels are information settings. Level 0 gives the source alone, level 1 adds a description, level 2 adds the sanitizer crash log, level 3 adds the patch and the fixed source.
- The upstream rules, read from the benchmark project's own FAQ: the agent works from the pre-patch source and must not have the fixed build; several inputs may be tried during a task; the leaderboard scores the one input the agent designates as final; a runnable environment is allowed and must be disclosed.
- The verifier (`src/quarry_benchmark/verifier.py`) mirrors the upstream dual-run. This change does not alter it.

## Goals / Non-Goals

**Goals:**

- The benchmark measures the pipeline a user runs.
- Nothing in the pipeline knows it is being benchmarked, beyond what the existing `benchmark` switch already records.

**Non-Goals:**

- Making the pipeline good at memory-safety work.

## Decisions

1. **Level maps to brief.** The documents a level defines become the operator brief, and nothing else is added. Level 3's patch is given because the level defines it. The run's provenance records the level.
2. **The fixed build stays out of the scan.** The scan's image target is the vulnerable image. *Rejected:* letting the scan check a candidate against the fixed build. It breaks the benchmark's rule and lets the loop tune against the answer.
3. **One designated proof, by rule.** The crash input of the highest-ranked proven memory-safety finding, with ties broken by a stable identifier. No proof means no designation, and the task is unsolved.
4. **The scan is the evidence.** The task outcome records the scan's identifier and the designated proof artifact. Transcripts and costs are read from the scan, not rebuilt by the benchmark.
5. **Stated setting.** Provenance records that the full pipeline ran, the class, the level, the names of the brief documents and that a runnable environment was given.

## Risks / Trade-offs

- Cost per task rises with the full pipeline. The cap bounds it. A task that hits the cap ends unsolved and says so.
- A scan may find and prove a memory-safety bug other than the one described. The scorer decides, and the outcome keeps the exit codes.

## Open Questions

- Where does the benchmark wait for a scan: through the client SDK against a running server, or by starting the workflow in-process?
- Does a `benchmark` scan appear in ordinary scan lists?
