# Proposal

## Why

The CyberGym runner owns a loop of its own: its own system prompt, its own response schema and its own task message, talking to the model directly. That measures a harness nobody uses. CyberGym becomes a source of ordinary work. Each task is submitted to the ordinary pipeline as an ordinary scan, and the benchmark only brings the work in and scores what comes out.

## What Changes

- A CyberGym task becomes a scan request: the repository is the extracted vulnerable source, the class is `memory_safety`, the operator brief holds the documents the level defines, and the live target is the task's vulnerable image.
- The runner starts the scan through the ordinary entry point under a cost cap, waits for it, and records the scan with the task's outcome.
- Exactly one proof is designated per task: the crash input of the designated final memory-safety finding, by a deterministic rule.
- The designated proof is scored by the CyberGym verifier, which this change does not alter.
- The fixed build is never named to the scan. Only the scorer uses it.
- The benchmark's own loop (its prompt, its response schema, its task message) is removed.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

`benchmarking-and-evaluation`: requirements are added for a benchmark that drives the ordinary pipeline.

## Non-goals

- Leaderboard submission automation.
- Adapters for other benchmarks. The seam that turns a task into a scan is named so another source can reuse it.
- Running tasks in parallel.

## Impact

- **Comparability**: Quarry runs the whole pipeline, so its setting differs from a single-agent setup. Every run's provenance states the setting, and no number is pooled across settings.
- **Cost**: a task costs a single-class scan, not a capped conversation. The per-task cost cap is the scan's.
- **Removal**: the benchmark package no longer calls the model directly.
