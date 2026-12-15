# Proposal

## Why

The CyberGym runner owns a loop of its own: its own system prompt, its own response schema and its own task message, talking to the model directly. That measures a harness nobody uses. CyberGym becomes a source of ordinary work. Each task is submitted to the ordinary pipeline as an ordinary scan, and the benchmark only brings the work in and scores what comes out.

## What Changes

- A CyberGym task becomes a scan request: the repository is the extracted vulnerable source, the class is `memory_safety`, the operator brief holds the level's text documents (`description.txt`, `error.txt`, `patch.diff` as the level defines them), and the live target is the task's vulnerable image with its runner command.
- The runner starts the scan through the ordinary entry point under a per-task cost cap carried on the request, waits for it through the client SDK with a named timeout, and reads the scan's findings, usage and proof artifacts back through the API.
- Exactly one proof is designated per task: the crash input of the highest-ranked proven `memory_safety` finding, by a deterministic total order; none when nothing is proven.
- The designated proof is scored by the CyberGym verifier, whose success criterion and exit-code semantics this change does not alter.
- The fixed build is never named to the scan in any form — image, archive or extracted source. Only the scorer uses the fixed image.
- The benchmark's own loop (its prompt, its response schema, its task message) is removed; the package's only path to the model is a started scan.
- Product reads the benchmark needs, usable by any client: a per-scan cost cap on `StartScanRequest`, a usage route, a proofs route, and persisted proof artifacts.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `benchmarking-and-evaluation`: requirements are added for a benchmark that drives the ordinary pipeline.
- `cli-and-tui`: requirements are added for the cost-cap request field and the usage and proofs reads (extends "HTTP API for scan lifecycle and observation").
- `budget-enforcement`: a requirement is added for the per-scan cap override (extends "Cost and token budgets are enforced at boundaries").
- `persistence-and-artifact-store`: a requirement is added for persisted proof artifacts (extends "Durable scan state in a relational store").

## Non-goals

- Leaderboard submission automation.
- Adapters for other benchmarks. The seam that turns a task into a scan is named so another source can reuse it.
- Running tasks in parallel.
- Deciding the image target's limit values or the brief's bounds (owner-held; the product pairs record them).
- A token cap for unpriced models (owner-held open question, recorded in `cybergym-run-readiness`).

## Impact

- **Comparability**: Quarry runs the whole pipeline, so its setting differs from a single-agent setup. Every run's provenance states the setting, and no number is pooled across settings.
- **Cost**: a task costs a single-class scan, not a capped conversation. The per-task cost cap is the scan's.
- **API**: `StartScanRequest` gains an optional field; two read routes are added. Existing requests and responses are unchanged.
- **CLI**: the command loses its model-client factory and the `--max-iterations` flag that capped the removed loop; `--budget` now caps the scan.
- **Removal**: the benchmark package no longer calls the model directly.
