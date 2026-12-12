# Design

## Context

Read on the tree before this change was proposed. The planner re-verifies each line.

- `TargetKind` (`src/quarry_activities/target.py`) detects five kinds from repository manifests. None is an image.
- The scan request names its live target by URL (`target_url`).
- The container daemon that runs containers may not see every path on the host that starts a scan. A mount from an unseen path fails.

## Goals / Non-Goals

**Goals:**

- A scan can name an image as its live target and the rest of the pipeline treats it like any target.
- An image that is not present is never mistaken for a result.

**Non-Goals:**

- Service images that listen on a port.

## Decisions

1. **Harness targets first.** An image target runs one input per invocation and exits. It is not a service. *Rejected:* a general "run this image" target, which would need ports, health probes and lifecycle, for which the compose kind already exists.
2. **Network off by default.** A run has no network unless the scan says so, and the scan's saying so is recorded.
3. **Present before timed.** The image is pulled, or confirmed present, before any step that is timed or scored. A pull failure refuses the scan. It never becomes a verdict.
4. **No shell.** The target's command is an argument vector with one placeholder for the input. The input is mounted read-only over that placeholder's path.
5. **Limits belong to the target.** Time, memory and output bounds come from the target specification, with defaults the planner records.

## Risks / Trade-offs

- An image tag is mutable: the same reference can resolve to different bytes over time. The digest of the image the run actually used is recorded with the scan.
- Images are third-party code that runs on the host's daemon. Confinement limits what an input can do, not what the image is.

## Open Questions

- Does the image become the target of dynamic validation and of the exploitation loop through the same seam as `target_url`, or beside it?
- Which memory limit and output bound are the defaults?
