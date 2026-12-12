# Proposal

## Why

A scan's live target is a URL or a repository launched from source. A target that exists only as a prebuilt container image (a sanitizer-instrumented build of a C project, a vendor's appliance image) cannot be a scan's target, so live validation and proof have nowhere to run. The launcher gains a prebuilt-image target kind.

## What Changes

- A new target kind, image: a scan names a container image, the command that runs one input against it, and limits.
- Starting the target means making the image present: pulled when missing, before any timed step. A pull failure refuses the scan with a message.
- Running an input is confined: network off by default, the input mounted read-only, a time limit, a memory limit, bounded output, no shell.
- The image reference, and the digest of the image actually used, are recorded with the scan.

## Capabilities

### New Capabilities

`image-targets`: a prebuilt container image is a scan's live target.

### Modified Capabilities

None by this proposal. The planner moves an ADDED block into `sandbox-backends` or `example-targets-and-fixtures` where one of them already owns the behavior.

## Non-goals

- Long-running service images. A compose stack already covers those.
- Building images, registry authentication, digest pinning.
- Deciding whether a run crashed (the `crash-input-proof` change).

## Impact

- **Safety**: the scan runs a model-written input inside a third-party image. Confinement is the control and it is on by default.
- **Compatibility**: scans that name no image target behave exactly as today.
