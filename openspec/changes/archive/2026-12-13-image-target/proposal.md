# Proposal

## Why

A scan's live target is a URL or a repository launched from source. A target that exists only as a prebuilt container image (a sanitizer-instrumented build of a C project, a vendor's appliance image) cannot be a scan's target, so live validation and proof have nowhere to run. The scan request gains a prebuilt-image target: named, present before anything timed, and confined when it runs an input.

## What Changes

- A scan can name an image target: an image reference, the fixed argument vector that runs one input against it (with one placeholder for the input path), the limits of a run, and a network posture that is off by default. The image target is named in the request, not detected from repository contents; the manifest-detecting service launcher (`quarry target start`) is unchanged.
- Starting the target means making the image present: pulled when missing, before any timed or scored step, with the digest of the image actually used recorded with the scan. A pull failure fails the scan with a message naming the image; it never becomes a result.
- Run inputs are staged where the container daemon can read them, and that visibility is proven before the first input run; an invisible staging root is refused.
- Running an input is confined: the fixed argument vector with no shell, the input mounted read-only at the placeholder path, no network unless the scan opts in through a destination-set policy, and enforced time, memory and output bounds. An infrastructure failure is never a run outcome.

## Capabilities

### New Capabilities

`image-targets`: a prebuilt container image is a scan's live target.

### Modified Capabilities

None. The neighbouring capabilities keep their contracts: `sandbox-backends` owns the general execution-containment tier contract this change instantiates for image runs, and `example-targets-and-fixtures` owns the service-target launcher and its readiness checks, which stay as they are. The image-specific behavior (naming, presence, confined one-input runs) is new and lives in `image-targets`; the design names the requirements it leans on.

## Non-goals

- Long-running service images. A compose stack already covers those.
- Building images, registry authentication, digest pinning.
- Deciding whether a run crashed (the `crash-input-proof` change).
- The HTTP live tracks (dynamic validation, live recon, exploitation): they stay gated on `target_url` and are untouched.

## Impact

- **Safety**: the scan runs a model-written input inside a third-party image. Confinement is the control and it is on by default; every control has a fail-closed refusal.
- **Compatibility**: scans that name no image target behave exactly as today.
