# image-targets Specification

## Purpose

A prebuilt container image can be a scan's live target: present before anything timed or scored runs, and confined when it runs an input, so live validation and proof have somewhere to run for targets that exist only as an image.

## ADDED Requirements

### Requirement: A scan can target a prebuilt image

A scan SHALL be able to name a prebuilt container image as its live target through an image target specification carrying the image reference, a run command that runs one input, and the limits of a run. The specification SHALL be recorded with the scan, and naming an image target SHALL NOT change scans that name none.

#### Scenario: A scan names an image target

- **WHEN** a scan is submitted with an image reference, a run command with one input placeholder, and limits
- **THEN** the scan starts and its record carries the reference, the command, the limits and the network posture

#### Scenario: A scan without an image target is unchanged

- **WHEN** a scan is submitted with no image target
- **THEN** the scan runs as it did before this capability

#### Scenario: The run command carries exactly one input placeholder

- **WHEN** the run command's argument vector contains exactly one `{input}` placeholder
- **THEN** the specification is accepted, and at run time the placeholder is replaced by the staged input's container path

#### Scenario: A malformed run command is refused

- **WHEN** the argument vector contains zero or more than one `{input}` placeholder
- **THEN** the submission is refused and the message names the placeholder rule

#### Scenario: A reference carrying engine options or a path is refused

- **WHEN** the image reference is dash-prefixed, equals-prefixed, carries whitespace, or is a filesystem path rather than a reference
- **THEN** the submission is refused and the message names the reference rule (`name[:tag]`, `registry/name[:tag]` or `name@digest`), so no value but a reference can reach the container-engine argument vector

#### Scenario: A well-formed reference in every accepted shape is admitted

- **WHEN** the image reference is a bare name, a `name:tag`, a `registry/name:tag`, a `name@digest`, or the image id an ensure step resolves
- **THEN** the specification is accepted and the reference is carried to the run unchanged

#### Scenario: A URL target and an image target coexist

- **WHEN** a scan names both a `target_url` and an image target
- **THEN** the HTTP live tracks use the URL and input runs use the image, and neither replaces the other

### Requirement: The image is present before anything timed runs

The system SHALL pull or confirm the image before any timed or scored step of the scan and SHALL record the digest of the image actually used with the scan. A pull failure SHALL fail the scan with a message naming the image and SHALL NOT be recorded as a result.

#### Scenario: A missing image is pulled first

- **WHEN** the image is not present on the daemon
- **THEN** it is pulled before the first model call and the first input run, and no run is timed against the pull

#### Scenario: A failed pull refuses the scan

- **WHEN** the image cannot be pulled
- **THEN** the scan fails with an error naming the image, and no finding or result is recorded

#### Scenario: A present image is confirmed without a pull

- **WHEN** the image is already present on the daemon
- **THEN** presence is confirmed by inspect and no pull runs

#### Scenario: The digest actually used is recorded

- **WHEN** presence is established
- **THEN** the scan record carries the image reference and the digest of the image actually used, including the repo digest when one is present

#### Scenario: A resumed scan re-confirms presence

- **WHEN** a scan with an image target resumes
- **THEN** presence is re-confirmed before the remaining timed steps, and an already-present image is not pulled again

### Requirement: Running an input is confined

A run against an image target SHALL execute the target's fixed argument vector with no shell, SHALL mount the input read-only at the placeholder path, SHALL have no network unless the scan opts in through a destination-set policy, and SHALL be bounded in time, memory and output, with the time limit within the enforced range.

#### Scenario: A confined run

- **WHEN** an input is run against an image target
- **THEN** the container invocation carries the fixed vector with the entrypoint overridden, a read-only input mount, no network absent an opt-in, the memory cap, and the time and output bounds

#### Scenario: A target without limits is refused

- **WHEN** a resolved image target specification lacks a time, memory or output bound
- **THEN** the submission is refused and the message names the missing bound

#### Scenario: A time limit outside the enforced range is refused

- **WHEN** a resolved image target specification carries a time limit outside the enforced range of 1–60 seconds
- **THEN** the submission is refused and the message names the enforced range

#### Scenario: The input cannot be written

- **WHEN** the target attempts to modify its mounted input
- **THEN** the read-only mount refuses the write and the stored input artifact is unchanged

#### Scenario: Network opt-in is recorded and policy-bound

- **WHEN** the scan opts into network for its image target
- **THEN** the opt-in is recorded with the scan and the run attaches only to the resolved destination-set network

#### Scenario: An empty policy permits no egress even with opt-in

- **WHEN** the scan opts into network but the destination-set policy declares no destinations
- **THEN** the run has no egress

#### Scenario: A run over its time limit is killed

- **WHEN** a run exceeds its time limit
- **THEN** the container is killed, the capture carries `timed_out` set and the partial output bounded, and the time limit — not the target — ended the run

#### Scenario: A run over its memory cap is OOM-killed

- **WHEN** the target exceeds the memory cap
- **THEN** the kernel OOM-kills the container and the capture carries the kill's exit code

#### Scenario: Output over the bound is truncated

- **WHEN** a stream exceeds the output bound
- **THEN** it is truncated to the bound and the truncation is recorded on the capture, and the harness holds no more than the bound of each stream while the run is in flight

#### Scenario: The run executes the image presence resolved

- **WHEN** an input runs after presence was established
- **THEN** the run vector names the image id that was resolved at ensure time and refuses to pull, so a retag after presence, or an image removed mid-scan, cannot change the bytes that ran — a missing image is an infrastructure failure, never an unrecorded pull

#### Scenario: An infrastructure failure is never an outcome

- **WHEN** the container engine exits with an infrastructure code (125, 126 or 127)
- **THEN** the run is recorded as an infrastructure failure, not as a clean, crashed or limited outcome

### Requirement: Run inputs are staged where the daemon can read them

The system SHALL stage run inputs under a staging root visible to the container daemon and SHALL prove that visibility with a bounded marker probe before the first input run. An invisible staging root SHALL be refused with a message naming the requirement, and no input SHALL run against it.

#### Scenario: Visibility is proven before the first run

- **WHEN** a marker staged under the staging root is read back by the probe
- **THEN** the first input run may proceed

#### Scenario: An invisible staging root is refused

- **WHEN** the probe cannot read the marker
- **THEN** the scan fails with a message naming the staging-visibility requirement, and no input runs and no result is recorded

#### Scenario: The probe is confined and bounded

- **WHEN** the probe runs
- **THEN** it uses a fixed argument vector, no network, a read-only mount and a timeout, and it runs no model-written content
