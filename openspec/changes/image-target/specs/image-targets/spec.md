# image-targets Specification

## Purpose

A prebuilt container image can be a scan's live target: present before anything timed or scored runs, and confined when it runs an input, so live validation and proof have somewhere to run for targets that exist only as an image.

## ADDED Requirements

### Requirement: A scan can target a prebuilt image

A scan SHALL be able to name a container image as its live target, together with the command that runs one input and the limits of a run. The image reference SHALL be recorded with the scan.

#### Scenario: A scan names an image target

- **WHEN** a scan is submitted with an image, a run command and limits
- **THEN** the scan starts and its record carries the image reference

#### Scenario: A scan without an image target is unchanged

- **WHEN** a scan is submitted with no image target
- **THEN** the scan runs as it did before this capability

### Requirement: The image is present before anything timed runs

The system SHALL pull or confirm the image before any timed or scored step. A pull failure SHALL refuse the scan and SHALL NOT be recorded as a result.

#### Scenario: A missing image is pulled first

- **WHEN** the image is not present on the daemon
- **THEN** it is pulled before the first run, and the first run is not timed against the pull

#### Scenario: A failed pull refuses the scan

- **WHEN** the image cannot be pulled
- **THEN** the scan is refused with a message naming the image, and no result is recorded

### Requirement: Running an input is confined

A run against an image target SHALL use an argument vector with no shell, SHALL mount the input read-only, SHALL have no network unless the scan states otherwise, and SHALL be bounded in time, memory and output.

#### Scenario: A confined run

- **WHEN** an input is run against an image target with the default limits
- **THEN** the run has no network, the input cannot be written, and each limit is enforced

#### Scenario: A target without limits is refused

- **WHEN** an image target is submitted without a time limit
- **THEN** it is refused and the message names the missing limit
