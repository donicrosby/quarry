## ADDED Requirements

### Requirement: A started scan may enable the prove loop

A start-scan request SHALL carry an optional `proof_enabled` flag whose unset
default derives from the request's image target: on when the request names one,
off otherwise. An explicit true or false SHALL override the derivation both
ways. The server SHALL pass the resolved boolean into the run and record it on
the scan; a resumed run SHALL restore it from that record, and a scan recorded
without it SHALL resolve by the same rule from its image target.

#### Scenario: Unset with an image target proves

- **WHEN** a scan is started with an image target and no `proof_enabled`
- **THEN** the run input carries `proof_enabled=True`, the resolved value is
  recorded on the scan, and the PROVE stage runs its proof attempts

#### Scenario: Unset without an image target skips PROVE

- **WHEN** a scan is started without an image target and no `proof_enabled`
- **THEN** the run input carries `proof_enabled=False`, the PROVE stage runs no
  proof attempts and stays skipped-but-persisted, and its `prove.completed`
  event reports zero findings attempted and no proof artifacts, exactly as
  today

#### Scenario: An explicit false overrides the image target

- **WHEN** a scan names an image target and its request carries
  `proof_enabled=false`
- **THEN** the run input carries `proof_enabled=False` and the PROVE stage
  stays skipped

#### Scenario: An explicit true without an image target runs the generic loop

- **WHEN** a scan names no image target and its request carries
  `proof_enabled=true`
- **THEN** the generic prove loop runs for the findings it serves, and every
  `memory_safety` finding stays `needs_proof` with a recorded reason and no
  proof attempt (`route_memory_safety`)

#### Scenario: The resolved value is recorded and restored on resume

- **WHEN** a scan started with an image target and an explicit
  `proof_enabled=false` is resumed
- **THEN** the rebuilt run input restores `proof_enabled=False` from the scan's
  record, the way the per-scan cost cap is restored, and the PROVE stage stays
  skipped

#### Scenario: A scan recorded without the value derives from its image target

- **WHEN** a scan started before this change, whose record carries no
  `proof_enabled`, is resumed
- **THEN** the rebuilt run input resolves by the same rule: `proof_enabled=True`
  when the scan names an image target, false otherwise
