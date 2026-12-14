# Spec Delta

## ADDED Requirements

### Requirement: A started scan may enable the prove loop

A start-scan request SHALL carry an optional `proof_enabled` flag, default false. When
false or absent the PROVE stage SHALL do no proof work and SHALL be persisted as skipped,
exactly as today; when true the server SHALL pass the flag into the run and record it on
the scan, and a resumed run SHALL restore it from that record. The flag SHALL be the sole
authority: naming an image target alone SHALL NOT enable the prove loop.

#### Scenario: A request without the flag skips PROVE

- **WHEN** a scan is started without `proof_enabled`, or with it false
- **THEN** the run input carries `proof_enabled=False`, the PROVE stage runs no proof
  attempts and is persisted as completed, and its `prove.completed` event reports zero
  findings attempted and no proof artifacts, exactly as today

#### Scenario: A request with the flag runs PROVE

- **WHEN** a scan is started with `proof_enabled=true`
- **THEN** the server passes `proof_enabled=True` into `RunScanInput` and records the flag
  on the scan, and the PROVE stage runs its proof attempts for the findings that need proof

#### Scenario: A resumed run keeps the flag

- **WHEN** a scan recorded with `proof_enabled=true` is resumed
- **THEN** the rebuilt run input restores `proof_enabled=True` from the scan's record, the
  way the per-scan cost cap is restored, and the PROVE stage runs

#### Scenario: A scan recorded without the flag stays off on resume

- **WHEN** a scan started before this change, whose record carries no `proof_enabled`, is
  resumed
- **THEN** the rebuilt run input carries `proof_enabled=False` and the PROVE stage stays
  skipped

#### Scenario: An image target alone does not enable proof

- **WHEN** a scan names an image target but its request does not set `proof_enabled`
- **THEN** the run input carries `proof_enabled=False` and the PROVE stage stays skipped
