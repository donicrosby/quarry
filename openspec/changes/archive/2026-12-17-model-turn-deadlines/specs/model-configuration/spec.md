## ADDED Requirements

### Requirement: Turn deadlines resolve from one default

Every per-turn model-call deadline SHALL default to 600 seconds from one shared
constant that every default site derives from, and a per-role override SHALL
replace it without changing the resolution shape. The stream idle deadline SHALL
be a named setting defaulting to 120 seconds, resolved the same way.

#### Scenario: A role with no override

- **WHEN** a role declares no turn deadline
- **THEN** it resolves 600 s

#### Scenario: A role override

- **WHEN** a role declares a turn deadline
- **THEN** its value is used, in the same resolution shape as before

#### Scenario: The idle default

- **WHEN** a role declares no idle deadline
- **THEN** it resolves 120 s

#### Scenario: One source of truth

- **WHEN** the shared constant changes
- **THEN** every default site derives the new value; no independent literal of the
  old default remains at a deadline default site
