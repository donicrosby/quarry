## MODIFIED Requirements

### Requirement: Persona-scoped request dispatch
A live-exploit request without an explicit `auth_profile` SHALL carry the
`profile_ref` of the first persona whose scope covers its host and path,
selected workflow-side; the `http-request` activity SHALL NOT select personas.
An explicit `auth_profile` SHALL resolve in the scan's `AuthProfileSet` when
one is configured: a dangling name SHALL be refused before egress with the
refusal recorded; a resolvable name skips persona selection; an unconfigured
set passes through the planner unchanged.

#### Scenario: Request matching a persona scope dispatches correctly
- **WHEN** the live-exploit chain proposes a request whose host and path are
  covered by a persona's scope
- **THEN** the workflow sets `HttpRequestSpec.auth_profile` to that persona's
  `profile_ref` before dispatch and the activity resolves the credential from
  the `AuthProfileSet`; selection runs `persona_for_request` in
  `quarry_workflows/roe.py`, refines `request_in_scope`
  (authorization-and-scope-policy "Requests confined to authorized scope")
  and never widens it

#### Scenario: No-persona-match is refused and recorded
- **WHEN** personas are declared and a proposed request is covered by no
  persona's scope
- **THEN** the request is refused before egress with the denial recorded in
  `ExploitStep.notes` (same refusal shape as out-of-scope rejections)

#### Scenario: Explicit auth-profile bypasses persona selection
- **WHEN** `HttpRequestSpec.auth_profile` names a profile present in the
  scan's configured `AuthProfileSet`
- **THEN** that profile is used directly and persona scope matching is skipped

#### Scenario: Dangling explicit auth-profile is refused before egress
- **WHEN** an `AuthProfileSet` is configured and `HttpRequestSpec.auth_profile`
  names a profile absent from the set
- **THEN** the request is refused before egress with the refusal recorded in
  `ExploitStep.notes` and the step marked `dispatched=False` (same refusal
  shape as out-of-scope and no-persona rejections)

#### Scenario: Unconfigured auth-profile set passes explicit refs through
- **WHEN** the scan has no `AuthProfileSet` configured and a live-exploit
  request carries an explicit `auth_profile`
- **THEN** the planner passes the request through unchanged with no resolution
  refusal, matching `ToolRunner._check_auth_profile`; the `http-request`
  activity then refuses it before egress because no credential can be produced
  without a set, and the refusal is recorded (target-authentication "Named
  auth profile must yield a credential")

#### Scenario: Exploit chain threads the scan's auth-profile set
- **WHEN** the live-exploit chain dispatches a model-proposed step
- **THEN** the workflow resolves the scan's `AuthProfileSet` from
  `scan_input.auth_profiles_json` and passes it to `plan_persona_dispatch`

#### Scenario: First matching persona wins on scope overlap
- **WHEN** two personas both cover the target host and path
- **THEN** the persona declared earlier in the `personas` list is selected

#### Scenario: Validation and prove egress stay single-authorization
- **WHEN** the VALIDATION dynamic-validation egress or the live-prove egress
  dispatches the `http-request` activity
- **THEN** no persona selection applies — those paths keep their current
  semantics governed by the top-level authorization scope
