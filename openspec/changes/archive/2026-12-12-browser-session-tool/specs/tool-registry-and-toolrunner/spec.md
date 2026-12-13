## MODIFIED Requirements

### Requirement: Network egress is host- and scope-guarded

For network tools (`http_request`, `browser_session`) the runner SHALL enforce the
allowed-hosts guard fail-closed (an empty allowlist blocks all requests) and the
scope-exclusion guard, refusing out-of-scope requests before egress. `browser_session`
SHALL join `_DYNAMIC_TOOLS`; its destination host SHALL be read from `url`, and the
resolved exclusions SHALL reach the session so every request it makes is path-checked.

#### Scenario: Empty allowlist blocks all requests

- **WHEN** allowed hosts is configured but empty
- **THEN** every network request is refused

#### Scenario: Excluded target is refused

- **WHEN** a network request targets a scope-excluded host or path
- **THEN** the request is refused before egress

#### Scenario: browser-session-is-gated-by-allowed-hosts

- **WHEN** `browser_session` is dispatched with a URL whose host is outside
  `allowed_hosts`
- **THEN** `_check_allowed_hosts` returns a denial reason and the call is refused

#### Scenario: browser-session-is-gated-by-scope-exclusions

- **WHEN** `browser_session` targets a URL whose path (derived from `url`) matches a
  scope exclusion
- **THEN** the scope-exclusion guard refuses the call with a `denied_reason`

#### Scenario: browser-session-enforces-exclusions-on-every-request

- **WHEN** a `browser_session` opened on an in-scope path navigates in-page (script,
  click, or redirect) to a path matching a resolved scope exclusion
- **THEN** the request is refused before egress and recorded in the session's
  `blocked_requests`
