# target-authentication Specification

## Purpose

To validate authenticated findings, Quarry needs to log into the target - safely.
Credentials are declared separately from their values, resolved only inside the
network-facing worker, held in memory for the run, and never persisted or shown to the
agent, which only ever sees a profile name. TOTP is generated fresh, never cached.

## Requirements

### Requirement: Declaration and value are separated

Authentication SHALL be declared as an `AuthProfile` whose secret fields are only
`SecretRef`s naming environment variables (prefix `QUARRY_SECRET_*`). Secret values SHALL
NOT appear in the profile declaration or any committed file.

#### Scenario: Inline secret is rejected

- **WHEN** a profile declaration contains a literal secret instead of a `SecretRef`
- **THEN** it is rejected

### Requirement: Resolution confined to the network-facing worker

Credential resolution SHALL happen only inside the worker that performs live actions.
Resolved values SHALL be held in an in-memory per-run cache, SHALL NOT be persisted, and
SHALL NOT be returned to the agent or workflow.

#### Scenario: Credential is never persisted

- **WHEN** a credential is resolved for a run
- **THEN** it lives only in the in-memory cache and is not written to the store

#### Scenario: Agent sees only the profile name

- **WHEN** an authenticated action is recorded
- **THEN** the record references the auth profile by name, never the secret value

### Requirement: Fresh TOTP, registered scrubbing

TOTP codes SHALL be generated fresh at use and never cached. Every resolved secret SHALL
be registered with the redaction scrubber before any dispatch that could emit it.

#### Scenario: TOTP is not cached

- **WHEN** a login requires a TOTP code
- **THEN** a fresh code is generated at login time rather than reused

#### Scenario: Resolved secret is scrubbed on egress

- **WHEN** content that could contain a resolved secret is emitted
- **THEN** the secret is redacted because it was registered with the scrubber

### Requirement: Fail-fast auth resolution

`resolve_auth` SHALL verify at startup that each profile's referenced environment
variables exist and that login hosts are within `allowed_hosts`, failing fast otherwise.
Login requests SHALL be non-retryable to avoid account lockout.

#### Scenario: Missing credential env fails at startup

- **WHEN** a referenced `QUARRY_SECRET_*` variable is unset
- **THEN** startup fails rather than the scan failing mid-login

### Requirement: Named auth profile must yield a credential

The `http-request` activity SHALL NOT send a request whose
`HttpRequestSpec.auth_profile` names a profile for which no credential is
produced; it SHALL refuse before egress, and the refusal SHALL be recorded
without ending the scan or retrying a login. A request with no `auth_profile`
SHALL behave exactly as it does today.

#### Scenario: No auth-profile set reaches the activity

- **WHEN** `http_request_activity` receives a spec naming an `auth_profile`
  while `HttpRequestActivityInput.auth_profile_set_json` is `None`
- **THEN** it raises `AuthCredentialMissingError` before opening a socket and
  writes no request artifact; the request is not sent

#### Scenario: Named profile is absent from the set

- **WHEN** a set is configured but `AuthProfileSet.get` returns `None` for the
  named `auth_profile`
- **THEN** `http_request_activity` raises `AuthCredentialMissingError` before
  egress and the request is not sent (the activity is the backstop behind the
  planner-side dangling-name refusal)

#### Scenario: Profile carries no secret or login step

- **WHEN** the named profile resolves but `resolve_credentials` returns `None`
  because a `bearer`/`basic`/`static_header`/`cookie` profile has no
  `secret_ref`, or a `login_flow` profile has no `login` step
- **THEN** `http_request_activity` raises `AuthCredentialMissingError` before
  egress and the request is not sent

#### Scenario: Browser-login profile yields no credential

- **WHEN** the named profile's kind is `browser_login`, which
  `resolve_credentials` does not resolve
- **THEN** `http_request_activity` raises `AuthCredentialMissingError` before
  egress and the request is not sent (wiring a browser-login resolver into this
  activity is out of scope)

#### Scenario: Empty extracted login token yields no credential

- **WHEN** a `login_flow` extracts an empty token from the login response
- **THEN** `resolve_credentials` returns `None` rather than building a header
  from the empty token, and `http_request_activity` raises
  `AuthCredentialMissingError` before egress; no request is sent with an empty
  credential

#### Scenario: A produced credential is sent

- **WHEN** resolution of the named profile yields a credential
- **THEN** `http_request_activity` injects the credential header and sends the
  request, and the capture records the injection
  (`auth_credential_injected` is true)

#### Scenario: Refusal is recorded on the live-exploit chain and the scan continues

- **WHEN** the activity refuses a step dispatched by `_exploit_class_chain`
- **THEN** the workflow records an `ExploitStep` with `dispatched=False`,
  `confirmed=False`, and the refusal reason in `notes`, then continues the
  chain; the scan does not end and no login is retried

#### Scenario: Refusal is recorded as a matrix error cell and the matrix continues

- **WHEN** a matrix probe's named profile yields no credential
- **THEN** `_probe_cell` records the refusal as that cell's `error` and the
  matrix continues with the remaining cells

#### Scenario: No profile named is unchanged

- **WHEN** `HttpRequestSpec.auth_profile` is `None`
- **THEN** `http_request_activity` sends the request exactly as today, raises
  no refusal, records `auth_credential_injected` as false, and attaches no
  session-token analysis

### Requirement: Capture records credential injection

`HttpResponseCapture` SHALL record whether a credential from the named profile
was injected (`auth_credential_injected`), defaulting to false for legacy
captures. Session-token analysis SHALL attach only when that record is true —
never on the strength of the spec's `auth_profile` field alone.

#### Scenario: Injected credential marks the capture and runs analysis

- **WHEN** a credential is produced and injected for a named profile
- **THEN** the capture's `auth_credential_injected` is true and
  `analyze_session_tokens` runs, attaching `session_token_analysis`

#### Scenario: No injection means no analysis

- **WHEN** no credential was injected (no `auth_profile` named)
- **THEN** the capture's `auth_credential_injected` is false and
  `session_token_analysis` is `None`

#### Scenario: Legacy capture defaults to not-injected

- **WHEN** a capture is constructed without the `auth_credential_injected`
  field
- **THEN** the field reads false, so no auth-bearing analysis is keyed on it
