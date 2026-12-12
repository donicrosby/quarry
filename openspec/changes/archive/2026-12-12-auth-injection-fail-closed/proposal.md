# Change: auth-injection-fail-closed

## Why

`http_request_activity` (`src/quarry_activities/dynamic_http.py`) injects a
credential only when the spec names an `auth_profile`, a set reaches the
activity, the name resolves, and `resolve_credentials` produces one. When any
link fails the request is still sent — unauthenticated — under a profile's name.
The capture records no injection fact, and session-token analysis attaches on
`if spec.auth_profile is not None:`; the workflow registers its findings, so an
unauthenticated response can be mis-attributed as an authenticated probe.

The sibling change `auth-profile-must-resolve` closed the planner-side
dangling-name seam and left this activity-side residual as a non-goal. Five
cases still send unauthenticated under a named profile: no set reaches the
activity; the name is not in the set; a profile with no secret or login step;
`browser_login` (no resolution branch); and a login flow whose extracted token
is empty. This change closes them at the activity seam.

## What Changes

- ADDED `target-authentication` requirement `Named auth profile must yield a
  credential`: a request whose spec names a profile for which no credential is
  produced is refused before egress and the refusal is recorded without ending
  the scan or retrying a login; a request with no `auth_profile` is unchanged.
- ADDED `target-authentication` requirement `Capture records credential
  injection`: `HttpResponseCapture` gains `auth_credential_injected`, and
  session-token analysis attaches only when that record is true, never on the
  spec's `auth_profile` field alone.
- MODIFIED `multi-persona-authz-matrix` requirement `Persona-scoped request
  dispatch`: the `Unconfigured auth-profile set passes explicit refs through`
  scenario now states that the planner passes the request through but the
  activity refuses it before egress because no credential can be produced
  without a set. Every other scenario is carried forward unchanged; the prose
  scopes the pass-through to the planner.
- The refusal is a new `AuthCredentialMissingError` (a `ValueError` subclass)
  raised before a socket is opened. The live-exploit dispatch site records it
  as an `ExploitStep` with `dispatched=False`; the matrix's existing
  refused-dispatch catch records it as an error cell. `resolve_credentials`
  returns `None` for an empty extracted token instead of building an empty
  credential.

## Impact

- **Specs**: `target-authentication` (two ADDED requirements);
  `multi-persona-authz-matrix` (MODIFIED `Persona-scoped request dispatch`,
  every existing scenario carried forward).
- **Code**: `src/quarry_activities/dynamic_http.py` (refusal guard, injection
  record, analysis gating); `src/quarry_activities/credentials.py`
  (`AuthCredentialMissingError`, empty-token `None`);
  `src/quarry/schemas.py` (`HttpResponseCapture.auth_credential_injected`);
  `src/quarry_workflows/run_scan.py` (dispatch-site refusal handling). Tests in
  `tests/unit/test_dynamic_http_activity.py`,
  `tests/unit/test_credential_resolution.py`, and the file covering the
  workflow's handling of the activity's refusal.
- **Threat model**: closes the unauthenticated-egress-mis-attributed-as-
  authenticated hole at the activity seam. A named profile that cannot
  authenticate no longer spends a request, and a refused probe is visible in
  the record rather than silently dispatched.
- **Compatibility**: a scan whose configuration carries an incomplete profile
  still starts and runs; every request naming that profile is refused before
  egress and recorded, instead of sent unauthenticated. Requests with no
  `auth_profile` behave exactly as today on every path. No dependency change.
- **Non-goals**: wiring a browser-login resolver into the activity; the
  sandbox-exec credential seam; the tool-call seam
  (`ToolRunner._check_auth_profile`), startup persona validation, and the
  planner-side dangling-name refusal (all already fail closed and untouched);
  an `AuthProfile` model validator rejecting incomplete declarations at load
  time (considered and deferred — see design); no change to what a request
  without a named profile does.
