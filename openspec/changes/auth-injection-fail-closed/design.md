## Context

`http_request_activity` (`src/quarry_activities/dynamic_http.py`) is the sole
HTTP egress seam. It injects a credential only when the spec names an
`auth_profile`, a set reaches the activity, the name resolves, and
`resolve_credentials` produces a credential. When any link fails the request is
still sent unauthenticated, the capture records no injection fact, and the
session-token analysis attaches on `if spec.auth_profile is not None:`. The
workflow registers `capture.session_token_analysis.findings`, so an
unauthenticated response can be mis-attributed as an authenticated probe. The
sibling change `auth-profile-must-resolve` closed the planner-side dangling-name
seam and left this activity-side residual as a non-goal.

## Goals / Non-Goals

**Goals:**
- A named profile that yields no credential never sends a request; the refusal
  is recorded and the scan continues.
- The capture records whether a credential was injected, and every auth-bearing
  consumer reads that record instead of the spec's field.
- A request with no `auth_profile` behaves exactly as today on every path.

**Non-Goals:**
- No browser-login resolver wired into this activity; no change to the
  sandbox-exec credential seam, the tool-call seam, startup persona validation,
  or the planner-side dangling-name refusal.
- No dependency-file change; no change to what a request without a named
  profile does.

## Decisions

### Posture: refuse to send (chosen)

A named profile that yields no credential means the request is not sent, and
the refusal is recorded. This matches the repository's posture everywhere else:
the planner-side dangling-name refusal, the tool-call seam
(`ToolRunner._check_auth_profile`), startup persona validation, and the
worker-side `allowed_hosts` guard all fail closed before egress. An
unauthenticated request sent under a profile's name spends a request and can
trip lockouts or detection for nothing, then mis-attributes its response.

**Rejected — send and relabel.** Letting the request go out and marking the
capture "no credential injected" is weaker: the unauthenticated egress still
happens under the profile's name, and the mis-attribution risk is only moved one
layer down. It also leaves the lockout/detection cost on the table. Refusing
before egress is the posture the rest of the harness already holds.

### How the refusal reaches the record

The activity raises a new `AuthCredentialMissingError` (a `ValueError` subclass,
defined beside `resolve_credentials` in `src/quarry_activities/credentials.py`)
before a socket is opened and before any request artifact is written.

- **Live-exploit chain.** The dispatch site in `_exploit_class_chain`
  (`src/quarry_workflows/run_scan.py`) runs the activity non-retryable
  (`RetryPolicy(maximum_attempts=1)`). Temporal wraps an activity failure in an
  `ActivityError` whose `__cause__` is an `ApplicationError` carrying the raised
  class's name as its `type` — confirmed against a scratch workflow: the cause
  is an `ApplicationError`, not a `ValueError` instance, so the dispatch site
  matches on `type == "AuthCredentialMissingError"`, not `isinstance`. Today the
  site does `except Exception: break`, ending the class's chain with no record.
  The change narrows that: on the refusal it appends an `ExploitStep` with
  `dispatched=False`, `confirmed=False`, and the reason in `notes` (the same
  shape as the out-of-scope, no-persona, and dangling-name refusals), then
  continues the loop so the next turn sees the refusal in `prior_steps`. Other
  failures still break. The scan continues; the refusal is never re-dispatched
  and the login is never retried (non-retryable activity, no re-resolution loop).
- **Matrix.** `_probe_cell` (`src/quarry_activities/authz_matrix.py`) invokes
  `http_request_activity` in-process and already catches
  `(httpx.HTTPError, OSError, ValueError)` as a refused dispatch, recording the
  cell's `error` and continuing. Because the new error subclasses `ValueError`,
  the matrix records it with no change to that module.
- **Validation / prove egress.** Those paths dispatch the activity without a set
  and already treat a failed dispatch as a skipped probe; a refusal there is a
  skipped probe, not a new recording surface. A request with no `auth_profile`
  is untouched on these paths.

### The labeling invariant

`HttpResponseCapture` gains `auth_credential_injected: bool = False`
(`src/quarry/schemas.py`). The activity sets it true only when a credential from
the named profile was actually injected. The session-token analysis attaches on
that record (`if capture.auth_credential_injected:`), replacing
`if spec.auth_profile is not None:`. The default false keeps legacy captures
honest: nothing auth-bearing is keyed on a capture that never recorded an
injection. Per-request `spec.cookies` do not set the field — it records the
named profile's credential, so a cookie-only request with no profile stays
exactly as today.

### The pass-through interaction (one place)

With no set configured, the planner (`plan_persona_dispatch`) still passes an
explicit `auth_profile` through, matching `ToolRunner._check_auth_profile`. The
activity then refuses it, because no credential can be produced without a set.
The store states this end-to-end result in exactly one place: the MODIFIED
`Unconfigured auth-profile set passes explicit refs through` scenario in
`multi-persona-authz-matrix`, whose THEN now names both the planner pass-through
and the activity refusal and cites the new `target-authentication` requirement.
The requirement prose scopes the pass-through to the planner ("passes through
the planner unchanged"), so the two requirements do not read as contradictions.

### Empty extracted token

`resolve_credentials` returns `None` when a `login_flow` extracts an empty
token, instead of building a header from it; the activity then refuses. This is
the single chokepoint for "no credential produced". `resolve_credentials` is
shared with the sandbox-exec seam, which already skips a `None` result, so the
change is uniformly fail-closed there too (an empty credential is no longer
injected).

### Incomplete-profile declaration: model validator deferred

An `AuthProfile` model validator could reject a secret-requiring kind with no
`secret_ref` (or a `login_flow` with no `login`) at load time, so that case never
reaches dispatch. **Deferred.** It would turn every `AuthProfileSet` parse site
into a potential hard failure — including the workflow-side parse at the
dispatch site — and would reject declarations that load today, a broader
compatibility break than this seam needs. The activity guard already makes the
incomplete-profile case safe and recorded, so this change keeps to one seam. A
load-time validator is a reasonable follow-up hardening, not part of this change.

### Compatibility impact

A scan whose configuration carries an incomplete profile still starts and runs.
Every request naming that profile is refused before egress and recorded (an
`ExploitStep` on the live chain, an error cell in the matrix) instead of sent
unauthenticated. Requests with no `auth_profile` behave exactly as today on
every path (validation, prove, dynamic probe). No dependency change.

## Invariants preserved

- Workflow code stays pure orchestration; the refusal is raised in the activity
  and only matched/recorded workflow-side.
- Secret values are registered with the run scrubber before egress and never
  enter a prompt or an artifact; the refusal records the profile name, never a
  secret.
- Credential resolution stays confined to the network-facing worker.
- A request with no `auth_profile` is unchanged on every path.

## Open Questions

None. The posture, refusal shape, recording path, labeling field, and the
deferral of a load-time validator are settled above.
