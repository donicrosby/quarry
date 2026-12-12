# Change: auth-profile-must-resolve

## Why

`plan_persona_dispatch` in `src/quarry_workflows/run_scan.py` skips persona
selection for any explicit `auth_profile` without checking that the name
resolves. The `http-request` activity injects credentials only when
`auth_set.get(spec.auth_profile)` returns a profile
(`src/quarry_activities/dynamic_http.py`), so an explicit name that does not
resolve reaches the target UNAUTHENTICATED — while a later
`if spec.auth_profile is not None:` branch still treats the capture as an
auth-bearing request. Live-exploit step specs are model-proposed (untrusted,
target-steerable) output: a step naming a non-existent profile produces
unauthenticated live egress mis-attributed as an authenticated probe. The
tool-call seam (`ToolRunner._check_auth_profile`) and startup persona
validation already fail closed on dangling names; this seam did not.

## What Changes

- MODIFIED `multi-persona-authz-matrix` requirement `Persona-scoped request
  dispatch`: an explicit `auth_profile` on a live-exploit request SHALL
  resolve in the scan's `AuthProfileSet` when one is configured; a name that
  does not resolve SHALL be refused before egress with the refusal recorded.
  A resolvable explicit ref still skips persona selection; with no set
  configured the request passes through unchanged (the tool-call seam's
  posture).
- The scenario `Explicit auth-profile bypasses persona selection` gains the
  resolution condition; new scenarios lock the dangling refusal, the
  unconfigured pass-through, and the workflow-side threading of the set into
  `plan_persona_dispatch`.
- The guard is workflow-side and pure: `plan_persona_dispatch` gains an
  `auth_profile_set` parameter; `_exploit_class_chain` resolves the set once
  from `scan_input.auth_profiles_json` and threads it in. The refusal reuses
  the existing refusal shape (`ExploitStep` with `dispatched=False`, reason in
  `notes`). No activity-side change.

## Impact

- **Specs**: `multi-persona-authz-matrix` (MODIFIED `Persona-scoped request
  dispatch`; every existing scenario carried forward).
- **Code**: `src/quarry_workflows/run_scan.py` (`plan_persona_dispatch`,
  `_exploit_class_chain`); tests in
  `tests/unit/test_authz_matrix_dispatch_wiring.py`.
- **Threat model**: closes the unauthenticated-egress-mis-attributed-as-
  authenticated hole at the live-exploit dispatch seam. The refusal is
  fail-closed and recorded, so a refused probe is visible in the exploit
  chain's steps rather than silently dispatched.
- **Non-goals**: the VALIDATION dynamic-validation egress and the live-prove
  egress stay single-authorization (no persona selection, unchanged); the
  tool-call seam (`ToolRunner._check_auth_profile`) already fails closed and
  is untouched; startup persona validation already exists and is untouched;
  credential injection in `dynamic_http.py` is unchanged; no dependency
  changes.