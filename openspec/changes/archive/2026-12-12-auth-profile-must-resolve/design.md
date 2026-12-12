## Context

The live-exploit chain dispatches model-proposed `HttpRequestSpec` steps.
`plan_persona_dispatch` (workflow-side, pure) decides the outbound profile:
an explicit `auth_profile` bypassed persona selection unconditionally, and
nothing checked that the name resolves. `dynamic_http` injects credentials
only for a resolved profile, so a dangling explicit name dispatched
unauthenticated while the capture was still treated as auth-bearing. The
tool-call seam (`ToolRunner._check_auth_profile`) and startup persona
validation already refuse dangling names; this seam was the gap.

## Goals / Non-Goals

**Goals:**
- A dangling explicit `auth_profile` is refused before egress when the scan
  has an `AuthProfileSet` configured, with the refusal recorded.
- A resolvable explicit ref keeps bypassing persona selection.
- An unconfigured set passes explicit refs through, matching the tool-call
  seam's posture.

**Non-Goals:**
- No change to the VALIDATION dynamic-validation egress or the live-prove
  egress (single-authorization, no persona selection).
- No change to `dynamic_http.py`, `ToolRunner._check_auth_profile`, or startup
  persona validation.
- No new refusal mechanism: the existing `ExploitStep` refusal shape is reused.

## Decisions

### Unconfigured set passes through (posture)

When the scan carries no `AuthProfileSet` (`auth_profiles_json` empty), an
explicit `auth_profile` passes through unchanged — no resolution refusal.
This matches `ToolRunner._check_auth_profile`, which returns `None` when its
set is `None`: with no set there is no profile to resolve against, and
`dynamic_http` injects no credential either way.

Discarded alternatives:
- Refuse every explicit ref when no set is configured — breaks scans that
  name profiles without a loaded set and diverges from the tool seam.
- Dispatch unauthenticated and relabel the capture — keeps the
  mis-attribution risk one layer down and would change `dynamic_http`, which
  this change leaves untouched.

### Refusal shape mirrors the existing refusals

`plan_persona_dispatch` returns the spec unchanged plus a reason
(`refused: auth_profile '<name>' does not resolve`); the caller appends an
`ExploitStep` with `dispatched=False`, `confirmed=False`, and the reason in
`notes` — the same shape as the out-of-scope and no-persona refusals. The
spec is not rewritten; the refusal is what stops the egress.

### Resolution check order

The explicit-ref branch runs before the persona branch: an explicit ref
skips persona selection entirely but must resolve when a set is configured.
With no explicit ref, behavior is unchanged — first covering persona wins,
no-match is refused, zero personas passes through.

### Requirement compression (form, not behavior)

The existing requirement prose is 493 characters; the resolution rule cannot
fit beside it under the ~500-character rule. Clauses relocate with no
behavior dropped:
- `persona_for_request` in `quarry_workflows/roe.py` and the
  `request_in_scope` refinement citation move into the THEN of `Request
  matching a persona scope dispatches correctly`.
- The no-match refusal sentence leaves the prose because the `No-persona-match
  is refused and recorded` scenario already carries it verbatim.
- The bypass scenario keeps its exact title (MODIFIED matches scenario titles
  exactly; a retitle would force REMOVED + ADDED) and gains the resolution
  condition in its WHEN.

## Open Questions

None. The posture, refusal shape, and check order are settled by the fix the
delta describes; the compression is a form decision recorded above.