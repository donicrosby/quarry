# Tasks: auth-profile-must-resolve

## 1. Author the spec
- [x] 1.1 Write the delta `specs/multi-persona-authz-matrix/spec.md`: MODIFIED `Persona-scoped request dispatch` carrying every existing scenario, the bypass scenario re-meaninged with the resolution condition, and new scenarios for the dangling refusal, the unconfigured pass-through, and the set threading — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-profile-must-resolve --strict` reports the change valid
- [x] 1.2 Write `proposal.md` (Why / What Changes / Impact) and `design.md` recording the posture, refusal-shape, check-order, and compression decisions — proof: both files carry the named sections

## 2. Verify the spec
- [x] 2.1 Strict-validate the change and run the store gate — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-profile-must-resolve --strict` prints no `✗`; `bash scripts/openspec-validate.sh` prints `openspec: OK`
- [x] 2.2 Prove the archive fold in a scratch copy of `openspec/` outside the worktree — proof: `npx -y @fission-ai/openspec@2.2.0 archive auth-profile-must-resolve --yes` succeeds there, `npx -y @fission-ai/openspec@2.2.0 validate --specs --strict` passes, and the folded `multi-persona-authz-matrix` spec differs from the committed one only in the modified requirement

## 3. Land the guard
- Performed by the implementation task that follows the spec review; each box is ticked in the commit that lands its work.
- [ ] 3.1 Thread the scan's `AuthProfileSet` into `plan_persona_dispatch` (new `auth_profile_set` keyword parameter) and resolve it once in `_exploit_class_chain` from `scan_input.auth_profiles_json` — proof: `test_exploit_chain_threads_the_auth_profile_set` in `tests/unit/test_authz_matrix_dispatch_wiring.py` passes
- [ ] 3.2 Refuse a non-null explicit `auth_profile` that does not resolve in a configured set, before egress, recording the refusal (`dispatched=False`, reason in `ExploitStep.notes`); a resolvable explicit ref still bypasses selection; an unconfigured set passes through — proof: `test_dangling_explicit_auth_profile_is_refused_before_egress`, `test_resolvable_explicit_auth_profile_still_bypasses_selection`, and `test_unconfigured_auth_profile_set_passes_explicit_ref_through` pass
- [ ] 3.3 Unit tests green with the guard, the refusal test red without it — proof: `uv run pytest tests/unit/test_authz_matrix_dispatch_wiring.py` passes all 21 tests with the guard; with the `plan_persona_dispatch` guard reverted, `test_dangling_explicit_auth_profile_is_refused_before_egress` fails

## 4. Review
- The landing ticks these boxes once both reviews pass.
- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the guard passes

## 5. Archive
- Performed by the landing.
- [ ] 5.1 Archive through the CLI — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-profile-must-resolve --strict` then `npx -y @fission-ai/openspec@2.2.0 archive auth-profile-must-resolve --yes`; `bash scripts/openspec-validate.sh` prints `openspec: OK` after the fold