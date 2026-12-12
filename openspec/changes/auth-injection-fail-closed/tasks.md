# Tasks: auth-injection-fail-closed

## 1. Author the spec
- [x] 1.1 Write the deltas: `specs/target-authentication/spec.md` (ADDED `Named auth profile must yield a credential` and `Capture records credential injection`) and `specs/multi-persona-authz-matrix/spec.md` (MODIFIED `Persona-scoped request dispatch` carrying every existing scenario, the pass-through scenario re-meaninged to name the activity refusal) — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-injection-fail-closed --strict` reports the change valid
- [x] 1.2 Write `proposal.md` (Why / What Changes / Impact) and `design.md` recording the posture, the refusal-recording path, the labeling invariant, the pass-through interaction, and the compatibility impact — proof: both files carry the named sections

## 2. Verify the spec
- [x] 2.1 Strict-validate the change and run the store gate — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-injection-fail-closed --strict` prints no `✗`; `bash scripts/openspec-validate.sh` prints `openspec: OK`
- [x] 2.2 Prove the archive fold in a scratch copy of `openspec/` outside the worktree — proof: `npx -y @fission-ai/openspec@2.2.0 archive auth-injection-fail-closed --yes` succeeds there, `npx -y @fission-ai/openspec@2.2.0 validate --specs --strict` passes, and the folded specs read as intended with nothing else changed

## 3. Build the guard
- Performed by the implementation task that follows the spec review; each box is ticked in the commit that lands its work. Tests are written failing first.
- [x] 3.1 Failing tests first: add the five refusal cases, the positive case, and the no-profile-unchanged case to `tests/unit/test_dynamic_http_activity.py`, and the empty-token case to `tests/unit/test_credential_resolution.py` — proof: pre-fix tests failed on missing refusal, capture field and empty-token behavior
- [x] 3.2 Activity guard: define `AuthCredentialMissingError(ValueError)` in `src/quarry_activities/credentials.py` and raise it in `http_request_activity` before egress for all five cases (`test_named_profile_with_no_set_is_refused_before_egress`, `test_named_profile_absent_from_set_is_refused_before_egress`, `test_profile_without_secret_or_login_is_refused_before_egress`, `test_browser_login_profile_is_refused_before_egress`, `test_empty_extracted_token_is_refused_before_egress`) — proof: the five refusal cases pass; mocked HTTP client send is not called and no request artifact is written
- [x] 3.3 Empty token: `resolve_credentials` returns `None` for an empty extracted login token (`test_empty_extracted_token_returns_none`) — proof: test passes and no empty credential header is built
- [x] 3.4 Capture record: add `HttpResponseCapture.auth_credential_injected` and gate `analyze_session_tokens` on it (`test_produced_credential_is_sent_and_recorded`, `test_no_profile_named_is_unchanged`, `test_legacy_capture_defaults_not_injected`) — proof: activity tests pass; session analysis follows the captured injection fact
- [x] 3.5 Workflow handling: the `_exploit_class_chain` dispatch site matches the refusal (`ApplicationError.type == "AuthCredentialMissingError"`), records an `ExploitStep` with `dispatched=False` and the reason in `notes`, and continues; the matrix records an error cell via its existing refused-dispatch catch (`test_activity_credential_refusal_is_recorded_and_chain_continues`, `test_matrix_records_credential_refusal_as_error_cell`) — proof: Temporal workflow test and matrix activity test pass; next exploit turn receives refusal; matrix continues to remaining cell
- [x] 3.6 Red proof: with the guard reverted, the new refusal tests fail — proof: reverted-source run failed 18 targeted tests, including named-profile activity refusal, empty token and capture field assertions

## 4. Review
- The landing ticks these boxes once both reviews pass.
- [ ] 4.1 Independent review of the spec passes
- [ ] 4.2 Independent review of the build passes

## 5. Archive
- Performed by the landing.
- [ ] 5.1 Archive through the CLI — proof: `npx -y @fission-ai/openspec@2.2.0 validate auth-injection-fail-closed --strict` then `npx -y @fission-ai/openspec@2.2.0 archive auth-injection-fail-closed --yes`; `bash scripts/openspec-validate.sh` prints `openspec: OK` after the fold
