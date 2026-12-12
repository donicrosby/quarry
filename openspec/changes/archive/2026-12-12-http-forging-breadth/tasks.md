# Tasks: http-forging-breadth

## 1. Model changes
- [x] 1.1 Add `multipart_fields` field to `HttpRequestSpec` (`src/quarry/schemas.py:1403`): `list[MultipartFieldSpec] | None`, where `MultipartFieldSpec` is a new Pydantic model with `name: str`, `value: str`, `filename: str | None`, `content_type: str | None` — reconciled: schemas.py:2005 MultipartFieldSpec(name,value,filename,content_type); :2033 multipart_fields
- [x] 1.2 Add `follow_redirects` field to `HttpRequestSpec`: `bool` defaulting to `False` — reconciled: schemas.py:2036 follow_redirects: bool = False
- [x] 1.3 Add `cookies` field to `HttpRequestSpec`: `dict[str, str]` defaulting to empty — reconciled: schemas.py:2039 cookies: dict[str, str] = Field(default_factory=dict)
- [x] 1.4 Schema-level validation: warn (not error) when both `multipart_fields` (non-empty) and `body` (non-None) are supplied — reconciled: schemas.py:2054 _warn_multipart_and_body warns UserWarning; test_multipart_ignores_body_when_populated

## 2. Tool schema
- [x] 2.1 Update `_HttpRequestTool.input_schema` (`src/quarry_tools/http_tool.py:33`) to expose `multipart_fields`, `follow_redirects`, `cookies` — reconciled: http_tool.py:69,94,102 input_schema exposes multipart_fields, follow_redirects, cookies
- [x] 2.2 Update `_HttpRequestTool.run()` dispatch payload to pass through the new fields — reconciled: http_tool.py:128-130 run() payload passes all three; test_tool_dispatch_payload_passes_new_fields passed

## 3. Activity changes
- [x] 3.1 In `http_request_activity` (`src/quarry_activities/dynamic_http.py:80`): when `multipart_fields` is non-empty, construct an `httpx` multipart request via `client.build_request(files=...)` or equivalent, ignoring `body` — reconciled: dynamic_http.py:111 _multipart_files; build_request(files=...); body ignored when multipart
- [x] 3.2 Implement redirect-following with per-hop host re-validation against `allowed_hosts`: use an httpx event-hook or manual redirect loop so every hop's resolved host is checked before the hop is issued; a non-allowlisted host aborts the chain (capture the 3xx as the final response or raise a typed scope error). Strip Authorization and Cookie headers when the redirect target is a different host. — reconciled: dynamic_http.py:155 _follow_redirects: MAX_REDIRECTS=10, per-hop allowed_hosts check, strips auth/cookie
- [x] 3.3 Inject `cookies` dict as `Cookie` header entries on the outbound request — reconciled: dynamic_http.py:93 _apply_cookies merges the Cookie header; test_cookies_injected passed
- [x] 3.4 Extend `_redact_headers` (`src/quarry_artifacts/http_utils.py:35`) to redact Cookie header values in stored request artifacts. Also register cookie values with the per-run `Scrubber` for response-body and prompt-context redaction. — reconciled: http_utils.py:19 Cookie in _REDACTED_HEADER_NAMES; dynamic_http.py:249 scrubber registration

## 4. Tests
- [x] 4.1 Unit: `test_multipart_fields_produces_form_data` — verify multipart construction — reconciled: test_multipart_fields_produces_form_data passed in the 22-test forging run
- [x] 4.2 Unit: `test_multipart_ignores_body_when_populated` — mutual exclusion — reconciled: test_multipart_ignores_body_when_populated passed
- [x] 4.3 Unit: `test_follow_redirects_false_captures_3xx` — no redirect — reconciled: test_follow_redirects_false_captures_3xx passed
- [x] 4.4 Unit: `test_follow_redirects_true_follows` — follows one redirect to an allowlisted host — reconciled: test_follow_redirects_true_follows passed
- [x] 4.5 Unit: `test_follow_redirects_max_hops_raises` — exceeds hard limit — reconciled: test_follow_redirects_max_hops_raises passed (httpx.TooManyRedirects)
- [x] 4.6 Unit: `test_redirect_to_non_allowlisted_host_refused` — redirect to non-allowlisted host captures 3xx — reconciled: test_redirect_to_non_allowlisted_host_refused passed
- [x] 4.7 Unit: `test_cross_host_redirect_strips_sensitive_headers` — Authorization and Cookie headers stripped on cross-host redirect — reconciled: test_cross_host_redirect_strips_sensitive_headers passed
- [x] 4.8 Unit: `test_cookies_injected` — cookies appear on request — reconciled: test_cookies_injected passed
- [x] 4.9 Unit: `test_cookies_redacted_from_capture` — cookie values not in artifact — reconciled: test_cookies_redacted_from_capture passed; artifact Cookie=REDACTED, scrubber hit
- [x] 4.10 Unit: `test_tool_schema_exposes_new_fields` — verify input_schema shape — reconciled: test_tool_schema_exposes_new_fields passed
- [x] 4.11 Golden: file upload probe on `vulnerable-fastapi` end-to-end (multipart POST, fetch result) — reconciled: test_file_upload_multipart_post_round_trip passed (vulnerable-fastapi multipart POST)
- [x] 4.12 Regression: all existing `HttpRequestSpec` consumers (dynamic validate, prove, exploit) pass unchanged — reconciled: test_existing_consumers_see_unchanged_defaults passed; suite 3350 passed (see 5.3)
- [x] 4.13 Unit: `test_cookies_empty_no_header_added` — empty/absent cookies adds no Cookie header beyond what the credential resolver injects — reconciled: test_cookies_empty_no_header_added passed

## 5. Gates
- [x] 5.1 `openspec validate http-forging-breadth --strict` clean — reconciled: pinned openspec validate http-forging-breadth --strict: Change is valid
- [x] 5.2 Ruff / pyright strict clean — reconciled: ruff check All checks passed; ruff format --check 548 files; pyright 0 errors
- [x] 5.3 Full unit + integration + golden test suite green — reconciled: 3350 passed, 18 skipped; 8 sandbox Cannot-fork failures + redis dup-basename error are pre-existing
- [x] 5.4 Conventional commit, push branch, CI green — reconciled: 055f083 feat(dynamic-http) merged to main via PR #90 (protected main required checks)