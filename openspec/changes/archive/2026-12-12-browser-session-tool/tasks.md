# Tasks: browser-session-tool

## 1. Spec reconciliation (author and verify-spec)

- [x] Author `proposal.md`, `design.md`, `tasks.md`, and the three deltas
  (`browser-session-tool`, `persistence-and-artifact-store`, `tool-registry-and-toolrunner`),
  reconciled to the three source commits and the current tree
- [x] `npx -y @fission-ai/openspec@2.2.0 validate browser-session-tool --strict` — no `✗`
  and no line saying the archive would refuse a block
- [x] `bash scripts/openspec-validate.sh` — `openspec: OK`
- [x] Prove the fold in a scratch copy outside the worktree (archive, then
  `validate --specs --strict`): the new capability carries its Purpose, the MODIFIED
  requirement reads as intended, the artifact-kind requirement is present once, nothing
  else changed

## 2. Build: agent-callable tool, session activity, and HAR capture

- [x] Add `ArtifactKind.HAR` (value `har`) to `src/quarry/schemas.py`. Proof:
  `tests/unit/test_browser_session_activity.py::TestArtifactKindHar::test_har_is_a_valid_enum_member`
- [x] Extend the `BrowserSession` protocol in `browser_login.py` with `get_dom`,
  `get_cookies`, `execute_js`, `start_har`, `stop_har`. Proof: `PlaywrightBrowserSession`
  implements them (`tests/unit/test_playwright_driver.py::TestPlaywrightBrowserSession`)
- [x] Create the dispatch-only `browser_session` tool (`browser_session_tool.py`) and
  register it in `BUILTIN_REGISTRY` (`builtins.py`). Proof:
  `tests/unit/test_browser_session_tool.py::TestBrowserSessionRegistration`,
  `TestBrowserSessionDispatchPayload::test_run_performs_zero_io`
- [x] Wire `ToolRunner` (`runner.py`): `browser_session` in `_DYNAMIC_TOOLS`,
  `_check_allowed_hosts` reads the host from `url`, scope-exclusion path derived from `url`
  (`_request_path`). Proof: `TestBrowserSessionRoleGate`, `TestBrowserSessionAllowedHostsGuard`,
  `TestBrowserSessionScopeExclusionGuard`
- [x] Add `BrowserSessionActivityInput` (`inputs.py`) and `browser_session_impl` /
  `browser_session_activity` (`browser_session.py`): session lifecycle, TTL, per-action
  dispatch, `execute_js` containment, HAR start/stop. Proof:
  `tests/unit/test_browser_session_activity.py::TestOpenUrl`, `TestSessionActions`,
  `TestExecuteJsContainment`, `TestSessionLifetime`
- [x] Implement the driver surfaces (`playwright_driver.py`): `get_dom`, metadata-only
  `get_cookies` (`_COOKIE_METADATA_FIELDS`), `execute_js`, `start_har`/`stop_har`,
  `HarRecorder`, `scrub_har`/`store_har`, the `context.route` request-level host guard
  (`_route_guard`, `blocked_requests`) and the post-navigation URL assertion. Proof:
  `tests/integration/test_browser_session_e2e.py::test_request_guard_blocks_exfil_beacon`
- [x] Store scrubbed HAR via `LocalArtifactStore.put_bytes` as `ArtifactKind.HAR`;
  `get_cookies` strips `value`; `storage_state` is not agent-callable; register
  `storage_state` secrets in the scrubber. Proof: `TestHarCapture`,
  `TestSessionActions::test_get_cookies_returns_metadata_without_values`
- [x] Integration: full SPA cycle producing a scrubbed HAR; disallowed host refused before
  launch. Proof: `tests/integration/test_browser_session_e2e.py::test_full_spa_cycle_and_har`,
  `test_disallowed_host_refused_before_launch`
- [x] Write the reference doc `docs/browser-session-tool.md`; update the touched registry
  and role unit tests (`test_builtin_tools.py`, `test_dynamic_validate_tool_access.py`)

## 3. Build: real-Chromium session repairs and capture-boundary redaction

- [x] Repair the evaluate path: `get_dom`/`execute_js` call `Page.evaluate` directly (no
  `timeout` kwarg); the `execute_js` hard bound moves to the session driver thread. Proof:
  `tests/integration/test_browser_session_e2e.py::test_full_spa_cycle_and_har` on real Chromium
- [x] Pin each session to a single-thread driver (`_SessionDriver`, `_ThreadedBrowser`) so
  the sync API's thread affinity holds across activity invocations. Proof:
  `tests/integration/test_browser_session_e2e.py::test_session_survives_cross_thread_actions`
- [x] Reclaim expired/abandoned sessions: eviction, the put-time sweep, and clear close the
  browser and driver thread. Proof:
  `tests/unit/test_browser_session_activity.py::TestSessionReclamation`
- [x] Scrub `get_dom` output through the session scrubber before return. Proof:
  `TestGetDomScrubbing::test_registered_secret_in_page_text_is_redacted`
- [x] Redact credential-header values at the HAR capture boundary (`_CREDENTIAL_HEADERS`,
  `_record_headers`); re-register session secrets at HAR finalization. Proof:
  `tests/unit/test_playwright_driver.py::TestHarRecorderStructuralRedaction`,
  `tests/unit/test_browser_session_activity.py::TestLateCredentialRedaction`
- [x] Add `--no-zygote` to `CHROMIUM_LAUNCH_ARGS` and the `action_timeout_ms` property.
  Proof: the gated real-Chromium browser suite
- [x] Wire the gated real-Chromium suite into the browser CI job and add the `test-browser`
  Taskfile task. Proof: `.github/workflows/ci.yml` browser job, `Taskfile.yml`

## 4. Build: wedge containment and HAR credential-leak closure

- [x] Replace the executor driver with a hand-rolled daemon thread + queue so a wedged
  evaluate cannot hang interpreter exit. Proof:
  `tests/unit/test_browser_session_activity.py::TestWedgeContainment::test_driver_thread_is_daemon`,
  `TestInterpreterExit::test_wedged_driver_cannot_hang_interpreter_exit`
- [x] On a driver-deadline miss, mark the session wedged and SIGKILL its Chromium tree (pid
  resolved at launch, pid-reuse guarded); later actions fail fast with `session_wedged`;
  teardown kills the tree and re-runs Playwright stop. Proof: `TestWedgeContainment`,
  `tests/integration/test_browser_session_e2e.py::test_wedged_execute_js_reclaims_chromium_tree`
- [x] Extend the capture-boundary credential-header denylist with the common custom
  API-credential names. Proof:
  `tests/unit/test_playwright_driver.py::TestCustomCredentialHeaderRedaction`
- [x] Register `storage_state()` localStorage values in the scrubber (open_url and
  finalization); pin redaction-stamp integrity on both sides. Proof:
  `TestLocalStorageSecretRegistration`, `TestRedactionStampIntegrity`,
  `tests/integration/test_browser_session_e2e.py::test_har_custom_header_and_localstorage_redaction`,
  `test_clean_har_is_stamped_not_required`
- [x] Document the exact credential-redaction coverage and residuals in
  `docs/browser-session-tool.md`

## 5. Fix-forward onto the current tree

- [x] Bring the three source commits onto a fresh branch cut from `main`, in order
  (`eaa5713`, `64cf50e`, `4af0aa2`); resolve the seven additive conflict hunks
  (`schemas.py`, `inputs.py` twice, `builtins.py` twice, `runner.py`, `Taskfile.yml`),
  keeping both sides
- [x] Scrub the publication-scan findings from file content and commit messages (internal
  task ids, role names, sequence-letter labels); re-author every commit under the repository
  identity
- [x] Prove on the current tree: the named unit files plus the registration-parity and
  server-lifespan tests pass; the gated real-Chromium suite passes with the Chromium build
  the pinned Playwright expects installed
- [x] Run the gate battery (`uv lock --check`, ruff check, ruff format --check, pyright,
  prompt-lint, vulture) and `bash scripts/openspec-validate.sh` (`openspec: OK`)

- The `AGENTS.md` architecture-table row is a protected instruction-file edit applied at
  landing, not by the build boxes above.

## 6. Review

- [x] Independent review of the spec passes
- [x] Independent security review passes
- [x] Independent review of the build against the spec passes

## 7. Archive

- [x] Archive through the CLI (`validate browser-session-tool --strict`, then
  `archive browser-session-tool --yes`)

## 8. Security review fixes

- [x] Register session secrets (cookie values, `localStorage` values, and
  `sessionStorage` values read on the driver thread) immediately before every
  agent-visible scrubbed return — `get_dom`, `execute_js`, `screenshot` — and keep the
  `open_url`/finalize registrations. Proof:
  `tests/unit/test_browser_session_activity.py::TestLateMintRegistration`,
  `tests/integration/test_browser_session_e2e.py::test_late_minted_secrets_do_not_reach_the_agent`
- [x] Abort WebSocket connections whose URL host is outside `allowed_hosts`
  (`context.route_web_socket`), count them in `blocked_requests`, and set
  `service_workers="block"` on the context. Proof:
  `tests/integration/test_browser_session_e2e.py::test_disallowed_websocket_reaches_no_wire`
- [x] Check redirect hops at the network layer (a CDP `Fetch` guard) so a 302 to a
  disallowed host is refused before egress, and correct the Layer-6 sandbox claim in
  `docs/browser-session-tool.md` and the tool docstring. Proof:
  `tests/integration/test_browser_session_e2e.py::test_redirect_to_disallowed_host_reaches_no_wire`
- [x] Redact HAR URL query-string values (keeping host, path, and parameter names) and
  record only the response headers the recorder consumes. Proof:
  `tests/unit/test_playwright_driver.py::TestHarQueryAndResponseHeaderRedaction`,
  `tests/integration/test_browser_session_e2e.py::test_har_redacts_query_values_and_unread_response_headers`
- [x] Carry resolved scope exclusions in `BrowserSessionActivityInput` and path-check
  every routed request in the guard (abort + `blocked_requests`). Proof:
  `tests/unit/test_playwright_driver.py::TestScopeExclusionRouteGuard`,
  `tests/integration/test_browser_session_e2e.py::test_in_session_navigation_to_excluded_path_is_aborted`
- [x] Install the network-layer guard on every page of the context — the page the session
  opens with, each page `context.on("page")` reports, and, from the route guard, before a
  page's first request is continued — and decide a popup's first navigation in the route
  guard, whose page target does not exist yet (fetch with `max_redirects=0`; refuse a 3xx,
  fulfill a final response). Proof:
  `tests/unit/test_playwright_driver.py::TestGuardWiring::test_network_guard_covers_every_page_the_context_opens`,
  `tests/unit/test_playwright_driver.py::TestNavigationBeforeTarget`,
  `tests/integration/test_browser_session_e2e.py::test_popup_window_open_redirect_hop_reaches_no_wire`,
  `tests/integration/test_browser_session_e2e.py::test_popup_blank_link_click_redirect_hop_reaches_no_wire`
