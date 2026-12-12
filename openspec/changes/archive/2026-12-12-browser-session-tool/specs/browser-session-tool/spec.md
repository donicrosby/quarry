# browser-session-tool Specification

## Purpose

The `browser_session` capability gives a live-role agent a real headless browser
against the authorized target: navigate a single-page app, read its rendered DOM,
click, fill forms, evaluate JavaScript under containment, and capture scrubbed
screenshot and HAR evidence. The tool is dispatch-only — it performs no I/O in
agent context. The browser runs worker-side, driven by the browser-capable
`quarry-dynamic` worker image on the repository's single `quarry-control` Temporal
queue. The agent may never see cookie values, storage state, the browser process,
or unscrubbed session secrets; every egress is host- and scope-guarded fail-closed,
and a wedged session is contained and reclaimed rather than allowed to hang the
worker.

## ADDED Requirements

### Requirement: browser_session tool surface is dispatch-only

The `browser_session` tool SHALL expose `open_url`, `get_dom`, `click`, `fill`,
`screenshot`, `get_cookies`, `execute_js`, and `stop_har` through a single `action`
schema. It SHALL perform zero I/O in agent context, returning a JSON dispatch
payload whose `dispatch` field names the browser-capable `quarry-dynamic` worker
image; execution runs on the single `quarry-control` queue.

#### Scenario: tool-registers-in-builtin-registry

- **WHEN** `BUILTIN_REGISTRY` is inspected
- **THEN** `browser_session` is present with name, description, `input_schema`, and
  roles, and its `action` enum carries the eight actions above

#### Scenario: run-returns-dispatch-payload-with-zero-io

- **WHEN** `browser_session.run()` is called
- **THEN** no socket is opened and no process is spawned
- **AND** the return value is a JSON dispatch payload carrying `dispatch`, `tool`,
  `action`, and the action-specific parameters (absent parameters omitted)

#### Scenario: dispatch-names-the-worker-image-not-a-queue

- **WHEN** the dispatch payload is inspected
- **THEN** `dispatch` is `quarry-dynamic`, the Dockerfile image target whose CMD runs
  `quarry worker`
- **AND** the `browser-session` activity is registered through `discover_activities()`
  and scheduled on the one `quarry-control` task queue (`src/quarry/config.py`); no
  production code parses the `dispatch` field — it is a routing label in the tool
  result, as the sibling dispatch tools carry `quarry-control`

### Requirement: Session handle model with explicit lifetime

`open_url` SHALL return a unique `session_id` that subsequent actions reference. A
session SHALL expire after a configurable TTL (default 300s); an expired or unknown
session SHALL be refused with a named error (`session_expired` / `session_not_found`),
never silently recreated. Expiry and eviction SHALL finalize any pending HAR and
close the session's Chromium process.

#### Scenario: open-url-returns-session-id

- **WHEN** `open_url` executes successfully
- **THEN** the response includes a `session_id` usable in subsequent actions, plus
  `url`, `final_url`, and a `blocked_requests` count

#### Scenario: expired-session-is-refused

- **WHEN** an action references a `session_id` whose TTL has elapsed
- **THEN** the activity returns `error: "session_expired"` naming the expiry
- **AND** no new browser page is opened

#### Scenario: unknown-session-is-refused

- **WHEN** an action references a `session_id` that was never created
- **THEN** the activity returns `error: "session_not_found"`

#### Scenario: expired-session-reclaims-chromium

- **WHEN** a session expires, is swept on a new `open_url`, or the store is cleared
- **THEN** its pending HAR is finalized and its Chromium process and driver thread
  are closed, leaving no orphaned browser

### Requirement: open_url navigates only to allowed hosts

`open_url` SHALL refuse a URL whose host is outside `allowed_hosts` before any
browser process launches. The driver SHALL host-check every browser request of
every page the session opens — a popup included — and every WebSocket, with a
network-layer guard on each page that owns each redirect hop, re-asserting the
final URL's host after navigation. Service workers SHALL be blocked. An empty
`allowed_hosts` SHALL refuse every navigation and request.

#### Scenario: open-url-navigates-to-allowed-host

- **WHEN** `open_url` is dispatched with a URL whose host is in `allowed_hosts`
- **THEN** a headless Chromium page navigates to that URL and a `session_id` is
  returned

#### Scenario: open-url-refuses-disallowed-host-before-launch

- **WHEN** `open_url` is dispatched with a URL whose host is not in `allowed_hosts`
- **THEN** the activity returns `error: "host_denied"` with a `denied_reason` naming
  the host
- **AND** no browser process is launched

#### Scenario: request-guard-aborts-out-of-allowlist-requests

- **WHEN** a loaded page issues a request (subresource, or fetch/XHR beacon) to a
  host outside `allowed_hosts`
- **THEN** the `context.route` guard aborts the request before egress and records it
  in `blocked_requests`

#### Scenario: redirect-hop-to-a-disallowed-host-is-refused-before-egress

- **WHEN** an allowed host answers a navigation with a 3xx whose `Location` host is
  outside `allowed_hosts` (directly or through a chain)
- **THEN** the network-layer guard refuses the hop before it egresses (zero bytes
  reach the disallowed host) and records it in `blocked_requests`

#### Scenario: popup-redirect-hop-is-refused-before-egress

- **WHEN** a page opens a popup (`window.open`, or the agent's `click` on a
  `target="_blank"` link) at an allowed URL whose 3xx `Location` host is outside
  `allowed_hosts`
- **THEN** the popup's hop is refused before it egresses (zero bytes reach the
  disallowed host) and its URL is recorded in `blocked_requests`

#### Scenario: popup-navigation-no-guard-can-follow-is-refused

- **WHEN** a popup's first navigation answers with a 3xx while the popup's own page
  target does not exist yet, so no per-page network-layer guard can observe the
  hop it would follow
- **THEN** the navigation is refused and recorded in `blocked_requests`, even when
  the hop's host is in `allowed_hosts`

#### Scenario: websocket-to-a-disallowed-host-is-never-bridged

- **WHEN** a loaded page opens a WebSocket to a host outside `allowed_hosts`
- **THEN** the WebSocket is never bridged to the network (zero bytes reach that host)
- **AND** its URL is recorded in `blocked_requests`

#### Scenario: service-workers-are-blocked

- **WHEN** a page attempts to register a service worker
- **THEN** the context refuses registration, so no service-worker fetch can bypass
  the request guards

#### Scenario: post-navigation-assertion-refuses-redirect-out

- **WHEN** a redirect chain settles on a final URL whose host is outside
  `allowed_hosts`
- **THEN** the post-navigation host assertion refuses the navigation

#### Scenario: empty-allowlist-refuses-every-navigation

- **WHEN** `allowed_hosts` is empty
- **THEN** every `open_url` is refused and every browser request is aborted

### Requirement: get_dom returns scrubbed text with bounded output

`get_dom` SHALL return the page's visible text (`innerText`), capped at a
caller-supplied `text_cap` (default 100000, hard ceiling 500000), signalling
`truncated: true` when the cap is exceeded. The text SHALL pass through the session
`Scrubber` before return; a registered secret SHALL be redacted.

#### Scenario: get-dom-returns-page-text

- **WHEN** `get_dom` is dispatched against a loaded page
- **THEN** the response contains the page's visible text with `truncated` and
  `length`

#### Scenario: get-dom-truncates-at-cap

- **WHEN** page text exceeds the `text_cap` limit
- **THEN** the response is truncated at the cap boundary
- **AND** the response includes `truncated: true`

#### Scenario: get-dom-redacts-registered-secret

- **WHEN** the page text contains a value registered in the session `Scrubber`
- **THEN** the returned text is scrubbed and the secret is absent

### Requirement: click and fill drive real browser interactions

`click` SHALL perform `page.click(selector)` and `fill` SHALL perform
`page.fill(selector, value)` on the worker-hosted page, each under the driver's
per-action timeout. Each SHALL return `status: ok` on success or a named error
(`missing_selector`, `action_timeout`, `action_failed`) on failure, never a crash.

#### Scenario: click-targets-selector

- **WHEN** `click` is dispatched with a valid CSS selector on a loaded page
- **THEN** the browser performs the click and the response carries `status: ok`

#### Scenario: fill-types-into-field

- **WHEN** `fill` is dispatched with a selector and value on a loaded page
- **THEN** the browser fills the field and the response carries `status: ok`

#### Scenario: missing-selector-or-failure-is-named-error

- **WHEN** `click` or `fill` is dispatched without a selector, or the page operation
  times out or fails
- **THEN** the response carries a named error (`missing_selector`, `action_timeout`,
  or `action_failed`) rather than raising

### Requirement: Screenshot stores a scrubbed image artifact by reference

`screenshot` SHALL capture the page as PNG bytes, scrub the byte stream through the
`Scrubber` (`scrub_screenshot`), and store it via the artifact store as an
`ArtifactRef(kind=screenshot)`. The agent SHALL receive only the reference, never raw
bytes. Scrubbing is best-effort on compressed PNG: plaintext secrets are redacted,
ordinary images stored byte-identical.

#### Scenario: screenshot-returns-artifact-ref

- **WHEN** `screenshot` is dispatched against a loaded page
- **THEN** the response contains an `ArtifactRef` with `kind: screenshot`, a
  `file://` `uri`, `sha256`, and `redaction_status`, and no raw bytes

#### Scenario: screenshot-scrub-is-best-effort-on-compressed-bytes

- **WHEN** a registered secret appears as plaintext in the byte stream
- **THEN** it is redacted before storage and `redaction_status` is `REDACTED`
- **AND** an ordinary compressed PNG with no plaintext secret is stored
  byte-identical with `redaction_status` `NOT_REQUIRED`

### Requirement: execute_js runs agent JavaScript under containment

`execute_js` SHALL evaluate agent-supplied JavaScript under a hard bound (default
5s, max 30s) enforced by the session driver thread's join deadline (`Page.evaluate`
has no native timeout). The return value SHALL be JSON-serialized, capped at 100 KB,
and scrubbed. A driver-deadline miss SHALL SIGKILL the session's Chromium tree and
mark it wedged; later actions SHALL fail fast.

#### Scenario: execute-js-returns-serialized-value

- **WHEN** a script evaluates a JSON-serializable expression (e.g. `1 + 1`)
- **THEN** the response carries `result: 2` and `result_type: number`

#### Scenario: execute-js-timeout-within-call-keeps-session

- **WHEN** the browser call raises its timeout error within the driver deadline (the
  page stays responsive)
- **THEN** the response carries `error: "execute_js_timeout"`
- **AND** the session is not wedged and remains usable

#### Scenario: execute-js-wedge-reclaims-chromium

- **WHEN** a script wedges the page renderer past its hard bound (e.g.
  `while (true) {}`, which `Page.evaluate` cannot time out natively)
- **THEN** the caller receives the timeout error within the bound
- **AND** the session's Chromium process tree is SIGKILLed and reaped (no renderer
  left at high CPU)
- **AND** the session is marked wedged

#### Scenario: wedged-session-fails-fast

- **WHEN** any action is dispatched to a wedged session
- **THEN** the response carries `error: "session_wedged"` immediately, without
  waiting out the per-action deadline
- **AND** neither session teardown nor worker/interpreter shutdown can hang on the
  wedged driver (the driver thread is a daemon and is never joined)

#### Scenario: execute-js-secrets-are-redacted

- **WHEN** a script's return value contains text matching a registered secret
- **THEN** the returned value is scrubbed through the `Scrubber`
- **AND** the agent receives the redacted value, not the secret

#### Scenario: execute-js-non-serializable-is-named-error

- **WHEN** a script returns a value that cannot be JSON-serialized
- **THEN** the response carries `error: "execute_js_not_serializable"` rather than
  crashing

### Requirement: get_cookies returns metadata only, never values

`get_cookies` SHALL return cookie metadata only (`name`, `domain`, `path`,
`httpOnly`, `secure`, `sameSite`); cookie values SHALL NOT be returned.
`storage_state` SHALL NOT be an agent-callable action; session state is captured
worker-side only.

#### Scenario: get-cookies-returns-metadata-without-values

- **WHEN** `get_cookies` is dispatched against a page with active cookies
- **THEN** each cookie entry contains `name`, `domain`, `path`, `httpOnly`,
  `secure`, and `sameSite`
- **AND** no entry contains a `value` field, even if the driver returned one

#### Scenario: storage-state-is-not-agent-callable

- **WHEN** the agent attempts to call `storage_state` through the tool
- **THEN** the action is not in the schema enum and the activity returns
  `error: "unknown_action"`

### Requirement: HAR capture records scrubbed traffic as a stable artifact

A `capture_har` flag on `open_url` SHALL enable opt-in HAR recording (default off)
via a route-guard-fed in-memory recorder capturing request/response metadata only —
never response bodies. On `stop_har` or session eviction the HAR SHALL be scrubbed
and stored as an `ArtifactRef(kind=har)`. Credential headers and URL query-string
values SHALL be replaced at capture, only consumed response headers SHALL be
recorded, and session secrets SHALL be scrubbed through the run `Scrubber`.

#### Scenario: har-capture-produces-scrubbed-artifact

- **WHEN** `open_url` is dispatched with `capture_har: true` and the HAR is later
  finalized
- **THEN** an `ArtifactRef(kind=har, content_type=application/json)` is produced from
  the recorded traffic, carrying `uri`, `sha256`, `size_bytes`, and
  `redaction_status`

#### Scenario: default-is-no-har-capture

- **WHEN** `open_url` is dispatched without `capture_har` or with `capture_har: false`
- **THEN** no HAR recording is performed and `stop_har` returns `artifact: null`

#### Scenario: har-records-metadata-only

- **WHEN** traffic is recorded
- **THEN** each entry carries method, URL, headers, status, and content type
- **AND** no response body is captured

#### Scenario: har-credential-header-denylist

- **WHEN** recorded traffic carries a credential in a request or response header
  named `cookie`, `set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`,
  `api-key`, `x-auth-token`, `x-session-token`, `x-access-token`, `x-csrf-token`, or
  `x-xsrf-token` (matched case-insensitively)
- **THEN** the stored HAR carries the header *name* with the placeholder
  `[REDACTED_CREDENTIAL]`, never the credential

#### Scenario: har-localstorage-credential-is-registered

- **WHEN** a login flow stashes a token in `localStorage` after `open_url` and that
  token is echoed into recorded traffic (e.g. a URL parameter)
- **THEN** every cookie, `localStorage`, and `sessionStorage` value is registered
  in the scrubber at `open_url`, immediately before every agent-visible scrubbed
  return, and again at HAR finalization, and the stored HAR does not contain the token

#### Scenario: har-query-values-are-redacted

- **WHEN** recorded traffic carries a credential in a URL query-string value
- **THEN** the stored HAR carries the parameter *name* with the placeholder
  `[REDACTED_VALUE]`, never the value

#### Scenario: har-records-only-consumed-response-headers

- **WHEN** a recorded response carries headers beyond the content type the recorder
  consumes (e.g. `Set-Cookie`, `X-Session-Id`)
- **THEN** those response headers and their values are absent from the stored HAR

#### Scenario: har-redaction-stamp-matches-stored-bytes

- **WHEN** a stored HAR is stamped `redaction_status: REDACTED`
- **THEN** the storage-boundary scrub pass actually removed something (registered
  secrets absent, placeholders present)
- **AND** a session whose traffic carries no credential headers and no registered
  secrets stores a HAR stamped `NOT_REQUIRED` with no placeholders (capture-boundary
  placeholders are unconditional and stamp-independent)

### Requirement: Session secrets are registered before every agent-visible return

The activity SHALL register every session credential — cookie values,
`localStorage` values, and `sessionStorage` values — in the session `Scrubber` at
`open_url`, immediately before every agent-visible scrubbed return (`get_dom`,
`execute_js`, `screenshot`), and at HAR finalization. `sessionStorage` SHALL be read
on the session's driver thread, because `storage_state()` does not capture it.

#### Scenario: late-minted-secret-is-redacted-from-execute-js

- **WHEN** a page mints a credential after `open_url` (a login `Set-Cookie`, a JS-set
  cookie, or a value in `localStorage` or `sessionStorage`) and `execute_js` returns it
- **THEN** the agent receives the value redacted

#### Scenario: late-minted-secret-is-redacted-from-get-dom

- **WHEN** a page renders a credential minted after `open_url` as plain page text
- **THEN** the `get_dom` text is scrubbed and the credential is absent

#### Scenario: late-minted-secret-is-redacted-from-a-stored-screenshot

- **WHEN** a credential minted after `open_url` appears as plaintext in the screenshot
  byte stream
- **THEN** it is redacted before storage and `redaction_status` is `REDACTED`

### Requirement: Role gate and agent-visibility ceiling

`browser_session` SHALL be registered for roles `live_recon`, `exploit`, and
`dynamic_validate` only; any other role SHALL be refused with `UnauthorizedToolError`.
The agent SHALL receive only session-scoped action results; the browser process,
storage state, cookie values, and session secrets SHALL remain worker-side.

#### Scenario: authorized-role-sees-browser-tool

- **WHEN** the tool catalog is built for `live_recon`, `exploit`, or
  `dynamic_validate`
- **THEN** `browser_session` appears in the catalog and the call is allowed

#### Scenario: unauthorized-role-is-refused

- **WHEN** a role not on the allowlist attempts to call `browser_session`
- **THEN** `ToolRunner` raises `UnauthorizedToolError`

#### Scenario: agent-sees-no-more-than-the-code-returns

- **WHEN** any action completes
- **THEN** the agent receives only the session-scoped result payload (action results,
  artifact references, cookie metadata)
- **AND** the browser process, storage state, cookie values, and session secrets are
  never returned to the agent
