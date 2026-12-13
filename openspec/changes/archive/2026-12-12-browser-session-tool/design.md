# Design: browser-session-tool

These decisions are already made by the three source commits; this records them so the
review attacks the choice rather than rediscovering it. Each names the alternative that
was rejected where one existed.

## Decisions

1. **Dispatch-only tool; the browser runs worker-side.** `browser_session.run()` packages
   a JSON payload and performs no I/O in agent context; the `browser-session` activity owns
   the live Chromium. *Rejected:* driving a browser in agent context — it would put live
   I/O inside the sandbox boundary the tool registry exists to enforce.

2. **One queue; `quarry-dynamic` is an image target, not a queue.** The repository has a
   single Temporal task queue, `quarry-control` (`src/quarry/config.py`). `quarry-dynamic`
   is the Dockerfile stage that extends the runtime image with the browser extra and
   Chromium and runs `quarry worker`, polling that same queue. The activity is registered
   through `discover_activities()`, so the browser-capable worker runs it without a second
   queue. *Rejected:* a separate `quarry-dynamic` queue — capability-named queues are a
   planned scale-out (`deployment-and-scale`, Status: planned), not the current tree.

3. **`dispatch` is a routing label, not a parsed field.** The payload carries
   `"dispatch": "quarry-dynamic"` naming the intended executor image, as the sibling
   dispatch tools carry `"quarry-control"`. No production code reads the field (the only
   assertion on it is a unit test pinning a sibling tool's value); the workflow schedules
   the activity by name on `quarry-control`. *Rejected:* treating `dispatch` as a queue
   name a router consumes — no such router exists.

4. **Session lifetime: TTL with refusal and reclamation.** A session expires after a
   configurable TTL (default 300s). Expired/unknown sessions are refused with named errors
   and never recreated; expiry, the put-time sweep, and store clear finalize pending HAR
   and close the Chromium process and driver thread. *Rejected:* silently recreating an
   expired session, or leaving its browser running.

5. **Thread-affine daemon driver per session.** Playwright's sync API is thread-affine and
   Temporal activities run on an unpinned thread pool, so each session owns one daemon
   thread and every call is queued onto it. *Rejected:* a `ThreadPoolExecutor` (its
   non-daemon workers are joined at interpreter exit and hang on a wedged evaluate) and
   driving Playwright from the calling activity thread (greenlet thread-affinity error).

6. **`execute_js` bound enforced by the driver join deadline; a wedge is contained.**
   `Page.evaluate` has no native timeout, so the hard bound (default 5s, max 30s) is the
   driver thread's join deadline. A deadline miss SIGKILLs the session's Chromium process
   tree (pid resolved at launch to the shallowest chromium-looking descendant, pid-reuse
   guarded), marks the session wedged, and every later action fails fast with
   `session_wedged`. *Rejected:* passing a `timeout` kwarg to `Page.evaluate` (TypeError) and
   letting a wedged renderer burn deadlines or hang shutdown.

7. **Two HAR scrubbing layers.** (a) Capture boundary: `HarRecorder` replaces the value of
   every credential-denied header (the cookie/authorization family plus common custom
   API-credential names, case-insensitive) with `[REDACTED_CREDENTIAL]` at record time,
   keeping the name; response bodies are never recorded. (b) Run scrubber: every cookie and
   `localStorage` value from `storage_state()` is registered at `open_url` and again at HAR
   finalization, so late-minted credentials and URL-echoed tokens are redacted from HAR,
   DOM, and JS output. The `redaction_status` stamp describes only the storage-boundary
   scrub pass; capture-boundary placeholders are unconditional and stamp-independent.
   *Rejected:* scrubber-only redaction — opaque custom-header tokens and mid-session
   credentials leak verbatim. *Residual:* a private header name outside the denylist is not
   redacted at capture; `sessionStorage` is not captured by `storage_state()`.

8. **`get_cookies` returns metadata only; `storage_state` stays worker-side.** The driver
   projects cookies to the metadata fields and the activity strips any `value` defensively;
   `storage_state` is not an action. *Rejected:* returning cookie values across the agent
   boundary.

9. **Roles and visibility ceiling.** Registered for `live_recon`, `exploit`,
   `dynamic_validate` only; other roles raise `UnauthorizedToolError`. The agent sees only
   session-scoped results and artifact references — never the browser process, storage
   state, cookie values, or session secrets. *Rejected:* broader role access.

10. **Empty allowlist is fail-closed at every layer.** The runner refuses every network
    call on an empty `allowed_hosts`; the activity refuses every `open_url`; the driver
    aborts every request. *Rejected:* fail-open when unconfigured at the egress layers.

11. **No intermediate live-context object.** The browser session IS the live context:
    `PlaywrightBrowserSession` holds the Chromium instance, `storage_state()` captures the
    session, and `BrowserLoginResolver` wraps it into a `CachedCredential`. *Rejected:* a
    separate `LiveSessionContext` handoff object — it duplicates state the session already
    holds.

12. **Screenshot scrubbing is best-effort on compressed bytes.** PNG is a compressed
    container, so `scrub_screenshot` scrubs the latin-1-decoded byte stream: plaintext
    secrets are redacted, ordinary images are stored byte-identical. *Rejected:* re-rendering
    pixels to redact — a captured PNG cannot be re-rendered from its bytes.

13. **Session secrets are registered immediately before every agent-visible return.**
    The `Scrubber` denylist is refreshed at `open_url`, immediately before each scrubbed
    `get_dom`/`execute_js`/`screenshot` return, and at HAR finalization. Registering only at
    `open_url` and finalization leaves the whole interactive window stale: a credential
    minted after `open_url` (a login `Set-Cookie`, a JS-set cookie, a token stashed in
    `localStorage`) rides verbatim out of `execute_js`/`get_dom`. `sessionStorage` is read
    with a driver-thread `Object.entries(sessionStorage)` evaluation because
    `storage_state()` captures cookies and `localStorage` only. *Rejected:* registering only
    at `open_url` (the reviewed leak) and relying on the finalize-time pass (covers stored
    HAR only, not live agent output).

14. **WebSockets are guarded separately; service workers are blocked; WebRTC is disabled at
    launch.** `context.route` does not intercept WebSocket connections, so a page's
    `new WebSocket("ws://<disallowed>/")` reached the wire. `context.route_web_socket("**/*")`
    never bridges a non-allowlisted socket — a routed WebSocket only reaches the network
    through `connect_to_server` — which is proven at the wire (zero bytes). Service workers
    are blocked at the context (`service_workers="block"`) so their fetches cannot bypass
    the guards, and `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` removes the
    WebRTC channel (which Playwright does not route) as an egress path. *Rejected:* relying
    on the pinned headless shell, where service-worker registration happened to be inert —
    a build accident, not a guard.

15. **Redirect hops are guarded at the network layer (CDP `Fetch`), on every page.**
    `context.route` does not see the follow-up hop of a redirect that a continued request
    followed, so a 302 from an allowed host to a disallowed one egressed and was only
    refused afterwards by the post-navigation assertion. A CDP `Fetch` interception fails
    any hop whose URL the guards refuse (zero bytes reach the host), and doubles as a
    second fail-closed check on every other request. A `Fetch` session intercepts one
    target, so the guard is installed per page: the page the session opens with, every page
    the context creates (`context.on("page")`), and — from the route guard itself, before it
    continues a page's first request — so no page can issue a hop in the window between its
    creation and the `page` event. A popup's *first* navigation is the exception:
    `context.route` sees it, but Chromium's popup target does not exist yet, so no per-page
    session can observe the hop it would follow. The route guard decides that one itself —
    it fetches the reply with `max_redirects=0` and refuses the navigation when the reply is
    a 3xx (its hop, and any hop after an allowed one, would be followed by a target that is
    not guarded yet), fulfilling a final response so an ordinary popup still loads. With
    HAR recording active the route guard fetches with `max_redirects=0` and refuses a
    disallowed `Location` itself, so the recording path never fetches a disallowed hop
    either. *Rejected:* a browser-level CDP session — the `Fetch` domain is per target and
    Playwright's session cannot address an auto-attached child session, so it guards nothing
    a page session would not; following the chain in the route handler and fulfilling the
    final response — the document URL then stays at the original URL, breaking
    `current_url()` and relative resolution; and pre-validating a chain then letting the
    browser fetch the target — a hostile server can answer the second request differently
    (TOCTOU).

16. **HAR capture redacts query values and records only the consumed response header.**
    The recorder keeps host, path, and parameter names but replaces every URL
    query-string value with `[REDACTED_VALUE]` (a `?token=`/`?otp=` link is opaque
    credential material), and stores only `content-type` from the response — the one
    header it reads. Response headers are otherwise dropped rather than denylisted: a
    `Set-Cookie` or a private session header never has to be enumerated to stay out of
    stored evidence. *Residual:* a private *request* header name outside the denylist is
    still not redacted at capture.

17. **Scope exclusions travel into the session and are enforced per request.** The
    dispatching caller already holds the resolved exclusions (as it holds
    `allowed_hosts`), so `BrowserSessionActivityInput` carries them and the driver
    path-checks every request — in-page navigation, clicks, subresources, and redirect
    hops — with the runner's route/path-glob semantics (`check_exclusion`). Layer 4 only
    saw `open_url`'s `url`, so requests 2..N of a session escaped the operator's exclusion.
    *Rejected:* narrowing the spec to "path exclusions apply at `open_url` only" — an
    exclusion means the whole session.

## Compatibility

A scan that never calls the tool behaves exactly as today: the tool is opt-in, no scan
stage drives it yet, `ArtifactKind.HAR` is additive, the runner guards extend only to
`browser_session`, and non-browser scans never require the browser-capable image.
