# Proposal: browser-session-tool

## Why

Quarry's agent loop has no browser-accessible tool. The `http_request` tool covers
raw HTTP, but many targets are single-page applications whose routes, DOM state, and
client-side logic are invisible to a stateless HTTP probe. An agent that can navigate
a real browser, read the rendered DOM, click, fill, and capture evidence (scrubbed
screenshots and HAR traffic) can discover client-side vulnerabilities and corroborate
findings against JS-rendered targets.

The real Playwright driver (`PlaywrightBrowserSession`) and the browser-capable worker
image already landed through the archived `browser-worker-playwright` change. This
change adds the agent-callable tool surface, the worker-side session activity, HAR
capture, and the safety wiring that completes the browser capability. `CrawlActivityInput`
already anticipates this activity as the caller that fills its `rendered_pages`.

## What Changes

- **NEW capability `browser-session-tool`**: the agent-callable `browser_session` tool
  in `src/quarry_tools/` (actions `open_url`, `get_dom`, `click`, `fill`, `screenshot`,
  `get_cookies`, `execute_js`, `stop_har`) and the `browser-session` activity in
  `src/quarry_activities/`. The tool is dispatch-only — no I/O in agent context. The
  real browser runs worker-side on the single `quarry-control` queue, driven by the
  browser-capable `quarry-dynamic` worker image.
- **MODIFIED `tool-registry-and-toolrunner`**: extend `_DYNAMIC_TOOLS`,
  `_check_allowed_hosts`, and the scope-exclusion guard to cover `browser_session`.
- **ADDED `persistence-and-artifact-store`**: `ArtifactKind.HAR` for scrubbed HAR
  traffic captures.

## Non-goals

- The scan-workflow caller that drives browser actions and feeds `rendered_pages` to
  the crawl activity. The tool and activity land here; wiring them into a scan stage is
  a separate integration.
- Infrastructure-level egress hardening (a restricted live-egress network, a worker
  memory cap). The driver's host guards are defense-in-depth atop the sandbox's
  kernel-enforced network isolation, which remains the primary containment.
- Any dependency change. Playwright and the browser extra are already pinned by the
  landed driver and worker image.

## Impact

- **Schema**: `ArtifactKind.HAR` is additive; `ArtifactRef` and `RedactionStatus` are
  reused unchanged.
- **Safety**: `browser_session` joins `_DYNAMIC_TOOLS` (scope-exclusion guard), is
  host-guarded by `_check_allowed_hosts` (fail-closed), and is role-gated to
  `live_recon`, `exploit`, `dynamic_validate`. The driver adds a request-level host
  guard and a post-navigation assertion; the activity contains a wedged `execute_js`
  and scrubs HAR credentials at two layers.
- **Compatibility**: a scan that never calls the tool behaves exactly as today. The
  tool is opt-in, no scan stage drives it yet, the runner guards extend only to
  `browser_session`, and non-browser scans never need the browser-capable image.
