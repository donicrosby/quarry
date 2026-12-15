# cli-and-tui Specification

## Purpose

Operators drive Quarry through a CLI, watch scans in a TUI, and both talk to a local HTTP
API served by the same process that runs the worker. This capability defines that surface:
the commands and their safety-relevant flags, the API routes, the live status stream, and
graceful behavior when the server is not running.

## Requirements

### Requirement: Scan command surface

The CLI SHALL provide commands to run, list, show status of, cancel, resume, and re-render
(replay) a scan, plus a diff scan. `run` SHALL accept repository, target, focus, and the
opt-in live/authentication flags. An invalid focus SHALL fail fast with the valid classes.

#### Scenario: Invalid focus is rejected at the CLI

- **WHEN** `run` is given an unknown focus class
- **THEN** it exits with an error listing valid classes

#### Scenario: Replay re-renders without a new scan

- **WHEN** replay is requested for an existing scan
- **THEN** the report is re-rendered from stored state

### Requirement: HTTP API for scan lifecycle and observation

The server SHALL expose routes to start, list, get, cancel, resume, and replay scans, and
to read a scan's findings, integrations, and events, plus a health check. Requesting an
operation invalid for a scan's state SHALL return a conflict rather than proceeding.

#### Scenario: Cancel on a completed scan conflicts

- **WHEN** cancel is requested for an already-completed scan
- **THEN** the API responds with a conflict

#### Scenario: Health check responds

- **WHEN** the health endpoint is queried
- **THEN** it reports the server is available

### Requirement: Live event stream

The API SHALL expose a scan's workflow events, filterable by event type (including
`agent.*` prefix matching) and available as a stream, so the TUI can show live progress
including the current round.

#### Scenario: Agent events are filterable

- **WHEN** events are requested filtered to `agent.*`
- **THEN** only agent events are returned

### Requirement: Graceful behavior when the server is down

CLI commands that need the server SHALL exit cleanly with an actionable "server not
reachable" message when it cannot be reached, rather than crashing.

#### Scenario: Server unreachable is handled

- **WHEN** a CLI command runs with no server available
- **THEN** it exits cleanly telling the operator how to start the server

### Requirement: CLI plugin listing command

The CLI SHALL provide a `quarry plugin list` command that loads all installed plugins
via the entry-points registry and prints each plugin name, type, and version. For
context-injector plugins it SHALL also show attack classes and priority. The command
SHALL succeed without a running server.

#### Scenario: plugin-list-shows-all-installed-plugins

- **WHEN** `quarry plugin list` is invoked with context-injector and tool plugins installed
- **THEN** the output includes both plugin names and types, with context-injector
  plugins additionally showing attack classes and priority

#### Scenario: plugin-list-succeeds-without-server

- **WHEN** `quarry plugin list` is invoked with no Quarry server running
- **THEN** it prints the plugin list and exits 0

### Requirement: CLI plugin inspect command

The CLI SHALL provide a `quarry plugin show <name>` command that loads the named plugin
from the entry-points registry and prints its protocol attributes: name, version, and
plugin_type for every plugin, plus attack_classes, priority, and the inject_context
signature for context-injector plugins. Missing plugin SHALL exit 1.

#### Scenario: plugin-show-prints-full-detail-for-context-injector

- **WHEN** `quarry plugin show multitenant_isolation` is invoked
- **THEN** it prints the plugin name, version, type `context_injector`, attack classes,
  priority, and the `inject_context` method signature or docstring

#### Scenario: plugin-show-prints-base-attributes-for-non-context-injector

- **WHEN** `quarry plugin show opengrep` is invoked for the tool plugin `opengrep`
- **THEN** it prints name, version, and type `tool`, with no attack classes, priority, or
  inject_context signature

#### Scenario: plugin-show-missing-exits-with-error

- **WHEN** `quarry plugin show nonexistent_plugin` is invoked
- **THEN** it exits with code 1 and prints an error message naming the missing plugin

### Requirement: CLI scan run --plugins-active flag

The `quarry scan run` command SHALL accept a `--plugins-active` flag taking a
comma-separated list of plugin names. When set, the CLI SHALL pass the list through
StartScanRequest to the server, where it overrides the quarry.toml plugins_active
default. Absent flag SHALL leave behavior unchanged.

#### Scenario: plugins-active-flag-overrides-toml

- **WHEN** `quarry scan run --plugins-active multitenant_isolation --repo <path>` is invoked
  with `quarry.toml` `plugins_active` empty
- **THEN** the CLI sends `plugins_active: ["multitenant_isolation"]` in the `StartScanRequest`
  — the flag value, overriding the empty toml default

#### Scenario: plugins-active-flag-absent-leaves-behavior-unchanged

- **WHEN** `quarry scan run --repo <path>` is invoked without `--plugins-active`
- **THEN** the scan uses `quarry.toml` `plugins_active` as before (backward-compatible)

#### Scenario: plugins-active-flag-respects-benchmark-suppression

- **WHEN** placed in a benchmark run path, even if `--plugins-active` is set on the CLI
- **THEN** `plugins_active` is forced to empty (ASSUMED: the existing
  `effective_plugins_active` guard at run_scan.py:3487 applies downstream; coder must
  verify the guard fires after CLI override, not before)

### Requirement: Server StartScanRequest accepts plugins_active

The server StartScanRequest SHALL accept an optional plugins_active field. When non-None,
the server SHALL use it as the scan active plugin list. When None, the server SHALL fall
back to quarry.toml scan_defaults.plugins_active. Benchmark scans SHALL still force
plugins_active to empty per effective_plugins_active.

#### Scenario: server-honors-client-provided-plugins-active

- **WHEN** `StartScanRequest` posts with `plugins_active: ["multitenant_isolation"]`
- **THEN** the scan workflow receives `plugins_active=["multitenant_isolation"]`,
  overriding the toml default

#### Scenario: server-falls-back-to-toml-when-field-absent

- **WHEN** `StartScanRequest` posts with `plugins_active` omitted (None)
- **THEN** the scan workflow receives the `quarry.toml` `scan_defaults.plugins_active`
  value (backward-compatible with existing clients)

### Requirement: CLI context-injector preview command

The CLI SHALL provide a `quarry context-injector preview` command accepting
--attack-class (required) and --repo-type (required). It SHALL load all context-injector
plugins, call assemble_domain_context with a synthetic AgentTask, print the assembled
text, and list contributing plugin names. The command SHALL succeed without a running
server.

#### Scenario: preview-shows-domain-context-for-matching-plugins

- **WHEN** `quarry context-injector preview --attack-class ssti --repo-type template-heavy` is invoked
- **THEN** the output includes the `## Domain context: template_injection` block with
  placeholder text, and lists `template_injection` as a contributing plugin

#### Scenario: preview-shows-empty-when-no-plugin-matches

- **WHEN** `quarry context-injector preview --attack-class xss --repo-type generic` is invoked
  and no installed plugin matches both
- **THEN** the output shows empty domain context and an empty contributing-plugins list,
  exiting 0

#### Scenario: preview-succeeds-without-server

- **WHEN** `quarry context-injector preview --attack-class ssti --repo-type template-heavy` is
  invoked with no Quarry server running
- **THEN** it prints the domain context and contributing plugins, and exits 0

### Requirement: Server StartScanRequest accepts a per-scan cost cap

`StartScanRequest` SHALL accept an optional `budget_cap_usd` field. When set, the server SHALL pass it to the scan workflow as the per-scan cost cap; when absent, the server-configured default applies unchanged. A negative value SHALL be refused with a message.

#### Scenario: Override reaches the workflow

- **WHEN** a scan is started with `budget_cap_usd` set
- **THEN** `RunScanInput.budget_cap_usd` carries that value (extends "HTTP API for scan lifecycle and observation", following "Server StartScanRequest accepts plugins_active")

#### Scenario: Absent keeps the default

- **WHEN** a scan is started without the field
- **THEN** the cap is the configured `[budget] max_cost_per_scan_usd`, exactly as before this capability

#### Scenario: A negative cap is refused

- **WHEN** a request carries a negative `budget_cap_usd`
- **THEN** the request is refused with a message naming the field and no workflow starts

### Requirement: Scan usage is readable over the API

The server SHALL expose `GET /scans/{scan_id}/usage` returning the scan's model usage: call count, input and output tokens, per-(role, model) rows with a priced flag and cost, and a total marked priced, unpriced or mixed. An unknown scan SHALL return not-found.

#### Scenario: A priced scan reports its cost

- **WHEN** usage is read for a scan whose invocations all carry a price
- **THEN** the total is their sum and the marking is priced (extends "HTTP API for scan lifecycle and observation")

#### Scenario: An unpriced scan is marked, never free

- **WHEN** no invocation of the scan carried a price
- **THEN** the total cost is absent, the marking is unpriced, and the token counts are still returned

#### Scenario: A mixed scan is marked partial

- **WHEN** some invocations carry a price and others do not
- **THEN** the marking is mixed and the reported cost is the priced portion only

#### Scenario: An unknown scan is not-found

- **WHEN** usage is read for an unknown scan id
- **THEN** the response is 404

### Requirement: Scan proof artifacts are readable over the API

The server SHALL expose `GET /scans/{scan_id}/proofs` returning the scan's persisted proof artifacts with their evidence refs and quarantine marking. A scan with no proofs SHALL return an empty list; an unknown scan SHALL return not-found.

#### Scenario: Proofs are readable after completion

- **WHEN** proofs are read for a completed scan
- **THEN** each carries its `proof_type`, `evidence_refs` and quarantine flag (extends "HTTP API for scan lifecycle and observation")

#### Scenario: No proofs, empty list

- **WHEN** a scan produced no proof artifacts
- **THEN** the response is an empty list

#### Scenario: An unknown scan is not-found

- **WHEN** proofs are read for an unknown scan id
- **THEN** the response is 404

### Requirement: Agent activity feed routes

The API SHALL expose `GET /scans/{id}/agents` listing each agent with a log (role,
instance id, record count, state, iteration count) and
`GET /scans/{id}/agents/{role}/{instance_id}/events` returning projected rows after the
`after_seq` cursor up to `limit`, with `next_seq` and a count of skipped lines. The
feed SHALL read the log from the artifact root derived from the scan's persisted
`output_dir` metadata. An unknown scan or agent SHALL return 404.

#### Scenario: The agents list reflects the logs

- **WHEN** a scan's agents directory holds two logs (API test against a synthetic
  agent log)
- **THEN** the list names both with role, instance id, record count, and state

#### Scenario: Two pages with the cursor lose nothing

- **WHEN** the page is asked with `after_seq=0` and then with `after_seq=next_seq`
  (API test against a synthetic agent log)
- **THEN** every line is represented exactly once across the two pages, with no gap
  and no duplicate

#### Scenario: A result completes its call across the cursor

- **WHEN** a page range holds a `tool_result` whose call lies before the cursor (API
  test against a synthetic agent log)
- **THEN** the served row is the completed call row carrying the call's seq, and the
  client replaces its earlier running row

#### Scenario: The limit is bounded

- **WHEN** `limit` exceeds its maximum (API test)
- **THEN** the request is refused naming the bound

#### Scenario: An unknown agent is a 404

- **WHEN** the role or instance has no log (API test)
- **THEN** the response is 404

### Requirement: Agent activity stream

The per-agent events path SHALL stream over SSE when asked with
`Accept: text/event-stream`: replay from `after_seq`, then tail the log, each frame
carrying `id: <seq>`. A reconnect with `Last-Event-ID` SHALL resume strictly after
that seq. The tail SHALL notice growth by polling at the stage stream's cadence and
serve only complete lines. The stream SHALL close after the terminal `stop` record,
or after replay when the scan is finished.

#### Scenario: A reconnect resumes exactly

- **WHEN** the stream drops and reopens with the last seq as `Last-Event-ID` (API
  test against a synthetic agent log)
- **THEN** rows resume strictly after it — no gap, no duplicate

#### Scenario: Appended lines are served live

- **WHEN** a line is appended while the stream is open (API test against a synthetic
  agent log)
- **THEN** it is served as an `id: <seq>` frame within the poll cadence

#### Scenario: A finished scan replays then closes

- **WHEN** the scan is in a terminal state (API test)
- **THEN** the stream replays from `after_seq` and closes without tailing

#### Scenario: The stop record closes the stream

- **WHEN** the terminal `stop` record is served for a running scan's agent (API test)
- **THEN** the stream closes

### Requirement: One projection for page, stream and replay

One pure module SHALL project log records into rows — a reasoning block, a tool call
with its paired result and status, a stop — attaching action reasoning from
`agent.action_proposed` events when present, matched by role and iteration. Pairing
SHALL use `tool_call_id`, falling back to order within an iteration for records
without it. Every served string SHALL be bounded with a truncation marker; the page,
the stream, and a finished scan's replay SHALL serve the same rows.

#### Scenario: A call and its result are one row

- **WHEN** a `tool_call` is followed by its `tool_result` (projection test over
  synthetic records)
- **THEN** one row carries the tool name, bounded inputs, the result, and a status —
  ok, failed, or running while no result exists

#### Scenario: An old log renders

- **WHEN** records carry no `tool_call_id`, no `ok`, and no `reasoning_text` (API
  test against a synthetic old-format log)
- **THEN** the projection pairs by order within the iteration and renders the rows

#### Scenario: One shape on every surface

- **WHEN** the same log is served by the page, the stream, and a finished scan's
  replay (API test)
- **THEN** the rows are identical

#### Scenario: An unparseable line is skipped and counted

- **WHEN** a line is not a valid record (API test against a synthetic agent log)
- **THEN** it is skipped, counted in the page's skipped count, and never rendered;
  its line number still advances the cursor

#### Scenario: An over-bound string is truncated, never dropped

- **WHEN** a record's text exceeds the string bound (projection test)
- **THEN** the served row carries the bounded text with the truncation marker

#### Scenario: Action reasoning attaches to its tool row

- **WHEN** the scan's events carry an `agent.action_proposed` for a tool row's
  role and iteration, the event stored the way the loop stores it — its payload's
  iteration in string form (API test against a synthetic agent log and its events)
- **THEN** the tool row carries the event's scrubbed hypothesis

#### Scenario: No events leave the field empty

- **WHEN** no `agent.action_proposed` events exist for the scan (API test against
  a synthetic agent log)
- **THEN** the rows render with the action-reasoning field empty

### Requirement: Live agent screen

The TUI SHALL provide a live agent screen: the scan id and current stage in its
header, an agent list (role, instance, state, iteration count), and the selected
agent's transcript — reasoning dim, action reasoning, tool rows with a status glyph
and bounded output, expand for the full bounded text. The transcript SHALL keep a
bounded number of recent rows and follow the tail until the scan ends; a finished
scan SHALL show the same rows as a replay.

#### Scenario: The screen renders the feed

- **WHEN** the screen mounts with a fake client serving synthetic rows (pilot test
  with a fake client)
- **THEN** the header shows the scan id and stage, and the transcript shows reasoning
  dim and tool rows with status glyphs

#### Scenario: A running scan follows the tail

- **WHEN** new rows arrive while the scan runs (pilot test with a fake client)
- **THEN** the transcript appends them

#### Scenario: A finished scan replays

- **WHEN** the scan is in a terminal state (pilot test with a fake client)
- **THEN** the screen shows the replayed rows and does not tail

#### Scenario: The transcript is bounded

- **WHEN** rows exceed the transcript bound (pilot test with a fake client)
- **THEN** the oldest rows leave the display and the newest remain

#### Scenario: Expand shows the full bounded text

- **WHEN** expand is pressed on a truncated row (pilot test with a fake client)
- **THEN** the full bounded text is shown

### Requirement: Scan selection opens the live view while a scan is running

`Dashboard.ScanSelected` SHALL carry the scan's status. Selecting a scan in a terminal
state (`completed`, `failed`, `cancelled`) SHALL open findings, as now; selecting any
other scan SHALL open the live agent screen. The live screen SHALL provide a binding
back to the dashboard and one opening findings.

#### Scenario: A running scan opens the live view

- **WHEN** a scan whose status is non-terminal is selected (pilot test with a fake
  client)
- **THEN** the live agent screen is pushed

#### Scenario: A finished scan opens findings

- **WHEN** a `completed`, `failed`, or `cancelled` scan is selected (pilot test with
  a fake client)
- **THEN** the findings screen is pushed

#### Scenario: The way back

- **WHEN** escape is pressed on the live screen (pilot test with a fake client)
- **THEN** the dashboard returns, and the findings binding opens the findings screen

### Requirement: Client agent feed access

`QuarryClient` SHALL expose the agents list, the per-agent page, and a stream iterator
that yields rows and remembers the last seq it drew, parsing `id:` frames. The live
screen SHALL use the stream and, when it drops, fall back to polling the page from
the remembered seq, with no gap and no duplicate.

#### Scenario: The stream yields and remembers

- **WHEN** frames arrive (client test with a fake transport)
- **THEN** the iterator yields their rows and remembers the last seq

#### Scenario: A drop falls back to the page

- **WHEN** the stream drops (pilot test with a fake client)
- **THEN** the screen polls the page from the remembered seq and renders every row
  exactly once
