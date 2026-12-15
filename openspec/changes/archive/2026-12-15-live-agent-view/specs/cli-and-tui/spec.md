# Spec Delta

## ADDED Requirements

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
