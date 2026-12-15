# Design

## Context

Each fact below was re-verified against the tree this change is cut from; the
repo-relative symbol and line are named so a reviewer can re-check it.

- The per-agent log: `AgentLogEvent` (`src/quarry_models/agent_log.py:44-60`) carries
  the envelope (`instance_id`, `timestamp`, `event`, `iteration`, `replay`) and the
  per-kind fields; `run_agent_loop` writes it through `_append_log_line`
  (`src/quarry_models/loop.py:312`), serialized with `model_dump_json(exclude_none=True)`
  (`loop.py:320`), to `agents/<scan_id>/<role>/<instance_id>.jsonl` (`agent_log_key`,
  `agent_log.py:74-76`), append-only via `LocalArtifactStore.append_bytes`
  (`src/quarry_artifacts/local.py:71`). There is no call id on a `tool_call` or
  `tool_result` record, and no outcome field on a result. Verified.
- The thinking channel is dropped: `ModelResponse`
  (`src/quarry_models/types.py:152-164`) has no reasoning field; the one place a
  provider response is read is `_content` (`src/quarry_models/litellm_client.py:354-359`,
  `completion.choices[0].message.content`). `MockModelClient`
  (`src/quarry_models/mock_client.py:27`) backs every test. Verified.
- Structured action reasoning already exists and is a different thing:
  `ActionReasoning` (`src/quarry/schemas.py:2062`), emitted as `agent.action_proposed`
  and `agent.reasoning_rejected` events (`loop.py:816-850`) with `agent_kind`,
  `iteration`, `tool_name`, `reasoning_summary`. The view shows both; this change adds
  only the provider's thinking text. Verified.
- The events API pages, not streams: `GET /scans/{id}/events`
  (`src/quarry_server/routers/events.py:77`) loads every event, filters in memory, and
  with `Accept: text/event-stream` frames the same page as SSE and closes
  (`_sse_stream`, `events.py:70`). The client polls it (`QuarryClient.poll_events`,
  `src/quarry_client/client.py:173`) and already parses SSE for the status stream
  (`client.py:118-128`, `_parse_sse_data` at `:231`). Verified.
- The stage stream is the one real push channel: `GET /scans/{id}/status`
  (`src/quarry_server/routers/scans.py:287`) polls Temporal's stage every second
  (`asyncio.sleep(1)`, `:315`) and emits `stage_update` on change through
  `EventSourceResponse` (`:317`). Verified.
- The TUI: `QuarryTuiApp.compose` yields `Dashboard` + `Footer`
  (`src/quarry_tui/app.py:25-27`); `on_dashboard_scan_selected` pushes
  `FindingsScreen` (`:29-30`). `Dashboard.ScanSelected(scan_id)` carries only the id
  (`src/quarry_tui/screens/dashboard.py:11-14`) though the row already holds
  `scan.status` (`:34`). `FindingsScreen` binds escape/q to `app.pop_screen`
  (`src/quarry_tui/screens/findings.py:15`). Verified.
- The orphaned panel: `WorkerActivityPanel`
  (`src/quarry_tui/screens/worker_activity.py`) polls the events API every 2 s and
  renders action events as one-liners in a `RichLog`; it is mounted nowhere. Its only
  other reference is `tests/unit/test_worker_activity_round_counter.py`, which also
  tests the pure helper `format_round_label`. No Textual pilot tests exist in the
  suite. Verified.
- The artifact root: the workflow persists `metadata["output_dir"]`
  (`src/quarry_workflows/run_scan.py:728`) and derives
  `artifact_root = <output_dir>/artifacts` (`run_scan.py:618`). Activities write agent
  logs through `LocalArtifactStore(artifact_root)` (e.g.
  `src/quarry_activities/hunt.py:364`) regardless of `artifact_backend`. The server
  already reads the same metadata key back (`_metadata_str(scan, "output_dir",
  default=".quarry")`, `scans.py:200` and `:347`). No `ArtifactStore` is constructed
  anywhere under `src/quarry_server` today — the feed is the first server read of it.
  Verified.
- Dependencies: `httpx`, `sse-starlette`, `textual` are already declared
  (`pyproject.toml:15,21,23`). No dependency change is needed. Verified.
- Reference tools, read from their source at pinned commits, nothing
  executed: Shannon `ccd96a2` (progress beside trace; derive once, render twice;
  fail-closed text; show only what is in play), Strix `6fd105f` (call-id upsert
  running → done/failed; bounded results; a dim thinking block), ARTEX `fcfeb8a`
  (history cursor → stream at that cursor; `id:` frames; `Last-Event-ID` resume;
  merge by sequence). These are facts about their source, not measured behavior.
  Shannon and ARTEX are AGPL-3.0, Strix is Apache-2.0, and this repository carries no
  licence file: the ideas are cited, nothing is copied.

## The thinking record

An optional `reasoning_text` field on the existing `model_call` record.
`ModelResponse` gains `reasoning_text: str | None`; the LiteLLM client fills it from
the response's reasoning channel (`reasoning_content`, the channel LiteLLM
normalizes provider reasoning into) and nothing else in that file changes;
`MockModelClient` gains an optional constructor reasoning text it stamps on its
responses, so a test can return one or none. The loop writes the field on the
`model_call` line it already emits: scrubbed through `scrub()` first, then cut to the
cap. A provider that returns none leaves the field `None`, and
`model_dump_json(exclude_none=True)` omits it — old logs stay byte-identical and old
readers unaffected.

Rejected: a separate `reasoning` event kind. Reasoning belongs to one model turn; a
fifth kind widens the closed event set and needs its own pairing back to the turn,
while a field keeps one line per turn and rides the existing `model_invocation_id`
cross-reference.

The cap is 8000 characters per record, with the marker `…[truncated]` appended after
the cut (scrub first, then truncate, so the bound applies to the stored text). 8000
characters is generous for a turn's thinking while bounding log growth; the
projection bounds serving separately, so a long record never forces a long render.
Truncation is always marked — an over-cap record is cut, never dropped silently.

## Pairing calls with results

An optional `tool_call_id` on both records: the loop stamps a fresh UUID on each
dispatched call's `tool_call` line and on its `tool_result` line (the loop already
uses `uuid.uuid4()` activity-side). The result also gains an optional `ok` flag —
true on the success path, false on the failure paths — because the log records no
outcome today and inferring failure from the result's prose is string-matching on
text that can change; the loop knows the outcome at dispatch.

Rejected: pairing by order alone. It works for today's sequential dispatch but
silently mispairs if dispatch ever interleaves or a result line is lost; the id is
cheap, and optional so old logs parse. Records without an id (old logs) pair by
order within an iteration in the projection — the next `tool_result` after a
`tool_call` — so old logs still render.

## The projection

One pure module, `src/quarry_server/agent_feed.py`, turns parsed log records into
rows; the row models live in `src/quarry/schemas.py` because the client imports core
schemas and never server code (the established pattern, `client.py:9-18`). Row kinds:
`reasoning` (the scrubbed thinking text, rendered dim), `tool_call` (name, bounded
inputs preview, paired result, status), `stop` (the terminal state). A `model_call`
line without reasoning produces no row; its line number still advances the cursor.

The model's stated action reasoning attaches to the tool row: the feed reads the
scan's `agent.action_proposed` events through `QuarryRepository.load_events` (the
same read the events router uses) and attaches each event's scrubbed hypothesis to
the first tool row of the same role and iteration. No events — a synthetic log, an
old scan — leaves the field empty and the rows still render.

The two sides spell the iteration differently: the loop writes the event payload's
`iteration` as a string (`loop.py:843`, `"iteration": str(iteration)`), and it stays
a string through persistence, while the log record's `iteration` is an int
(`agent_log.py:47`). Matching compares the string form — the record's int rendered
to string — so the real loop's events attach; comparing the raw values would
silently never match. The attachment test stores its synthetic events the way the
loop stores them, string iteration included, so a fixture built with int iterations
cannot pass by accident.

Rejected: a separate action-reasoning row kind. An event has no JSONL line number,
so its row would need a synthetic seq and break the line-number cursor; folding the
hypothesis into the tool row keeps every row's seq a real line number and shows the
intent beside the call it explains.

Bounds: every served string is cut to 8000 characters with the same truncation
marker; the inputs preview to 500; rows per request to the requested `limit`
(default 200, maximum 1000, refused beyond it like the events router's bounds). An
unparseable line is skipped, counted in the page's `skipped` field, and never
rendered; its line number still advances the cursor so pagination stays gap-free.

## The feed and its cursor

Two routes on a new router mounted in `src/quarry_server/app.py` beside the existing
routers:

- `GET /scans/{id}/agents` — one entry per log file under the scan's agents
  directory: role, instance id, record count, state, iteration count. State derives
  from the log: no `stop` record → running; `stop` with `final_answer` → finished;
  any other stop reason → stopped. An agent that died without writing a `stop`
  record reads as running here; the header's stage stream is the corrective signal
  for the scan as a whole.
- `GET /scans/{id}/agents/{role}/{instance_id}/events?after_seq=&limit=` — the
  projected rows for lines after the cursor, with `next_seq` and `skipped`.

The cursor is the JSONL line number, 1-based. `after_seq` is exclusive; `next_seq`
is the last line number processed (equal to `after_seq` when nothing new), so the
next request passes `after_seq=next_seq`. A `tool_result` line serves the merged call
row — the row carries the call's seq and the completed status — and the client
upserts by row seq, replacing the running row it drew earlier. Every line after the
cursor is represented exactly once; a result whose call lies before the cursor
still updates that call's row.

With `Accept: text/event-stream` the same path replays from `after_seq`, then tails,
each frame carrying `id: <seq>` (an `EventSourceResponse` generator yielding id/data
frames). A reconnect with `Last-Event-ID` resumes strictly after that seq. Unknown
scan or agent → 404.

Rejected: reusing the events API's page-as-SSE shape. It frames one page and closes
— no tail, no `id:` frames, no exact resume; the feed needs the gap-free
history-to-live seam the reference tools show.

## The tail

The tail notices new lines by polling the file's size at the stage stream's cadence
(1 s) and reading the bytes past its offset. Only complete newline-terminated lines
are served; a partial trailing line waits for its newline. The stream closes after
the terminal `stop` record is served, or after replay when the scan is in a terminal
state; a file that shrinks ends the stream (fail-closed — the client falls back to
the page, which re-reads from the cursor).

Rejected: inotify or another notification mechanism. It adds a dependency or a
platform-specific syscall for a log that grows at model-turn pace; polling matches
the existing stage-stream pattern, and the append-only invariant makes size-growth
detection sound.

## The artifact root

The feed resolves the root the same way the activities reach it: load the scan, read
`metadata["output_dir"]` (default `.quarry`) — the key the server already reads for
resume and replay — join `artifacts`, and read
`agents/<scan_id>/<role>/<instance_id>.jsonl` through `LocalArtifactStore`. No new
setting: the server and the activities agree by construction, because both derive
the root from the one persisted value. Activities always write agent logs to the
local store even when `artifact_backend` names a remote backend, so the feed reads
local files; a remote artifact backend does not move the logs.

Rejected: a new server setting for the artifact root. It could drift from the root
the activities use, and the drift would read as an empty feed rather than an error.

## The screen

`LiveAgentScreen` in `src/quarry_tui/screens/live_agent.py`. Header: the scan id and
the current stage from the existing stage stream, plus the round label when the
scan's metadata carries it. Left: the agent list (role, instance, state, iteration
count); agents with no records yet get no row. Right: the selected agent's
transcript in a `RichLog` — reasoning dim, the action hypothesis above its tool row,
tool rows with a status glyph (ok ✓, failed ✗, running …), bounded output, and an
expand binding that shows the full bounded text of the selected row. The transcript
keeps the most recent 1000 rows; the feed remains the source of everything older.
The screen follows the tail until the scan ends; a finished scan shows the same rows
as a replay.

The orphaned `WorkerActivityPanel` is replaced, not revived. Reviving it would mount
a 2 s event poller beside the new stream — two cadences and two sources for one
transcript — and it renders only action events, not the log transcript the view
exists for. The view build removes `worker_activity.py` and its test file, migrating
`format_round_label` and its round-counter tests into the new screen module so the
round counter survives in the header.

## Navigation

`Dashboard.ScanSelected` gains the scan's `status` (the row already holds it). A
scan in a terminal state — `completed`, `failed`, `cancelled` — opens
`FindingsScreen`, as now; any other state opens `LiveAgentScreen`. A created or
queued scan shows an empty feed and its stage: honest, no rows until the first
record. The live screen binds escape/q back to the dashboard (the `FindingsScreen`
pattern) and `f` to findings.

Rejected: enumerating the active statuses to decide "running". The active set grows
with stages; the terminal set is closed, so the rule is stated against it.

## The client

`QuarryClient` gains three methods: `list_scan_agents`, `get_agent_feed_page`, and
`stream_agent_feed` — an async iterator that yields rows, parses `id:` frames, and
remembers the last seq it drew. The screen owns resilience: when the stream drops it
polls the page from the remembered seq (no gap, no duplicate) and may reopen the
stream from that seq when it recovers; the server's `Last-Event-ID` resume makes the
reopen exact.

Rejected: auto-reconnect inside the iterator. It hides the drop from the screen,
which must show connection state and choose the fallback; the cursor contract
already makes resumption exact, so the screen can own it plainly.

The CLI is untouched: `quarry scan status` prints stage, not agent rows, so nothing
falls out for free.

## Where the requirements live

- `agent-harness`: the log's shape (MODIFIED "Log entry schema") and the capture
  pipeline (ADDED "Provider reasoning is captured into the agent log").
- `cli-and-tui`: the feed routes, the stream, the projection, the screen, the
  navigation rule, and the client's feed access — six ADDED requirements. The
  capability's purpose already names the API routes and the live stream.
- `data-handling-and-retention`: the retention policy (ADDED "Retained reasoning is
  scrubbed model output") — reasoning is model output, not prompt bytes, so the
  prompt retention modes do not gate it.
- `model-prompt-storage` is untouched: it governs prompt bytes (the input side);
  reasoning is output. No two requirements for one thing: the schema requirement
  states the shape, the capture requirement the pipeline, the retention requirement
  the policy, and the projection requirement the serving shape.

## Out of scope

A composer, approvals and cost panels are out of scope. So are steering a running
agent, new agent-loop behavior, workflow changes, CLI changes, and dependency
changes. The invariants hold: every target-controlled byte still passes `scrub()`
at the single chokepoint before it is stored or served; the view renders only
scrubbed records and bounds every string it draws; the per-agent log stays
append-only and old logs stay readable; workflow code stays pure (this change touches
no workflow).
