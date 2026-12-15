# Proposal

## Why

The TUI shows a scan list, and Enter opens findings. While a scan runs, the operator
sees only stage-grained progress: the agents' own reasoning and tool work are recorded
in the per-agent logs, but nothing surfaces them, and the provider's reasoning channel
is dropped outright — `ModelResponse` has no reasoning field and the one provider
client reads only the answer content. The operator asked to see what the agents are
thinking and doing while they work, recorded, scrubbed, and rendered live.

## What Changes

- The provider's reasoning text is captured: `ModelResponse` gains an optional
  reasoning field, the LiteLLM client fills it from the response's reasoning channel,
  and `MockModelClient` can return one. The loop writes it on the `model_call` log
  record — scrubbed through the existing chokepoint and cut to a per-record character
  cap with a truncation marker. A provider that returns none writes nothing; old logs
  stay byte-identical.
- Tool calls pair with their results: both records gain an optional `tool_call_id`,
  and the result gains an optional outcome flag. Old logs still parse and render
  (order pairing within an iteration).
- One projection turns log records into view rows — reasoning blocks, tool calls with
  paired results and status, stops — attaching the model's stated action reasoning
  from the event feed when it is available. The JSON page, the SSE stream, and a
  finished scan's replay all serve that one shape.
- New feed routes: an agents list, and a per-agent events page with a line-number
  cursor (`after_seq`, `next_seq`) and a bounded limit; the same path streams over SSE
  with `id:` frames and resumes exactly on reconnect.
- A live agent screen: the scan id and current stage in its header, an agent list, and
  the selected agent's transcript — reasoning dim, bounded output, expand for the full
  bounded text. It replaces the unmounted `WorkerActivityPanel`.
- Navigation: a running scan opens the live view; a finished one opens findings, as
  now. `Dashboard.ScanSelected` carries the scan's status.
- `QuarryClient` gains the agents list, the page, and a stream iterator that remembers
  the last seq it drew; the screen falls back to polling the page when the stream drops.

## Capabilities

### New Capabilities

None. Every requirement extends an existing capability.

### Modified Capabilities

- `agent-harness`: the log entry schema gains optional fields (`reasoning_text`,
  `tool_call_id`, an outcome flag); a new requirement captures provider reasoning into
  the log.
- `cli-and-tui`: the feed routes, the stream, the projection, the live screen,
  scan-selection navigation, and the client's feed access.
- `data-handling-and-retention`: retained reasoning is scrubbed model output,
  independent of the prompt retention modes.

## Non-goals

- A composer, approvals, or steering a running agent from the view.
- Per-agent cost or token panels.
- New agent-loop behavior: the loop's decisions, caps, guards, and stop reasons are
  unchanged; only the record it writes grows.
- Workflow changes — this change touches no workflow code.
- CLI changes: nothing falls out for free, so the CLI is untouched.
- Dependency changes: Textual, sse-starlette, and httpx are already dependencies.

## Impact

- **Safety**: reasoning text is model output that may echo target-controlled content.
  It passes the same `scrub()` chokepoint as tool output before storage, and the view
  renders only scrubbed, bounded records. Prompt retention is unchanged.
- **Compatibility**: every new log field is optional and omitted when absent; old logs
  parse and render. Existing routes and the events API are untouched.
- **Code**: the model layer (`types.py`, `litellm_client.py`, `mock_client.py`,
  `agent_log.py`, `loop.py`), the server (a feed router and projection, mounted in
  `app.py`), core schemas (the row models), the client, and the TUI (the new screen;
  the orphaned panel removed).
- **Attribution**: the design borrows ideas — progress beside trace, derive once
  render twice, call-id pairing, a gap-free history-to-live seam, fail-closed text —
  from Keygraph Shannon, Strix, and ARTEX, read from their source at pinned commits.
  Nothing is copied: Shannon and ARTEX are AGPL-3.0, Strix is Apache-2.0, and this
  repository carries no licence file.
