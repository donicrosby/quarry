# Design

## Context

See proposal.md — Why for the measured defect. The facts below were verified on the
base commit (`main` at the change's cut) and against litellm 1.88.1 as pinned by
`uv.lock`; litellm citations are package-relative paths under the installed
`litellm/` directory, reproducible on any machine with the locked version.

Current dispatch path (read from the tree):

- Every model call goes through `run_agent_loop` (`src/quarry_models/loop.py`); no
  other `complete_structured` caller exists. The loop builds a `ModelRequest` per
  turn with `timeout_seconds = turn_timeout_seconds` and calls the client.
- The 120 s default lives at sixteen sites: `ModelTier.turn_timeout_seconds` and
  `RoleConfig.turn_timeout_seconds` (`src/quarry/panel_config.py`),
  `ModelPanelEntry.turn_timeout_seconds` (`src/quarry/schemas.py`),
  `run_agent_loop`'s parameter (`src/quarry_models/loop.py`), and twelve activity
  wrapper signatures (`calibrate`, `kb_recon`, `prove`, `tracer`, `gapfill`,
  `exploit`, `dynamic_validate`, `dedup`, `hunt`, `validate`, `live_recon`,
  `crash_input`). Activities pass `role_cfg.turn_timeout_seconds` into the loop.
- `ModelRequest.timeout_seconds` (`src/quarry_models/types.py`) defaults to 3600 s —
  an hours-scale ceiling for a request constructed without a turn deadline; the loop
  always overrides it.
- `LiteLLMModelClient.complete_structured` (`src/quarry_models/litellm_client.py`)
  calls `litellm.completion` through `retry_completion` (attempts=3, jittered
  backoff, `max_retries=0` pinning the OpenAI SDK's implicit retry off), then falls
  back from the `response_format` shape to an unstructured shape on **any**
  exception.
- `TRANSIENT_EXCEPTIONS` is `(ServiceUnavailableError, RateLimitError,
  APIConnectionError, InternalServerError)` — all litellm classes. Verified against
  the installed package: `litellm.Timeout` inherits `openai.APITimeoutError`
  (`litellm/exceptions.py`), a sibling — not a subclass — of litellm's own
  `APIConnectionError`. So `retry_completion` never retried a timeout; the observed
  2×120 s per failed turn is the `response_format` fallback re-running the whole
  call. The loop then burns an iteration with corrective feedback
  (`src/quarry_models/loop.py`, the non-parse failure path).
- Usage today: `normalize_usage` reads the completion's usage object;
  `_completion_cost` prices it; `ModelInvocation` and `ModelResponse` carry
  `token_input` / `token_output` / `cached_tokens` / `estimated_cost`. There is no
  estimated-usage marking, and a completion without usage records `None` tokens.

litellm 1.88.1 streaming facts (read from the installed package):

- `litellm.completion` accepts `stream` and `stream_options` as first-class
  parameters (`litellm/main.py`, the `completion` signature); `stream_options` is
  passed through to the provider's optional params (`litellm/main.py`, the OpenAI
  config path).
- `stream=True` returns `CustomStreamWrapper`
  (`litellm/litellm_core_utils/streaming_handler.py`): a **sync** iterator
  (`__next__`, `__iter__`), with an async `aclose()` but **no sync `close()`**. Its
  underlying `completion_stream` is the closeable object — litellm's own cleanup in
  `__iter__` uses `hasattr(stream, "close")` then `.close()`.
- Chunks are litellm `ModelResponse` objects whose `choices[0].delta`
  (`litellm/types/utils.py`, `Delta`) carries `content`, `reasoning_content`
  (the attribute is deleted when absent — read it with `getattr`), and `tool_calls`
  as indexed fragments (`id` / `function.name` on the first, argument fragments
  after).
- `litellm.stream_chunk_builder(chunks, messages=..., model=...)`
  (`litellm/main.py`) aggregates a chunk list into one `ModelResponse`:
  content concatenation, tool-call assembly by delta index
  (`ChunkProcessor.get_combined_tool_content`), reasoning concatenation in chunk
  order (`get_combined_reasoning_content`), `finish_reason`, and usage — all in
  `litellm/litellm_core_utils/streaming_chunk_builder_utils.py`.
- `ChunkProcessor.calculate_usage` uses a chunk's usage when present, otherwise
  estimates via `litellm.token_counter`, and silently falls back to 0 when the
  counter fails. `litellm.token_counter(model=..., text=..., messages=...)`
  (`litellm/utils.py`) is the canonical counter: the model's tokenizer when known,
  a default otherwise; `litellm.disable_token_counter` makes it return 0.
- `LITELLM_MAX_STREAMING_DURATION_SECONDS` (`litellm/constants.py`) is a global
  env-var guard, default `None`, checked only between chunks
  (`_check_max_streaming_duration` in `streaming_handler.py`) — it cannot interrupt
  a blocked read and is not a per-call setting.

## Goals / Non-Goals

**Goals:**

- A turn's deadline defaults to 600 s from one source of truth; per-role overrides
  keep their shape.
- A timeout costs at most two attempts per turn (the second at double the deadline),
  then burns an iteration exactly as the existing law says; no retry multiplication
  between client and loop.
- Streamed completions aggregate into the same `ModelResponse`; the protocol and
  `MockModelClient` are unchanged.
- A streamed turn can never hang or leak a connection: an idle and a total deadline
  abort and close it, and the failure is a timeout under the policy.
- Usage is always recorded — provider usage or a marked estimate — so the budget cap
  never sees a phantom-free turn.

**Non-Goals:**

- No change to iteration budgets, parse-retry budgets, or non-timeout transient
  retry counts.
- No change to the request-level 3600 s ceiling, the provider/transport surface, or
  the per-agent log shape.
- No new provider, no non-streaming fallback transport (litellm synthesizes a stream
  for non-streaming providers), no benchmark-specific code.
- No reasoning capture beyond what aggregation carries; the reasoning channel's
  durable capture is a separate concern.

## Decisions

### One shared constant, at the bottom of the import graph

`DEFAULT_TURN_TIMEOUT_SECONDS = 600` and `DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS = 120`
live in `quarry/schemas.py`. Every one of the sixteen 120 s default sites derives
from the constant; the new idle field derives from its own. Rationale: schemas.py is
the bottom of the import graph — `panel_config` imports it and cannot be imported
back (circular), `quarry_models` and every activity already import it, and
`ModelPanelEntry.turn_timeout_seconds` already lives there. Rejected: a constant in
`panel_config` (schemas cannot import it); a new defaults module (a file for two
constants). Acceptance: a grep for an independent `120` literal at a deadline
default site finds none after the change.

### The deadline flow keeps its shape; the idle setting rides the same path

`RoleConfig` / `ModelTier` → activity dispatch (`role_cfg.turn_timeout_seconds`) →
`run_agent_loop(turn_timeout_seconds=...)` → `ModelRequest.timeout_seconds` →
litellm's `timeout` parameter. The idle deadline flows identically as a new
`stream_idle_timeout_seconds` field on `RoleConfig` / `ModelTier`, `run_agent_loop`,
and `ModelRequest`. `ModelRequest.timeout_seconds` keeps its 3600 s default: it is
the ceiling for a request constructed without a turn deadline, and the loop always
overrides it. Rejected: moving the 3600 ceiling — it is not a 120 s site and encodes
a different decision.

### The timeout policy lives only in the client's dispatch path

The client wraps its dispatch in a timeout-aware retry: attempt 1 at
`request.timeout_seconds`; on `litellm.Timeout`, one retry at
`2 × request.timeout_seconds`; a second timeout propagates to the loop, which burns
an iteration with corrective feedback under the existing agent-harness requirement.
The loop adds no timeout retry of its own — it receives the final failure after the
client's two attempts, so client and loop retries cannot multiply. The unstructured
fallback **does not fire on a timeout**: that fallback is today's accidental
multiplier (2×120 s), and leaving it in place would make four timeout attempts per
turn. Rationale for the home: the client is the only module that knows litellm's
exception types; a policy split across client and loop is exactly the disagreement
the change forbids. The doubling reads the resolved per-turn deadline, so a
per-role override doubles too. On the retry attempt the total doubles (1200 s at
the default) and the idle deadline stays unchanged.

### Non-timeout failures keep today's ladder exactly

`retry_completion` (attempts=3, jittered backoff, the SDK's implicit retry pinned
off) is unchanged, and the two-shape fallback (structured → unstructured) fires on
any non-timeout exception as today. A persistent 429 therefore still costs
3 attempts × 2 shapes = 6 provider calls per turn. The unstructured shape drops
both optional parameters (`response_format` and `stream_options`): a provider that
rejects either lands on the conservative shape, where the lenient parser
(`extract_json` / `parse_model_json`) and the loop's schema-repair path are the
existing safety net, and usage is estimated when no usage chunk arrives. Rejected:
a three-shape ladder that drops the parameters one at a time — it would change the
persistent-429 count from 6 to 9, and the change pins that count as unchanged.
Trade-off recorded under Risks.

### Streaming aggregation reuses litellm's own builder

The client calls `litellm.completion(stream=True,
stream_options={"include_usage": True}, ...)` and aggregates the collected chunks
with `litellm.stream_chunk_builder(chunks, messages=..., model=...)`, whose result
has the same `choices[0].message` / `usage` / `finish_reason` shape the client's
`_content` / `_finish_reason` / `_usage_dict` helpers read today. The parse path,
the invocation record, and the `ModelResponse` construction are unchanged.
Aggregation is a module-level function so tests can drive it directly with fake
chunks — that is the seam for the reasoning-order and tool-call-assembly scenarios.
Rejected: hand-rolled delta assembly — it duplicates per-provider quirks litellm
already maintains (index assembly, reasoning ordering, provider-specific fields).

### Two deadlines on a sync iterator: a reader thread and a queue

`CustomStreamWrapper` has no sync `close()` and no deadline-aware `next()`; a
blocked `next()` holds its thread, so a same-thread poll cannot enforce a deadline.
The honest mechanism: a per-turn **daemon reader thread** iterates the stream and
puts chunks on a `queue.Queue`; the dispatch thread waits
`queue.get(timeout=min(idle_remaining, total_remaining))`. The idle deadline
applies **between chunks after the first chunk arrives**; any yielded chunk resets
it. Time-to-first-token is bounded by the total deadline alone — a buffering proxy
(the whole response in one late chunk) or a slow first token is never killed by the
idle deadline. When either deadline fires: close the underlying `completion_stream`
(litellm's own cleanup pattern — `hasattr(stream, "close")` then `.close()`), join
the reader with a bounded grace, and raise `litellm.Timeout` naming which deadline
fired, so the failure enters the timeout policy exactly like a provider timeout.
Close runs in a `finally`; the reader is a daemon, so a stuck read can never block
process exit. Test seam: a fake stream whose `__next__` blocks on a
`threading.Event` and whose `close()` sets the Event and records the call; the test
asserts close was called, the Timeout raised, and the reader joined.

Rejected alternatives: litellm's `timeout` parameter as the idle bound — it is
provider-transport-dependent (`supports_httpx_timeout` lists openai / azure /
bedrock only) and conflates request setup with inter-chunk idle;
`LITELLM_MAX_STREAMING_DURATION_SECONDS` — a global env var, not per-call, checked
only between chunks, unable to interrupt a blocked read; `signal.alarm` —
process-global and unsafe in the worker's `ThreadPoolExecutor`.

### The defaults, from the measurements

Evidence class: the whole-call latency distribution of the live run (139 completed
calls — median 25 s, p90 90 s, max 198 s; 32 timeouts at the 120 s cap). No
per-chunk telemetry was recorded; the loop logs turn start and end only.

- **Total 600 s** ≈ 3× the slowest completed call: it covers the slow tail the
  120 s cap was cutting, with headroom, while a genuinely hung request still fails
  inside ten minutes.
- **Idle 120 s**, applied only mid-stream: a 120 s silence between chunks is ~5×
  the median whole-call duration — no healthy generation pace observed in the run
  produces it. Because time-to-first-token is excluded, the idle bound cannot
  reintroduce the defect under a buffering proxy, whose longest possible silence
  (the whole generation) is bounded by the total instead.

Both are named per-role settings in the existing override shape; an operator whose
proxy streams with verified small gaps can tighten the idle without a code change.
The first live streaming run is where per-chunk gaps become measurable; tightening
the default afterwards is a later change, not a guess now.

### Usage: the provider's chunk, or a marked estimate

After aggregation, check the collected chunks for a non-null `usage`. Present → the
builder's usage is the provider's number; `usage_estimated=False`. Absent →
estimate with `litellm.token_counter` — the same counter litellm's own
`ChunkProcessor.calculate_usage` uses, so estimates match litellm's semantics:
input over the request messages, output over the aggregated content **plus
reasoning text** (reasoning is generated output), `count_response_tokens=True`. If
the counter yields 0 for non-empty text (disabled, or a tokenizer failure), fall
back to the shared `CHARS_PER_TOKEN = 4` heuristic (`quarry_models/types.py`) so a
non-empty turn is never recorded as free. Set the estimate on the aggregated
response before `_completion_cost` runs, so pricing sees it. Mark
`usage_estimated=True` on both `ModelInvocation` and `ModelResponse` (new bool
fields, default `False`). The usage route's priced / unpriced / mixed classification
reads `estimated_cost` and is unchanged. Rejected: relying on
`stream_chunk_builder`'s internal estimation alone — it estimates silently and
falls back to 0 on counter failure, which is exactly the phantom-free turn the
budget must never see.

### Mid-stream non-timeout errors propagate; deadline failures are timeouts

A provider error raised while iterating (a connection drop, an upstream failure
mid-stream) propagates as a provider failure and burns an iteration; no shape
fallback fires mid-stream — the response already started, and a re-request is the
next turn's job under the loop's existing corrective feedback. Deadline failures
are the exception: they are timeouts under the policy above.

### The per-agent log and the protocol keep their shape

One `model_call` log line per successful turn carrying the `ModelInvocation` id
(the invocation now also carries `usage_estimated`); failed turns emit no
`model_call` line, as today. The `ModelClient` protocol and `MockModelClient` are
unchanged. The LiteLLM client's tests move to streaming fakes — a fake
`litellm.completion` returning a chunk iterator — which is the seam every streaming
scenario drives; the loop's tests keep `MockModelClient`.

## Risks / Trade-offs

- One short-lived reader thread per model turn is the cost of a deadline-aware
  `next()` on a sync iterator; the daemon flag and the bounded join grace bound the
  worst case, and close-in-finally guarantees the connection is released.
- The idle default is derived from whole-call evidence, not per-chunk telemetry.
  The time-to-first-token exclusion makes the conservative case (a buffering proxy)
  safe; the first live streaming run produces the per-chunk data a later change can
  tighten the default with.
- A provider that supports `response_format` but rejects `stream_options` loses
  structured output on the fallback shape. Both are standard OpenAI-compatible
  parameters and the LiteLLM proxy supports both, so the class is small; the
  lenient parser and schema-repair path are the existing net, and usage is still
  recorded (estimated and marked).
- Estimated usage is an estimate: priced where the model has pricing, marked so
  the report and the usage route can distinguish it. The char/4 fallback is coarse
  but never zero for a non-empty turn.
- `stream_chunk_builder` is a public but version-sensitive API; the lock pins
  litellm 1.88.1 and this design cites the exact files, so a dependency bump
  re-verifies the aggregation contract against the new installed source.

## Open Questions

None. Every decision the change requires is recorded above.
