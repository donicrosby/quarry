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
  `aclose()` uses `hasattr(stream, "close")` then `.close()`.
- Chunks are litellm `ModelResponse` objects whose `choices[0].delta`
  (`litellm/types/utils.py`, `Delta`) carries `content`, `reasoning_content`
  (the attribute is deleted when absent — read it with `getattr`), and `tool_calls`
  as indexed fragments (`id` / `function.name` on the first, argument fragments
  after).
- `litellm.stream_chunk_builder(chunks, messages=...)`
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

The empty-content failure class (read from the tree, and from live probes through
the real model layer):

- Of 255 logged calls on a later live run, 31 (12.2%) returned HTTP 200 with an
  empty content string; 7 loops exhausted the parse-repair bound and halted
  `schema_rejected`, each wasting its whole task. The empty-content error is
  `Invalid JSON: EOF while parsing a value at line 1 column 0` with
  `input_value=''` — four different response models hit it, so it is not
  schema-specific.
- Reasoning tokens count against the provider's output budget, and **no
  `max_tokens` is set anywhere in the client path** (`litellm_client.py` request
  params: model, messages, temperature, timeout, max_retries, seed,
  response_format). The deployment default decides how much room the answer has
  after reasoning. At a 1200-token cap, 3 of 5 nonce-varied probes came back empty
  with `finish_reason=length` (reasoning consumed 100% of the budget); one more
  truncated at 311 bytes of partial JSON. Healthy calls measured 1,870–4,260
  reasoning tokens; one completion finished naturally at 4,585 tokens
  (`finish_reason=stop`); 26 default-budget probes at incident scale produced zero
  empties.
- The slow empties (43–131 s, deep hunt turns) fit exhaustion of an effective
  ceiling. The fast empties (median 10.3 s, ~500–900 reasoning tokens) do not fit
  it and remain unattributed — upstream behavior the shape probes could not
  reproduce. Recording every failed call is the prerequisite for ever attributing
  them; this change makes both classes visible and repairable, not explained.
- The accounting blind spot is the client's order of operations:
  `complete_structured` parses (`litellm_client.py:214`) before it builds the
  invocation record (`:223`), so a parse failure propagates before any record
  exists. Every empty-content call was unrecorded spend (~$0.28 by order estimate
  from sibling calls of the same shape) — invisible to the usage endpoint and the
  budget cap alike. The loop's running cost has the same hole: it accumulates
  `response.estimated_cost` (`loop.py:911–913`), which a failed call never returns.
- The repair path asks the model to fix JSON it never emitted: the generic
  schema-repair feedback (`_render_schema_repair_feedback`, the
  `_feedback/schema_repair` template) names a schema mismatch, not an empty reply.
  The bound itself is enforced — `max_parse_retries=2` (`loop.py:412`), the
  re-prompt without an iteration burn (`loop.py:682–689`), the `schema_rejected`
  halt on exhaustion (`loop.py:661–681`); the `retry 3/2` log label counts failed
  attempts, not retries remaining.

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
- Every paid call leaves an invocation record marked with its outcome, so usage,
  cost and the cap see calls that returned unusable content; the scan's usage totals
  equal the sum of the recorded calls.
- Every request carries an explicit output budget with headroom above the role's
  reasoning distribution; a completion cut at it is the distinct, visible outcome
  `truncated`.
- An empty reply is repaired as itself — feedback that names the empty reply — on
  the unchanged bounded parse-retry counter.

**Non-Goals:**

- No change to iteration budgets, parse-retry budgets, or non-timeout transient
  retry counts.
- No change to the request-level 3600 s ceiling, the provider/transport surface, or
  the per-agent log shape.
- No new provider, no non-streaming fallback transport (litellm synthesizes a stream
  for non-streaming providers), no benchmark-specific code.
- No reasoning capture beyond what aggregation carries; the reasoning channel's
  durable capture is a separate concern.
- No attribution of the fast-empty sub-mode: its upstream sub-cause is not
  attributable from the run's data, and this change does not claim it. Recording
  every failed call (with its outcome and finish reason) is the prerequisite for a
  later attribution.
- No change to the generic schema-repair text for non-empty malformed output, and
  no drop of `response_format`: the probes show structured output works when the
  answer has room, and the prose failures are the alternative's own failure mode.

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
with `litellm.stream_chunk_builder(chunks, messages=...)`, whose result
has the same `choices[0].message` / `usage` / `finish_reason` shape the client's
`_content` / `_finish_reason` / `_usage_dict` helpers read today. The parse path
and the `ModelResponse` construction are unchanged; the invocation record is no
longer built after a successful parse — it is built before parsing and marked with
the call's outcome (see "Every call leaves a record, marked with its outcome"),
because the parse-before-record order left every failed parse unrecorded.
Aggregation is a module-level function so tests can drive it directly with fake
chunks — that is the seam for the reasoning-order and tool-call-assembly scenarios;
the builder takes the model from the first chunk (`chunks[0]["model"]`), not a
parameter, so the fake chunks carry a `model` field.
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
budget must never see. This provenance rule now applies to every returned response
regardless of parse outcome: the record is built before parsing (below), so a
failed parse is recorded spend, not a silent loss.

### Every call leaves a record, marked with its outcome

The invocation record is built from the returned response **before parsing** — all
usage data is available at that point — and appended on every path: success, parse
failure, empty content. The record carries `outcome`, a closed set: `parsed`,
`empty_content`, `malformed`, `truncated`, `provider_error`. Precedence: a
call-time raise is `provider_error`; `finish_reason=length` is `truncated` (the
cause is known — the budget cut the completion, whether the content is empty or
partial); empty content with any other finish reason is `empty_content`; non-empty
content that fails parse or validation is `malformed`; a successful parse is
`parsed`. The record also carries `finish_reason` and the `max_output_tokens` the
request carried, so the operator distinguishes exhaustion (`length`) from the
unattributed fast empties (`stop`) and sees the budget in force.

A call-time failure (after the retry policy is exhausted) leaves a record marked
`provider_error` with whatever usage is known: a marked estimate over the partial
aggregated text when the stream produced chunks before the failure (the same
heuristic as the usage decision above), zero counters when nothing arrived. One
record per attempt: a timeout-retried turn carries two, and the timed-out attempt's
partial spend is visible — the provider kept generating after the client cut the
connection.

The existing plumbing carries the records unchanged: activities pass
`client.invocations` into their results, `persist_model_invocations`
(`quarry_activities/model_cost.py`) saves each, and the usage route sums them with
`summarize_model_cost` — no activity or endpoint change. For rows recorded before
this change, `outcome` defaults to `parsed` (only successful calls were recorded),
`finish_reason` and `max_output_tokens` default to `None`.

Rejected: recording only successful calls and estimating failed spend separately —
an estimate has no tokens to stand on once the response is discarded; the
response's own usage chunk is the honest number.

### An explicit output budget, with headroom for reasoning

`DEFAULT_MAX_OUTPUT_TOKENS = 8192` lives in `quarry/schemas.py` beside the deadline
constants. The setting `max_output_tokens` rides the same resolution path as the
turn deadline: `ModelTier` / `RoleConfig` → `ModelPanelEntry` → the activity input
→ `run_agent_loop(max_output_tokens=...)` → `ModelRequest.max_output_tokens` →
litellm's `max_tokens` parameter. Every request carries it — there is no
reasoning-model detection: the budget is a safety bound, not a target;
non-reasoning roles never approach it, and a conditional setting would need
per-provider detection the harness does not have. The budget rides both fallback
shapes (unlike `response_format` / `stream_options`, it is not dropped on the
unstructured shape — it is the bound, not an option); litellm maps it per provider
as it does the other request parameters.

Why 8192, from the measured figures: healthy calls reasoned 1,870–4,260 tokens,
and the heaviest natural finish was 4,585 completion tokens. 8192 ≈ 1.8× that
finish and leaves 3,932 tokens for the answer after the heaviest healthy reasoning
— ~12× the largest observed answer (~325 content tokens). Reasoning that runs past
the healthy range hits the cap and comes back truncated-and-marked instead of
silently empty: the failure becomes visible, repairable, and bounded at 8192 output
tokens per attempt rather than the deployment default (≥4.5k, unbounded above).
It is a round power of two with headroom, not a value fitted to one run's worst
case; the per-role override serves a role whose distribution differs.

The budget bounds **completion tokens**: reasoning and content share it (provider
semantics — at the 1200 cap, reasoning consumed 100% of it). The client cannot
split it; the headroom is what guarantees the answer room after healthy reasoning.
Tuning: once recording lands, a role's truncation rate is visible in its invocation
records (`outcome=truncated`); an operator whose role truncates raises that role's
budget. The default is the initial value from the measured distribution, not a
permanent claim.

Rejected: no cap (the status quo — the deployment default decides, and exhaustion
is silent); a cap fitted to the incident's slow-empty tail — it would fund a
pathological reasoning run that should be truncated and repaired, not paid for.

### The running cost reads the records; the cap bounds repair too

The loop's running total accumulates the estimated cost of the invocation records
each call produced — read defensively from `client.invocations` (the same pattern
as `last_model_invocation_id`), summing the records appended since the call
started. This replaces the `response.estimated_cost` addition
(`loop.py:911–913`) for clients that record; the record's cost equals the
response's (`build_invocation` copies it), so there is no double count. A client
that exposes no records keeps today's response-based addition (test fakes).
`cost_per_iteration` is unchanged.

Why: a failed call returns no response, so its cost never entered the running
total — the cap undercounted by every failed call's spend. With the record built
before parsing, the cost is there to read.

The budget check also runs before each repair re-prompt (the parse-retry
`continue` at `loop.py:689`): a failed call now carries cost, and a repair must not
spend past the cap. Today's overshoot was bounded by one call's cost because
failures cost nothing; a repair sub-loop makes up to `max_parse_retries + 1` paid
calls, so the check at the re-prompt point keeps the cap a true bound. The halt is
`budget_exceeded` — the existing stop reason; the partial-report path is unchanged.

### Empty content is repaired as itself

`EmptyModelContentError(ValueError)` lives in `quarry_models/types.py` — the shared
contract module, with no litellm import, so the loop and the mock can catch and
raise it without touching the provider SDK. The client raises it **after recording
the invocation** when the reply carries no message content: `None`, the empty
string, or whitespace-only. It is raised at the parse step, after dispatch — like
today's `ValidationError` on empty text — so it never triggers the shape fallback
(empty content is HTTP 200, not a call-time exception).

The loop catches `(ValidationError, EmptyModelContentError)` in the same bounded
parse-retry branch: the counter, the no-iteration-burn re-prompt, and the
`schema_rejected` halt are unchanged. The feedback renderer branches on the
exception type: empty content renders the new registry template
`prompts/_feedback/empty_content.1.0.0.j2` (prompt text lives in the template,
ADR-019), naming the empty reply and directing the model to put the JSON answer in
the message content rather than the reasoning; non-empty malformed output keeps the
generic schema-repair template. The warning log line names the empty case so the
operator sees it as its own class.

Marker and feedback are orthogonal: an empty reply with `finish_reason=length` is
recorded `truncated` (the budget cut it) and still gets the empty-reply feedback —
the model cannot raise its own budget; the operator reads the marker and tunes the
role's budget.

Build-order safety: until this decision's build group lands, the client keeps
raising `ValidationError` for empty content (recording the outcome first), so no
intermediate group regresses the repair behavior; the exception and the loop catch
land together.

Rejected: subclassing pydantic's `ValidationError` (a Rust-backed class, not
subclassable); a marker attribute on the exception the loop inspects (a hidden
contract — an explicit type is the auditable seam).

### Mid-stream non-timeout errors propagate; deadline failures are timeouts

A provider error raised while iterating (a connection drop, an upstream failure
mid-stream) propagates as a provider failure and burns an iteration; no shape
fallback fires mid-stream — the response already started, and a re-request is the
next turn's job under the loop's existing corrective feedback. Deadline failures
are the exception: they are timeouts under the policy above.

### The per-agent log and the protocol keep their shape

One `model_call` log line per successful turn carrying the `ModelInvocation` id
(the invocation now also carries `usage_estimated`); failed turns emit no
`model_call` line, as today — but they now leave an invocation record marked with
their outcome, so a failed call is visible in the usage accounting even though the
log shape is unchanged. The `ModelClient` protocol and `MockModelClient` are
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
- The 8192 default can truncate a legitimately long reasoning turn: the completion
  comes back `truncated` (empty or partial), the repair path re-prompts, and the
  record shows the class. That is the designed behavior — visible and bounded
  rather than silent — and the per-role override raises the budget for a role whose
  measured distribution needs it. The truncation rate in the records is the tuning
  signal.
- Zero-token `provider_error` records enter the usage route's priced / unpriced /
  mixed classification: a call that failed before any token arrived is recorded at
  zero cost (priced where the model has pricing). That is honest — the attempt
  happened and nothing is known to have been billed — and it makes retry storms
  visible instead of invisible.
- The pre-re-prompt budget check can halt a repair mid-way with `budget_exceeded`
  where the pre-change loop would have re-prompted: the cap is a hard limit, and
  failed calls now carry their real cost. The graceful-halt and partial-report path
  is unchanged.
- The fast-empty sub-mode stays unattributed: recording makes it visible (outcome,
  finish reason, latency) and the empty-reply repair gives it a recovery path, but
  no claim is made about its upstream sub-cause. Attribution is a later question
  the records now make answerable.

## Open Questions

None. Every decision the change requires is recorded above.
