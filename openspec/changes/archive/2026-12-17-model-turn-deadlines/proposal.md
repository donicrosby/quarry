# Proposal

## Why

A live CyberGym dry run (a real reasoning model through a LiteLLM proxy, the prove
loop live) completed 139 model calls — median 25 s, p90 90 s, max 198 s — and 32
calls died at Quarry's own 120 s turn cap (`litellm.Timeout: APITimeoutError`) with
no upstream error in the proxy log for the window: the cap was cutting the slow tail
of heavy prove prompts, not a refusing provider. Each timeout then cost two full
120 s attempts — the `response_format` fallback re-runs the whole call, because
`litellm.Timeout` is not in the client's transient set — each failure burned an
iteration, and the provider kept generating after the client cut the connection, so
output was paid for and never received. A non-streaming call also cannot tell a
stalled generation from a slow one until the cap fires.

A later live run of the same harness established a second failure class: 31 of
255 calls (12.2%) returned HTTP 200 with an **empty content string**, and 7 loops
exhausted the parse-repair bound and halted `schema_rejected`, each wasting its
whole task. The mechanism, reproduced on demand: reasoning tokens count against
the provider's output budget, and **no `max_tokens` is set anywhere in the client
path**, so the deployment default decides how much room the answer has after
reasoning; at a 1200-token cap, 3 of 5 probes came back empty with
`finish_reason=length` (reasoning consumed 100% of the budget). Healthy calls
measured 1,870–4,260 reasoning tokens; one completion finished naturally at 4,585
tokens. The slow empties (43–131 s) fit that exhaustion; the fast empties (median
10.3 s) do not, and remain unattributed — this change makes them visible and
repairable, not explained. Every one of those failed calls was also **unrecorded
spend**: the client parses before it builds the invocation record, so a parse
failure propagates before any record exists — the usage endpoint and the budget
cap both undercount (~$0.28 by order estimate on that run), and the generic
repair text asks the model to fix JSON it never emitted.

## What Changes

- The per-turn model-call deadline defaults to **600 s** from one shared constant;
  every site that defaults 120 s today derives from it. The per-role override shape
  is unchanged.
- A timeout retry policy lives in one place — the LiteLLM client's dispatch path: a
  timeout is retried **at most once per turn, at double the deadline**; a timeout
  that survives reaches the loop as a provider failure and burns an iteration with
  corrective feedback, exactly as the existing non-parse-failure law says. Other
  transient failures keep today's retry counts. Client-level and loop-level retries
  never multiply for a timeout: at most two attempts per turn time out.
- The LiteLLM client requests **streamed completions** (`stream=True`,
  `stream_options={"include_usage": True}`) and aggregates content, reasoning and
  tool-call deltas into the same `ModelResponse` the loop consumes today. The
  `ModelClient` protocol does not change; `MockModelClient` keeps backing every test.
- A streamed turn is bounded by **two deadlines**: an idle deadline between chunks
  (a named setting, default 120 s) and the total turn deadline (the 600 s above).
  When either fires, the stream is aborted and closed and the turn fails as a
  timeout under the retry policy — never a hang, never a leaked connection.
- **Usage is always recorded**: from the stream's usage chunk when the provider
  sends one, otherwise counted on the aggregated text and marked as estimated
  (`usage_estimated` on `ModelInvocation` and `ModelResponse`), so the budget cap
  never sees a phantom-free turn.
- **Every paid call is recorded**: the invocation record is built before parsing
  and marked with the call's outcome (`parsed`, `empty_content`, `malformed`,
  `truncated`, `provider_error`), so usage, cost and the cap see every call the
  provider billed — a failed parse is no longer unrecorded spend. The loop's
  running cost reads the recorded calls, and the budget check also runs before a
  repair re-prompt.
- **Every request carries an explicit output budget**: `max_tokens` from a named
  per-role setting, default **8192 tokens** from one shared constant — headroom
  above the measured reasoning distribution (healthy calls 1,870–4,260 reasoning
  tokens; a natural finish at 4,585). The budget is recorded on the invocation
  record; a completion cut at it (`finish_reason=length`) is the distinct outcome
  `truncated`, never an unattributed parse failure.
- **Empty content is its own repair case**: an empty reply is re-prompted with
  feedback that names it ("your reply arrived empty; put the JSON in the message
  content, not in the reasoning") instead of the generic schema text, on the same
  bounded parse-retry counter, unchanged in count.
- The `AGENTS.md` model-layer bullet gains the deadline, retry, budget, recording
  and repair laws (the row is named under Impact; it is applied at landing, not in
  this change).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `agent-harness`: adds the timeout retry policy, streamed-completion aggregation,
  the two-deadline bound on a streamed turn, the explicit per-request output
  budget, and the empty-content repair case. The existing iteration-burn
  requirement is unchanged; the new policy reconciles with it (the client exhausts
  its two attempts before the failure reaches the loop). The bounded-repair
  requirement is unchanged in count; the empty case repairs on the same counter.
- `budget-enforcement`: adds the always-recorded-usage requirement (the provider's
  usage chunk, or a marked estimate) and the every-paid-call-recorded requirement
  (the record exists before parsing, marked with the call's outcome, and the cap
  counts failed calls).
- `model-configuration`: adds the 600 s turn-deadline default from one shared
  constant and the named stream-idle setting, both resolved per role in the
  existing shape.

## Impact

- Code: `quarry/schemas.py` (the shared constants, `ModelPanelEntry`'s defaults,
  `ModelInvocation.usage_estimated` and the outcome / finish-reason / output-budget
  fields), `quarry/panel_config.py` (`ModelTier` / `RoleConfig` defaults and the
  idle and output-budget fields), `quarry_models/types.py` (`ModelRequest`'s idle
  and output-budget fields, `ModelResponse.usage_estimated`,
  `EmptyModelContentError`), `quarry_models/loop.py` (the defaults and
  pass-through, the record-based running cost, the pre-re-prompt budget check, the
  empty-content catch and feedback), `quarry_models/litellm_client.py` (streaming,
  aggregation, the two deadlines, the timeout policy, the record-before-parse
  order with outcome markers, `max_tokens` on every request),
  `prompts/_feedback/empty_content.1.0.0.j2` (the new repair template), the twelve
  activity wrappers that default `turn_timeout_seconds` (derivation and idle /
  output-budget pass-through), and their tests.
- Dependency: litellm stays at the locked version (1.88.1); the streaming API used
  is read from that installed package — the design cites the package-relative paths.
- Unchanged: iteration and parse-retry counts, non-timeout transient retry counts,
  the request-level 3600 s ceiling for a request constructed without a turn
  deadline, the `ModelClient` protocol and `MockModelClient`, and the per-agent log
  shape. No benchmark-specific code: every entry point is one an ordinary scan uses.
- `AGENTS.md` row (applied at landing) — the model-layer bullet that opens
  "Model access goes through the sync `ModelClient` protocol":

  Old text:

  ```text
  - **Model access goes through the sync `ModelClient` protocol**
    (`complete_structured`); `litellm_client.py` is the only place LiteLLM/provider
    SDKs are imported. `MockModelClient` backs all tests — no API keys, no network.
  ```

  New text:

  ```text
  - **Model access goes through the sync `ModelClient` protocol**
    (`complete_structured`); `litellm_client.py` is the only place LiteLLM/provider
    SDKs are imported. `MockModelClient` backs all tests — no API keys, no network.
    A turn's deadline defaults to 600 s from one shared constant (per-role override
    unchanged); a timeout retries once at double the deadline in the client, and a
    surviving timeout burns an iteration. Completions stream under an idle and a
    total deadline; usage is always recorded — the provider's usage chunk, or a
    marked estimate. Every request carries an explicit output budget (default
    8192 tokens from one shared constant, per-role override); every call is
    recorded with its outcome (parsed, empty content, malformed, truncated,
    provider error) before parsing, so the cap counts failed calls; an empty
    reply is repaired with feedback that names it, on the unchanged bounded
    parse-retry counter.
  ```
