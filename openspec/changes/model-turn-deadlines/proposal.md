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
- The `AGENTS.md` model-layer bullet gains the deadline and retry laws (the row is
  named under Impact; it is applied at landing, not in this change).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `agent-harness`: adds the timeout retry policy, streamed-completion aggregation,
  and the two-deadline bound on a streamed turn. The existing iteration-burn
  requirement is unchanged; the new policy reconciles with it (the client exhausts
  its two attempts before the failure reaches the loop).
- `budget-enforcement`: adds the always-recorded-usage requirement (the provider's
  usage chunk, or a marked estimate).
- `model-configuration`: adds the 600 s turn-deadline default from one shared
  constant and the named stream-idle setting, both resolved per role in the
  existing shape.

## Impact

- Code: `quarry/schemas.py` (the shared constants, `ModelPanelEntry`'s default,
  `ModelInvocation.usage_estimated`), `quarry/panel_config.py` (`ModelTier` /
  `RoleConfig` defaults and the idle field), `quarry_models/types.py`
  (`ModelRequest`'s idle field, `ModelResponse.usage_estimated`),
  `quarry_models/loop.py` (the default and pass-through),
  `quarry_models/litellm_client.py` (streaming, aggregation, the two deadlines, the
  timeout policy), the twelve activity wrappers that default `turn_timeout_seconds`
  (derivation and idle pass-through), and their tests.
- Dependency: litellm stays at the locked version (1.88.1); the streaming API used
  is read from that installed package — the design cites the package-relative paths.
- Unchanged: iteration and parse-retry budgets, non-timeout transient retry counts,
  the request-level 3600 s ceiling for a request constructed without a turn
  deadline, the provider/transport surface, and the per-agent log shape. No
  benchmark-specific code: every entry point is one an ordinary scan uses.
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
    marked estimate.
  ```
