"""LiteLLM-backed model client.

This module is the **single** place LiteLLM (and therefore any provider SDK) is
imported. All other code goes through the ``ModelClient`` interface. Calls are
synchronous (`litellm.completion`) to match Quarry's sync-activity rule, run at
``temperature=0.0`` by default, and record full provenance.
"""

from __future__ import annotations

import logging
import queue
import random
import re
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, NoReturn, cast

import litellm
from litellm.exceptions import (
    APIConnectionError,
    InternalServerError,
    RateLimitError,
    ServiceUnavailableError,
    Timeout,
)
from pydantic import BaseModel

from quarry.schemas import ModelInvocation, ModelOutcome, RedactionStatus
from quarry_models.client import (
    attach_prompt_ref,
    build_invocation,
    normalize_usage,
    resolve_artifact_backend,
    resolve_provider_model,
)
from quarry_models.types import (
    CHARS_PER_TOKEN,
    EmptyModelContentError,
    ModelRequest,
    ModelResponse,
    TruncatedModelOutputError,
)

if TYPE_CHECKING:
    from quarry_artifacts.store import ArtifactStore

_log = logging.getLogger(__name__)

# Transient upstream failures worth a bounded seconds-scale retry (cruft-purge
# §3.7): hosted chutes go cold and return 503/429 or drop connections.
# Deterministic failures (400/401) are excluded — they surface immediately.
# ``Timeout`` is deliberately absent: litellm's timeout has its own policy below
# (one retry at double the deadline), so it must reach that policy unretried.
TRANSIENT_EXCEPTIONS: tuple[type[Exception], ...] = (
    ServiceUnavailableError,
    RateLimitError,
    APIConnectionError,
    InternalServerError,
)

# Message carried by EmptyModelContentError: an HTTP-200 reply that carried no
# message content at all. The loop names this class on its repair warning.
_EMPTY_CONTENT_DETAIL = "the provider returned no message content in a completed response"


def backoff_delays(
    *,
    attempts: int,
    base_seconds: float,
    factor: float,
    jitter_fraction: float,
    max_seconds: float | None = None,
    rng: random.Random | None = None,
) -> list[float]:
    """Exponential backoff delays (one per attempt) with bounded multiplicative jitter.

    Pure function of the arguments (plus the injectable *rng*), so tests assert
    exact bounds deterministically. Delay *i* is
    ``base_seconds * factor**i`` times a symmetric jitter in
    ``[1 - jitter_fraction, 1 + jitter_fraction]``, then capped at
    *max_seconds* — the cap bounds the FINAL (post-jitter) delay so it is a
    hard ceiling. The jitter draw uses an explicit :class:`random.Random` —
    this module is activity-side only (imported by activities, never by
    workflow code), so Temporal replay determinism is not affected.
    """
    r = rng if rng is not None else random.Random()
    delays: list[float] = []
    for i in range(max(0, attempts)):
        delay = base_seconds * (factor**i)
        delay *= 1.0 + (2.0 * r.random() - 1.0) * jitter_fraction
        if max_seconds is not None:
            delay = min(delay, max_seconds)
        delays.append(max(0.0, delay))
    return delays


def retry_completion(
    call: Callable[[], Any],
    *,
    attempts: int,
    base_seconds: float,
    factor: float,
    jitter_fraction: float,
    max_seconds: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    rng: random.Random | None = None,
) -> Any:
    """Run *call* with bounded retries on the transient exception class only.

    *attempts* is the total call budget (Temporal ``maximum_attempts``
    semantics): the initial try plus retries. Counts are behavior/cost-bearing
    and are never expanded here. Non-transient exceptions propagate after the
    first attempt; a transient exception exhausts the budget and the last
    error propagates. Sleeps happen only BETWEEN attempts.
    """
    total = max(1, attempts)
    delays = backoff_delays(
        attempts=total,
        base_seconds=base_seconds,
        factor=factor,
        jitter_fraction=jitter_fraction,
        max_seconds=max_seconds,
        rng=rng,
    )
    last_error: Exception | None = None
    for attempt in range(total):
        try:
            return call()
        except TRANSIENT_EXCEPTIONS as exc:
            last_error = exc
            if attempt == total - 1:
                break
            sleep(delays[attempt + 1])
    assert last_error is not None
    raise last_error


def aggregate_stream_chunks(
    chunks: list[Any], *, messages: list[dict[str, Any]]
) -> tuple[Any, bool]:
    """Aggregate collected stream *chunks* into one completion-shaped response.

    Returns the aggregated response and whether its usage was estimated. The
    provider's own usage chunk wins when one arrived; otherwise the usage is
    counted here — before the caller prices the response — so a stream without a
    usage chunk is never recorded as a free turn.

    The aggregation itself is litellm's ``stream_chunk_builder``: it assembles
    content, reasoning and indexed tool-call deltas into the same
    ``choices[0].message`` / ``usage`` / ``finish_reason`` shape a non-streamed
    completion carries, so the parse path downstream is unchanged.
    """
    if not chunks:
        raise ValueError("streamed completion yielded no chunks")
    completion: Any = litellm.stream_chunk_builder(chunks, messages=messages)
    if completion is None:
        raise ValueError("streamed completion produced no aggregatable chunks")
    if any(_chunk_usage(chunk) is not None for chunk in chunks):
        return completion, False
    _apply_streamed_usage_estimate(completion, chunks=chunks, messages=messages)
    return completion, True


def _chunk_usage(chunk: Any) -> dict[str, Any] | None:
    """The usage mapping a streamed *chunk* carries, or None when it carries none."""
    if isinstance(chunk, dict):
        usage: Any = cast("dict[str, Any]", chunk).get("usage")
    else:
        usage = getattr(chunk, "usage", None)
    if isinstance(usage, dict):
        return cast("dict[str, Any]", usage) if usage else None
    dump = getattr(usage, "model_dump", None)
    if callable(dump):
        dumped: Any = dump()
        if isinstance(dumped, dict):
            return cast("dict[str, Any]", dumped) if dumped else None
    return None


def _streamed_usage_cost(chunks: list[Any]) -> float | None:
    """The cost the proxy attached to the stream's usage chunk, if any.

    A proxy prices its own model groups, so its final usage chunk may carry the
    invocation's cost where the SDK's pricing map cannot. Chunks without usage,
    or whose usage carries no positive cost, are skipped.
    """
    for chunk in chunks:
        cost = _usage_cost(_chunk_usage(chunk))
        if cost is not None:
            return cost
    return None


def _chunk_model(chunks: list[Any]) -> str:
    first = chunks[0]
    if isinstance(first, dict):
        model: Any = cast("dict[str, Any]", first).get("model")
    else:
        model = getattr(first, "model", None)
    return model if isinstance(model, str) else ""


def _apply_streamed_usage_estimate(
    completion: Any, *, chunks: list[Any], messages: list[dict[str, Any]]
) -> None:
    """Replace the aggregated response's usage with a counted, marked estimate.

    The stream carried no usage chunk, so the tokens are counted here: the
    request messages, and the aggregated output — content plus reasoning,
    because reasoning is generated output. A counter that yields zero for
    non-empty text, or fails outright, falls back to the shared
    ``CHARS_PER_TOKEN`` heuristic so a paid turn is never recorded as free.
    Applied before the caller prices the response, so pricing sees the estimate.
    """
    model = _chunk_model(chunks)
    message = completion.choices[0].message
    content = message.content if isinstance(message.content, str) else ""
    reasoning = getattr(message, "reasoning_content", None)
    output_text = content + (reasoning if isinstance(reasoning, str) else "")
    prompt_tokens = _count_tokens(lambda: litellm.token_counter(model=model, messages=messages))
    completion_tokens = _count_tokens(
        lambda: litellm.token_counter(model=model, text=output_text, count_response_tokens=True)
    )
    if prompt_tokens == 0 and messages:
        prompt_tokens = (
            sum(len(str(message_.get("content") or "")) for message_ in messages) // CHARS_PER_TOKEN
        )
    if completion_tokens == 0 and output_text:
        completion_tokens = len(output_text) // CHARS_PER_TOKEN
    counted = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }
    usage = getattr(completion, "usage", None)
    if usage is None:
        completion.usage = counted
        return
    for name, value in counted.items():
        setattr(usage, name, value)


def _count_tokens(counter: Callable[[], Any]) -> int:
    """Run *counter*, reading a failure or a non-positive count as zero."""
    try:
        value = counter()
    except Exception:
        return 0
    return value if isinstance(value, int) and value > 0 else 0


# Longest the dispatch thread waits for a reader to unwind after a deadline fired
# and the stream was closed. The reader is a daemon, so a provider read that never
# returns outlives the turn but never the process.
_STREAM_READER_JOIN_GRACE_SECONDS = 1.0


def _raise_stream_deadline(deadline: str, seconds: float, *, model: str, provider: str) -> NoReturn:
    """Fail the turn as a provider timeout, naming which deadline fired."""
    msg = f"stream {deadline} deadline of {seconds:g}s fired"
    raise Timeout(msg, model=model, llm_provider=provider)


def _collect_stream(
    stream: Any,
    chunks: list[Any],
    *,
    idle_timeout_seconds: float,
    total_deadline: float,
    total_timeout_seconds: float,
    model: str,
    provider: str,
) -> None:
    """Drain a provider stream into *chunks* under the turn's two deadlines.

    A provider stream is a synchronous iterator whose ``next()`` blocks for as long
    as the provider stays silent, so a same-thread poll cannot enforce a deadline.
    A daemon reader thread iterates the stream into a queue instead and this thread
    waits on that queue: the total deadline bounds the whole attempt, and the idle
    deadline bounds the silence between chunks once the first chunk has arrived —
    every chunk resets it, and time-to-first-token is bounded by the total deadline
    alone. When either fires, the stream is closed (which releases the reader), the
    reader is joined with a bounded grace, and ``litellm.Timeout`` names the
    deadline that fired, so the failure enters the client's timeout policy exactly
    like a provider timeout.

    Chunks arrive by reference so a provider failure mid-stream still leaves the
    partial text for the provider-error record's estimate.
    """
    pending: queue.Queue[Any] = queue.Queue()
    finished = object()
    failure: list[BaseException] = []

    def _read() -> None:
        try:
            for chunk in stream:
                pending.put(chunk)
        except BaseException as exc:
            failure.append(exc)
        finally:
            pending.put(finished)

    reader = threading.Thread(target=_read, name="model-stream-reader", daemon=True)
    idle_deadline: float | None = None
    reader.start()
    try:
        while True:
            now = time.monotonic()
            wait_until = (
                total_deadline if idle_deadline is None else min(total_deadline, idle_deadline)
            )
            remaining = wait_until - now
            if remaining <= 0:
                if idle_deadline is not None and now >= idle_deadline:
                    _raise_stream_deadline(
                        "idle", idle_timeout_seconds, model=model, provider=provider
                    )
                _raise_stream_deadline(
                    "total", total_timeout_seconds, model=model, provider=provider
                )
            try:
                item = pending.get(timeout=remaining)
            except queue.Empty:
                now = time.monotonic()
                if idle_deadline is not None and now >= idle_deadline:
                    _raise_stream_deadline(
                        "idle", idle_timeout_seconds, model=model, provider=provider
                    )
                _raise_stream_deadline(
                    "total", total_timeout_seconds, model=model, provider=provider
                )
            if item is finished:
                if failure:
                    raise failure[0]
                return
            chunks.append(item)
            idle_deadline = time.monotonic() + idle_timeout_seconds
    finally:
        _close_stream(stream)
        if reader.is_alive():
            reader.join(timeout=_STREAM_READER_JOIN_GRACE_SECONDS)


def _close_stream(stream: Any) -> None:
    """Best-effort close of a provider stream.

    litellm's stream wrapper delegates to the provider stream it carries and
    does not expose ``close`` itself, so the wrapped stream is closed too. A
    close failure never changes the outcome of the turn.
    """
    closer = getattr(stream, "close", None)
    if not callable(closer):
        closer = getattr(getattr(stream, "completion_stream", None), "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:
            _log.debug("closing the model stream failed", exc_info=True)


class _StreamCreateFailed(Exception):
    """The provider stream never opened; carries the create-time error."""

    def __init__(self, cause: BaseException) -> None:
        super().__init__(str(cause))
        self.cause = cause


class LiteLLMModelClient:
    """A `ModelClient` that dispatches to providers through LiteLLM."""

    def __init__(
        self,
        *,
        temperature: float = 0.0,
        seed: int | None = None,
        artifact_store: ArtifactStore | None = None,
        backend: str | None = None,
        retry_attempts: int = 3,
        retry_base_seconds: float = 2.0,
        retry_backoff_coefficient: float = 3.0,
        retry_max_seconds: float = 30.0,
        retry_jitter_fraction: float = 0.25,
    ) -> None:
        self.temperature = temperature
        self.seed = seed
        self._artifact_store = artifact_store
        self._backend = (
            (backend if backend is not None else resolve_artifact_backend())
            if artifact_store is not None
            else ""
        )
        # Seconds-scale transient-failure retry (cruft-purge §3.7). Explicit,
        # bounded, and small: max_attempts semantics stay with the Temporal
        # RetryPolicy; this loop only smooths cold-chute 503s/429s.
        self.retry_attempts = max(1, retry_attempts)
        self.retry_base_seconds = retry_base_seconds
        self.retry_backoff_coefficient = retry_backoff_coefficient
        self.retry_max_seconds = retry_max_seconds
        self.retry_jitter_fraction = retry_jitter_fraction
        self.invocations: list[ModelInvocation] = []

    def complete_structured[T: BaseModel](
        self,
        request: ModelRequest,
        response_model: type[T],
    ) -> ModelResponse[T]:
        provider, model = resolve_provider_model(request)
        model_string = model if "/" in model else f"{provider}/{model}"
        messages = [{"role": m.role, "content": m.content} for m in request.messages]

        # Request structured JSON output where the provider supports it.
        # This reduces prose-wrapping and truncation from open models.
        # The lenient parser (extract_json / parse_model_json) stays as the fallback
        # for providers that ignore or don't support the response_format param.
        _response_format: dict[str, Any] = {
            "type": "json_schema",
            "json_schema": {
                "name": response_model.__name__.lower(),
                "schema": response_model.model_json_schema(),
                "strict": False,
            },
        }
        _seed_kwargs: dict[str, Any] = {"seed": self.seed} if self.seed is not None else {}

        def _attempt(
            with_response_format: bool, *, timeout_seconds: int, probe_shape: bool
        ) -> tuple[Any, bool, float | None]:
            params: dict[str, Any] = {
                "model": model_string,
                "messages": messages,
                "temperature": self.temperature,
                "timeout": timeout_seconds,
                "max_retries": 0,
                "max_tokens": request.max_output_tokens,
                "stream": True,
                "stream_options": {"include_usage": True},
                **_seed_kwargs,
            }
            if with_response_format:
                params["response_format"] = _response_format
            # The total deadline bounds the whole attempt, stream creation included.
            attempt_deadline = time.monotonic() + timeout_seconds
            try:
                stream = retry_completion(
                    lambda: litellm.completion(**params),
                    attempts=self.retry_attempts,
                    base_seconds=self.retry_base_seconds,
                    factor=self.retry_backoff_coefficient,
                    jitter_fraction=self.retry_jitter_fraction,
                    max_seconds=self.retry_max_seconds,
                )
            except Timeout:
                self.invocations.append(
                    _build_provider_error_invocation(
                        request,
                        provider=provider,
                        model=model,
                        partial_text="",
                        redaction_status=_redaction_status(request),
                    )
                )
                raise
            except Exception as exc:
                self.invocations.append(
                    _build_provider_error_invocation(
                        request,
                        provider=provider,
                        model=model,
                        partial_text="",
                        redaction_status=_redaction_status(request),
                    )
                )
                if probe_shape:
                    raise _StreamCreateFailed(exc) from exc
                raise

            chunks: list[Any] = []
            try:
                _collect_stream(
                    stream,
                    chunks,
                    idle_timeout_seconds=request.stream_idle_timeout_seconds,
                    total_deadline=attempt_deadline,
                    total_timeout_seconds=timeout_seconds,
                    model=model,
                    provider=provider,
                )
            except Exception:
                self.invocations.append(
                    _build_provider_error_invocation(
                        request,
                        provider=provider,
                        model=model,
                        partial_text=_partial_stream_text(chunks),
                        redaction_status=_redaction_status(request),
                    )
                )
                raise

            if not chunks:
                self.invocations.append(
                    _build_provider_error_invocation(
                        request,
                        provider=provider,
                        model=model,
                        partial_text="",
                        redaction_status=_redaction_status(request),
                    )
                )
                raise ValueError("streamed completion yielded no chunks")
            streamed_cost = _streamed_usage_cost(chunks)
            completion, usage_estimated = aggregate_stream_chunks(chunks, messages=messages)
            return completion, usage_estimated, streamed_cost

        def _call_with_timeout_retry(
            with_response_format: bool, *, probe_shape: bool
        ) -> tuple[Any, bool, float | None]:
            try:
                return _attempt(
                    with_response_format,
                    timeout_seconds=request.timeout_seconds,
                    probe_shape=probe_shape,
                )
            except Timeout:
                doubled = request.timeout_seconds * 2
                _log.warning(
                    "model call timed out at %ss; retrying once at %ss",
                    request.timeout_seconds,
                    doubled,
                )
                return _attempt(
                    with_response_format, timeout_seconds=doubled, probe_shape=probe_shape
                )

        try:
            completion, usage_estimated, streamed_cost = _call_with_timeout_retry(
                with_response_format=True, probe_shape=True
            )
        except _StreamCreateFailed:
            completion, usage_estimated, streamed_cost = _call_with_timeout_retry(
                with_response_format=False, probe_shape=False
            )

        content = _content(completion)
        finish_reason = _finish_reason(completion)
        token_input, token_output, cached = normalize_usage(_usage_dict(completion))
        estimated_cost = (
            streamed_cost if streamed_cost is not None else _completion_cost(completion)
        )
        invocation = build_invocation(
            request,
            provider=provider,
            model=model,
            token_input=token_input,
            token_output=token_output,
            cached_tokens=cached,
            estimated_cost=estimated_cost,
            scrubber_hits=request.scrubber_hits,
            redaction_status=_redaction_status(request),
            usage_estimated=usage_estimated,
            finish_reason=finish_reason,
            max_output_tokens=request.max_output_tokens,
        )
        attach_prompt_ref(
            invocation, request, artifact_store=self._artifact_store, backend=self._backend
        )
        self.invocations.append(invocation)

        try:
            parsed = parse_model_json(extract_json(content), response_model)
        except Exception:
            invocation.outcome = _response_outcome(content, finish_reason)
            # An empty reply is not a schema mismatch: raise it as its own
            # repair case, after the invocation record above (the spend stays
            # visible). Non-empty output keeps the parse/validation failure.
            if not content.strip():
                raise EmptyModelContentError(_EMPTY_CONTENT_DETAIL) from None
            raise
        invocation.outcome = _classify_parse_outcome(content, finish_reason, parsed)
        if invocation.outcome != "parsed":
            if not content.strip():
                raise EmptyModelContentError(_EMPTY_CONTENT_DETAIL)
            msg = "completion content was cut at the output budget and may be incomplete"
            raise TruncatedModelOutputError(msg)
        return ModelResponse(
            parsed=parsed,
            provider=provider,
            model=model,
            role=request.role,
            prompt_version=request.prompt_version,
            token_input=token_input,
            token_output=token_output,
            cached_tokens=cached,
            usage_estimated=usage_estimated,
            estimated_cost=estimated_cost,
            finish_reason=finish_reason,
            redaction_status=invocation.redaction_status,
            reasoning_text=_reasoning_text(completion),
        )


def _redaction_status(request: ModelRequest) -> RedactionStatus:
    return (
        RedactionStatus.REDACTED
        if request.redaction_policy.enabled
        else RedactionStatus.NOT_REQUIRED
    )


def _response_outcome(content: str, finish_reason: str | None) -> ModelOutcome:
    if finish_reason == "length":
        return "truncated"
    if not content.strip():
        return "empty_content"
    return "malformed"


def _classify_parse_outcome(content: str, finish_reason: str | None, parsed: Any) -> ModelOutcome:
    if finish_reason == "length":
        return "truncated"
    if not content.strip():
        return "empty_content"
    return "parsed" if parsed is not None else "malformed"


def _partial_stream_text(chunks: list[Any]) -> str:
    parts: list[str] = []
    for chunk in chunks:
        raw_choices: object = (
            cast("dict[str, Any]", chunk).get("choices", [])
            if isinstance(chunk, dict)
            else getattr(chunk, "choices", [])
        )
        if not isinstance(raw_choices, list):
            continue
        choices = cast("list[Any]", raw_choices)
        if not choices:
            continue
        choice: Any = choices[0]
        raw_delta: object = (
            cast("dict[str, Any]", choice).get("delta", {})
            if isinstance(choice, dict)
            else getattr(choice, "delta", None)
        )
        if isinstance(raw_delta, dict):
            text: object = cast("dict[str, Any]", raw_delta).get("content")
        else:
            text = getattr(raw_delta, "content", None)
        if isinstance(text, str):
            parts.append(text)
    return "".join(parts)


def _build_provider_error_invocation(
    request: ModelRequest,
    *,
    provider: str,
    model: str,
    partial_text: str,
    redaction_status: RedactionStatus,
) -> ModelInvocation:
    if partial_text:
        token_input = sum(len(message.content) for message in request.messages) // CHARS_PER_TOKEN
        token_output = len(partial_text) // CHARS_PER_TOKEN
        usage_estimated = True
    else:
        token_input = token_output = 0
        usage_estimated = False
    invocation = build_invocation(
        request,
        provider=provider,
        model=model,
        token_input=token_input,
        token_output=token_output,
        cached_tokens=None,
        estimated_cost=None,
        scrubber_hits=request.scrubber_hits,
        redaction_status=redaction_status,
        usage_estimated=usage_estimated,
        outcome="provider_error",
        finish_reason=None,
        max_output_tokens=request.max_output_tokens,
    )
    return invocation


_FENCE_RE = re.compile(r"```(?:json)?\s*\n?(.*?)\n?```", re.DOTALL)


def _balanced_objects(text: str) -> list[str]:
    """Return every top-level, brace-balanced ``{...}`` substring in *text*.

    Tracks string state so braces inside string literals are ignored, and only
    yields complete objects (depth returns to zero). Open models routinely wrap
    the real answer in prose and emit stray ``{...}`` fragments first; isolating
    each complete object lets the caller pick the right one instead of splicing
    first-'{' to last-'}' across the prose between them.
    """
    objects: list[str] = []
    depth = 0
    start = -1
    in_str = False
    escaped = False
    for i, ch in enumerate(text):
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start != -1:
                objects.append(text[start : i + 1])
                start = -1
    return objects


def _as_json_object(candidate: str) -> str | None:
    """Return *candidate* if it parses as a JSON object, else None.

    Uses ``strict=False`` so a candidate whose string values contain literal
    control characters (e.g. unescaped newlines/tabs — extremely common in LLM
    output) is still recognised as valid rather than discarded.
    """
    import json

    try:
        value = json.loads(candidate, strict=False)
    except ValueError:
        return None
    return candidate if isinstance(value, dict) else None


def parse_model_json[T: BaseModel](extracted: str, response_model: type[T]) -> T:
    """Parse *extracted* JSON into *response_model*, repairing common LLM quirks.

    LLMs frequently emit otherwise-valid JSON with literal (unescaped) control
    characters inside string values — newlines, tabs, etc. Strict parsers
    (including pydantic's ``model_validate_json``) reject these. We first parse
    leniently with the stdlib (``strict=False``), which accepts control chars in
    strings, then validate the resulting object. Only if even the lenient parse
    fails do we fall back to ``model_validate_json`` so a genuinely malformed
    response still raises a ``ValidationError`` (the agent loop then retries).
    """
    import json

    try:
        obj = json.loads(extracted, strict=False)
    except ValueError:
        return response_model.model_validate_json(extracted)
    return response_model.model_validate(obj)


def extract_json(text: str) -> str:
    """Isolate the model's JSON object from fences and surrounding prose.

    Gathers candidates from (1) any ```json/``` fences and (2) every complete
    brace-balanced object in the text, then returns the largest candidate that
    actually parses as a JSON object — the most complete answer. Falls back to a
    first-'{' to last-'}' slice, then the raw text, so a downstream
    ValidationError still surfaces genuinely malformed output.
    """
    candidates: list[str] = []
    for m in _FENCE_RE.finditer(text):
        candidates.append(m.group(1).strip())
    candidates.extend(_balanced_objects(text))

    valid = [c for c in (_as_json_object(c) for c in candidates) if c is not None]
    if valid:
        return max(valid, key=len)

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1]
    return text


def _content(completion: Any) -> str:
    content = completion.choices[0].message.content
    if content is None:
        # No message content at all (a reasoning-only or empty reply): the call
        # is still recorded below, then raised as the empty-content repair case.
        return ""
    if not isinstance(content, str):
        msg = "LiteLLM completion returned no text content"
        raise ValueError(msg)
    return content


def _reasoning_text(completion: Any) -> str | None:
    """The response's reasoning channel, as LiteLLM normalises it.

    Providers that expose their thinking (``reasoning_content``) carry it on the
    message beside the text content; a response without it, or with an empty
    one, yields ``None`` so the field stays absent downstream.
    """
    value = getattr(completion.choices[0].message, "reasoning_content", None)
    return value if isinstance(value, str) and value else None


def _finish_reason(completion: Any) -> str | None:
    reason = getattr(completion.choices[0], "finish_reason", None)
    return reason if isinstance(reason, str) else None


def _usage_cost(usage: Any) -> float | None:
    """The positive USD cost a usage mapping or object carries, if any.

    A proxy may attach its own price as ``usage["cost"]`` on a mapping, as a
    ``cost`` attribute, or as an extra field the SDK keeps in ``model_extra``.
    A missing, non-numeric or non-positive value is treated as absent.
    """
    raw: Any
    if isinstance(usage, dict):
        raw = cast("dict[str, Any]", usage).get("cost")
    else:
        raw = getattr(usage, "cost", None)
        if raw is None:
            extra = getattr(usage, "model_extra", None)
            if isinstance(extra, dict):
                raw = cast("dict[str, Any]", extra).get("cost")
    if isinstance(raw, int | float) and not isinstance(raw, bool) and raw > 0:
        return float(raw)
    return None


def _completion_cost(completion: Any) -> float | None:
    """Best-effort USD cost of a completion.

    Prefers LiteLLM's per-response ``_hidden_params['response_cost']`` (already
    computed by LiteLLM when the model has known pricing), then a cost the
    response's own usage carries, then falls back to
    ``litellm.completion_cost(completion)``. Models without pricing (e.g. Chutes
    open models) either raise or return ``0.0``; both are normalised to ``None``
    so the report can distinguish "unpriced" from a genuine $0 charge, and a
    pricing lookup never crashes the call.
    """
    hidden = getattr(completion, "_hidden_params", None)
    if isinstance(hidden, dict):
        raw = cast("dict[str, Any]", hidden).get("response_cost")
        if isinstance(raw, int | float) and raw > 0:
            return float(raw)
    usage_cost = _usage_cost(getattr(completion, "usage", None))
    if usage_cost is not None:
        return usage_cost
    try:
        cost: Any = litellm.completion_cost(completion)
    except Exception:
        return None
    if isinstance(cost, int | float) and cost > 0:
        return float(cost)
    return None


def _usage_dict(completion: Any) -> dict[str, Any]:
    usage = getattr(completion, "usage", None)
    if usage is None:
        return {}
    if isinstance(usage, dict):
        return cast(dict[str, Any], usage)
    dump = getattr(usage, "model_dump", None)
    if callable(dump):
        result = dump()
        if isinstance(result, dict):
            return cast(dict[str, Any], result)
    return {}
