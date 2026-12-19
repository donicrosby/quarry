"""Tests for LiteLLMModelClient (LiteLLM is mocked — no network, no keys)."""

import json
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import litellm
import pytest
from pydantic import BaseModel, ValidationError

from quarry.schemas import DEFAULT_MAX_OUTPUT_TOKENS
from quarry_models.client import normalize_usage
from quarry_models.litellm_client import LiteLLMModelClient
from quarry_models.loop import run_agent_loop
from quarry_models.types import (
    BudgetSpec,
    EmptyModelContentError,
    ModelMessage,
    ModelRequest,
    TruncatedModelOutputError,
)
from quarry_tools.builtins import BUILTIN_REGISTRY
from quarry_tools.runner import ToolRunner


class HuntOutput(BaseModel):
    title: str
    hypothesis: str


def _request() -> ModelRequest:
    return ModelRequest(
        task_name="hunt-secrets",
        scan_id="scan-1",
        role="hunt",
        template_sha256="d" * 64,
        system_prompt_hash="e" * 64,
        messages=[ModelMessage(role="user", content="analyze")],
    )


_DEFAULT_MODEL = "anthropic/claude-opus-4-8"


def _chunk(
    delta: dict[str, Any],
    *,
    model: str = _DEFAULT_MODEL,
    finish_reason: str | None = None,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """One streamed chunk in the dict shape a provider emits."""
    choices: list[dict[str, Any]] = (
        [{"index": 0, "delta": delta, "finish_reason": finish_reason}] if usage is None else []
    )
    payload: dict[str, Any] = {
        "id": "chunk-1",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": model,
        "choices": choices,
    }
    if usage is not None:
        payload["usage"] = usage
    return payload


def _fake_stream(
    content: str,
    usage: dict[str, Any] | None = None,
    *,
    model: str = _DEFAULT_MODEL,
    finish_reason: str = "stop",
) -> list[dict[str, Any]]:
    """A chunk iterator the client aggregates into one response carrying *content*."""
    chunks = [_chunk({"role": "assistant", "content": content}, model=model)]
    chunks.append(_chunk({}, model=model, finish_reason=finish_reason))
    if usage is not None:
        chunks.append(_chunk({}, model=model, usage=usage))
    return chunks


class _DummyAnswer(BaseModel):
    """Loop response model: an empty ``tool_calls`` means the final answer."""

    result: str = "ok"
    tool_calls: list[Any] = []


def _make_runner(tmp_path: Path) -> ToolRunner:
    return ToolRunner(repo_root=tmp_path, role="hunt", registry=BUILTIN_REGISTRY)


def test_parses_provider_reasoning_channel() -> None:
    """The response's ``reasoning_content`` channel fills ``ModelResponse.reasoning_text``."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    chunks = [
        _chunk(
            {"role": "assistant", "content": content, "reasoning_content": "Let me weigh the sinks"}
        ),
        _chunk({}, finish_reason="stop"),
    ]
    with patch("litellm.completion", return_value=chunks):
        response = LiteLLMModelClient().complete_structured(_request(), HuntOutput)

    assert response.reasoning_text == "Let me weigh the sinks"


def test_absent_reasoning_channel_leaves_field_absent() -> None:
    content = json.dumps({"title": "x", "hypothesis": "y"})
    with patch("litellm.completion", return_value=_fake_stream(content)):
        response = LiteLLMModelClient().complete_structured(_request(), HuntOutput)

    assert response.reasoning_text is None


def test_completes_structured_and_parses() -> None:
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    with patch("litellm.completion", return_value=_fake_stream(content, usage)) as mock:
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert isinstance(response.parsed, HuntOutput)
    assert response.parsed.title == "Secret"
    assert response.token_input == 100
    assert response.token_output == 20
    # temperature pinned to 0.0; provider/model resolved and prefixed for LiteLLM.
    _, kwargs = mock.call_args
    assert kwargs["temperature"] == 0.0
    assert kwargs["model"] == "anthropic/claude-opus-4-8"
    assert kwargs["messages"] == [{"role": "user", "content": "analyze"}]


def test_records_invocation() -> None:
    content = json.dumps({"title": "x", "hypothesis": "y"})
    with patch("litellm.completion", return_value=_fake_stream(content)):
        client = LiteLLMModelClient()
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].provider == "anthropic"
    assert client.invocations[0].template_sha256 == "d" * 64


def test_normalize_usage_openai_shape() -> None:
    usage = {
        "prompt_tokens": 120,
        "completion_tokens": 30,
        "prompt_tokens_details": {"cached_tokens": 64},
    }
    assert normalize_usage(usage) == (120, 30, 64)


def test_normalize_usage_anthropic_shape() -> None:
    usage = {
        "input_tokens": 200,
        "output_tokens": 40,
        "cache_read_input_tokens": 128,
    }
    assert normalize_usage(usage) == (200, 40, 128)


def _completion_from_stream(
    content: str | None,
    *,
    finish_reason: str,
    usage: Any = None,
    response_cost: float | None = None,
) -> Any:
    hidden = {"response_cost": response_cost} if response_cost is not None else {}
    return SimpleNamespace(
        choices=[
            SimpleNamespace(message=SimpleNamespace(content=content), finish_reason=finish_reason)
        ],
        usage=usage,
        _hidden_params=hidden,
    )


def _stream(
    content: str, usage: dict[str, Any], finish_reason: str = "stop"
) -> list[dict[str, Any]]:
    return [
        _chunk({"role": "assistant", "content": content}),
        _chunk({}, finish_reason=finish_reason),
        _chunk({}, usage=usage),
    ]


def test_empty_content_records_usage_and_cost_before_raising() -> None:
    usage = {"prompt_tokens": 100, "completion_tokens": 4}
    completion = _completion_from_stream(
        "", finish_reason="stop", usage=usage, response_cost=0.0123
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream("", usage)),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(EmptyModelContentError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    invocation = client.invocations[0]
    assert invocation.token_input == 100
    assert invocation.token_output == 4
    assert invocation.estimated_cost == 0.0123
    assert invocation.outcome == "empty_content"
    assert invocation.finish_reason == "stop"


def test_whitespace_only_content_raises_empty_content_after_recording() -> None:
    """Whitespace carries no message content: recorded, then the empty-content raise."""
    usage = {"prompt_tokens": 60, "completion_tokens": 3}
    completion = _completion_from_stream(
        " \n\t ", finish_reason="stop", usage=usage, response_cost=0.0021
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream(" \n\t ", usage)),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(EmptyModelContentError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "empty_content"
    assert client.invocations[0].estimated_cost == 0.0021


def test_null_content_raises_empty_content_after_recording() -> None:
    """A null message content is an empty reply, recorded before it is raised."""
    usage = {"prompt_tokens": 70, "completion_tokens": 5}
    completion = _completion_from_stream(
        None, finish_reason="stop", usage=usage, response_cost=0.003
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream("", usage)),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(EmptyModelContentError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "empty_content"
    assert client.invocations[0].estimated_cost == 0.003


def test_an_empty_reply_cut_at_the_budget_is_truncated_and_empty() -> None:
    """An empty reply with finish_reason=length is marked truncated, raised as empty."""
    usage = {"prompt_tokens": 100, "completion_tokens": 8192}
    completion = _completion_from_stream(
        "", finish_reason="length", usage=usage, response_cost=0.05
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream("", usage, "length")),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(EmptyModelContentError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "truncated"
    assert client.invocations[0].finish_reason == "length"
    assert client.invocations[0].estimated_cost == 0.05


def test_a_truncated_but_parsed_reply_raises_the_truncation_error() -> None:
    """Non-empty valid JSON cut at the budget is recorded as truncated, not empty."""
    content = '{"title":"done","hypothesis":"done"}'
    usage = {"prompt_tokens": 100, "completion_tokens": 8192}
    completion = _completion_from_stream(
        content, finish_reason="length", usage=usage, response_cost=0.05
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream(content, usage, "length")),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(TruncatedModelOutputError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "truncated"
    assert client.invocations[0].finish_reason == "length"


def test_streamed_parse_failure_records_usage_and_cost() -> None:
    usage = {"prompt_tokens": 80, "completion_tokens": 7}
    completion = _completion_from_stream(
        "not json", finish_reason="stop", usage=usage, response_cost=0.004
    )
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream("not json", usage)),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(ValidationError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "malformed"
    assert client.invocations[0].token_input == 80
    assert client.invocations[0].token_output == 7
    assert client.invocations[0].estimated_cost == 0.004


def test_finish_reason_length_marks_invalid_content_as_truncated() -> None:
    usage = {"prompt_tokens": 80, "completion_tokens": 7}
    completion = _completion_from_stream("partial", finish_reason="length", usage=usage)
    client = LiteLLMModelClient()

    with (
        patch("litellm.completion", return_value=_stream("partial", usage, "length")),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(ValidationError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "truncated"
    assert client.invocations[0].finish_reason == "length"


def test_timeout_retry_records_each_attempt() -> None:
    from litellm.exceptions import Timeout

    calls = 0
    usage = {"prompt_tokens": 10, "completion_tokens": 3}
    content = json.dumps({"title": "x", "hypothesis": "y"})
    valid = _completion_from_stream(content, finish_reason="stop", usage=usage)

    def completion(**kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise Timeout(message="timeout", model="test", llm_provider="test")
        return _stream(content, usage)

    with (
        patch("litellm.completion", side_effect=completion),
        patch("litellm.stream_chunk_builder", return_value=valid),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "x"
    assert calls == 2
    assert len(client.invocations) == 2
    assert client.invocations[0].outcome == "provider_error"
    assert client.invocations[0].token_input == 0
    assert client.invocations[0].token_output == 0
    assert client.invocations[1].outcome == "parsed"


def test_call_time_failure_records_partial_text_estimate() -> None:
    client = LiteLLMModelClient()
    partial = "partial output from provider"

    def completion(**kwargs: Any) -> Any:
        return _FailAfterChunkStream(partial)

    with (
        patch("litellm.completion", side_effect=completion),
        patch("litellm.token_counter", side_effect=RuntimeError("counter unavailable")),
        pytest.raises(RuntimeError),
    ):
        client.complete_structured(_request(), HuntOutput)

    assert len(client.invocations) == 1
    invocation = client.invocations[0]
    assert invocation.outcome == "provider_error"
    assert invocation.usage_estimated is True
    assert invocation.token_input is not None and invocation.token_input > 0
    assert invocation.token_output == len(partial) // 4


class _FailAfterChunkStream:
    def __init__(self, content: str) -> None:
        self._chunks = iter([_chunk({"role": "assistant", "content": content})])

    def __iter__(self) -> Any:
        return self

    def __next__(self) -> Any:
        try:
            return next(self._chunks)
        except StopIteration as exc:
            raise RuntimeError("provider disconnected mid-stream") from exc

    def close(self) -> None:
        return None


# ---------------------------------------------------------------------------
# Cost capture (#20) — estimated_cost from LiteLLM
# ---------------------------------------------------------------------------


def test_streamed_proxy_cost_comes_from_final_usage_chunk() -> None:
    """The proxy's final usage cost takes precedence over SDK pricing."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {
        "prompt_tokens": 12,
        "completion_tokens": 4,
        "total_tokens": 16,
        "cost": 0.000254,
    }
    with (
        patch("litellm.completion", return_value=_fake_stream(content, usage)),
        patch("litellm.completion_cost", return_value=0.05) as cost_mock,
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    cost_mock.assert_not_called()
    assert response.estimated_cost == 0.000254
    assert client.invocations[0].estimated_cost == 0.000254


def test_streamed_proxy_cost_counts_toward_loop_cost_cap(tmp_path: Path) -> None:
    """The usage-chunk cost is counted by the loop before the next paid turn."""
    usage = {"prompt_tokens": 12, "completion_tokens": 4, "total_tokens": 16, "cost": 0.000254}
    content = json.dumps(
        {"result": "pending", "tool_calls": [{"tool": "list_dir", "inputs": {"path": "."}}]}
    )

    def completion(**_kwargs: Any) -> list[dict[str, Any]]:
        return _fake_stream(content, usage)

    with patch("litellm.completion", side_effect=completion):
        result = run_agent_loop(
            client=LiteLLMModelClient(),
            role="hunt",
            agent_kind="hunt",
            system_prompt="s",
            initial_user_message="u",
            runner=_make_runner(tmp_path),
            response_model=_DummyAnswer,
            max_iterations=3,
            budget_spec=BudgetSpec(max_cost_usd=0.000254),
        )

    assert result.stop_reason == "budget_exceeded"
    assert result.iterations_used == 1
    assert result.total_cost == pytest.approx(0.000254)


def test_streamed_unknown_proxy_cost_remains_unpriced() -> None:
    """A proxy group absent from the SDK map stays unpriced without a usage cost."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    chunks = _fake_stream(
        content,
        {"prompt_tokens": 100, "completion_tokens": 20},
        model="proxy/group-without-sdk-pricing",
    )
    with (
        patch("litellm.completion", return_value=chunks),
        patch("litellm.completion_cost", side_effect=Exception("no SDK pricing")),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.estimated_cost is None
    assert client.invocations[0].estimated_cost is None


def test_streamed_proxy_zero_cost_is_treated_as_unpriced() -> None:
    """A zero usage cost is not accepted as a free turn."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    chunks = _fake_stream(
        content,
        {"prompt_tokens": 100, "completion_tokens": 20, "cost": 0},
    )
    with (
        patch("litellm.completion", return_value=chunks),
        patch("litellm.completion_cost", return_value=0.0),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.estimated_cost is None
    assert client.invocations[0].estimated_cost is None


def test_cost_is_priced_from_the_aggregated_usage() -> None:
    """Streamed calls without a usage cost price from the aggregated usage via the SDK map."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    with (
        patch("litellm.completion", return_value=_fake_stream(content, usage)),
        patch("litellm.completion_cost", return_value=0.05) as cost_mock,
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    priced = cost_mock.call_args.args[0]
    assert priced.usage.prompt_tokens == 100
    assert priced.usage.completion_tokens == 20
    assert response.estimated_cost == 0.05
    assert client.invocations[0].estimated_cost == 0.05


def test_hidden_response_cost_is_preferred_over_the_sdk_map() -> None:
    """A per-response ``response_cost`` keeps precedence over the SDK map."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    completion = _completion_from_stream(
        content, finish_reason="stop", usage=usage, response_cost=0.05
    )
    with (
        patch("litellm.completion", return_value=_fake_stream(content, usage)),
        patch("litellm.stream_chunk_builder", return_value=completion),
        patch("litellm.completion_cost", return_value=0.08),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.estimated_cost == 0.05
    assert client.invocations[0].estimated_cost == 0.05


@pytest.mark.parametrize(
    "usage",
    [
        {"cost": 0.0003, "prompt_tokens": 100, "completion_tokens": 20},
        SimpleNamespace(cost=0.0003, prompt_tokens=100, completion_tokens=20),
        SimpleNamespace(model_extra={"cost": 0.0003}, prompt_tokens=100, completion_tokens=20),
    ],
    ids=["dict", "attribute", "model-extra"],
)
def test_completion_cost_reads_a_usage_carried_cost(usage: Any) -> None:
    """The aggregated usage's own cost is read as a dict, an attribute or an extra field."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    completion = _completion_from_stream(content, finish_reason="stop")
    completion.usage = usage
    with (
        patch("litellm.completion", return_value=_fake_stream(content, {"prompt_tokens": 100})),
        patch("litellm.stream_chunk_builder", return_value=completion),
        patch("litellm.completion_cost", return_value=0.08) as cost_mock,
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    cost_mock.assert_not_called()
    assert response.estimated_cost == 0.0003


def test_cost_none_when_unavailable() -> None:
    """Chutes/unknown models: completion_cost raises → estimated_cost is None (not a crash)."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    with (
        patch("litellm.completion", return_value=_fake_stream(content, usage)),
        patch("litellm.completion_cost", side_effect=Exception("no pricing for model")),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.estimated_cost is None
    assert client.invocations[0].estimated_cost is None


def test_cost_zero_treated_as_none() -> None:
    """A 0.0 cost (litellm's 'unknown') is normalised to None, not a real $0 charge."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    with (
        patch("litellm.completion", return_value=_fake_stream(content, usage)),
        patch("litellm.completion_cost", return_value=0.0),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.estimated_cost is None


# ---------------------------------------------------------------------------
# extract_json — fence-tolerant JSON extraction (Change 1)
# ---------------------------------------------------------------------------


def test_extract_json_bare() -> None:
    from quarry_models.litellm_client import extract_json

    raw = json.dumps({"title": "bare", "hypothesis": "direct"})
    assert extract_json(raw) == raw


def test_extract_json_fenced_json() -> None:
    from quarry_models.litellm_client import extract_json

    inner = json.dumps({"title": "fenced", "hypothesis": "wrapped"})
    fenced = f"```json\n{inner}\n```"
    assert extract_json(fenced) == inner


def test_extract_json_fenced_no_lang() -> None:
    from quarry_models.litellm_client import extract_json

    inner = json.dumps({"title": "nolang", "hypothesis": "also wrapped"})
    fenced = f"```\n{inner}\n```"
    assert extract_json(fenced) == inner


def test_extract_json_with_prose() -> None:
    from quarry_models.litellm_client import extract_json

    inner = json.dumps({"title": "prose", "hypothesis": "surrounded"})
    with_prose = f"Here is my analysis:\n{inner}\nPlease use this output."
    result = extract_json(with_prose)
    # Should contain valid parseable JSON
    assert json.loads(result) == {"title": "prose", "hypothesis": "surrounded"}


def test_extract_json_junk_passes_through() -> None:
    from quarry_models.litellm_client import extract_json

    junk = "this is not json at all"
    # Returns original text; validation error happens downstream
    assert extract_json(junk) == junk


def test_extract_json_prose_with_leading_fragment() -> None:
    """A small JSON fragment in prose before the real object must not corrupt extraction.

    Open models (e.g. Qwen) emit things like:
        {"file":"app.py"}, but the actual answer is {"findings": [...], "tool_calls": []}
    Naive first-'{'-to-last-'}' splices the fragment + prose + object into invalid JSON.
    """
    from quarry_models.litellm_client import extract_json

    real = {"findings": [{"title": "SSRF", "file": "app.py"}], "tool_calls": []}
    raw = f'{{"file":"app.py"}}, but the actual answer is {json.dumps(real)}'
    result = extract_json(raw)
    assert json.loads(result) == real


def test_extract_json_brace_inside_string_not_counted() -> None:
    """Braces inside string values must not break balance tracking."""
    from quarry_models.litellm_client import extract_json

    obj: dict[str, Any] = {"hypothesis": 'uses f-string like f"{user}" in a sink', "tool_calls": []}
    raw = f"Reasoning... {json.dumps(obj)} done"
    result = extract_json(raw)
    assert json.loads(result) == obj


def test_extract_json_multiple_objects_returns_largest_valid() -> None:
    from quarry_models.litellm_client import extract_json

    small = {"note": "scratch"}
    big = {"findings": [{"title": "a"}, {"title": "b"}], "tool_calls": [], "x": 1}
    raw = f"{json.dumps(small)} ... then ... {json.dumps(big)}"
    result = extract_json(raw)
    assert json.loads(result) == big


def test_complete_structured_handles_fenced_json() -> None:
    """complete_structured must parse JSON wrapped in a ```json fence."""
    inner = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    fenced = f"```json\n{inner}\n```"
    usage = {"prompt_tokens": 100, "completion_tokens": 20}
    with patch("litellm.completion", return_value=_fake_stream(fenced, usage)):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "Secret"
    assert response.parsed.hypothesis == "hardcoded"


def test_extract_json_literal_newline_in_string_value() -> None:
    """A string value containing a literal newline (invalid strict JSON) is still selected."""
    import json

    from quarry_models.litellm_client import extract_json

    raw = '{"title": "ok", "hypothesis": "line one\nline two"}'
    result = extract_json(raw)
    obj = json.loads(result, strict=False)  # lenient parse tolerates the control char
    assert obj["hypothesis"] == "line one\nline two"


def test_complete_structured_tolerates_literal_newlines_in_strings() -> None:
    """LLM JSON with literal newlines inside a string must parse, not trigger a retry."""
    content = '{"title": "Secret", "hypothesis": "found a\nhardcoded key here"}'
    usage = {"prompt_tokens": 10, "completion_tokens": 5}
    with patch("litellm.completion", return_value=_fake_stream(content, usage)):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "Secret"
    assert "hardcoded key here" in response.parsed.hypothesis


# ---------------------------------------------------------------------------
# Timeout policy: one retry at double the resolved deadline, no fallback
# ---------------------------------------------------------------------------


class _ScriptedCompletion:
    """A counted ``litellm.completion`` stand-in driven by a script.

    Each script item is either an exception instance (raised on that call) or a
    pre-built completion returned as-is.
    """

    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> Any:
        self.calls.append(dict(kwargs))
        item = self._script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _timeout_error() -> Exception:
    return litellm.exceptions.Timeout("turn deadline exceeded", model="m", llm_provider="p")


def _rate_limit_error() -> Exception:
    return litellm.exceptions.RateLimitError("rate limited", llm_provider="p", model="m")


def _deadline_request(seconds: int) -> ModelRequest:
    return _request().model_copy(update={"timeout_seconds": seconds})


def test_timeout_retries_once_at_double_the_deadline() -> None:
    """A timed-out attempt is retried once on the same shape at twice the deadline."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    fake = _ScriptedCompletion(
        [_timeout_error(), _fake_stream(content, {"prompt_tokens": 5, "completion_tokens": 2})]
    )
    with patch("litellm.completion", fake):
        response = LiteLLMModelClient().complete_structured(_deadline_request(600), HuntOutput)

    assert response.parsed.title == "Secret"
    assert [call["timeout"] for call in fake.calls] == [600, 1200]
    # The retry stays on the structured shape — the fallback does not fire.
    assert all("response_format" in call for call in fake.calls)


def test_two_timeouts_make_exactly_two_attempts() -> None:
    """A surviving timeout propagates after exactly two attempts, both structured."""
    fake = _ScriptedCompletion([_timeout_error(), _timeout_error()])
    with patch("litellm.completion", fake), pytest.raises(litellm.exceptions.Timeout):
        LiteLLMModelClient().complete_structured(_deadline_request(600), HuntOutput)

    assert len(fake.calls) == 2
    assert [call["timeout"] for call in fake.calls] == [600, 1200]
    # The unstructured fallback is not attempted on a timeout.
    assert all("response_format" in call for call in fake.calls)


def test_persistent_rate_limit_keeps_the_pre_change_attempt_count() -> None:
    """A persistent 429 still costs three attempts per shape, two shapes."""
    fake = _ScriptedCompletion([_rate_limit_error() for _ in range(6)])
    with patch("litellm.completion", fake), pytest.raises(litellm.exceptions.RateLimitError):
        LiteLLMModelClient(retry_base_seconds=0.0).complete_structured(
            _deadline_request(600), HuntOutput
        )

    assert len(fake.calls) == 6
    assert [call["timeout"] for call in fake.calls] == [600] * 6
    shapes = ["response_format" in call for call in fake.calls]
    assert shapes == [True, True, True, False, False, False]


# ---------------------------------------------------------------------------
# Streaming: aggregation, usage provenance, marked estimates
# ---------------------------------------------------------------------------


def test_streamed_content_chunks_aggregate_into_one_response() -> None:
    """Three content chunks aggregate into one ModelResponse with the concatenated content."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    chunks = [
        _chunk({"role": "assistant", "content": content[:7]}),
        _chunk({"content": content[7:17]}),
        _chunk({"content": content[17:]}),
        _chunk({}, finish_reason="stop"),
        _chunk({}, usage={"prompt_tokens": 9, "completion_tokens": 4}),
    ]
    fake = _ScriptedCompletion([chunks])
    with patch("litellm.completion", fake):
        response = LiteLLMModelClient().complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "Secret"
    assert response.parsed.hypothesis == "hardcoded"
    # One model call, and the dispatch asks for a stream carrying its usage chunk.
    assert len(fake.calls) == 1
    assert fake.calls[0]["stream"] is True
    assert fake.calls[0]["stream_options"] == {"include_usage": True}


def test_streamed_reasoning_deltas_aggregate_in_order() -> None:
    """Reasoning deltas aggregate in order on the one response the loop consumes."""
    from quarry_models.litellm_client import aggregate_stream_chunks

    chunks = [
        _chunk({"role": "assistant", "reasoning_content": "first, "}),
        _chunk({"reasoning_content": "second, "}),
        _chunk({"reasoning_content": "third"}),
        _chunk({"content": "answer"}),
        _chunk({}, finish_reason="stop"),
    ]
    aggregated, usage_estimated = aggregate_stream_chunks(
        chunks, messages=[{"role": "user", "content": "analyze"}]
    )

    message = aggregated.choices[0].message
    assert message.content == "answer"
    assert message.reasoning_content == "first, second, third"
    assert usage_estimated is True  # no usage chunk in the fake stream


def test_streamed_tool_call_deltas_assemble_whole_by_index() -> None:
    """Tool-call deltas assemble whole — id, name and arguments assembled by index."""
    from quarry_models.litellm_client import aggregate_stream_chunks

    chunks = [
        _chunk(
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "index": 0,
                        "id": "call_a",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": ""},
                    }
                ],
            }
        ),
        _chunk({"tool_calls": [{"index": 0, "function": {"arguments": '{"path": '}}]}),
        _chunk({"tool_calls": [{"index": 0, "function": {"arguments": '"a.txt"}'}}]}),
        _chunk(
            {
                "tool_calls": [
                    {
                        "index": 1,
                        "id": "call_b",
                        "type": "function",
                        "function": {"name": "grep", "arguments": '{"pattern": "x"}'},
                    }
                ]
            }
        ),
        _chunk({}, finish_reason="tool_calls"),
    ]
    aggregated, _ = aggregate_stream_chunks(
        chunks, messages=[{"role": "user", "content": "analyze"}]
    )

    tool_calls = aggregated.choices[0].message.tool_calls
    assert [(call.id, call.function.name, call.function.arguments) for call in tool_calls] == [
        ("call_a", "read_file", '{"path": "a.txt"}'),
        ("call_b", "grep", '{"pattern": "x"}'),
    ]


def test_streamed_usage_chunk_is_recorded_as_is_and_unmarked() -> None:
    """The stream's final usage chunk is the recorded usage, not marked estimated."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    chunks = _fake_stream(
        content, {"prompt_tokens": 41, "completion_tokens": 7, "total_tokens": 48}
    )
    with patch("litellm.completion", return_value=chunks):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert (response.token_input, response.token_output) == (41, 7)
    assert response.usage_estimated is False
    assert client.invocations[0].usage_estimated is False


def test_missing_usage_chunk_yields_a_marked_estimate() -> None:
    """No usage chunk: the estimate is counted on the aggregated content plus reasoning."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    reasoning = "weigh the evidence first"
    chunks = [
        _chunk({"role": "assistant", "reasoning_content": reasoning}),
        _chunk({"content": content}),
        _chunk({}, finish_reason="stop"),
    ]
    with patch("litellm.completion", return_value=chunks):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.usage_estimated is True
    assert client.invocations[0].usage_estimated is True
    assert response.token_input == litellm.token_counter(
        model=_DEFAULT_MODEL, messages=[{"role": "user", "content": "analyze"}]
    )
    assert response.token_output == litellm.token_counter(
        model=_DEFAULT_MODEL,
        text=content + reasoning,
        count_response_tokens=True,
    )


def test_zero_counter_on_non_empty_text_falls_back_to_the_char_heuristic() -> None:
    """A counter that yields zero never records a free turn; the heuristic supplies it."""
    from quarry_models.types import CHARS_PER_TOKEN

    content = json.dumps({"title": "x", "hypothesis": "y"})
    chunks = _fake_stream(content)
    with (
        patch("litellm.completion", return_value=chunks),
        patch("litellm.token_counter", return_value=0),
    ):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.usage_estimated is True
    assert response.token_output == len(content) // CHARS_PER_TOKEN
    assert response.token_input == len("analyze") // CHARS_PER_TOKEN
    assert response.token_output is not None and response.token_output > 0


def test_a_call_time_provider_error_keeps_the_pre_change_fallback() -> None:
    """A non-streaming provider error still falls back to the unstructured shape and parses."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    auth = litellm.exceptions.AuthenticationError(
        message="bad key", model=_DEFAULT_MODEL, llm_provider="anthropic"
    )
    fake = _ScriptedCompletion([auth, _fake_stream(content)])
    with patch("litellm.completion", fake):
        response = LiteLLMModelClient().complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "Secret"
    assert ["response_format" in call for call in fake.calls] == [True, False]


def test_a_mid_stream_error_propagates_without_a_shape_fallback() -> None:
    """An error raised while draining the stream burns the turn; it is not a shape probe."""
    error = litellm.exceptions.APIConnectionError(
        message="connection dropped", llm_provider="anthropic", model=_DEFAULT_MODEL
    )

    class _BrokenStream:
        def __init__(self) -> None:
            self.closed = False

        def __iter__(self) -> Iterator[Any]:
            return self

        def __next__(self) -> Any:
            raise error

        def close(self) -> None:
            self.closed = True

    broken = _BrokenStream()
    fake = _ScriptedCompletion([broken])
    with patch("litellm.completion", fake), pytest.raises(litellm.exceptions.APIConnectionError):
        LiteLLMModelClient().complete_structured(_request(), HuntOutput)

    assert len(fake.calls) == 1
    assert broken.closed is True


def _request_with_budget(budget: int) -> ModelRequest:
    """The shared request carrying an explicit output budget."""
    return _request().model_copy(update={"max_output_tokens": budget})


def test_request_without_an_override_carries_the_default_output_budget() -> None:
    """No override: the wire carries the shared 8192 budget and the record agrees."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    fake = _ScriptedCompletion([_fake_stream(content)])
    with patch("litellm.completion", fake):
        client = LiteLLMModelClient()
        client.complete_structured(_request(), HuntOutput)

    assert fake.calls[0]["max_tokens"] == DEFAULT_MAX_OUTPUT_TOKENS
    assert client.invocations[0].max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


def test_per_role_output_budget_override_reaches_the_wire_and_the_record() -> None:
    """An explicit budget replaces the default on the request and the record."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    fake = _ScriptedCompletion([_fake_stream(content)])
    with patch("litellm.completion", fake):
        client = LiteLLMModelClient()
        client.complete_structured(_request_with_budget(2048), HuntOutput)

    assert fake.calls[0]["max_tokens"] == 2048
    assert client.invocations[0].max_output_tokens == 2048


def test_output_budget_rides_the_unstructured_fallback_shape() -> None:
    """The budget is a bound, not an option: it survives the fallback shape."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    auth = litellm.exceptions.AuthenticationError(
        message="bad key", model=_DEFAULT_MODEL, llm_provider="anthropic"
    )
    fake = _ScriptedCompletion([auth, _fake_stream(content)])
    with patch("litellm.completion", fake):
        client = LiteLLMModelClient()
        client.complete_structured(_request(), HuntOutput)

    assert [call.get("max_tokens") for call in fake.calls] == [
        DEFAULT_MAX_OUTPUT_TOKENS,
        DEFAULT_MAX_OUTPUT_TOKENS,
    ]
    assert ["response_format" in call for call in fake.calls] == [True, False]
    assert client.invocations[0].max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


def test_reasoning_within_the_budget_returns_parsed() -> None:
    """A reasoning-heavy turn that finishes inside the budget parses and is recorded."""
    content = json.dumps({"title": "x", "hypothesis": "y"})
    usage = {"prompt_tokens": 900, "completion_tokens": 4260}
    with patch("litellm.completion", return_value=_fake_stream(content, usage)):
        client = LiteLLMModelClient()
        response = client.complete_structured(_request(), HuntOutput)

    assert response.parsed.title == "x"
    record = client.invocations[0]
    assert record.outcome == "parsed"
    assert record.token_output == 4260
    assert record.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


def test_reasoning_that_exhausts_the_budget_returns_truncated_and_marked() -> None:
    """A completion cut at the budget is recorded truncated, never unrecorded."""
    usage = {"prompt_tokens": 900, "completion_tokens": 8192}
    for cut_content in ("", '{"title": "x", "hypoth'):
        with patch(
            "litellm.completion",
            return_value=_fake_stream(cut_content, usage, finish_reason="length"),
        ):
            client = LiteLLMModelClient()
            with pytest.raises(ValueError):
                client.complete_structured(_request(), HuntOutput)

        assert len(client.invocations) == 1
        record = client.invocations[0]
        assert record.outcome == "truncated"
        assert record.finish_reason == "length"
        assert record.token_output == 8192
        assert record.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


def test_a_provider_error_record_carries_the_output_budget() -> None:
    """Both shape failures leave records carrying the budget the request named."""
    auth = litellm.exceptions.AuthenticationError(
        message="bad key", model=_DEFAULT_MODEL, llm_provider="anthropic"
    )
    fake = _ScriptedCompletion([auth, auth])
    client = LiteLLMModelClient()
    with patch("litellm.completion", fake), pytest.raises(litellm.exceptions.AuthenticationError):
        client.complete_structured(_request_with_budget(2048), HuntOutput)

    assert [record.outcome for record in client.invocations] == [
        "provider_error",
        "provider_error",
    ]
    assert [record.max_output_tokens for record in client.invocations] == [2048, 2048]


# ---------------------------------------------------------------------------
# Streaming deadlines: idle between chunks, total per attempt, abort and close
# ---------------------------------------------------------------------------


class _RecordingStream:
    """A wrapping iterator that records its close and hands out *chunks*."""

    def __init__(self, chunks: Iterable[Any]) -> None:
        self.closed = False
        self._chunks = iter(chunks)

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        return next(self._chunks)

    def close(self) -> None:
        self.closed = True


class _StallingStream:
    """A stream that yields its first chunk, then nothing until it is closed.

    The wait is bounded so an implementation that never closes it fails the test
    instead of hanging the suite.
    """

    def __init__(self, release_timeout: float = 5.0) -> None:
        self.closed = False
        self._timeout = release_timeout
        self._started = False
        self._closed = threading.Event()

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        if not self._started:
            self._started = True
            return _chunk({"role": "assistant", "content": "x"})
        self._closed.wait(timeout=self._timeout)
        raise StopIteration

    def close(self) -> None:
        self.closed = True
        self._closed.set()


class _EndlessStream:
    """A stream that keeps producing chunks until it is closed (or capped)."""

    def __init__(self, interval: float = 0.01, max_chunks: int = 1000) -> None:
        self.closed = False
        self._interval = interval
        self._max_chunks = max_chunks
        self._yielded = 0
        self._closed = threading.Event()

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        if self._closed.wait(timeout=self._interval) or self._yielded >= self._max_chunks:
            raise StopIteration
        self._yielded += 1
        return _chunk({"role": "assistant", "content": "x"})

    def close(self) -> None:
        self.closed = True
        self._closed.set()


class _LateFirstChunkStream:
    """A buffering provider: the first chunk arrives after *delay* seconds."""

    def __init__(self, delay: float, rest: Iterable[Any]) -> None:
        self.closed = False
        self._delay = delay
        self._rest = iter(rest)
        self._first = True

    def __iter__(self) -> Iterator[Any]:
        return self

    def __next__(self) -> Any:
        if self._first:
            self._first = False
            time.sleep(self._delay)
        return next(self._rest)

    def close(self) -> None:
        self.closed = True


class _StreamFactory:
    """A counted ``litellm.completion`` stand-in that builds a fresh stream per call."""

    def __init__(self, make: Callable[[], Any]) -> None:
        self._make = make
        self.calls: list[dict[str, Any]] = []
        self.streams: list[Any] = []

    def __call__(self, **kwargs: Any) -> Any:
        self.calls.append(dict(kwargs))
        stream = self._make()
        self.streams.append(stream)
        return stream


def _timed_request(*, total: int, idle: int) -> ModelRequest:
    """The shared request carrying both resolved deadlines."""
    return _request().model_copy(
        update={"timeout_seconds": total, "stream_idle_timeout_seconds": idle}
    )


def test_a_stream_finishing_inside_both_deadlines_returns_and_closes() -> None:
    """A stream that keeps producing and finishes returns normally, closed."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    stream = _RecordingStream(_fake_stream(content, {"prompt_tokens": 7, "completion_tokens": 3}))
    with patch("litellm.completion", return_value=stream):
        response = LiteLLMModelClient().complete_structured(
            _timed_request(total=30, idle=30), HuntOutput
        )

    assert response.parsed.title == "Secret"
    assert stream.closed


def test_idle_silence_aborts_the_stream_and_closes_it() -> None:
    """Silence past the idle deadline aborts, closes, and fails as a timeout."""
    factory = _StreamFactory(_StallingStream)
    with (
        patch("litellm.completion", factory),
        pytest.raises(litellm.exceptions.Timeout) as caught,
    ):
        LiteLLMModelClient().complete_structured(_timed_request(total=60, idle=1), HuntOutput)

    assert "idle" in str(caught.value)
    # The deadline failure entered the timeout policy: one retry at doubled total.
    assert [call["timeout"] for call in factory.calls] == [60, 120]
    assert len(factory.streams) == 2
    assert all(stream.closed for stream in factory.streams)
    # The reader joined: no stream reader is left blocked after the abort.
    assert not any(
        thread.name == "model-stream-reader" and thread.is_alive()
        for thread in threading.enumerate()
    )


def test_a_producing_stream_aborts_at_the_total_deadline() -> None:
    """A stream still producing at the total deadline is aborted and closed."""
    factory = _StreamFactory(_EndlessStream)
    with (
        patch("litellm.completion", factory),
        pytest.raises(litellm.exceptions.Timeout) as caught,
    ):
        LiteLLMModelClient().complete_structured(_timed_request(total=1, idle=60), HuntOutput)

    assert "total" in str(caught.value)
    assert [call["timeout"] for call in factory.calls] == [1, 2]
    assert all(stream.closed for stream in factory.streams)


def test_time_to_first_chunk_is_bounded_by_the_total_deadline_only() -> None:
    """Before the first chunk, a pause longer than the idle deadline does not fire it."""
    content = json.dumps({"title": "Secret", "hypothesis": "hardcoded"})
    rest = _fake_stream(content, {"prompt_tokens": 4, "completion_tokens": 2})
    stream = _LateFirstChunkStream(1.5, rest)
    with patch("litellm.completion", return_value=stream):
        response = LiteLLMModelClient().complete_structured(
            _timed_request(total=30, idle=1), HuntOutput
        )

    assert response.parsed.title == "Secret"
    assert stream.closed


def test_the_retry_attempt_keeps_the_idle_deadline() -> None:
    """The doubled retry keeps the resolved idle deadline, so its silence still aborts."""
    factory = _StreamFactory(_StallingStream)
    with (
        patch("litellm.completion", factory),
        pytest.raises(litellm.exceptions.Timeout) as caught,
    ):
        LiteLLMModelClient().complete_structured(_timed_request(total=60, idle=2), HuntOutput)

    assert "idle" in str(caught.value)
    assert [call["timeout"] for call in factory.calls] == [60, 120]
    assert len(factory.streams) == 2
