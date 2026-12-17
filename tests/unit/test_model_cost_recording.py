"""Tests for model-call recording and legacy cost accounting."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel

from quarry.schemas import ModelInvocation, utc_now
from quarry_models.litellm_client import LiteLLMModelClient
from quarry_models.loop import run_agent_loop
from quarry_models.mock_client import MockModelClient
from quarry_models.types import (
    BudgetSpec,
    EmptyModelContentError,
    ModelMessage,
    ModelRequest,
)
from quarry_tools.builtins import BUILTIN_REGISTRY
from quarry_tools.runner import ToolRunner

_DEFAULT_MODEL = "anthropic/claude-opus-4-8"


class HuntOutput(BaseModel):
    title: str
    hypothesis: str


class _DummyAnswer(BaseModel):
    result: str = "ok"
    tool_calls: list[Any] = []


def _request() -> ModelRequest:
    return ModelRequest(
        task_name="hunt-secrets",
        scan_id="scan-1",
        role="hunt",
        template_sha256="d" * 64,
        system_prompt_hash="e" * 64,
        messages=[ModelMessage(role="user", content="analyze")],
    )


def _chunk(
    delta: dict[str, Any],
    *,
    model: str = _DEFAULT_MODEL,
    finish_reason: str | None = None,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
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


def _completion_from_stream(
    content: str,
    *,
    finish_reason: str,
    usage: dict[str, Any] | None = None,
    response_cost: float | None = None,
) -> Any:
    from types import SimpleNamespace

    hidden = {"response_cost": response_cost} if response_cost is not None else {}
    return SimpleNamespace(
        choices=[
            SimpleNamespace(message=SimpleNamespace(content=content), finish_reason=finish_reason)
        ],
        usage=usage,
        _hidden_params=hidden,
    )


def _stream(content: str, usage: dict[str, Any], finish_reason: str = "stop") -> list[Any]:
    return [
        _chunk({"role": "assistant", "content": content}),
        _chunk({}, finish_reason=finish_reason),
        _chunk({}, usage=usage),
    ]


# H1: a reply that PARSES but was cut at the budget is marked truncated and raised,
# with its tokens and cost on the record — never silently used as a parsed answer.
def test_parseable_reply_cut_at_budget_is_truncated_with_cost(tmp_path: Any) -> None:
    usage = {"prompt_tokens": 80, "completion_tokens": 7000}
    content = json.dumps({"title": "x", "hypothesis": "y"})
    completion = _completion_from_stream(
        content, finish_reason="length", usage=usage, response_cost=0.2
    )
    client = LiteLLMModelClient()
    with (
        patch("litellm.completion", return_value=_stream(content, usage, "length")),
        patch("litellm.stream_chunk_builder", return_value=completion),
        pytest.raises(EmptyModelContentError),
    ):
        client.complete_structured(_request(), HuntOutput)
    assert len(client.invocations) == 1
    inv = client.invocations[0]
    assert inv.outcome == "truncated"
    assert inv.finish_reason == "length"
    assert inv.estimated_cost == 0.2
    assert (inv.token_input, inv.token_output) == (80, 7000)


# H2: both timeout attempts dead — one provider_error record per paid attempt.
def test_double_timeout_leaves_one_provider_error_record_per_attempt() -> None:
    from litellm.exceptions import Timeout

    calls = 0

    def completion(**kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        raise Timeout(message="timeout", model="test", llm_provider="test")

    client = LiteLLMModelClient()
    with (
        patch("litellm.completion", side_effect=completion),
        pytest.raises(Timeout),
    ):
        client.complete_structured(_request(), HuntOutput)
    assert calls == 2
    assert len(client.invocations) == 2
    for inv in client.invocations:
        assert inv.outcome == "provider_error"
        assert inv.token_input == 0
        assert inv.token_output == 0
        assert inv.estimated_cost is None


# H3: a stream that yields no chunks still records the call.
def test_empty_stream_records_a_provider_error() -> None:
    client = LiteLLMModelClient()
    with (
        patch("litellm.completion", return_value=iter([])),
        pytest.raises(ValueError),
    ):
        client.complete_structured(_request(), HuntOutput)
    assert len(client.invocations) == 1
    assert client.invocations[0].outcome == "provider_error"


# H4: a call-time failure whose priced record reaches the cap halts budget_exceeded
# in the generic-exception branch — before the iteration burns.
class _PricedCrashClient(MockModelClient):
    def __init__(self, cost: float) -> None:
        super().__init__(default=_DummyAnswer(result="done"))
        self._cost = cost
        self.calls = 0

    def complete_structured(self, request: ModelRequest, response_model: type[Any]) -> Any:
        self.calls += 1
        self.invocations.append(
            ModelInvocation(
                id=f"inv-{self.calls}",
                scan_id=request.scan_id,
                workspace_id="local",
                task_name=request.task_name,
                role=request.role,
                provider="mock",
                model="mock",
                estimated_cost=self._cost,
                created_at=utc_now(),
            )
        )
        raise RuntimeError("provider socket died")


def test_legacy_client_provider_error_cost_counted_once(tmp_path: Any) -> None:
    result = run_agent_loop(
        client=_LegacyErrorClient(),  # type: ignore[arg-type]
        role="hunt",
        agent_kind="hunt",
        system_prompt="sys",
        initial_user_message="analyze",
        runner=ToolRunner(repo_root=tmp_path, role="recon", registry=BUILTIN_REGISTRY),
        response_model=_DummyAnswer,
        max_iterations=1,
        cost_per_iteration=0.5,
        budget_spec=BudgetSpec(max_cost_usd=10.0),
    )
    assert result.total_cost == 0.5
    assert result.stop_reason == "max_iterations"


def test_legacy_client_budget_cut_counts_turn_cost_once(tmp_path: Any) -> None:
    client = _LegacyClient()
    client.set_default(
        _DummyAnswer(result="pending", tool_calls=[{"tool": "list_dir", "inputs": {"path": "."}}])
    )
    result = run_agent_loop(
        client=client,
        role="hunt",
        agent_kind="hunt",
        system_prompt="sys",
        initial_user_message="analyze",
        runner=ToolRunner(repo_root=tmp_path, role="recon", registry=BUILTIN_REGISTRY),
        response_model=_DummyAnswer,
        max_iterations=3,
        cost_per_iteration=0.5,
        budget_spec=BudgetSpec(max_cost_usd=0.5),
    )
    assert result.total_cost == 0.5
    assert result.stop_reason == "budget_exceeded"


# F1: a guard exit is still an exit — the current call's cost lands before the
# guard runs, so the budget cap sees the billed turn exactly once.
class _WrongShape(BaseModel):
    unexpected: str = "x"


class _LegacySchemaMismatchClient:
    """A legacy client whose parsed reply is not the requested model."""

    def __init__(self) -> None:
        self._inner = MockModelClient(default=_WrongShape())

    def complete_structured(self, request: ModelRequest, response_model: type[Any]) -> Any:
        return self._inner.complete_structured(request, _WrongShape)


def test_legacy_client_guard_exit_counts_turn_cost_once(tmp_path: Any) -> None:
    result = run_agent_loop(
        client=_LegacySchemaMismatchClient(),
        role="hunt",
        agent_kind="hunt",
        system_prompt="sys",
        initial_user_message="analyze",
        runner=ToolRunner(repo_root=tmp_path, role="recon", registry=BUILTIN_REGISTRY),
        response_model=_DummyAnswer,
        max_iterations=2,
        cost_per_iteration=0.5,
        budget_spec=BudgetSpec(max_cost_usd=10.0),
    )
    assert result.stop_reason == "guard_triggered"
    assert result.total_cost == 0.5, f"guard exit dropped the turn cost: {result.total_cost} != 0.5"


def test_provider_error_cost_halt_in_generic_branch(tmp_path: Any) -> None:
    client = _PricedCrashClient(0.05)
    result = run_agent_loop(
        client=client,
        role="hunt",
        agent_kind="hunt",
        system_prompt="sys",
        initial_user_message="analyze",
        runner=ToolRunner(repo_root=tmp_path, role="recon", registry=BUILTIN_REGISTRY),
        response_model=_DummyAnswer,
        max_iterations=3,
        budget_spec=BudgetSpec(max_cost_usd=0.01),
    )
    assert result.stop_reason == "budget_exceeded"
    assert client.calls == 1
    assert result.total_cost == 0.05


# H5: a client without invocation records keeps today's accounting —
# cost_per_iteration + response cost, exactly once per successful turn.
class _LegacyClient:
    """The pre-recording client shape: no `invocations` attribute."""

    def __init__(self) -> None:
        self._inner = MockModelClient(default=_DummyAnswer(result="done"))

    def complete_structured(self, request: ModelRequest, response_model: type[Any]) -> Any:
        return self._inner.complete_structured(request, response_model)

    def set_default(self, answer: _DummyAnswer) -> None:
        self._inner = MockModelClient(default=answer)


class _LegacyErrorClient:
    """A legacy client that fails before returning a response."""

    def complete_structured(self, request: ModelRequest, response_model: type[Any]) -> Any:
        raise RuntimeError("provider socket died")


def test_legacy_client_cost_counted_once_per_turn(tmp_path: Any) -> None:
    client = _LegacyClient()
    result = run_agent_loop(
        client=client,
        role="hunt",
        agent_kind="hunt",
        system_prompt="sys",
        initial_user_message="analyze",
        runner=ToolRunner(repo_root=tmp_path, role="recon", registry=BUILTIN_REGISTRY),
        response_model=_DummyAnswer,
        max_iterations=2,
        cost_per_iteration=0.5,
        budget_spec=BudgetSpec(max_cost_usd=10.0),
    )
    assert result.stop_reason == "final_answer"
    assert result.total_cost == 0.5, (
        f"legacy client cost double-counted: {result.total_cost} != 0.5"
    )
