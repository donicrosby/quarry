"""Tests: write_target_input — bytes in, quarantined artifact out, nothing run.

Pins the crash-input-proof write tool: prove-only (a refusal is recorded by the
loop), text and base64 content, the size cap, the quarantine properties, the
tool result shape, and that the tool spawns nothing and writes nothing into the
scanned repository.
"""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from quarry_artifacts.local import LocalArtifactStore
from quarry_models.loop import ToolCallRequest, run_agent_loop
from quarry_models.types import BudgetSpec
from quarry_tools.errors import UnauthorizedToolError
from quarry_tools.runner import ToolRunner
from quarry_tools.target_input_tool import WriteTargetInputTool

_PAYLOAD = b"\x00\x01binary\xffpayload"


def _tool(tmp_path: Path, *, max_bytes: int | None = None) -> tuple[WriteTargetInputTool, str]:
    root = str(tmp_path / "artifacts")
    tool = WriteTargetInputTool(
        store=LocalArtifactStore(root),
        scan_id="scan-1",
        candidate_finding_id="cf-1",
        max_bytes=max_bytes,
    )
    return tool, root


def _runner(tool: WriteTargetInputTool, repo: Path, role: str = "prove") -> ToolRunner:
    return ToolRunner(repo_root=repo, role=role, registry={tool.name: tool})


def test_text_content_is_stored_as_a_quarantined_artifact(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    record = _runner(tool, repo).run(tool.name, {"encoding": "text", "content": "AAAA"})
    result = json.loads(record.output)

    assert result["artifact_id"]
    assert len(result["sha256"]) == 64
    assert result["size_bytes"] == 4
    store = LocalArtifactStore(root)
    ref = tool.written[0]
    assert store.get_bytes(ref) == b"AAAA"
    assert ref.kind.value == "target_input"
    assert ref.metadata.get("quarantined") is True
    # Nothing was written into the scanned repository.
    assert list(repo.iterdir()) == []


def test_base64_content_is_decoded_to_raw_bytes(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode()
    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": encoded})
    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == _PAYLOAD


def test_an_oversized_input_is_refused_with_no_artifact(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path, max_bytes=4)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match="cap is 4 bytes"):
        _runner(tool, repo).run(tool.name, {"encoding": "text", "content": "12345"})
    assert tool.written == []


def test_an_undecodable_input_is_refused_with_no_artifact(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match="not valid base64"):
        _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": "!!!not base64!!!"})
    assert tool.written == []


def test_an_unknown_encoding_is_refused(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    with pytest.raises(ValueError, match="encoding must be one of"):
        tool.run({"encoding": "hex", "content": "00ff"}, tmp_path)


def test_another_role_is_refused_before_any_store_write(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(UnauthorizedToolError, match="prove"):
        _runner(tool, repo, role="hunt").run(tool.name, {"encoding": "text", "content": "AAAA"})
    assert tool.written == []


class _Turn(BaseModel):
    done: bool = False
    tool_calls: list[ToolCallRequest] = []


class _ScriptedClient:
    """Returns one canned response per call; records every request."""

    def __init__(self, responses: list[BaseModel], *, stop_after: int = 2) -> None:
        self._responses = list(responses)
        self._stop_after = stop_after
        self.requests: list[Any] = []
        self.invocations: list[Any] = []

    def complete_structured(self, request: Any, response_model: type[Any]) -> Any:
        self.requests.append(request)
        payload = self._responses.pop(0) if self._responses else response_model(done=True)
        return type("Resp", (), {"parsed": response_model.model_validate(payload.model_dump())})()


def test_a_refused_call_is_recorded_by_the_agent_loop(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    client = _ScriptedClient(
        [
            _Turn(
                done=False,
                tool_calls=[
                    ToolCallRequest(
                        tool="write_target_input",
                        inputs={"encoding": "text", "content": "AAAA"},
                    )
                ],
            )
        ]
    )
    result = run_agent_loop(
        client=client,
        role="hunt",
        agent_kind="hunt",
        system_prompt="system",
        initial_user_message="go",
        runner=_runner(tool, repo, role="hunt"),
        budget_spec=BudgetSpec(max_cost_usd=10.0),
        response_model=_Turn,
        max_iterations=2,
    )
    assert result.unauthorized_tool_denials == ["write_target_input"]
    assert tool.written == []


def test_the_tool_spawns_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    def _no_spawn(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("write_target_input must not spawn a process")

    monkeypatch.setattr(subprocess, "run", _no_spawn)
    _runner(tool, repo).run(tool.name, {"encoding": "text", "content": "AAAA"})
