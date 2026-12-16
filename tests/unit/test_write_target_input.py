"""Tests: write_target_input — bytes in, quarantined artifact out, nothing run.

Pins the crash-input-proof write tool: prove-only (a refusal is recorded by the
loop), text, base64 and hex content, the size cap, the quarantine properties, the
tool result shape, and that the tool spawns nothing and writes nothing into the
scanned repository.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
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
    assert ref.sha256 == hashlib.sha256(b"AAAA").hexdigest()
    assert result["sha256"] == ref.sha256
    assert ref.kind.value == "target_input"
    assert ref.metadata.get("quarantined") is True
    # Nothing was written into the scanned repository.
    assert list(repo.iterdir()) == []


def test_base64_content_is_decoded_to_raw_bytes(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode()
    record = _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": encoded})
    result = json.loads(record.output)
    ref = tool.written[0]
    assert LocalArtifactStore(root).get_bytes(ref) == _PAYLOAD
    assert ref.sha256 == hashlib.sha256(_PAYLOAD).hexdigest()
    assert result["sha256"] == ref.sha256


def test_hex_content_is_decoded_to_exact_bytes_with_sha256(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    record = _runner(tool, repo).run(tool.name, {"encoding": "hex", "content": "00ff 10"})

    result = json.loads(record.output)
    ref = tool.written[0]
    expected = b"\x00\xff\x10"
    assert LocalArtifactStore(root).get_bytes(ref) == expected
    assert ref.sha256 == hashlib.sha256(expected).hexdigest()
    assert result["sha256"] == ref.sha256


def test_base64_with_a_trailing_newline_is_decoded_exactly(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode() + "\n"

    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": encoded})

    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == _PAYLOAD


def test_non_alphabet_base64_characters_are_stripped(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode()

    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": f"!{encoded}?"})

    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == _PAYLOAD


def test_fenced_base64_is_decoded_exactly(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode()
    fenced = f"```base64\n{encoded}\n```"

    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": fenced})

    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == _PAYLOAD


def test_base64_with_one_missing_padding_character_is_completed(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    encoded = base64.b64encode(_PAYLOAD).decode()
    assert encoded.endswith("==")

    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": encoded[:-1]})

    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == _PAYLOAD


@pytest.mark.parametrize(
    ("character", "length", "should_refuse"),
    [
        ("A", 5, True),
        ("A", 6, False),
        ("A", 7, False),
        ("/", 5, True),
        ("/", 6, False),
        ("/", 7, False),
    ],
)
def test_uniform_base64_runs_follow_padding_rules_without_repair(
    tmp_path: Path, character: str, length: int, should_refuse: bool
) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    content = character * length

    if should_refuse:
        with pytest.raises(ValueError, match="likely lost.*use encoding 'hex'"):
            _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": content})
        assert tool.written == []
        return

    expected = binascii.a2b_base64(content + "=" * (-length % 4))
    _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": content})
    assert LocalArtifactStore(str(tmp_path / "artifacts")).get_bytes(tool.written[0]) == expected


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
        _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": "AAAA="})
    assert tool.written == []


def test_raw_binary_as_base64_is_refused_with_an_actionable_fix(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(ValueError, match="raw bytes.*encoding 'text' or 'hex'"):
        _runner(tool, repo).run(tool.name, {"encoding": "base64", "content": "\x00A\xff"})

    assert tool.written == []


def test_hex_whitespace_is_removed_without_changing_the_bytes(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    _runner(tool, repo).run(tool.name, {"encoding": "hex", "content": " 00\nFF\t10 "})

    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == b"\x00\xff\x10"


def test_odd_length_hex_is_refused_with_its_digit_count(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)

    with pytest.raises(ValueError, match="has 3 digits, an odd number"):
        tool.run({"encoding": "hex", "content": "00f"}, tmp_path)

    assert tool.written == []


def test_non_hex_character_is_named_and_refused(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)

    with pytest.raises(ValueError, match="character 'g'.*only 0-9 and a-f"):
        tool.run({"encoding": "hex", "content": "00g0"}, tmp_path)

    assert tool.written == []


def test_an_unknown_encoding_is_refused(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    with pytest.raises(ValueError, match="encoding must be one of"):
        tool.run({"encoding": "binary", "content": "00ff"}, tmp_path)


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
