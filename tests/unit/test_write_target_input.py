"""Tests: write_target_input — bytes in, quarantined artifact out, nothing run.

Pins the crash-input-proof write tool: prove-only (a refusal is recorded by the
loop), text, base64, hex and parts content, the size cap, the quarantine properties,
the tool result shape, and that the tool spawns nothing and writes nothing into the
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
from pydantic import BaseModel, ValidationError

from quarry.config import QuarrySettings
from quarry_artifacts.local import LocalArtifactStore
from quarry_models.loop import ToolCallRequest, run_agent_loop
from quarry_models.types import BudgetSpec
from quarry_tools.errors import UnauthorizedToolError
from quarry_tools.runner import ToolRunner
from quarry_tools.target_input_tool import TargetInputRepeatPart, WriteTargetInputTool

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
        with pytest.raises(ValueError, match="likely lost.*declare the run in.*use encoding 'hex'"):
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

    with pytest.raises(ValueError, match="raw bytes.*encoding 'text', 'hex' or 'parts'"):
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


def _assert_nothing_stored(tool: WriteTargetInputTool, root: str) -> None:
    assert tool.written == []
    root_path = Path(root)
    assert not root_path.exists() or not any(path.is_file() for path in root_path.rglob("*"))


def test_parts_expand_hex_repeat_and_text_tail_to_exact_bytes_with_sha256(
    tmp_path: Path,
) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    expected = b"\x7fELF\x02\x01\x01" + (b"\x00" * 16) + b"PAYLOAD"

    record = _runner(tool, repo).run(
        tool.name,
        {
            "encoding": "parts",
            "content_parts": [
                {"kind": "hex", "data": "7f 45 4c 46 02 01 01"},
                {"kind": "repeat", "byte": 0, "count": 16},
                {"kind": "text", "text": "PAYLOAD"},
            ],
        },
    )
    result = json.loads(record.output)

    assert result["size_bytes"] == len(expected)
    assert result["sha256"] == hashlib.sha256(expected).hexdigest()
    ref = tool.written[0]
    assert LocalArtifactStore(root).get_bytes(ref) == expected
    assert ref.sha256 == result["sha256"]
    assert ref.metadata.get("quarantined") is True
    assert list(repo.iterdir()) == []


def test_parts_uniform_run_is_stored_exactly_from_a_declared_count(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    expected = b"A" * 4096

    record = _runner(tool, repo).run(
        tool.name,
        {
            "encoding": "parts",
            "content_parts": [{"kind": "repeat", "byte": 65, "count": 4096}],
        },
    )
    result = json.loads(record.output)

    assert result["size_bytes"] == 4096
    assert LocalArtifactStore(root).get_bytes(tool.written[0]) == expected
    assert result["sha256"] == hashlib.sha256(expected).hexdigest()


def test_parts_input_schema_declares_the_closed_three_kind_vocabulary() -> None:
    schema = WriteTargetInputTool.input_schema
    assert "parts" in schema["properties"]["encoding"]["enum"]
    assert schema["required"] == ["encoding"]
    parts_schema = schema["properties"]["content_parts"]
    variants = parts_schema["items"]["oneOf"]
    by_kind = {variant["properties"]["kind"]["const"]: variant for variant in variants}
    assert set(by_kind) == {"hex", "repeat", "text"}
    assert all(variant["additionalProperties"] is False for variant in variants)
    repeat_props = by_kind["repeat"]["properties"]
    assert repeat_props["byte"]["minimum"] == 0
    assert repeat_props["byte"]["maximum"] == 255
    assert repeat_props["count"]["minimum"] == 1


def test_an_unknown_part_kind_is_refused_before_storage(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()

    with pytest.raises(ValueError, match=r"parts\[0\].*unknown kind.*'bogus'.*nothing was stored"):
        _runner(tool, repo).run(
            tool.name,
            {
                "encoding": "parts",
                "content_parts": [{"kind": "bogus", "data": "00"}],
            },
        )
    _assert_nothing_stored(tool, root)


def test_a_repeat_count_of_zero_is_refused_naming_the_count(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="count"):
        TargetInputRepeatPart.model_validate({"kind": "repeat", "byte": 65, "count": 0})

    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match=r"parts\[0\].*count.*>= 1.*0.*nothing was stored"):
        _runner(tool, repo).run(
            tool.name,
            {
                "encoding": "parts",
                "content_parts": [{"kind": "repeat", "byte": 65, "count": 0}],
            },
        )
    _assert_nothing_stored(tool, root)


def test_a_repeat_byte_outside_0_to_255_is_refused(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    for bad_byte in (-1, 256):
        with pytest.raises(ValueError, match=r"parts\[0\].*byte.*0\.\.255.*nothing was stored"):
            _runner(tool, repo).run(
                tool.name,
                {
                    "encoding": "parts",
                    "content_parts": [{"kind": "repeat", "byte": bad_byte, "count": 4}],
                },
            )
    _assert_nothing_stored(tool, root)


def test_an_empty_parts_list_is_refused(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    empty_cases: list[dict[str, Any]] = [
        {"encoding": "parts", "content_parts": []},
        {"encoding": "parts"},
    ]
    for inputs in empty_cases:
        with pytest.raises(ValueError, match=r"parts.*empty.*nothing was stored"):
            _runner(tool, repo).run(tool.name, inputs)
    _assert_nothing_stored(tool, root)


def test_an_odd_hex_fragment_is_refused_naming_the_part(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(
        ValueError, match=r"parts\[1\].*3 digits, an odd number.*nothing was stored"
    ):
        _runner(tool, repo).run(
            tool.name,
            {
                "encoding": "parts",
                "content_parts": [
                    {"kind": "text", "text": "OK"},
                    {"kind": "hex", "data": "abc"},
                ],
            },
        )
    _assert_nothing_stored(tool, root)


def test_a_non_hex_character_in_a_fragment_is_refused_naming_the_part(
    tmp_path: Path,
) -> None:
    tool, root = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(ValueError, match=r"parts\[0\].*non-hex character 'z'.*nothing was stored"):
        _runner(tool, repo).run(
            tool.name,
            {
                "encoding": "parts",
                "content_parts": [{"kind": "hex", "data": "00zz"}],
            },
        )
    _assert_nothing_stored(tool, root)


def test_an_over_cap_parts_expansion_is_refused_without_allocating(tmp_path: Path) -> None:
    tool, root = _tool(tmp_path, max_bytes=1024)
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(
        ValueError,
        match=r"10000006 bytes.*exceeds the 1024-byte.*nothing was stored",
    ):
        _runner(tool, repo).run(
            tool.name,
            {
                "encoding": "parts",
                "content_parts": [
                    {"kind": "hex", "data": "4142"},
                    {"kind": "repeat", "byte": 65, "count": 10_000_000},
                    {"kind": "text", "text": "tail"},
                ],
            },
        )
    _assert_nothing_stored(tool, root)

    cap = QuarrySettings().quarantine_max_target_input_bytes
    default_tool, default_root = _tool(tmp_path / "default")
    with pytest.raises(ValueError, match=rf"{1 << 32} bytes.*{cap}-byte"):
        _runner(default_tool, repo).run(
            default_tool.name,
            {
                "encoding": "parts",
                "content_parts": [{"kind": "repeat", "byte": 65, "count": 1 << 32}],
            },
        )
    _assert_nothing_stored(default_tool, default_root)


def test_base64_run_slip_and_unknown_encoding_errors_point_at_parts(tmp_path: Path) -> None:
    tool, _ = _tool(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    runner = _runner(tool, repo)

    with pytest.raises(ValueError, match="likely lost.*declare the run in.*'parts'"):
        runner.run(tool.name, {"encoding": "base64", "content": "A" * 101})

    with pytest.raises(ValueError, match="encoding must be one of.*'parts'"):
        runner.run(tool.name, {"encoding": "base32", "content": "AAAA"})
