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
import struct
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
    elf_header = _canonical_elf64_core()
    expected = elf_header + (b"\x00" * 16) + b"PAYLOAD"

    record = _runner(tool, repo).run(
        tool.name,
        {
            "encoding": "parts",
            "content_parts": [
                {"kind": "hex", "data": elf_header.hex()},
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


# ---------------------------------------------------------------------------
# Structural sanity checks: bounded, magic-keyed, refuse and never repair
# ---------------------------------------------------------------------------


@pytest.fixture
def store(tmp_path: Path) -> LocalArtifactStore:
    return LocalArtifactStore(str(tmp_path / "artifacts"))


def _canonical_elf64_core() -> bytes:
    """A canonical 64-byte little-endian ELF64 ET_CORE header with no tables."""
    header = b"\x7fELF" + struct.pack(
        "<BBBBB7sHHIQQQIHHHHHH",
        2,  # EI_CLASS: ELFCLASS64
        1,  # EI_DATA: ELFDATA2LSB
        1,  # EI_VERSION: EV_CURRENT
        0,  # EI_OSABI
        0,  # EI_ABIVERSION
        b"\x00" * 7,  # EI_PAD
        4,  # e_type: ET_CORE
        62,  # e_machine: EM_X86_64
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    assert len(header) == 64
    return header


def _elf32_big_endian_arm_exec() -> bytes:
    """A canonical 52-byte big-endian ELF32 ET_EXEC header for ARM."""
    header = b"\x7fELF" + struct.pack(
        ">BBBBB7sHHIIIIIHHHHHH",
        1,  # EI_CLASS: ELFCLASS32
        2,  # EI_DATA: ELFDATA2MSB
        1,  # EI_VERSION: EV_CURRENT
        0,  # EI_OSABI
        0,  # EI_ABIVERSION
        b"\x00" * 7,  # EI_PAD
        2,  # e_type: ET_EXEC
        40,  # e_machine: EM_ARM
        1,  # e_version
        0x10000,  # e_entry
        0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        52,  # e_ehsize
        32,  # e_phentsize
        0,  # e_phnum
        40,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    assert len(header) == 52
    return header


def _measured_shifted_elf_head() -> bytes:
    """The measured broken ELF head: one extra ident pad byte shifts e_type to 768."""
    head = bytes.fromhex("7f454c46" + "020101" + "00" * 10 + "0300" + "3e00" + "01000000")
    return head + b"\x00" * (64 - len(head))


def _encoded_inputs(blob: bytes, encoding: str) -> dict[str, Any]:
    if encoding == "hex":
        return {"encoding": "hex", "content": blob.hex()}
    if encoding == "base64":
        return {"encoding": "base64", "content": base64.b64encode(blob).decode("ascii")}
    if encoding == "text":
        return {"encoding": "text", "content": blob.decode("utf-8")}
    if encoding == "parts":
        return {"encoding": "parts", "content_parts": [{"kind": "hex", "data": blob.hex()}]}
    raise AssertionError(f"unexpected encoding {encoding!r}")


def _assert_check_refused(
    tmp_path: Path,
    tool: WriteTargetInputTool,
    inputs: dict[str, Any],
    *,
    check: str,
    fragments: tuple[str, ...],
) -> str:
    with pytest.raises(ValueError) as excinfo:
        tool.run(inputs, tmp_path)
    message = str(excinfo.value)
    assert check in message
    for fragment in fragments:
        assert fragment in message
    assert "rebuild" in message
    assert "parts" in message
    assert "nothing was stored" in message
    _assert_nothing_stored(tool, str(tmp_path / "artifacts"))
    return message


@pytest.mark.parametrize("encoding", ["text", "base64", "hex", "parts"])
def test_measured_broken_elf_head_is_refused_naming_e_type_and_the_shift(
    tmp_path: Path, store: LocalArtifactStore, encoding: str
) -> None:
    """An extra ident pad byte keeps EI_PAD zero and shifts e_type to 768; nothing is stored."""
    blob = _measured_shifted_elf_head()
    assert blob.startswith(b"\x7fELF\x02\x01\x01")
    assert blob[9:16] == b"\x00" * 7
    assert int.from_bytes(blob[16:18], "little") == 768
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        _encoded_inputs(blob, encoding),
        check="elf-type",
        fragments=("e_type", "768", "shift"),
    )


@pytest.mark.parametrize("encoding", ["text", "base64", "hex", "parts"])
def test_a_canonical_elf_core_header_passes_and_stores_byte_identical(
    tmp_path: Path, store: LocalArtifactStore, encoding: str
) -> None:
    """A canonical ELF64 ET_CORE header is accepted and stored byte-identical."""
    blob = _canonical_elf64_core()
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    result = json.loads(tool.run(_encoded_inputs(blob, encoding), tmp_path))

    assert store.get_bytes(tool.written[-1]) == blob
    assert result["sha256"] == hashlib.sha256(blob).hexdigest()
    assert result["size_bytes"] == len(blob)


@pytest.mark.parametrize(
    ("offset", "value", "field"),
    [
        (4, 0, "e_ident[4]"),
        (4, 3, "e_ident[4]"),
        (5, 0, "e_ident[5]"),
        (5, 3, "e_ident[5]"),
        (6, 0, "e_ident[6]"),
        (6, 2, "e_ident[6]"),
    ],
)
def test_elf_ident_contradictions_are_refused_naming_the_field(
    tmp_path: Path, store: LocalArtifactStore, offset: int, value: int, field: str
) -> None:
    """elf-ident refuses an unknown class, data encoding or version, naming e_ident."""
    blob = bytearray(_canonical_elf64_core())
    blob[offset] = value
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": bytes(blob).hex()},
        check="elf-ident",
        fragments=(field,),
    )


def test_a_nonzero_elf_ident_pad_byte_is_refused_naming_ei_pad(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """elf-pad refuses a non-zero byte in EI_PAD (e_ident[9:16])."""
    blob = bytearray(_canonical_elf64_core())
    blob[9] = 1
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": bytes(blob).hex()},
        check="elf-pad",
        fragments=("e_ident[9:16]", "EI_PAD"),
    )


def test_an_unknown_elf_type_is_refused_naming_e_type(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """elf-type refuses an e_type outside {1, 2, 3, 4}."""
    blob = bytearray(_canonical_elf64_core())
    struct.pack_into("<H", blob, 16, 5)
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": bytes(blob).hex()},
        check="elf-type",
        fragments=("e_type", "5"),
    )


def test_a_wrong_elf_ehsize_is_refused_naming_e_ehsize(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """elf-ehsize refuses an e_ehsize that does not match the declared class."""
    blob = bytearray(_canonical_elf64_core())
    struct.pack_into("<H", blob, 52, 52)
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": bytes(blob).hex()},
        check="elf-ehsize",
        fragments=("e_ehsize", "52", "64"),
    )


@pytest.mark.parametrize(
    ("table", "phoff", "shoff", "phnum", "shnum", "size"),
    [
        ("program", 64, 0, 1, 0, 64),
        ("section", 0, 64, 0, 1, 64),
        ("header", 0, 0, 0, 0, 56),
    ],
)
def test_elf_tables_past_the_payload_are_refused_naming_the_table(
    tmp_path: Path,
    store: LocalArtifactStore,
    table: str,
    phoff: int,
    shoff: int,
    phnum: int,
    shnum: int,
    size: int,
) -> None:
    """elf-tables refuses declared program/section tables or e_ehsize past the payload."""
    blob = bytearray(_canonical_elf64_core())
    struct.pack_into("<Q", blob, 32, phoff)
    struct.pack_into("<Q", blob, 40, shoff)
    struct.pack_into("<H", blob, 56, phnum)
    struct.pack_into("<H", blob, 60, shnum)
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    fragments = {
        "program": ("e_phoff", "e_phnum"),
        "section": ("e_shoff", "e_shnum"),
        "header": ("e_ehsize",),
    }[table]
    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": bytes(blob[:size]).hex()},
        check="elf-tables",
        fragments=fragments,
    )


@pytest.mark.parametrize(
    ("magic", "endian", "header_size"),
    [
        (b"\xfe\xed\xfa\xce", ">", 28),
        (b"\xce\xfa\xed\xfe", "<", 28),
        (b"\xfe\xed\xfa\xcf", ">", 32),
        (b"\xcf\xfa\xed\xfe", "<", 32),
    ],
)
def test_macho_commands_past_the_payload_are_refused_naming_sizeofcmds(
    tmp_path: Path, store: LocalArtifactStore, magic: bytes, endian: str, header_size: int
) -> None:
    """macho-commands refuses a thin Mach-O whose load commands extend past the bytes."""
    blob = magic + struct.pack(f"{endian}7I", 0x01000007, 3, 2, 1, 64, 0, 0)[: header_size - 4]
    assert len(blob) == header_size
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": blob.hex()},
        check="macho-commands",
        fragments=("sizeofcmds",),
    )


def test_macho_fat_contradictions_are_refused_naming_nfat_arch_or_the_slice(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """macho-fat refuses nfat_arch == 0 and an arch slice past the payload."""
    zero_arch = bytes.fromhex("cafebabe00000000")
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")
    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": zero_arch.hex()},
        check="macho-fat",
        fragments=("nfat_arch",),
    )

    past_slice = bytes.fromhex("cafebabe") + struct.pack(">6I", 1, 0x01000007, 3, 4096, 128, 0)
    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": past_slice.hex()},
        check="macho-fat",
        fragments=("offset", "size"),
    )


def test_valid_macho_thin_and_fat_headers_pass_byte_identical(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """Structurally consistent thin and fat Mach-O payloads are stored byte-identical."""
    thin = (
        b"\xcf\xfa\xed\xfe"
        + struct.pack("<7I", 0x01000007, 3, 2, 1, 16, 0, 0)
        + b"\x01\x00\x00\x00\x10\x00\x00\x00"
        + b"\x00" * 8
    )
    fat = bytes.fromhex("cafebabe") + struct.pack(">6I", 1, 0x01000007, 3, 28, 8, 0) + b"\x00" * 8
    for index, blob in enumerate((thin, fat)):
        tool = WriteTargetInputTool(
            store=store, scan_id="scan-1", candidate_finding_id=f"cf-macho-{index}"
        )
        tool.run({"encoding": "hex", "content": blob.hex()}, tmp_path)
        assert store.get_bytes(tool.written[-1]) == blob


@pytest.mark.parametrize(
    ("blob", "fragments"),
    [
        (b"\x30", ("length",)),
        (b"\x30\x05\x01\x02", ("5",)),
        (b"\x30\x82\x01\x00" + b"\x00" * 10, ("256",)),
        (b"\x30\x80\x00\x00", ("indefinite",)),
        (b"\x30\x82\x01", ("length",)),
    ],
)
def test_der_length_contradictions_are_refused_naming_the_length(
    tmp_path: Path, store: LocalArtifactStore, blob: bytes, fragments: tuple[str, ...]
) -> None:
    """der-length refuses an unreadable or over-long outer SEQUENCE length."""
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    _assert_check_refused(
        tmp_path,
        tool,
        {"encoding": "hex", "content": blob.hex()},
        check="der-length",
        fragments=fragments,
    )


def test_a_der_sequence_with_trailing_bytes_passes_byte_identical(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """A DER SEQUENCE whose declared length is shorter than the payload is not refused."""
    blob = bytes.fromhex("3003020105") + b"TRAILING"
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    tool.run({"encoding": "hex", "content": blob.hex()}, tmp_path)

    assert store.get_bytes(tool.written[-1]) == blob


def test_a_payload_matching_no_known_signature_is_stored_unchecked(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """Bytes with no ELF, Mach-O or DER magic are stored without structural checks."""
    blob = b"\x89PNG\r\n\x1a\n" + b"\xff\x00" * 32
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    tool.run({"encoding": "base64", "content": base64.b64encode(blob).decode()}, tmp_path)

    assert store.get_bytes(tool.written[-1]) == blob


def test_a_valid_elf_of_another_architecture_passes_byte_identical(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """A big-endian 32-bit ARM ET_EXEC header passes: checks refuse structure, not intent."""
    blob = _elf32_big_endian_arm_exec()
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    tool.run({"encoding": "hex", "content": blob.hex()}, tmp_path)

    assert store.get_bytes(tool.written[-1]) == blob


def test_no_structural_check_repairs_or_rewrites_a_byte(
    tmp_path: Path, store: LocalArtifactStore
) -> None:
    """OSABI/ABIVERSION bytes are not zeroed, and a stray pad byte is never stripped."""
    linux_elf = bytearray(_canonical_elf64_core())
    linux_elf[7] = 3  # EI_OSABI: ELFOSABI_LINUX
    linux_elf[8] = 1  # EI_ABIVERSION
    tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-1")

    tool.run({"encoding": "hex", "content": bytes(linux_elf).hex()}, tmp_path)
    assert store.get_bytes(tool.written[-1]) == bytes(linux_elf)
    stored_before = sorted(path for path in (tmp_path / "artifacts").rglob("*") if path.is_file())

    refused_tool = WriteTargetInputTool(store=store, scan_id="scan-1", candidate_finding_id="cf-2")
    with pytest.raises(ValueError) as excinfo:
        refused_tool.run(
            {"encoding": "hex", "content": _measured_shifted_elf_head().hex()}, tmp_path
        )
    assert "e_type" in str(excinfo.value)
    assert refused_tool.written == []
    assert sorted(path for path in (tmp_path / "artifacts").rglob("*") if path.is_file()) == (
        stored_before
    )
