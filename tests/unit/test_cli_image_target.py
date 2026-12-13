"""Tests: the image-target CLI flags and client SDK field.

The CLI builds the request's image target from named flags (and refuses a
half-specified one before sending anything); the client serializes it only when
set, so a scan without an image target sends exactly the request it did before.
"""

from __future__ import annotations

import json
from types import TracebackType
from typing import Any, ClassVar, Self

import httpx
from typer.testing import CliRunner

from quarry.schemas import ImageTargetSpec
from quarry_cli import main
from quarry_client.client import QuarryClient

runner = CliRunner()


class _CapturingClient:
    captured: ClassVar[list[dict[str, Any]]] = []

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        return None

    async def start_scan(self, **kwargs: Any) -> dict[str, str]:
        type(self).captured.append(dict(kwargs))
        return {"scan_id": "scan-image-1", "status": "RUNNING"}


def test_no_image_flags_leave_the_request_unchanged() -> None:
    assert main.build_image_target(image=None, command_json=None) is None


def test_a_command_without_an_image_is_refused() -> None:
    try:
        main.build_image_target(image=None, command_json='["/run","{input}"]')
    except ValueError as exc:
        assert "--image-command requires --image" in str(exc)
    else:  # pragma: no cover - the branch is the assertion
        raise AssertionError("expected a refusal")


def test_an_image_without_a_command_is_refused() -> None:
    try:
        main.build_image_target(image="img", command_json=None)
    except ValueError as exc:
        assert "requires --image-command" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected a refusal")


def test_a_malformed_command_is_refused() -> None:
    for bad in ("not json", '{"a": 1}', '["/run", 3]'):
        try:
            main.build_image_target(image="img", command_json=bad)
        except ValueError:
            continue
        raise AssertionError(f"expected a refusal for {bad!r}")


def test_flags_build_the_request_field(monkeypatch: Any) -> None:
    _CapturingClient.captured = []
    monkeypatch.setattr(main, "QuarryClient", _CapturingClient)
    result = runner.invoke(
        main.app,
        [
            "scan",
            "run",
            "--repo",
            "/tmp/repo",
            "--image",
            "example/harness:latest",
            "--image-command",
            '["/harness/run","--file","{input}"]',
            "--image-timeout-seconds",
            "5",
            "--image-memory-limit",
            "512m",
            "--image-output-limit-bytes",
            "2048",
            "--image-network",
            "--async",
        ],
    )
    assert result.exit_code == 0, result.output
    captured = _CapturingClient.captured[0]
    image_target = captured["image_target"]
    assert isinstance(image_target, ImageTargetSpec)
    assert image_target.image == "example/harness:latest"
    assert image_target.command == ["/harness/run", "--file", "{input}"]
    assert image_target.time_limit_seconds == 5
    assert image_target.memory_limit == "512m"
    assert image_target.output_limit_bytes == 2048
    assert image_target.network_enabled is True


def test_absent_flags_send_no_image_target(monkeypatch: Any) -> None:
    _CapturingClient.captured = []
    monkeypatch.setattr(main, "QuarryClient", _CapturingClient)
    result = runner.invoke(main.app, ["scan", "run", "--repo", "/tmp/repo", "--async"])
    assert result.exit_code == 0, result.output
    assert _CapturingClient.captured[0]["image_target"] is None


async def test_the_client_serializes_the_field_only_when_set() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(201, json={"scan_id": "s", "status": "RUNNING"})

    async with QuarryClient(
        base_url="http://test", transport=httpx.MockTransport(handler)
    ) as client:
        await client.start_scan(repo_path="/repo")
        await client.start_scan(
            repo_path="/repo",
            image_target=ImageTargetSpec(
                image="example/harness:latest",
                command=["/harness/run", "{input}"],
            ),
        )

    assert "image_target" not in bodies[0]
    assert bodies[1]["image_target"]["image"] == "example/harness:latest"
    assert bodies[1]["image_target"]["command"] == ["/harness/run", "{input}"]
