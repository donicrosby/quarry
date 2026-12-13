"""Unit tests: the image-target specification contract (image-target change).

Pins the shapes the request, the workflow input and the persisted scan record
share: required fields, exactly-one ``{input}`` placeholder, the enforced 1-60 s
time range, missing-bound refusals that name the bound, the network posture
defaulting off, and a request -> workflow input -> persisted scan round trip.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from quarry.image_target import (
    ImageTargetSpecError,
    image_target_spec_from_resolved,
    resolve_image_target_spec,
)
from quarry.schemas import (
    IMAGE_TARGET_INPUT_PLACEHOLDER,
    ImageTargetSpec,
    ResolvedImageTargetSpec,
    Scan,
    ScanProfile,
    ScanStatus,
    Target,
)
from quarry_persistence import QuarryRepository
from quarry_server.schemas import StartScanRequest
from quarry_workflows.run_scan import RunScanInput

_NOW = datetime(2026, 12, 12, tzinfo=UTC)

_DEFAULTS: dict[str, Any] = {
    "default_time_limit_seconds": 10,
    "default_memory_limit": "2g",
    "default_output_limit_bytes": 10 * 1024,
}


def _spec(**overrides: object) -> ImageTargetSpec:
    values: dict[str, object] = {
        "image": "example/harness:latest",
        "command": ["/harness/run", IMAGE_TARGET_INPUT_PLACEHOLDER],
    }
    values.update(overrides)
    return ImageTargetSpec.model_validate(values)


def test_required_fields_are_image_and_command() -> None:
    with pytest.raises(ValidationError):
        ImageTargetSpec.model_validate({"command": ["run", "{input}"]})
    with pytest.raises(ValidationError):
        ImageTargetSpec.model_validate({"image": "example/harness:latest"})


def test_a_command_with_no_placeholder_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"\{input\}"):
        ImageTargetSpec(image="img", command=["/harness/run"])


def test_a_command_with_two_placeholders_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"found 2"):
        ImageTargetSpec(image="img", command=["/harness/run", "{input}", "--also", "{input}"])


def test_one_placeholder_is_accepted_and_resolved_verbatim() -> None:
    resolved = resolve_image_target_spec(_spec(), **_DEFAULTS)
    assert resolved.command == ["/harness/run", "{input}"]


def test_missing_bounds_are_filled_from_scan_defaults() -> None:
    resolved = resolve_image_target_spec(_spec(), **_DEFAULTS)
    assert resolved.time_limit_seconds == 10
    assert resolved.memory_limit == "2g"
    assert resolved.output_limit_bytes == 10 * 1024


def test_explicit_bounds_win_over_defaults() -> None:
    resolved = resolve_image_target_spec(
        _spec(time_limit_seconds=60, memory_limit="512m", output_limit_bytes=2048),
        **_DEFAULTS,
    )
    assert resolved.time_limit_seconds == 60
    assert resolved.memory_limit == "512m"
    assert resolved.output_limit_bytes == 2048


def test_a_missing_bound_is_refused_naming_it() -> None:
    with pytest.raises(ImageTargetSpecError, match="time limit"):
        resolve_image_target_spec(
            _spec(),
            default_time_limit_seconds=None,
            default_memory_limit="2g",
            default_output_limit_bytes=1024,
        )
    with pytest.raises(ImageTargetSpecError, match="memory limit"):
        resolve_image_target_spec(
            _spec(),
            default_time_limit_seconds=10,
            default_memory_limit=None,
            default_output_limit_bytes=1024,
        )
    with pytest.raises(ImageTargetSpecError, match="output limit"):
        resolve_image_target_spec(
            _spec(),
            default_time_limit_seconds=10,
            default_memory_limit="2g",
            default_output_limit_bytes=None,
        )


@pytest.mark.parametrize("time_limit", [0, 61, 3600])
def test_a_time_limit_outside_the_enforced_range_is_refused(time_limit: int) -> None:
    with pytest.raises(ImageTargetSpecError, match="1-60"):
        resolve_image_target_spec(
            _spec(time_limit_seconds=time_limit),
            **_DEFAULTS,
        )


def test_the_range_endpoints_are_accepted() -> None:
    assert (
        resolve_image_target_spec(_spec(time_limit_seconds=1), **_DEFAULTS).time_limit_seconds == 1
    )
    assert (
        resolve_image_target_spec(_spec(time_limit_seconds=60), **_DEFAULTS).time_limit_seconds
        == 60
    )


def test_network_defaults_off_and_is_recorded_when_set() -> None:
    assert _spec().network_enabled is False
    resolved = resolve_image_target_spec(_spec(network_enabled=True), **_DEFAULTS)
    assert resolved.network_enabled is True
    assert image_target_spec_from_resolved(resolved).network_enabled is True


# ---------------------------------------------------------------------------
# Only an image reference reaches the container-engine argument vector
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "image",
    [
        "--volume=/:/hostpwn:rw",
        "--privileged",
        "-v",
        "=name:tag",
        "/tmp/target.tar",
        "name tag",
        "python:3.12-slim ",
        " registry/name:tag",
        "name\t:tag",
        "name@sha256:not-a-digest",
        "registry.example.com:5000/",
    ],
)
def test_a_value_that_is_not_an_image_reference_is_refused(image: str) -> None:
    with pytest.raises(ValidationError, match="image reference"):
        ImageTargetSpec(image=image, command=["/harness/run", IMAGE_TARGET_INPUT_PLACEHOLDER])


@pytest.mark.parametrize("image", ["--privileged", "/tmp/target.tar", "name tag"])
def test_the_resolved_model_refuses_the_same_shapes(image: str) -> None:
    with pytest.raises(ValidationError, match="image reference"):
        ResolvedImageTargetSpec(
            image=image,
            command=["/harness/run", IMAGE_TARGET_INPUT_PLACEHOLDER],
            time_limit_seconds=10,
            memory_limit="2g",
            output_limit_bytes=1024,
        )


@pytest.mark.parametrize(
    "image",
    [
        "busybox",
        "python:3.12-slim",
        "registry.example.com:5000/team/harness:latest",
        "localhost:5000/harness",
        "example/harness@sha256:" + "a" * 64,
        "example/harness:latest@sha256:" + "b" * 64,
        # The image id ``ensure-target-image`` resolves is a runnable reference.
        "sha256:" + "c" * 64,
    ],
)
def test_well_formed_references_are_accepted(image: str) -> None:
    resolved = resolve_image_target_spec(
        ImageTargetSpec(image=image, command=["/harness/run", IMAGE_TARGET_INPUT_PLACEHOLDER]),
        **_DEFAULTS,
    )
    assert resolved.image == image


def test_a_reference_carrying_a_container_option_names_the_reference_rule() -> None:
    with pytest.raises(ValidationError) as caught:
        ImageTargetSpec(image="--privileged", command=["/harness/run", "{input}"])
    message = str(caught.value)
    assert "image reference" in message
    assert "option" in message or "path" in message


def _target() -> Target:
    return Target(
        id="target-image-1",
        workspace_id="local",
        repo_path="/repo",
        target_kind="local_repo",
        created_at=_NOW,
    )


def _scan(image_target: ImageTargetSpec | None) -> Scan:
    return Scan(
        id="scan-image-1",
        workspace_id="local",
        target_id="target-image-1",
        requested_by="local-user",
        profile=ScanProfile(id="default", name="Default", vuln_classes=[]),
        status=ScanStatus.CREATED,
        image_target=image_target,
        created_at=_NOW,
    )


def test_request_to_workflow_input_to_persisted_scan_round_trip(tmp_path: Path) -> None:
    request = StartScanRequest(
        repo_path="/repo",
        image_target=_spec(network_enabled=True),
    )
    assert request.image_target is not None
    resolved = resolve_image_target_spec(request.image_target, **_DEFAULTS)
    workflow_input = RunScanInput(
        repo_path=request.repo_path,
        scan_id="scan-image-1",
        image_target=resolved,
    )
    assert workflow_input.image_target is not None
    assert workflow_input.image_target.image == "example/harness:latest"

    recorded = image_target_spec_from_resolved(workflow_input.image_target)
    repository = QuarryRepository(tmp_path / "quarry.db")
    repository.create_scan(_scan(recorded), _target())
    loaded = repository.load_scan("scan-image-1")

    assert loaded.image_target is not None
    assert loaded.image_target.image == "example/harness:latest"
    assert loaded.image_target.command == ["/harness/run", "{input}"]
    assert loaded.image_target.time_limit_seconds == 10
    assert loaded.image_target.memory_limit == "2g"
    assert loaded.image_target.output_limit_bytes == 10 * 1024
    assert loaded.image_target.network_enabled is True


def test_a_scan_without_an_image_target_keeps_none(tmp_path: Path) -> None:
    repository = QuarryRepository(tmp_path / "quarry.db")
    repository.create_scan(_scan(None), _target())
    assert repository.load_scan("scan-image-1").image_target is None


def test_a_url_target_and_an_image_target_coexist() -> None:
    """The HTTP live tracks keep their URL; input runs use the image."""
    request = StartScanRequest(
        repo_path="/repo",
        target_url="http://127.0.0.1:8000",
        dynamic_validation_enabled=True,
        image_target=_spec(),
    )
    assert request.target_url == "http://127.0.0.1:8000"
    assert request.image_target is not None
    assert request.image_target.image == "example/harness:latest"

    resolved = resolve_image_target_spec(request.image_target, **_DEFAULTS)
    workflow_input = RunScanInput(
        repo_path=request.repo_path,
        target_url=request.target_url,
        dynamic_validation_enabled=request.dynamic_validation_enabled,
        image_target=resolved,
    )
    assert workflow_input.target_url == "http://127.0.0.1:8000"
    assert workflow_input.image_target is not None
