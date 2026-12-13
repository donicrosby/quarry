"""Integration: image provenance is recorded with the scan through one persist path.

The reference, the image id and the repo digest (when present) land on the
persisted scan record via ``persist-scan-state``; a reload sees all three, so a
result is attributable to the exact bytes that ran.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from quarry.schemas import (
    ImageTargetSpec,
    Scan,
    ScanProfile,
    ScanStatus,
    Target,
)
from quarry_activities.inputs import PersistScanStateInput
from quarry_activities.repo import persist_scan_state
from quarry_persistence import QuarryRepository

_NOW = datetime(2026, 12, 12, tzinfo=UTC)


def _persist(db_path: Path, scan_id: str, metadata: dict[str, str]) -> None:
    persist_scan_state(
        PersistScanStateInput(
            db_path=str(db_path),
            operation="update_scan_metadata",
            payload_json=json.dumps({"scan_id": scan_id, "metadata": metadata}),
        )
    )


def _create(tmp_path: Path, scan_id: str, image_target: ImageTargetSpec) -> QuarryRepository:
    repository = QuarryRepository(tmp_path / "quarry.db")
    repository.create_scan(
        Scan(
            id=scan_id,
            workspace_id="local",
            target_id=f"target-{scan_id}",
            requested_by="local-user",
            profile=ScanProfile(id="default", name="Default", vuln_classes=[]),
            status=ScanStatus.RUNNING,
            image_target=image_target,
            created_at=_NOW,
        ),
        Target(
            id=f"target-{scan_id}",
            workspace_id="local",
            repo_path="/repo",
            target_kind="local_repo",
            created_at=_NOW,
        ),
    )
    return repository


def _spec() -> ImageTargetSpec:
    return ImageTargetSpec(
        image="example/harness:latest",
        command=["/harness/run", "{input}"],
        time_limit_seconds=10,
        memory_limit="2g",
        output_limit_bytes=10240,
    )


def test_reference_and_digests_are_readable_from_the_persisted_scan(tmp_path: Path) -> None:
    repository = _create(tmp_path, "scan-image-1", _spec())
    _persist(
        tmp_path / "quarry.db",
        "scan-image-1",
        {
            "image_reference": "example/harness:latest",
            "image_digest": "sha256:abc123",
            "image_repo_digest": "example/harness@sha256:def456",
        },
    )

    loaded = repository.load_scan("scan-image-1")
    assert loaded.image_target is not None
    assert loaded.image_target.image == "example/harness:latest"
    assert loaded.image_target.time_limit_seconds == 10
    assert loaded.metadata["image_reference"] == "example/harness:latest"
    assert loaded.metadata["image_digest"] == "sha256:abc123"
    assert loaded.metadata["image_repo_digest"] == "example/harness@sha256:def456"


def test_an_absent_repo_digest_is_recorded_as_empty(tmp_path: Path) -> None:
    repository = _create(tmp_path, "scan-image-2", _spec())
    _persist(
        tmp_path / "quarry.db",
        "scan-image-2",
        {
            "image_reference": "example/harness:latest",
            "image_digest": "sha256:abc123",
            "image_repo_digest": "",
        },
    )
    loaded = repository.load_scan("scan-image-2")
    assert loaded.metadata["image_digest"] == "sha256:abc123"
    assert loaded.metadata["image_repo_digest"] == ""
