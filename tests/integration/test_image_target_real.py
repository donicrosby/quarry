"""Integration: one input against a real image target, gated on both prerequisites.

This is the only test that runs a container. It skips when there is no
container daemon and when the runtime image is not already present — it never
pulls in CI. The command is fixed and first-party: it reports the byte count of
the mounted input, which proves the staged input reached the container.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from quarry.schemas import ArtifactKind, RedactionStatus, ResolvedImageTargetSpec
from quarry_activities.image_target import (
    DEFAULT_PROBE_IMAGE,
    run_target_input_impl,
)
from quarry_activities.inputs import TargetInputRunInput
from quarry_artifacts.local import LocalArtifactStore


def _docker_available() -> bool:
    return shutil.which("docker") is not None


@pytest.mark.skipif(not _docker_available(), reason="no container daemon available")
def test_one_input_runs_against_a_real_image(tmp_path: Path) -> None:
    image = DEFAULT_PROBE_IMAGE
    inspected = subprocess.run(
        ["docker", "image", "inspect", image],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if inspected.returncode != 0:
        pytest.skip(f"image {image} is not present; this test never pulls")

    # The daemon sees host paths only. Point this at a daemon-visible directory
    # on a machine where pytest's tmp dir is not mounted into the daemon.
    override = os.environ.get("QUARRY_IMAGE_TARGET_TEST_STAGING_ROOT")
    staging_root = (
        Path(override) / f"real-{uuid.uuid4().hex[:8]}" if override else tmp_path / "staging"
    )
    staging_root.mkdir(parents=True, exist_ok=True)
    try:
        artifact_root = str(tmp_path / "artifacts")
        store = LocalArtifactStore(artifact_root)
        ref = store.put_bytes(
            "candidate-input",
            b"12345678",
            kind=ArtifactKind.TARGET_INPUT,
            content_type="application/octet-stream",
            redaction_status=RedactionStatus.NOT_REQUIRED,
        )
        spec = ResolvedImageTargetSpec(
            image=image,
            command=[
                "python3",
                "-c",
                "import sys; print(len(open(sys.argv[1], 'rb').read()))",
                "{input}",
            ],
            time_limit_seconds=30,
            memory_limit="256m",
            output_limit_bytes=4096,
        )
        inp = TargetInputRunInput(
            scan_id="scan-real",
            candidate_finding_id="cf-real",
            run_index=0,
            image_target_json=spec.model_dump_json(),
            input_artifact_json=ref.model_dump_json(),
            artifact_store_path=artifact_root,
            staging_root=str(staging_root),
        )

        capture = run_target_input_impl(inp)

        assert capture.exit_code == 0
        assert capture.classification == "clean"
        assert capture.infrastructure_failure is False
        stdout = store.get_bytes(capture.artifact_refs[0]).decode()
        assert "8" in stdout

        # The input mount is read-only: an attempt to write it fails and the
        # stored input artifact is unchanged.
        writer_spec = spec.model_copy(
            update={
                "command": [
                    "python3",
                    "-c",
                    ("import sys; open(sys.argv[1], 'ab').write(b'x')"),
                    "{input}",
                ]
            }
        )
        writer_input = TargetInputRunInput(
            scan_id="scan-real",
            candidate_finding_id="cf-real",
            run_index=1,
            image_target_json=writer_spec.model_dump_json(),
            input_artifact_json=ref.model_dump_json(),
            artifact_store_path=artifact_root,
            staging_root=str(staging_root),
        )
        refused = run_target_input_impl(writer_input)
        assert refused.exit_code != 0
        assert store.get_bytes(ref) == b"12345678"
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
