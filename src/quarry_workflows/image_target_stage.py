"""Image-target stage operations for RunScanWorkflow (image-target capability).

Pure orchestration: this module decides WHEN the image-target activities run and
what state their results record, and performs no I/O itself. The activities take
all side effects.

Ordering is the contract: the image is made present before the first timed or
scored step (so a pull never pollutes a run's timing), and the staging root is
proven visible before the first input run (so no run executes against a mount
the daemon cannot see). Both are dispatched through the workflow's activity
executor, which is injected so tests pin the order without a Temporal runtime.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any, Protocol

from quarry_activities.image_target import (
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    PULL_TIMEOUT_SECONDS,
)
from quarry_activities.inputs import (
    CheckStagingVisibilityInput,
    EnsureTargetImageInput,
    EnsureTargetImageResult,
)

#: Subdirectory of the scan's output directory where run inputs are staged by
#: default. A configured root overrides it (the daemon may not see the output
#: directory's parent).
DEFAULT_STAGING_SUBDIR = "image-target-runs"


class ExecuteActivity(Protocol):
    """The slice of ``workflow.execute_activity`` this stage depends on."""

    async def __call__(
        self,
        activity: str,
        arg: Any = ...,
        *,
        start_to_close_timeout: timedelta | None = ...,
        heartbeat_timeout: timedelta | None = ...,
        retry_policy: Any = ...,
    ) -> Any: ...


PersistState = Callable[[str, dict[str, Any]], Awaitable[Any]]
AppendEvent = Callable[[str, dict[str, str]], Awaitable[Any]]


def image_staging_root_for(*, output_dir: str, configured_root: str) -> str:
    """The staging root for a scan: the configured root, else under its output dir."""
    if configured_root.strip():
        return configured_root
    return f"{output_dir.rstrip('/')}/{DEFAULT_STAGING_SUBDIR}"


async def ensure_image_ready(
    *,
    image: str,
    scan_id: str,
    execute_activity: ExecuteActivity,
    persist_state: PersistState,
    append_event: AppendEvent,
    retry_policy: Any = None,
) -> EnsureTargetImageResult:
    """Confirm or pull the target image, then record the digest actually used.

    Raises when the image cannot be made present; because this runs before every
    timed step, no finding or run result can exist at that point. The digest is
    recorded through the scan's single persist path (metadata) together with the
    reference, so a result is attributable to exact bytes.
    """
    payload = await execute_activity(
        "ensure-target-image",
        EnsureTargetImageInput(image=image),
        start_to_close_timeout=timedelta(seconds=PULL_TIMEOUT_SECONDS),
        heartbeat_timeout=timedelta(minutes=3),
        retry_policy=retry_policy,
    )
    presence = (
        payload
        if isinstance(payload, EnsureTargetImageResult)
        else EnsureTargetImageResult.model_validate(payload)
    )
    await persist_state(
        "update_scan_metadata",
        {
            "scan_id": scan_id,
            "metadata": {
                "image_reference": presence.image,
                "image_digest": presence.image_id,
                "image_repo_digest": presence.repo_digest or "",
            },
        },
    )
    await append_event(
        "target.image_ready",
        {
            "image": presence.image,
            "image_digest": presence.image_id,
            "pulled": "true" if presence.pulled else "false",
        },
    )
    return presence


async def prove_staging_visibility(
    *,
    staging_root: str,
    scan_id: str,
    execute_activity: ExecuteActivity,
    retry_policy: Any = None,
) -> None:
    """Prove the staging root is visible to the container daemon, before any run.

    A failure propagates and fails the scan with the activity's message, which
    names the staging-visibility requirement; no input runs and no result is
    recorded.
    """
    await execute_activity(
        "check-staging-visibility",
        CheckStagingVisibilityInput(
            staging_root=staging_root,
            probe_image="",
            timeout_seconds=DEFAULT_PROBE_TIMEOUT_SECONDS,
            scan_id=scan_id,
        ),
        start_to_close_timeout=timedelta(minutes=2),
        heartbeat_timeout=timedelta(minutes=1),
        retry_policy=retry_policy,
    )
