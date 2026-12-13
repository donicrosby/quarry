"""Image-target specification rules (image-target capability).

An image target is a prebuilt container image a scan runs one input against.
The request may omit the run's bounds; they are resolved from scan defaults
before the scan starts, and a resolved specification must carry all three. This
module is the one place those rules live, so the API layer, the CLI and the
workflow all refuse the same shapes with the same messages.

The spec itself is ``quarry.schemas.ImageTargetSpec`` (as submitted and recorded
with the scan); ``ResolvedImageTargetSpec`` is what the run seam consumes.
"""

from __future__ import annotations

from typing import cast

from pydantic import ValidationError

from quarry.schemas import ImageTargetSpec, ResolvedImageTargetSpec


class ImageTargetSpecError(ValueError):
    """A submitted or resolved image target is not runnable as specified."""


def resolve_image_target_spec(
    spec: ImageTargetSpec,
    *,
    default_time_limit_seconds: int | None,
    default_memory_limit: str | None,
    default_output_limit_bytes: int | None,
) -> ResolvedImageTargetSpec:
    """Fill omitted bounds from the scan defaults and enforce their presence.

    ``None`` on a default means that bound is not configured: a specification
    that omits it is refused with a message naming the missing bound. An explicit
    bound on the specification always wins over the default. Out-of-range and
    empty values are refused by ``ResolvedImageTargetSpec``'s validators, whose
    messages name the enforced range.
    """
    time_limit = (
        spec.time_limit_seconds
        if spec.time_limit_seconds is not None
        else default_time_limit_seconds
    )
    memory_limit = spec.memory_limit if spec.memory_limit is not None else default_memory_limit
    output_limit = (
        spec.output_limit_bytes
        if spec.output_limit_bytes is not None
        else default_output_limit_bytes
    )

    missing: list[str] = []
    if time_limit is None:
        missing.append("time limit")
    if memory_limit is None:
        missing.append("memory limit")
    if output_limit is None:
        missing.append("output limit")
    if missing:
        named = ", ".join(missing)
        msg = (
            f"image target specification is missing its {named}; a run must be "
            "bounded in time, memory and output"
        )
        raise ImageTargetSpecError(msg)

    try:
        return ResolvedImageTargetSpec(
            image=spec.image,
            command=list(spec.command),
            # The missing-bound refusal above guarantees all three are set.
            time_limit_seconds=cast("int", time_limit),
            memory_limit=cast("str", memory_limit),
            output_limit_bytes=cast("int", output_limit),
            network_enabled=spec.network_enabled,
        )
    except ValidationError as exc:
        message = " ".join(str(error["msg"]) for error in exc.errors())
        raise ImageTargetSpecError(message) from exc


def image_target_spec_from_resolved(resolved: ResolvedImageTargetSpec) -> ImageTargetSpec:
    """Project a resolved specification back to the shape recorded with a scan."""
    return ImageTargetSpec(
        image=resolved.image,
        command=list(resolved.command),
        time_limit_seconds=resolved.time_limit_seconds,
        memory_limit=resolved.memory_limit,
        output_limit_bytes=resolved.output_limit_bytes,
        network_enabled=resolved.network_enabled,
    )
