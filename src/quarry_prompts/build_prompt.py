"""build_prompt — the sole chokepoint for assembling model message lists.

See ADR-019: evidence strings are passed as data (never compiled as Jinja
templates), scrubbed and tag-neutralized before render, and wrapped in
<target_content> fences by prompt templates.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, cast

from pydantic import BaseModel

from quarry_models.redaction import neutralize_target_content_tags, scrub
from quarry_models.types import ModelMessage
from quarry_prompts.registry import LoadedTemplate, PromptRegistry, PromptTemplateRef

# Sentinel markers emitted by _envelope/*.j2 templates to delimit the four parts.
_SENTINEL_RE = re.compile(r"<!-- QUARRY:PART:(\w+) -->")


class MissingCanonicalPartError(ValueError):
    """Raised when a canonical prompt part is absent from a rendered template.

    The ``system`` part is canonical: every *full-role* prompt MUST have a
    non-empty system section.  Absence means the template is malformed or the
    wrong template was loaded.  This guard is fail-closed — an empty system
    message is a silent security risk (the model operates without role or
    objective instructions).

    Partial-template roles (``task``, ``_feedback``, ``_envelope``) are exempt:
    they carry only a developer section and are injected into a larger message
    structure — they are never themselves the system prompt.
    """


# Roles whose templates carry only a developer section and therefore do not
# require (or contain) a system part.  These are partial templates — their
# rendered text is injected into a broader message structure rather than being
# sent directly as the system message.
_PARTIAL_TEMPLATE_ROLES: frozenset[str] = frozenset({"task", "_feedback", "_envelope"})

_PROVENANCE_HEADER_START = "# QUARRY PROMPT PROVENANCE"
_PROVENANCE_HEADER_END = "# END QUARRY PROMPT PROVENANCE"


@dataclass
class RenderedPrompt:
    """Result of build_prompt: messages, per-part hashes, and template provenance."""

    messages: list[ModelMessage]
    ref: PromptTemplateRef
    part_hashes: dict[str, str]  # part_name -> sha256 hex
    evidence_hashes: list[str]  # sha256 of each scrubbed evidence chunk
    header_yaml: str  # YAML provenance front-matter (prepended to system msg)
    scrubber_hits: int = 0


def _hash(text: str) -> str:
    return sha256(text.encode("utf-8")).hexdigest()


def _neutralize_target_strings(value: Any) -> Any:
    """Neutralize strings recursively while preserving container/model types."""
    if isinstance(value, str):
        return neutralize_target_content_tags(value)
    if isinstance(value, list):
        items = cast(list[Any], value)
        return [_neutralize_target_strings(item) for item in items]
    if isinstance(value, tuple):
        items = cast(tuple[Any, ...], value)
        return tuple(_neutralize_target_strings(item) for item in items)
    if isinstance(value, dict):
        mapping = cast(dict[str, Any], value)
        return {key: _neutralize_target_strings(item) for key, item in mapping.items()}
    if isinstance(value, BaseModel):
        updates: dict[str, Any] = {
            name: _neutralize_target_strings(getattr(value, name))
            for name in type(value).model_fields
        }
        return value.model_copy(update=updates)
    return value


def _split_by_sentinels(rendered: str) -> dict[str, str]:
    """Split rendered template text into named parts using QUARRY:PART: sentinels.

    Everything before the first sentinel is discarded.  Each sentinel starts a
    new part that runs until the next sentinel or end-of-string.
    """
    parts: dict[str, str] = {}
    matches = list(_SENTINEL_RE.finditer(rendered))
    for i, match in enumerate(matches):
        part_name = match.group(1)
        start = match.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(rendered)
        parts[part_name] = rendered[start:end].strip()
    return parts


def _build_header(
    ref: PromptTemplateRef, part_hashes: dict[str, str], evidence_hashes: list[str]
) -> str:
    lines = [
        _PROVENANCE_HEADER_START,
        f"template_id: {ref.id}",
        f"template_version: {ref.version}",
        f"template_sha256: {ref.sha256}",
    ]
    for name, h in part_hashes.items():
        lines.append(f"{name}_hash: {h}")
    if evidence_hashes:
        lines.append("evidence_hashes:")
        for eh in evidence_hashes:
            lines.append(f"  - {eh}")
    lines.append(_PROVENANCE_HEADER_END)
    return "\n".join(lines)


def strip_provenance_header(text: str) -> tuple[dict[str, str], str]:
    """Strip the YAML provenance header from a system message.

    Returns ``(header_dict, body_text)``.  If no header is present, returns
    ``({}, text)`` unchanged.
    """
    start_marker = _PROVENANCE_HEADER_START
    end_marker = _PROVENANCE_HEADER_END

    if start_marker not in text:
        return {}, text

    start_idx = text.index(start_marker)
    end_idx = text.index(end_marker) + len(end_marker)
    header_text = text[start_idx:end_idx]
    body = (text[:start_idx] + text[end_idx:]).strip()

    # Parse the YAML-like header into a dict
    header_dict: dict[str, str] = {}
    for line in header_text.splitlines():
        if ":" in line and not line.startswith("#"):
            k, _, v = line.partition(":")
            header_dict[k.strip()] = v.strip()

    return header_dict, body


def build_prompt(
    registry: PromptRegistry,
    role: str,
    name: str,
    version: str,
    variables: dict[str, Any],
) -> RenderedPrompt:
    """Render a prompt template and return a RenderedPrompt.

    Evidence chunks and named target-derived template variables are scrubbed
    where applicable and tag-neutralized before render. They are Jinja context
    values (plain strings), **not** compiled as Jinja templates.

    The returned ``RenderedPrompt.messages`` is the canonical list passed to
    ``run_agent_loop``.  The system message is prefixed with a YAML provenance
    header that the ``ModelClient`` dispatch path strips before sending to the
    provider.
    """
    template: LoadedTemplate = registry.load(role, name, version)

    # Scrub and neutralize evidence chunks before they enter the render context.
    raw_chunks: list[str] = list(variables.get("evidence_chunks", []))
    scrubbed_chunks: list[str] = []
    evidence_hashes: list[str] = []
    total_scrubber_hits = 0

    for chunk in raw_chunks:
        result = scrub(chunk)
        safe_chunk = neutralize_target_content_tags(result.text)
        scrubbed_chunks.append(safe_chunk)
        evidence_hashes.append(_hash(safe_chunk))
        total_scrubber_hits += result.hits

    render_vars = {**variables, "evidence_chunks": scrubbed_chunks}
    for name in (
        "scope",
        "entry_points",
        "assignment_name",
        "root_paths",
        "subsystem_names",
        "affected_component",
        "affected_code_snippet",
        "entry_points_json",
    ):
        if name in render_vars:
            render_vars[name] = _neutralize_target_strings(render_vars[name])
    rendered = template.render(render_vars)

    parts = _split_by_sentinels(rendered)
    part_hashes = {name: _hash(text) for name, text in parts.items()}

    header = _build_header(template.ref, part_hashes, evidence_hashes)

    # Assemble messages.
    # Convention: "system" part → system role; everything else → user role messages.
    system_text = parts.get("system", "")

    # Fail-closed guard: a missing or empty system part means the template is
    # malformed.  Raise before any message is assembled so callers never receive
    # a prompt without role/objective instructions (ADR-019 provenance addendum).
    # Partial-template roles (task, _feedback, _envelope) carry only a developer
    # section by design — they are injected into a larger structure, so exempt
    # them from this guard.
    if not system_text.strip() and role not in _PARTIAL_TEMPLATE_ROLES:
        msg = (
            f"Template '{role}/{name}.{version}.j2' is missing the canonical "
            "'system' part (<!-- QUARRY:PART:system --> sentinel is absent or "
            "renders to empty).  All Quarry prompts must have a non-empty system "
            "section.  Fix the template or use the correct role/name/version."
        )
        raise MissingCanonicalPartError(msg)

    developer_text = parts.get("developer", "")
    evidence_text = parts.get("evidence", "")
    schema_text = parts.get("output_schema", "")

    user_parts = [p for p in [developer_text, evidence_text, schema_text] if p]
    user_text = "\n\n".join(user_parts)

    messages: list[ModelMessage] = [
        ModelMessage(role="system", content=f"{header}\n{system_text}"),
        ModelMessage(role="user", content=user_text),
    ]

    return RenderedPrompt(
        messages=messages,
        ref=template.ref,
        part_hashes=part_hashes,
        evidence_hashes=evidence_hashes,
        header_yaml=header,
        scrubber_hits=total_scrubber_hits,
    )
