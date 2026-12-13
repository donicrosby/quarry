"""Operator brief: bounded operator-supplied context, rendered as target content.

An operator brief is an ordered list of named text documents a scan was given
(operator-brief capability). It is scan input, not a plugin: it survives
``benchmark=True`` and an empty ``plugins_active`` list, and it reaches a prompt
only through the prompt-builder's scrub-and-tag evidence path — every document
becomes an evidence chunk, which ``quarry_prompts.build_prompt`` scrubs through
``redaction.scrub`` before render, and which the templates print inside the
evidence part's ``<target_content>`` tags. It never enters the instruction
envelope.

Role delivery is fixed here: hunters (``hunt``), the gapfill planner and the
prover receive the brief; the validator never does — it judges from the claim
and the source alone (``adversarial-validation`` › "Validator independence
boundary").

The bounds mechanism lives here too. The numeric bounds are the operator's to
set (``quarry.toml`` ``[scan_defaults]``); an unset bound refuses nothing. A
brief over a configured bound is refused at submission with a message that names
the bound and its setting.
"""

from __future__ import annotations

import json
import re
from contextlib import suppress
from typing import cast

from quarry.schemas import BriefDocument

#: Roles whose prompts receive the brief. The validator is deliberately absent.
BRIEF_RECIPIENT_ROLES: frozenset[str] = frozenset({"hunt", "gapfill", "prove"})


class OperatorBriefBoundError(ValueError):
    """A brief exceeds a configured bound; the message names the bound."""


#: A document may spell the evidence wrapper's own tag; the closing spelling
#: would otherwise end the untrusted region early. Matched case-insensitively
#: because a reader does not require the template's exact casing.
_TARGET_CONTENT_TAG = re.compile(r"<(/?)target_content>", re.IGNORECASE)


def _neutralize_target_content_tags(value: str) -> str:
    """Make document-provided tag spellings inert; every other byte is untouched."""
    return _TARGET_CONTENT_TAG.sub(lambda match: f"<\\{match.group(1)}target_content>", value)


def brief_evidence_chunks(brief: list[BriefDocument] | None, role: str) -> list[str]:
    """Render one evidence chunk per brief document, for a role that receives it.

    Returns an empty list for a role outside :data:`BRIEF_RECIPIENT_ROLES`, so
    the delivery rule is one piece of data rather than a per-call-site decision.

    A document's own spelling of the wrapper's tag pair is neutralized here (an
    inert ``<\\/target_content>`` / ``<\\target_content>``), so a closing tag in
    the document cannot end the evidence part's untrusted region; document text
    that carries no tag is byte-identical to what the operator supplied.

    The chunks are deliberately unscrubbed here: they are handed to
    ``build_prompt`` as ``evidence_chunks``, which is the chokepoint that runs
    ``redaction.scrub`` and wraps them inside ``<target_content>``.
    """
    if role not in BRIEF_RECIPIENT_ROLES:
        return []
    return [
        f"operator_brief document {index} [{_neutralize_target_content_tags(document.name)}]:\n"
        f"{_neutralize_target_content_tags(document.text)}"
        for index, document in enumerate(brief or [], start=1)
    ]


def enforce_operator_brief_bounds(
    brief: list[BriefDocument] | None,
    *,
    max_documents: int | None,
    max_document_chars: int | None,
) -> None:
    """Refuse a brief over a configured bound, naming the bound in the message.

    ``None`` means the bound is not configured, so nothing is refused (the
    numbers are the operator's to set). Raises :class:`OperatorBriefBoundError`
    whose message names the exceeded bound, its value, and the setting that
    carries it — the submission layer turns that into the API error.
    """
    if not brief:
        return
    if max_documents is not None and len(brief) > max_documents:
        msg = (
            f"Operator brief has {len(brief)} documents; the configured bound is "
            f"{max_documents} documents (scan_defaults.operator_brief_max_documents)."
        )
        raise OperatorBriefBoundError(msg)
    if max_document_chars is not None:
        for document in brief:
            document_chars = len(document.name) + len(document.text)
            if document_chars > max_document_chars:
                msg = (
                    f"Operator brief document '{document.name}' is {document_chars} "
                    f"characters; the configured bound is {max_document_chars} characters "
                    "(scan_defaults.operator_brief_max_document_chars)."
                )
                raise OperatorBriefBoundError(msg)


def parse_operator_brief_json(raw: str | None) -> list[BriefDocument]:
    """Parse the activity boundary's brief JSON back into documents.

    The workflow passes the persisted brief as a JSON string (the same shape as
    ``auth_profiles_json``); an absent or malformed payload yields no documents,
    which is the pre-brief behavior. Individual malformed documents are skipped
    rather than failing the scan: the brief is context, not a scan prerequisite.
    """
    if not raw:
        return []
    with suppress(json.JSONDecodeError):
        decoded: object = json.loads(raw)
        if isinstance(decoded, list):
            items = cast("list[object]", decoded)
            documents: list[BriefDocument] = []
            for item in items:
                with suppress(Exception):
                    documents.append(BriefDocument.model_validate(item))
            return documents
    return []
