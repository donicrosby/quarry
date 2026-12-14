"""Workflow-id construction and the scan-id inverse.

A run's Temporal workflow id says what the run is:
``quarry-scan-{scan id}`` for a scan or diff scan, ``quarry-test-{label}-{scan
id}`` for a benchmark run, and a base id plus ``-resume-{uuid}`` for a resumed
run. The inverse (``scan_id_from_workflow_id``) recovers the scan id behind a
workflow id for the workflow's own fallback when no ``scan_id`` is supplied.

This module is pure string work: no I/O, no clock, no uuid generation. It lives
beside the workflow code because the inverse must be importable from inside the
Temporal sandbox, whose determinism rules forbid I/O and non-deterministic
sources; the resume token is passed in by the caller.
"""

from __future__ import annotations

import re

SCAN_PREFIX = "quarry-scan-"
TEST_PREFIX = "quarry-test-"
RESUME_INFIX = "-resume-"
MAX_LABEL_SLUG_LENGTH = 64

_UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_UUID_RE = re.compile(_UUID_PATTERN)
_RESUME_SUFFIX_RE = re.compile(rf"{re.escape(RESUME_INFIX)}{_UUID_PATTERN}$")
_TRAILING_UUID_RE = re.compile(rf"-({_UUID_PATTERN})$")
_NON_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_REPEATED_DASH_RE = re.compile(r"-+")


def _strip_resume_suffix(body: str) -> str:
    return _RESUME_SUFFIX_RE.sub("", body)


def scan_workflow_id(scan_id: str) -> str:
    """The workflow id of a scan's or diff scan's first run."""
    return f"{SCAN_PREFIX}{scan_id}"


def test_workflow_id(scan_id: str, label: str | None) -> str:
    """The workflow id of a benchmark run, labeled when the label slugs to one."""
    slug = slugify_label(label) if label is not None else ""
    if slug:
        return f"{TEST_PREFIX}{slug}-{scan_id}"
    return f"{TEST_PREFIX}{scan_id}"


def resume_workflow_id(base_id: str, resume_token: str) -> str:
    """A resumed run's workflow id: the run's base id plus one resume suffix."""
    return f"{base_id}{RESUME_INFIX}{resume_token}"


def without_resume_suffix(workflow_id: str) -> str:
    """``workflow_id`` without a trailing ``-resume-{uuid}`` suffix, if any."""
    return _strip_resume_suffix(workflow_id)


def scan_id_from_workflow_id(workflow_id: str) -> str:
    """The scan id behind a workflow id.

    Known-prefixed ids are unwrapped: the prefix and any trailing resume suffix
    are stripped, and a test id's label is split off at its trailing UUID. A
    bare UUID, a foreign string, or a test-format remainder with no trailing
    UUID is returned unchanged, so a direct start never misreads its id.
    """
    if workflow_id.startswith(SCAN_PREFIX):
        return _strip_resume_suffix(workflow_id[len(SCAN_PREFIX) :])
    if workflow_id.startswith(TEST_PREFIX):
        body = _strip_resume_suffix(workflow_id[len(TEST_PREFIX) :])
        if _UUID_RE.fullmatch(body):
            return body
        match = _TRAILING_UUID_RE.search(body)
        if match is not None:
            return match.group(1)
    return workflow_id


def slugify_label(label: str) -> str:
    """A workflow-id-safe label: lowercase ASCII letters, digits and ``-``.

    Every other character maps to ``-``; runs of ``-`` collapse to one; leading
    and trailing ``-`` are trimmed; the result is bounded in length. A label
    that slugs to the empty string is dropped by the caller.
    """
    slug = _NON_SLUG_RE.sub("-", label.lower())
    slug = _REPEATED_DASH_RE.sub("-", slug).strip("-")
    return slug[:MAX_LABEL_SLUG_LENGTH].rstrip("-")
