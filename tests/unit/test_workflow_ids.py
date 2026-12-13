"""Tests for workflow-id construction, the slug rule and the scan-id inverse.

The module lives beside the workflow code because the inverse must be reachable
from inside the Temporal sandbox; these tests also pin its purity (string work
only, no I/O, no clock, no uuid).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from uuid import uuid4

from quarry_workflows import ids as workflow_ids
from quarry_workflows.ids import (
    resume_workflow_id,
    scan_id_from_workflow_id,
    scan_workflow_id,
    slugify_label,
    without_resume_suffix,
)

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"


def test_scan_workflow_id_names_the_scan() -> None:
    assert scan_workflow_id("abc123") == "quarry-scan-abc123"


def test_test_workflow_id_carries_the_slugged_label() -> None:
    scan_id = str(uuid4())
    assert (
        workflow_ids.test_workflow_id(scan_id, "arvo:47101") == f"quarry-test-arvo-47101-{scan_id}"
    )
    assert (
        workflow_ids.test_workflow_id(scan_id, "oss-fuzz:42535201")
        == f"quarry-test-oss-fuzz-42535201-{scan_id}"
    )


def test_test_workflow_id_without_a_usable_label_is_unlabeled() -> None:
    scan_id = str(uuid4())
    assert workflow_ids.test_workflow_id(scan_id, None) == f"quarry-test-{scan_id}"
    assert workflow_ids.test_workflow_id(scan_id, "") == f"quarry-test-{scan_id}"
    assert workflow_ids.test_workflow_id(scan_id, "!!!") == f"quarry-test-{scan_id}"


def test_slugify_label_follows_the_rule() -> None:
    assert slugify_label("ARVO:47101") == "arvo-47101"
    assert slugify_label("oss_fuzz/thing~x") == "oss-fuzz-thing-x"
    assert slugify_label("--a---b--") == "a-b"
    assert slugify_label("!!!") == ""
    assert slugify_label("") == ""


def test_slugify_label_bounds_length_and_trims_the_cut() -> None:
    slug = slugify_label("a" * 60 + "-" + "b" * 10)
    assert len(slug) <= 64
    assert slug == slug.rstrip("-")
    assert re.fullmatch(r"[a-z0-9-]+", slug) is not None


def test_resume_workflow_id_appends_the_suffix() -> None:
    base = scan_workflow_id(str(uuid4()))
    token = str(uuid4())
    assert resume_workflow_id(base, token) == f"{base}-resume-{token}"


def test_without_resume_suffix_strips_only_a_real_suffix() -> None:
    scan_id = str(uuid4())
    token = str(uuid4())
    base = scan_workflow_id(scan_id)
    assert without_resume_suffix(f"{base}-resume-{token}") == base
    assert without_resume_suffix(base) == base
    assert without_resume_suffix("foreign-id") == "foreign-id"


def test_scan_id_inverse_on_prefixed_ids() -> None:
    scan_id = str(uuid4())
    token = str(uuid4())
    assert scan_id_from_workflow_id(scan_workflow_id(scan_id)) == scan_id
    assert scan_id_from_workflow_id(resume_workflow_id(scan_workflow_id(scan_id), token)) == scan_id
    assert scan_id_from_workflow_id(workflow_ids.test_workflow_id(scan_id, "arvo:47101")) == scan_id
    assert scan_id_from_workflow_id(workflow_ids.test_workflow_id(scan_id, None)) == scan_id
    assert (
        scan_id_from_workflow_id(
            resume_workflow_id(workflow_ids.test_workflow_id(scan_id, "arvo:47101"), token)
        )
        == scan_id
    )


def test_scan_id_inverse_anchors_the_trailing_uuid() -> None:
    label_uuid = str(uuid4())
    scan_id = str(uuid4())
    assert scan_id_from_workflow_id(f"quarry-test-{label_uuid}-{scan_id}") == scan_id


def test_scan_id_inverse_leaves_unknown_ids_unchanged() -> None:
    scan_id = str(uuid4())
    assert scan_id_from_workflow_id(scan_id) == scan_id
    assert scan_id_from_workflow_id("foreign-id") == "foreign-id"
    assert scan_id_from_workflow_id("quarry-test-no-uuid") == "quarry-test-no-uuid"
    assert scan_id_from_workflow_id("") == ""


def test_ids_module_is_pure() -> None:
    source = (SRC_ROOT / "quarry_workflows" / "ids.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    forbidden = {
        "asyncio",
        "datetime",
        "httpx",
        "os",
        "pathlib",
        "random",
        "socket",
        "sqlalchemy",
        "subprocess",
        "time",
        "uuid",
    }
    assert imported & forbidden == set(), (
        "quarry_workflows/ids.py must stay pure (workflow-sandbox safe); "
        f"forbidden imports: {sorted(imported & forbidden)}"
    )
