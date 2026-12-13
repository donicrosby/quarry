"""Tests: scan-default knobs for image targets and the crash-input run cap.

The bounds exist as configuration (the spec requires their existence and
enforcement, not a particular value); these pin the shipped defaults and that a
direct workflow start still carries the cap.
"""

from __future__ import annotations

from quarry.panel_config import ScanDefaultsConfig
from quarry_workflows.run_scan import RunScanInput


def test_scan_defaults_carry_the_image_target_bounds() -> None:
    defaults = ScanDefaultsConfig()
    assert defaults.image_target_time_limit_seconds == 10
    assert defaults.image_target_memory_limit == "2g"
    assert defaults.image_target_output_limit_bytes == 10 * 1024


def test_scan_defaults_carry_the_runs_per_finding_cap() -> None:
    assert ScanDefaultsConfig().crash_input_max_runs == 20


def test_the_workflow_input_defaults_to_the_same_cap() -> None:
    assert RunScanInput(repo_path="/repo").crash_input_max_runs == 20


def test_image_target_time_limit_default_stays_inside_the_enforced_range() -> None:
    defaults = ScanDefaultsConfig()
    assert 1 <= defaults.image_target_time_limit_seconds <= 60
