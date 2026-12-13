"""Quarry workflow package."""

# Sandbox guard: the workflow sandbox warns when a module is imported after the
# initial workflow load. ``quarry.schemas`` imports ``quarry_models.credibility``
# lazily (a module-level import there would be circular), so preload it with the
# package: the initial load of every registered workflow runs this module first.
import quarry_models.credibility
from quarry_activities.inputs import RunDiffScanInput
from quarry_workflows.diff_scan import RunDiffScanResult, RunDiffScanWorkflow
from quarry_workflows.recon import ReconWorkflow
from quarry_workflows.run_scan import (
    RunScanInput,
    RunScanResult,
    RunScanWorkflow,
    run_scan,
)

__all__ = [
    "ReconWorkflow",
    "RunDiffScanInput",
    "RunDiffScanResult",
    "RunDiffScanWorkflow",
    "RunScanInput",
    "RunScanResult",
    "RunScanWorkflow",
    "run_scan",
]

# The preload is used for its import side effect; this reference keeps static
# analysis honest without an ignore comment in any tool's syntax.
_ = quarry_models.credibility
