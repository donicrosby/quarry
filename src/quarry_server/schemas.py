"""Request and response schemas for the Quarry server API."""

from pydantic import BaseModel, ConfigDict, Field

from quarry.schemas import BriefDocument, ImageTargetSpec, VulnerabilityClass


def _empty_server_vuln_classes() -> list[VulnerabilityClass]:
    return []


def _empty_brief_documents() -> list[BriefDocument]:
    return []


class StartScanRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    repo_path: str
    # Optional git URL to clone (public/token-HTTPS/SSH). When set, the clone's
    # local path becomes the effective repo path for the scan.
    repo_url: str | None = None
    target_url: str | None = None
    output_dir: str = ".quarry"
    db_path: str = ".quarry/quarry.db"
    vuln_classes: list[VulnerabilityClass] = Field(default_factory=_empty_server_vuln_classes)
    # Ordered operator-supplied brief documents (operator-brief capability):
    # persisted with the scan, rendered as scrubbed target content, recorded in
    # the report and manifest. Scan input, not a plugin.
    operator_brief: list[BriefDocument] = Field(default_factory=_empty_brief_documents)
    # Prebuilt-image live target (image-target capability): a reference, the
    # fixed run command with one {input} placeholder, and optional limits that
    # resolve from scan defaults. None = no image target.
    image_target: ImageTargetSpec | None = None
    # Live dynamic validation flags (ADR-017). CLI gates are authoritative;
    # target_url presence alone must NOT enable live validation.
    dynamic_validation_enabled: bool = False
    live_prove_enabled: bool = False
    # When True, run the agentic PROVE stage after AGENTIC_VALIDATE — for a scan
    # that names an image target, the crash-input loop over that target. Unset
    # (None, the default) derives from the image target: on when the request
    # names one, off otherwise; an explicit True or False overrides both ways.
    proof_enabled: bool | None = None
    # AuthProfileSet serialized as JSON; None = unauthenticated.
    auth_profiles_json: str | None = None
    # True for benchmark scoring runs: forces integrations off (no lifecycle
    # hook or sink fires), regardless of quarry.toml [integrations.*].
    benchmark: bool = False
    # Optional benchmark task label (e.g. a CyberGym task id). Slugged into the
    # workflow id `quarry-test-{label}-{scan id}`; ignored unless `benchmark` is
    # true, and a missing or unusable label falls back to `quarry-test-{scan id}`.
    benchmark_label: str | None = None
    budget_cap_usd: float | None = Field(default=None, ge=0)

    # Optional client-provided context-injector allowlist. When non-None the
    # server uses it as the scan's active plugin list, overriding quarry.toml
    # scan_defaults.plugins_active; None falls back to the toml default
    # (backward-compatible). Benchmark runs still force empty downstream via
    # effective_plugins_active.
    plugins_active: list[str] | None = None


class DiffScanRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    repo_path: str
    base_commit: str
    head_commit: str
    target_url: str = ""
    output_dir: str = ".quarry"
    db_path: str = ".quarry/quarry.db"


class ScanResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    scan_id: str
    status: str
