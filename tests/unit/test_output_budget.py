"""The explicit output budget resolves from one shared constant (model-configuration).

Red first: no ``max_output_tokens`` setting exists on the resolution path, so
every assertion here fails until the change lands.
"""

from __future__ import annotations

import inspect
from importlib import import_module
from pathlib import Path

from quarry.schemas import DEFAULT_MAX_OUTPUT_TOKENS, ModelPanelEntry
from quarry_models.types import ModelRequest

# Every function whose ``max_output_tokens`` parameter is a default site: the
# agent loop plus the twelve activity implementations that are callable directly.
_DEFAULT_SITE_FUNCTIONS: tuple[tuple[str, str], ...] = (
    ("quarry_models.loop", "run_agent_loop"),
    ("quarry_activities.calibrate", "calibrate_impl"),
    ("quarry_activities.crash_input", "crash_input_turn_impl"),
    ("quarry_activities.dedup", "dedup_impl"),
    ("quarry_activities.dynamic_validate", "dynamic_validate_impl"),
    ("quarry_activities.exploit", "exploit_turn_impl"),
    ("quarry_activities.gapfill", "gapfill_impl"),
    ("quarry_activities.hunt", "hunt_impl"),
    ("quarry_activities.kb_recon", "kb_recon_impl"),
    ("quarry_activities.live_recon", "live_recon_impl"),
    ("quarry_activities.prove", "prove_impl"),
    ("quarry_activities.tracer", "tracer_impl"),
    ("quarry_activities.validate", "validate_impl"),
)


def test_shared_default_leaves_reasoning_headroom() -> None:
    assert DEFAULT_MAX_OUTPUT_TOKENS == 8192


def test_panel_models_resolve_the_shared_default() -> None:
    from quarry.panel_config import ModelTier, RoleConfig, TierKind, resolve_tier

    assert ModelTier().max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS
    assert RoleConfig().max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS

    # The implicit reasoner tier a single-model role synthesises carries it.
    tier = resolve_tier(RoleConfig(), TierKind.REASONER)
    assert tier is not None
    assert tier.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS


def test_per_role_override_resolves_through_the_shape() -> None:
    from quarry.panel_config import ModelTier, RoleConfig, TierKind, resolve_tier

    assert ModelTier(max_output_tokens=2048).max_output_tokens == 2048
    role = RoleConfig(max_output_tokens=2048)
    assert role.max_output_tokens == 2048
    tier = resolve_tier(role, TierKind.REASONER)
    assert tier is not None
    assert tier.max_output_tokens == 2048


def test_panel_entry_derives_the_shared_default() -> None:
    entry = ModelPanelEntry(id="p1", scan_id="s1", role="hunt", provider="mock", model="m")
    assert entry.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS
    overridden = ModelPanelEntry(
        id="p2", scan_id="s1", role="hunt", provider="mock", model="m", max_output_tokens=2048
    )
    assert overridden.max_output_tokens == 2048


def test_model_request_carries_the_shared_default() -> None:
    request = ModelRequest(task_name="t", scan_id="s", role="hunt")
    assert request.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS
    overridden = ModelRequest(task_name="t", scan_id="s", role="hunt", max_output_tokens=2048)
    assert overridden.max_output_tokens == 2048


def test_every_default_site_derives_from_the_shared_constant() -> None:
    for module_name, func_name in _DEFAULT_SITE_FUNCTIONS:
        fn = getattr(import_module(module_name), func_name)
        params = inspect.signature(fn).parameters
        assert params["max_output_tokens"].default == DEFAULT_MAX_OUTPUT_TOKENS, (
            f"{module_name}.{func_name} keeps an independent output-budget default"
        )


def test_snapshot_resolver_carries_the_output_budget(tmp_path: Path) -> None:
    """Replay re-resolves the role from the frozen panel entry; the budget rides it."""
    from quarry_replay.resolvers import resolve_hunt_inputs
    from tests.unit.replay_fixtures import build_repo, build_scan_db, make_arch_doc

    repo = build_repo(tmp_path)
    entry = ModelPanelEntry(
        id="snapshot-entry",
        scan_id="scan-replay-1",
        role="hunt",
        provider="litellm",
        model="model-v1",
        rate_limit_rpm=60,
        max_output_tokens=2048,
    )
    db_path = build_scan_db(
        tmp_path / "quarry.db",
        repo,
        arch_doc=make_arch_doc("scan-replay-1"),
        panel_snapshot=[entry],
    )

    selection = resolve_hunt_inputs(
        db_path=db_path,
        scan_id="scan-replay-1",
        repo_path=str(repo),
        vuln_class="secrets",
    )
    assert selection.panel.role_config.max_output_tokens == 2048
