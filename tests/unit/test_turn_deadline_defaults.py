"""The turn deadline resolves from one shared constant (model-configuration).

Red first: none of the sixteen default sites derive from a shared constant and
no stream-idle setting exists on the resolution path until the change lands.
"""

from __future__ import annotations

import inspect
from importlib import import_module
from pathlib import Path

from quarry.schemas import (
    DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS,
    DEFAULT_TURN_TIMEOUT_SECONDS,
    ModelPanelEntry,
)

_SRC = Path(__file__).resolve().parents[2] / "src"

# Every function whose ``turn_timeout_seconds`` parameter is a default site: the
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


def test_shared_constants_carry_the_defaults() -> None:
    assert DEFAULT_TURN_TIMEOUT_SECONDS == 600
    assert DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS == 120


def test_panel_models_resolve_the_shared_defaults() -> None:
    from quarry.panel_config import ModelTier, RoleConfig, TierKind, resolve_tier

    assert ModelTier().turn_timeout_seconds == DEFAULT_TURN_TIMEOUT_SECONDS
    assert ModelTier().stream_idle_timeout_seconds == DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS
    assert RoleConfig().turn_timeout_seconds == DEFAULT_TURN_TIMEOUT_SECONDS
    assert RoleConfig().stream_idle_timeout_seconds == DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS

    # The implicit reasoner tier a single-model role synthesises carries both.
    tier = resolve_tier(RoleConfig(), TierKind.REASONER)
    assert tier is not None
    assert tier.turn_timeout_seconds == DEFAULT_TURN_TIMEOUT_SECONDS
    assert tier.stream_idle_timeout_seconds == DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS


def test_panel_entry_derives_the_shared_defaults() -> None:
    entry = ModelPanelEntry(id="p1", scan_id="s1", role="hunt", provider="mock", model="m")
    assert entry.turn_timeout_seconds == DEFAULT_TURN_TIMEOUT_SECONDS
    assert entry.stream_idle_timeout_seconds == DEFAULT_STREAM_IDLE_TIMEOUT_SECONDS


def test_every_default_site_derives_from_the_shared_constant() -> None:
    for module_name, func_name in _DEFAULT_SITE_FUNCTIONS:
        fn = getattr(import_module(module_name), func_name)
        params = inspect.signature(fn).parameters
        assert params["turn_timeout_seconds"].default == DEFAULT_TURN_TIMEOUT_SECONDS, (
            f"{module_name}.{func_name} keeps an independent deadline default"
        )
        # The idle setting rides the same resolution path.
        assert "stream_idle_timeout_seconds" in params, (
            f"{module_name}.{func_name} cannot carry the idle deadline"
        )


def test_no_deadline_default_site_keeps_the_old_literal() -> None:
    offenders = [
        f"{path.relative_to(_SRC)}:{lineno}"
        for path in sorted(_SRC.rglob("*.py"))
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if "turn_timeout_seconds: int = 120" in line
    ]
    assert offenders == []
