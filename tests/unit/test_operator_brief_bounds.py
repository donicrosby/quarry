"""The operator brief is bounded at submission and delivered only to evidence roles.

operator-brief › "The brief is bounded" (the refusal mechanism is fixed, the
numbers are the operator's — unset means no bound) and › "The brief reaches
hunters and provers, not the validator".
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from quarry.config import QuarrySettings
from quarry.operator_brief import OperatorBriefBoundError, enforce_operator_brief_bounds
from quarry.panel_config import load_quarry_config
from quarry.schemas import BriefDocument


def _brief(*texts: str) -> list[BriefDocument]:
    return [
        BriefDocument(name=f"doc-{index}", text=text) for index, text in enumerate(texts, start=1)
    ]


# ---------------------------------------------------------------------------
# The bounds mechanism (pure)
# ---------------------------------------------------------------------------


def test_a_brief_within_every_bound_is_accepted() -> None:
    enforce_operator_brief_bounds(_brief("short note"), max_documents=2, max_document_chars=64)


def test_an_oversized_document_names_the_size_bound() -> None:
    with pytest.raises(OperatorBriefBoundError) as exc_info:
        enforce_operator_brief_bounds(
            [BriefDocument(name="doc", text="x" * 62)],
            max_documents=2,
            max_document_chars=64,
        )

    message = str(exc_info.value)
    assert "65 characters" in message
    assert "64" in message
    assert "operator_brief_max_document_chars" in message


def test_a_document_at_the_character_bound_is_accepted() -> None:
    enforce_operator_brief_bounds(
        [BriefDocument(name="doc", text="x" * 61)],
        max_documents=2,
        max_document_chars=64,
    )


def test_an_oversized_name_counts_toward_the_document_bound() -> None:
    with pytest.raises(OperatorBriefBoundError) as exc_info:
        enforce_operator_brief_bounds(
            [BriefDocument(name="n" * 1_000, text="x")],
            max_documents=2,
            max_document_chars=100,
        )

    message = str(exc_info.value)
    assert "1001 characters" in message
    assert "100 characters" in message
    assert "operator_brief_max_document_chars" in message


def test_too_many_documents_names_the_count_bound() -> None:
    with pytest.raises(OperatorBriefBoundError) as exc_info:
        enforce_operator_brief_bounds(_brief("a", "b", "c"), max_documents=2, max_document_chars=64)

    message = str(exc_info.value)
    assert "3 documents" in message
    assert "2 documents" in message
    assert "operator_brief_max_documents" in message


def test_unset_bounds_refuse_nothing() -> None:
    """No configured bound means no refusal — the numbers are the operator's."""
    enforce_operator_brief_bounds(
        _brief("x" * 100_000, "y"), max_documents=None, max_document_chars=None
    )


def test_bounds_parse_from_quarry_toml(tmp_path: Path) -> None:
    toml_path = tmp_path / "quarry.toml"
    toml_path.write_text(
        "[scan_defaults]\n"
        "operator_brief_max_documents = 4\n"
        "operator_brief_max_document_chars = 2048\n",
        encoding="utf-8",
    )
    cfg = load_quarry_config(path=toml_path)
    assert cfg.scan_defaults.operator_brief_max_documents == 4
    assert cfg.scan_defaults.operator_brief_max_document_chars == 2048


# ---------------------------------------------------------------------------
# The API boundary refuses over-bound briefs with a message naming the bound
# ---------------------------------------------------------------------------


class _RecordingTemporalClient:
    def __init__(self) -> None:
        self.started_inputs: list[Any] = []

    async def start_workflow(
        self,
        workflow: str,
        scan_input: Any,
        *,
        id: str,
        task_queue: str,
    ) -> object:
        self.started_inputs.append(scan_input)
        return object()


@pytest.fixture
async def brief_api(tmp_path: Path) -> AsyncGenerator[tuple[AsyncClient, _RecordingTemporalClient]]:
    from quarry_server.app import create_app

    app = create_app()
    temporal_client = _RecordingTemporalClient()
    app.state.temporal_client = temporal_client
    app.state.settings = QuarrySettings(db_path=str(tmp_path / "quarry.db"))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client, temporal_client


def _bound_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    toml_path = tmp_path / "quarry.toml"
    toml_path.write_text(f"[scan_defaults]\n{body}", encoding="utf-8")
    cfg = load_quarry_config(path=toml_path)
    monkeypatch.setattr("quarry_server.routers.scans.load_quarry_config", lambda: cfg)


async def test_submission_refuses_an_oversized_document_naming_the_bound(
    brief_api: tuple[AsyncClient, _RecordingTemporalClient],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, temporal_client = brief_api
    _bound_config(tmp_path, monkeypatch, "operator_brief_max_document_chars = 8\n")

    response = await client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "operator_brief": [{"name": "crash.log", "text": "nine byte"}],
        },
    )

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert "operator_brief_max_document_chars" in detail
    assert "8" in detail
    assert temporal_client.started_inputs == []


async def test_submission_refuses_too_many_documents_naming_the_bound(
    brief_api: tuple[AsyncClient, _RecordingTemporalClient],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, temporal_client = brief_api
    _bound_config(tmp_path, monkeypatch, "operator_brief_max_documents = 1\n")

    response = await client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "operator_brief": [
                {"name": "one", "text": "a"},
                {"name": "two", "text": "b"},
            ],
        },
    )

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert "operator_brief_max_documents" in detail
    assert temporal_client.started_inputs == []


async def test_a_within_bounds_brief_starts_the_scan_with_the_documents(
    brief_api: tuple[AsyncClient, _RecordingTemporalClient],
) -> None:
    client, temporal_client = brief_api

    response = await client.post(
        "/scans",
        json={
            "repo_path": "/tmp/example-repo",
            "operator_brief": [
                {"name": "crash.log", "text": "heap-buffer-overflow in parse_header"},
                {"name": "notes.md", "text": "look at the length field"},
            ],
        },
    )

    assert response.status_code == 201
    assert len(temporal_client.started_inputs) == 1
    started = temporal_client.started_inputs[0]
    assert [doc.name for doc in started.operator_brief] == ["crash.log", "notes.md"]
    assert started.operator_brief[0].text == "heap-buffer-overflow in parse_header"
