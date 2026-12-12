"""A C repository is a first-class target: recon, fan-out, and a source-citing hunt.

memory-safety-class › "Systems-language targets are first-class". Runs the real
recon workflow (mock model) over a tmp C fixture, fans memory_safety tasks out of
the resulting ArchitectureDoc, and hunts with a scripted model answer that cites
a source line — the evidence path a memory-safety candidate must carry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel
from temporalio.client import Client
from temporalio.worker import Worker

from quarry.schemas import AgentTask, ArchitectureDoc, CandidateFinding, VulnerabilityClass
from quarry_activities.emit_agent_tasks import emit_agent_tasks
from quarry_activities.hunt import hunt_impl
from quarry_models.loop import ToolCallRequest
from quarry_models.mock_client import MockModelClient
from quarry_models.types import BudgetSpec
from quarry_workflows.recon import ReconWorkflow


def _write_c_fixture(root: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "Makefile").write_text(
        "CC ?= cc\n"
        "CFLAGS ?= -g -O0\n"
        "all: parser\n"
        "parser: src/parser.c\n"
        "\t$(CC) $(CFLAGS) -o parser src/parser.c\n",
        encoding="utf-8",
    )
    (root / "src" / "parser.c").write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "\n"
        "static char name[16];\n"
        "\n"
        "int parse_header(const char *line) {\n"
        "    /* sink: unbounded copy of an attacker-controlled line */\n"
        "    strcpy(name, line);\n"
        "    return (int)strlen(name);\n"
        "}\n"
        "\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc > 1) { return parse_header(argv[1]); }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    return root


class _HuntResponse(BaseModel):
    """Model output schema for the hunt agent loop (scripted answer)."""

    findings: list[dict[str, Any]] = []
    coverage_gaps: list[dict[str, Any]] = []
    tool_calls: list[ToolCallRequest] = []


def _finding_response() -> _HuntResponse:
    return _HuntResponse(
        findings=[
            {
                "vuln_class": "memory_safety",
                "title": "Unbounded strcpy into a fixed 16-byte buffer",
                "hypothesis": "argv[1] reaches strcpy(name, line) with no length check.",
                "affected_component": "src/parser.c:8",
                "confidence": "high",
                "severity": "high",
                "evidence_path": [{"path": "src/parser.c", "line": 8}],
                "source_refs": [{"file_path": "src/parser.c", "start_line": 8, "end_line": 8}],
            }
        ],
        tool_calls=[],
    )


async def test_c_repository_recons_and_hunts_memory_safety(
    temporal_client: Client, temporal_worker: Worker, tmp_path: Path
) -> None:
    repo = _write_c_fixture(tmp_path / "c-target")

    doc = await temporal_client.execute_workflow(
        ReconWorkflow.run,
        args=[str(repo), "memory-safety-c-scan", str(tmp_path / "quarry.db")],
        id="recon-memory-safety-c",
        task_queue="quarry-control",
    )

    assert isinstance(doc, ArchitectureDoc)
    assert doc.primary_language == "c"
    assert any("make" in command.command for command in doc.build_commands)
    assert doc.subsystems

    raw_tasks = emit_agent_tasks("memory-safety-c-scan", doc.model_dump_json(), ["memory_safety"])
    tasks = [AgentTask.model_validate(item) for item in raw_tasks]
    assert tasks, "expected memory_safety tasks for the C fixture"
    assert all(task.vuln_class is VulnerabilityClass.MEMORY_SAFETY for task in tasks)

    findings, _gaps = hunt_impl(
        task=tasks[0],
        repo_path=str(repo),
        max_iterations=1,
        budget_spec=BudgetSpec(max_cost_usd=None),
        client=MockModelClient(default=_finding_response()),
    )

    assert findings, "the scripted hunter answer must yield a candidate"
    candidate = findings[0]
    assert isinstance(candidate, CandidateFinding)
    assert candidate.vuln_class is VulnerabilityClass.MEMORY_SAFETY
    assert candidate.evidence_path, "a memory-safety candidate carries a source locator"
    assert candidate.evidence_path[0].path == "src/parser.c"
    assert candidate.evidence_path[0].line == 8
