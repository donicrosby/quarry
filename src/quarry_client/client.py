from __future__ import annotations

import json
from collections.abc import AsyncIterator
from types import TracebackType
from typing import Any, Self, cast
from urllib.parse import quote

import httpx

from quarry.schemas import (
    AgentFeedAgent,
    AgentFeedPage,
    AgentFeedRow,
    BriefDocument,
    CandidateFinding,
    FinalFinding,
    ImageTargetSpec,
    IntegrationRun,
    ProofArtifact,
    Scan,
    ScanSummary,
    VulnerabilityClass,
    WorkflowEvent,
)

FindingsResponse = dict[str, list[CandidateFinding] | list[FinalFinding]]


class QuarryClient:
    """Async HTTP client for the Quarry API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url
        self._client = httpx.AsyncClient(base_url=base_url, timeout=timeout, transport=transport)
        self.last_agent_feed_seq = 0

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def start_scan(
        self,
        repo_path: str,
        target_url: str | None = None,
        vuln_classes: list[VulnerabilityClass] | None = None,
        repo_url: str | None = None,
        dynamic_validation_enabled: bool = False,
        live_prove_enabled: bool = False,
        auth_profiles_json: str | None = None,
        benchmark: bool = False,
        benchmark_label: str | None = None,
        plugins_active: list[str] | None = None,
        image_target: ImageTargetSpec | None = None,
        budget_cap_usd: float | None = None,
        operator_brief: list[BriefDocument] | None = None,
        proof_enabled: bool | None = None,
    ) -> dict[str, str]:
        body: dict[str, Any] = {
            "repo_path": repo_path,
            "repo_url": repo_url,
            "target_url": target_url,
            "vuln_classes": [vc.value for vc in vuln_classes] if vuln_classes else [],
            "dynamic_validation_enabled": dynamic_validation_enabled,
            "live_prove_enabled": live_prove_enabled,
            "auth_profiles_json": auth_profiles_json,
            "benchmark": benchmark,
            "operator_brief": [
                document.model_dump(mode="json") for document in (operator_brief or [])
            ],
        }
        # Only send the field when set: an absent label keeps the unlabeled test
        # id (`quarry-test-{scan id}`), backward-compatible with older servers.
        if benchmark_label is not None:
            body["benchmark_label"] = benchmark_label
        # Only send the field when set: an omitted field keeps the server's
        # quarry.toml fallback (backward-compatible with older servers).
        if plugins_active is not None:
            body["plugins_active"] = list(plugins_active)
        # Only send the field when set: an absent field keeps the server's
        # no-image-target behavior (backward-compatible with older servers).
        if image_target is not None:
            body["image_target"] = image_target.model_dump(mode="json")
        if budget_cap_usd is not None:
            body["budget_cap_usd"] = budget_cap_usd
        # Only send the field when explicitly set: an absent field lets the
        # server derive the prove default from the image target, while an
        # explicit False overrides an image target's default-on.
        if proof_enabled is not None:
            body["proof_enabled"] = proof_enabled
        response = await self._client.post("/scans", json=body)
        response.raise_for_status()
        payload = _json_object(response)
        return {"scan_id": str(payload["scan_id"]), "status": str(payload["status"])}

    async def start_diff_scan(
        self,
        repo_path: str,
        base_commit: str,
        head_commit: str,
    ) -> dict[str, str]:
        response = await self._client.post(
            "/scans/diff",
            json={
                "repo_path": repo_path,
                "base_commit": base_commit,
                "head_commit": head_commit,
            },
        )
        response.raise_for_status()
        payload = _json_object(response)
        return {"scan_id": str(payload["scan_id"]), "status": str(payload["status"])}

    async def get_scan(self, scan_id: str) -> Scan:
        response = await self._client.get(f"/scans/{scan_id}")
        response.raise_for_status()
        return Scan.model_validate(_json_object(response))

    async def list_scans(self) -> list[ScanSummary]:
        response = await self._client.get("/scans")
        response.raise_for_status()
        return [ScanSummary.model_validate(item) for item in _json_list(response)]

    async def get_scan_status(self, scan_id: str) -> dict[str, Any]:
        async with self._client.stream("GET", f"/scans/{scan_id}/status") as response:
            response.raise_for_status()
            data_lines: list[str] = []
            async for line in response.aiter_lines():
                if line == "":
                    parsed = _parse_sse_data(data_lines)
                    if parsed is not None:
                        return parsed
                    data_lines.clear()
                    continue
                if line.startswith("data:"):
                    data_lines.append(line.removeprefix("data:").strip())

            parsed = _parse_sse_data(data_lines)
            if parsed is not None:
                return parsed
        return {}

    async def cancel_scan(self, scan_id: str) -> dict[str, str]:
        response = await self._client.post(f"/scans/{scan_id}/cancel")
        response.raise_for_status()
        payload = _json_object(response)
        return {"scan_id": str(payload["scan_id"]), "status": str(payload["status"])}

    async def resume_scan(self, scan_id: str) -> dict[str, str]:
        response = await self._client.post(f"/scans/{scan_id}/resume")
        response.raise_for_status()
        payload = _json_object(response)
        return {"scan_id": str(payload["scan_id"]), "status": str(payload["status"])}

    async def replay_scan(self, scan_id: str) -> dict[str, str]:
        response = await self._client.post(f"/scans/{scan_id}/replay")
        response.raise_for_status()
        payload = _json_object(response)
        return {
            "scan_id": str(payload["scan_id"]),
            "report_path": str(payload["report_path"]),
            "mode": str(payload["mode"]),
        }

    async def get_findings(self, scan_id: str) -> FindingsResponse:
        response = await self._client.get(f"/scans/{scan_id}/findings")
        response.raise_for_status()
        payload = _json_object(response)
        candidate_findings = _required_json_list(payload, "candidate_findings")
        final_findings = _required_json_list(payload, "final_findings")
        return {
            "candidate_findings": [
                CandidateFinding.model_validate(item) for item in candidate_findings
            ],
            "final_findings": [FinalFinding.model_validate(item) for item in final_findings],
        }

    async def get_integrations(self, scan_id: str) -> list[IntegrationRun]:
        response = await self._client.get(f"/scans/{scan_id}/integrations")
        response.raise_for_status()
        return [IntegrationRun.model_validate(item) for item in _json_list(response)]

    async def get_scan_proofs(self, scan_id: str) -> list[ProofArtifact]:
        response = await self._client.get(f"/scans/{scan_id}/proofs")
        response.raise_for_status()
        return [ProofArtifact.model_validate(item) for item in _json_list(response)]

    async def get_scan_usage(self, scan_id: str) -> dict[str, Any]:
        response = await self._client.get(f"/scans/{scan_id}/usage")
        response.raise_for_status()
        return _json_object(response)

    async def list_scan_agents(self, scan_id: str) -> list[AgentFeedAgent]:
        """List the agent logs recorded for a scan."""
        response = await self._client.get(f"/scans/{scan_id}/agents")
        response.raise_for_status()
        return [AgentFeedAgent.model_validate(item) for item in _json_list(response)]

    async def get_agent_feed_page(
        self,
        scan_id: str,
        role: str,
        instance_id: str,
        *,
        after_seq: int = 0,
        limit: int = 200,
    ) -> AgentFeedPage:
        """Fetch a page of projected rows for one agent instance."""
        path = _agent_feed_path(scan_id, role, instance_id)
        response = await self._client.get(
            path,
            params={"after_seq": after_seq, "limit": limit},
        )
        response.raise_for_status()
        return AgentFeedPage.model_validate(_json_object(response))

    async def stream_agent_feed(
        self,
        scan_id: str,
        role: str,
        instance_id: str,
        *,
        after_seq: int | None = None,
    ) -> AsyncIterator[AgentFeedRow]:
        """Yield SSE feed rows and remember the last line sequence received."""
        cursor = self.last_agent_feed_seq if after_seq is None else after_seq
        self.last_agent_feed_seq = cursor
        path = _agent_feed_path(scan_id, role, instance_id)
        async with self._client.stream(
            "GET",
            path,
            params={"after_seq": cursor},
            headers={"Accept": "text/event-stream", "Last-Event-ID": str(cursor)},
        ) as response:
            response.raise_for_status()
            frame_id: int | None = None
            data_lines: list[str] = []
            async for line in response.aiter_lines():
                if line == "":
                    row = _agent_feed_sse_row(frame_id, data_lines)
                    if row is not None:
                        self.last_agent_feed_seq = max(
                            self.last_agent_feed_seq, frame_id or row.seq
                        )
                        yield row
                    frame_id = None
                    data_lines.clear()
                elif line.startswith("id:"):
                    try:
                        frame_id = int(line.removeprefix("id:").strip())
                    except ValueError:
                        frame_id = None
                elif line.startswith("data:"):
                    data_lines.append(line.removeprefix("data:").strip())
            row = _agent_feed_sse_row(frame_id, data_lines)
            if row is not None:
                self.last_agent_feed_seq = max(self.last_agent_feed_seq, frame_id or row.seq)
                yield row

    async def poll_events(
        self,
        scan_id: str,
        event_types: list[str] | None = None,
        after_id: str | None = None,
        limit: int = 100,
    ) -> list[WorkflowEvent]:
        """Poll the events endpoint for iteration-grained agent events.

        Parameters
        ----------
        scan_id:
            Scan to query.
        event_types:
            Filter patterns (e.g. ['agent.action_proposed', 'agent.*']).
            ``agent.*`` matches all events starting with ``agent.``.
        after_id:
            Cursor (exclusive) for pagination.
        limit:
            Maximum rows to return.

        Returns
        -------
        list[WorkflowEvent]
            Matching events ordered by created_at.
        """
        params: dict[str, Any] = {"limit": limit}
        if event_types:
            params["event_types"] = event_types
        if after_id:
            params["after_id"] = after_id

        response = await self._client.get(f"/scans/{scan_id}/events", params=params)
        response.raise_for_status()
        return [WorkflowEvent.model_validate(item) for item in _json_list(response)]


def _json_object(response: httpx.Response) -> dict[str, Any]:
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("Expected JSON object response")
    return cast(dict[str, Any], payload)


def _json_list(response: httpx.Response) -> list[Any]:
    payload = response.json()
    if not isinstance(payload, list):
        raise ValueError("Expected JSON array response")
    return cast(list[Any], payload)


def _required_json_list(payload: dict[str, Any], key: str) -> list[Any]:
    value = payload[key]
    if not isinstance(value, list):
        raise ValueError(f"Expected '{key}' to be a JSON array")
    return cast(list[Any], value)


def _agent_feed_path(scan_id: str, role: str, instance_id: str) -> str:
    return (
        f"/scans/{quote(scan_id, safe='')}/agents/"
        f"{quote(role, safe='')}/{quote(instance_id, safe='')}/events"
    )


def _agent_feed_sse_row(frame_id: int | None, data_lines: list[str]) -> AgentFeedRow | None:
    if not data_lines:
        return None
    payload = json.loads("\n".join(data_lines))
    row = AgentFeedRow.model_validate(payload)
    if frame_id is not None and frame_id != (row.updated_seq or row.seq):
        raise ValueError("Agent feed SSE id does not match its row sequence")
    return row


def _parse_sse_data(data_lines: list[str]) -> dict[str, Any] | None:
    if not data_lines:
        return None
    payload = json.loads("\n".join(data_lines))
    if not isinstance(payload, dict):
        return {"data": payload}
    return cast(dict[str, Any], payload)
