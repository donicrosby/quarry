"""write_target_input — store a candidate crash input as a quarantined artifact.

The prove loop's tool contract for memory-safety work: the model proposes BYTES
(text, base64 or hex), never a command and never a path. The tool decodes, enforces
the per-kind size cap, and stores the bytes through the quarantine pipeline
(sha256 recorded, no execute bits, local-only unless the operator opted in). It
spawns nothing and writes nothing into the scanned repository.

The tool is bound per turn to the scan's artifact store and finding, so its
tool result can name the exact artifact the workflow will run. It is registered
only for the ``prove`` role; a call from any other role is refused by
``ToolRunner`` and recorded by the agent loop.
"""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from pathlib import Path
from typing import Any

from quarry.config import QuarrySettings
from quarry.schemas import ArtifactKind, ArtifactRef
from quarry_artifacts.quarantine import put_quarantined_artifact
from quarry_artifacts.store import ArtifactStore

#: Encodings the tool accepts. ``text`` is UTF-8; ``base64`` and ``hex`` encode bytes.
SUPPORTED_ENCODINGS: frozenset[str] = frozenset({"text", "base64", "hex"})

_BASE64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


class WriteTargetInputTool:
    """A store-bound ``write_target_input`` tool instance for one input loop."""

    name = "write_target_input"
    description = (
        "Store a candidate input for the image target as a quarantined file "
        "artifact. The bytes are run later against the scan's image target by "
        "the workflow; this tool executes nothing and accepts no path. Only "
        "available in the prove role."
    )
    roles: list[str] = ["prove"]
    input_schema: dict[str, Any] = {
        "type": "object",
        "required": ["encoding", "content"],
        "properties": {
            "encoding": {
                "type": "string",
                "enum": sorted(SUPPORTED_ENCODINGS),
                "description": "'text' for UTF-8, 'base64' or 'hex' for raw bytes",
            },
            "content": {
                "type": "string",
                "description": "The input bytes, encoded per the 'encoding' field",
            },
        },
        "additionalProperties": False,
    }

    def __init__(
        self,
        *,
        store: ArtifactStore,
        scan_id: str,
        candidate_finding_id: str,
        max_bytes: int | None = None,
    ) -> None:
        self._store = store
        self._scan_id = scan_id
        self._candidate_finding_id = candidate_finding_id
        self._max_bytes = max_bytes
        #: Every accepted write, in order. The turn activity reads the last one
        #: as the input this turn proposes; the model only sees id/hash/size.
        self.written: list[ArtifactRef] = []

    def _size_cap(self) -> int:
        if self._max_bytes is not None:
            return self._max_bytes
        return QuarrySettings().quarantine_max_target_input_bytes

    def run(self, inputs: dict[str, Any], repo_root: Path) -> str:  # noqa: ARG002
        """Decode, cap, and store the candidate input; return id/hash/size JSON."""
        encoding = str(inputs.get("encoding", "")).strip().lower()
        if encoding not in SUPPORTED_ENCODINGS:
            msg = (
                f"encoding must be one of {sorted(SUPPORTED_ENCODINGS)}, got "
                f"{encoding!r}; nothing was stored"
            )
            raise ValueError(msg)
        content = inputs.get("content")
        if not isinstance(content, str):
            msg = "content must be a string; nothing was stored"
            raise ValueError(msg)

        if encoding == "text":
            data = content.encode("utf-8")
        elif encoding == "hex":
            normalized = "".join(content.split())
            if len(normalized) % 2:
                msg = (
                    f"hex content has {len(normalized)} digits, an odd number; "
                    "each byte needs two hex digits; nothing was stored"
                )
                raise ValueError(msg)
            invalid = next(
                (char for char in normalized if char not in "0123456789abcdefABCDEF"),
                None,
            )
            if invalid is not None:
                msg = (
                    f"content is not valid hex (character {invalid!r} is not a hex digit); "
                    "use only 0-9 and a-f; nothing was stored"
                )
                raise ValueError(msg)
            data = bytes.fromhex(normalized)
        else:
            if any(
                not char.isascii() or ((ord(char) < 32 or ord(char) == 127) and not char.isspace())
                for char in content
            ):
                msg = (
                    "content looks like raw bytes, not base64; encode them, or use "
                    "encoding 'text' or 'hex'; nothing was stored"
                )
                raise ValueError(msg)
            normalized = content
            for fence in ("```", "~~~"):
                normalized = normalized.replace(fence, "")
            normalized = "".join(
                line for line in normalized.splitlines() if line.strip().lower() != "base64"
            )
            normalized = "".join(
                char for char in normalized if char.isspace() or char in _BASE64_ALPHABET
            )
            normalized = "".join(normalized.split())
            data_length = len(normalized.rstrip("="))
            if data_length % 4 == 1:
                msg = (
                    "base64 length cannot decode (1 more than a multiple of 4); "
                    "a character was likely lost in a repeated run — use encoding 'hex' "
                    "or 'text'; nothing was stored"
                )
                raise ValueError(msg)
            padding = len(normalized) - data_length
            normalized = normalized[:data_length] + "=" * max(padding, -data_length % 4)
            try:
                data = base64.b64decode(normalized, validate=True)
            except (binascii.Error, ValueError) as exc:
                msg = (
                    f"content is not valid base64 ({exc}); nothing was stored and "
                    "no run result exists for it"
                )
                raise ValueError(msg) from exc

        cap = self._size_cap()
        if len(data) > cap:
            msg = (
                f"candidate input is {len(data)} bytes; the cap is {cap} bytes "
                "(quarantine_max_target_input_bytes). Nothing was stored and no "
                "run result exists for it."
            )
            raise ValueError(msg)

        key = (
            f"{self._scan_id}/{self._candidate_finding_id}/target-inputs/"
            f"{len(self.written) + 1}-{uuid.uuid4().hex[:8]}"
        )
        outcome = put_quarantined_artifact(
            self._store,
            key,
            data,
            kind=ArtifactKind.TARGET_INPUT,
            content_type="application/octet-stream",
            scan_id=self._scan_id,
        )
        ref = outcome.artifact_ref
        self.written.append(ref)
        return json.dumps(
            {
                "artifact_id": ref.id,
                "sha256": ref.sha256,
                "size_bytes": ref.size_bytes,
            }
        )
