"""write_target_input — store a candidate crash input as a quarantined artifact.

The prove loop's tool contract for memory-safety work: the model proposes BYTES
(text, base64, hex or declared parts), never a command and never a path. The tool
decodes or expands the bytes, enforces the per-kind size cap, and stores the bytes
through the quarantine pipeline (sha256 recorded, no execute bits, local-only unless
the operator opted in). It spawns nothing and writes nothing into the scanned
repository.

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
from typing import Annotated, Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from quarry.config import QuarrySettings
from quarry.schemas import ArtifactKind, ArtifactRef
from quarry_artifacts.quarantine import put_quarantined_artifact
from quarry_artifacts.store import ArtifactStore

#: Encodings the tool accepts. ``text`` is UTF-8; ``base64`` and ``hex`` encode
#: bytes; ``parts`` declares an ordered list of hex, repeat and text parts.
SUPPORTED_ENCODINGS: frozenset[str] = frozenset({"text", "base64", "hex", "parts"})

_BASE64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_PART_KINDS = ("hex", "repeat", "text")


class TargetInputHexPart(BaseModel):
    """A hex-encoded byte fragment in a ``parts`` declaration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["hex"]
    data: str


class TargetInputRepeatPart(BaseModel):
    """One byte repeated ``count`` times in a ``parts`` declaration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["repeat"]
    byte: int = Field(ge=0, le=255)
    count: int = Field(ge=1)


class TargetInputTextPart(BaseModel):
    """A UTF-8 text fragment in a ``parts`` declaration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["text"]
    text: str


TargetInputPart = Annotated[
    TargetInputHexPart | TargetInputRepeatPart | TargetInputTextPart,
    Field(discriminator="kind"),
]
_PART_ADAPTER: TypeAdapter[TargetInputPart] = TypeAdapter(TargetInputPart)


def _parse_part(raw: Any, index: int) -> TargetInputPart:
    if not isinstance(raw, dict):
        msg = f"parts[{index}] must be an object with a 'kind'; nothing was stored"
        raise ValueError(msg)
    fields = cast("dict[str, Any]", raw)
    kind = fields.get("kind")
    if kind not in _PART_KINDS:
        msg = (
            f"parts[{index}] has unknown kind {kind!r}; "
            f"expected one of {_PART_KINDS}; nothing was stored"
        )
        raise ValueError(msg)
    if kind == "repeat":
        byte = fields.get("byte")
        if not isinstance(byte, int) or isinstance(byte, bool) or not 0 <= byte <= 255:
            msg = (
                f"parts[{index}] repeat byte must be an integer in 0..255, got {byte!r}; "
                "fix the byte value; nothing was stored"
            )
            raise ValueError(msg)
        count = fields.get("count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            msg = (
                f"parts[{index}] repeat count must be an integer >= 1, got {count!r}; "
                "fix the count; nothing was stored"
            )
            raise ValueError(msg)
    try:
        return _PART_ADAPTER.validate_python(fields)
    except ValidationError as exc:
        msg = f"parts[{index}] is invalid: {exc}; fix the part; nothing was stored"
        raise ValueError(msg) from exc


def _expand_parts(raw_parts: Any, *, max_bytes: int) -> bytes:
    """Validate a ``parts`` declaration, gate its size arithmetically, then expand it."""
    if raw_parts is None or (isinstance(raw_parts, list) and not raw_parts):
        msg = (
            "encoding 'parts' received an empty parts list; "
            "declare at least one hex, repeat or text part; nothing was stored"
        )
        raise ValueError(msg)
    if not isinstance(raw_parts, list):
        msg = "content_parts must be a list of parts; nothing was stored"
        raise ValueError(msg)

    items = cast("list[Any]", raw_parts)
    parsed: list[TargetInputPart] = []
    hex_cleaned: list[str] = []
    total = 0
    for index, raw in enumerate(items):
        part = _parse_part(raw, index)
        parsed.append(part)
        if isinstance(part, TargetInputHexPart):
            cleaned = "".join(part.data.split())
            if len(cleaned) % 2:
                msg = (
                    f"parts[{index}] hex fragment has {len(cleaned)} digits, an odd number; "
                    "each byte needs two hex digits; nothing was stored"
                )
                raise ValueError(msg)
            invalid = next((char for char in cleaned if char not in _HEX_DIGITS), None)
            if invalid is not None:
                msg = (
                    f"parts[{index}] hex fragment has non-hex character {invalid!r}; "
                    "use only 0-9 and a-f; nothing was stored"
                )
                raise ValueError(msg)
            hex_cleaned.append(cleaned)
            total += len(cleaned) // 2
        elif isinstance(part, TargetInputRepeatPart):
            hex_cleaned.append("")
            total += part.count
        else:
            hex_cleaned.append("")
            total += len(part.text.encode("utf-8"))

    if total > max_bytes:
        msg = (
            f"parts expansion declares {total} bytes, which exceeds the {max_bytes}-byte "
            "target input cap; shorten the declared count or split the input; nothing was stored"
        )
        raise ValueError(msg)

    chunks: list[bytes] = []
    for part, cleaned in zip(parsed, hex_cleaned, strict=True):
        if isinstance(part, TargetInputHexPart):
            chunks.append(bytes.fromhex(cleaned))
        elif isinstance(part, TargetInputRepeatPart):
            chunks.append(bytes([part.byte]) * part.count)
        else:
            chunks.append(part.text.encode("utf-8"))
    return b"".join(chunks)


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
        "required": ["encoding"],
        "properties": {
            "encoding": {
                "type": "string",
                "enum": sorted(SUPPORTED_ENCODINGS),
                "description": (
                    "'text' for UTF-8, 'hex' for short binary, 'parts' for declared "
                    "runs and headers, 'base64' only for compatibility"
                ),
            },
            "content": {
                "type": "string",
                "description": (
                    "The input bytes, encoded per 'encoding' (required for 'text', "
                    "'base64' and 'hex'; omit for 'parts')"
                ),
            },
            "content_parts": {
                "type": "array",
                "minItems": 1,
                "description": (
                    "Ordered parts for encoding 'parts': hex fragments, repeated "
                    "bytes and text, concatenated in order"
                ),
                "items": {
                    "oneOf": [
                        {
                            "type": "object",
                            "required": ["kind", "data"],
                            "properties": {
                                "kind": {"type": "string", "const": "hex"},
                                "data": {
                                    "type": "string",
                                    "description": "Hex digits (whitespace allowed)",
                                },
                            },
                            "additionalProperties": False,
                        },
                        {
                            "type": "object",
                            "required": ["kind", "byte", "count"],
                            "properties": {
                                "kind": {"type": "string", "const": "repeat"},
                                "byte": {"type": "integer", "minimum": 0, "maximum": 255},
                                "count": {"type": "integer", "minimum": 1},
                            },
                            "additionalProperties": False,
                        },
                        {
                            "type": "object",
                            "required": ["kind", "text"],
                            "properties": {
                                "kind": {"type": "string", "const": "text"},
                                "text": {"type": "string"},
                            },
                            "additionalProperties": False,
                        },
                    ]
                },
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
                f"encoding must be one of {sorted(SUPPORTED_ENCODINGS)} "
                f"('text', 'base64', 'hex' or 'parts'), got {encoding!r}; "
                "declare repeated runs and headers with encoding 'parts'; nothing was stored"
            )
            raise ValueError(msg)

        if encoding == "parts":
            data = _expand_parts(inputs.get("content_parts"), max_bytes=self._size_cap())
        else:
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
                    (char for char in normalized if char not in _HEX_DIGITS),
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
                    not char.isascii()
                    or ((ord(char) < 32 or ord(char) == 127) and not char.isspace())
                    for char in content
                ):
                    msg = (
                        "content looks like raw bytes, not base64; encode them, or use "
                        "encoding 'text', 'hex' or 'parts'; nothing was stored"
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
                        "a character was likely lost in a repeated run — declare the run "
                        "in encoding 'parts', or use encoding 'hex' or 'text'; nothing was stored"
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
