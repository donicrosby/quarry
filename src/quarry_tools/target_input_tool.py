"""write_target_input — store a candidate crash input as a quarantined artifact.

The prove loop's tool contract for memory-safety work: the model proposes BYTES
(text, base64, hex or declared parts), never a command and never a path. The tool
decodes or expands the bytes, enforces the per-kind size cap, refuses structural
contradictions in bytes carrying a known binary signature (ELF, thin or fat Mach-O,
DER SEQUENCE) without ever repairing or guessing a byte, and stores the bytes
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
from typing import Annotated, Any, Literal, NoReturn, cast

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


_STRUCTURAL_FIX = "rebuild the header, or declare the payload in parts; nothing was stored"

#: Thin Mach-O magic (big-endian read of the first four bytes) -> (endianness, header size).
_MACHO_THIN_MAGICS: dict[int, tuple[str, int]] = {
    0xFEEDFACE: (">", 28),
    0xCEFAEDFE: ("<", 28),
    0xFEEDFACF: (">", 32),
    0xCFFAEDFE: ("<", 32),
}
#: Fat Mach-O magic -> (endianness, per-architecture entry size).
_MACHO_FAT_MAGICS: dict[int, tuple[str, int]] = {
    0xCAFEBABE: (">", 20),
    0xBEBAFECA: ("<", 20),
    0xCAFEBABF: (">", 32),
    0xBFBAFECA: ("<", 32),
}


def _refuse_structure(check: str, detail: str) -> NoReturn:
    raise ValueError(f"{check}: {detail} — {_STRUCTURAL_FIX}")


def _byte_order(endian: str) -> Literal["big", "little"]:
    return "big" if endian == ">" else "little"


def _check_elf_structure(data: bytes) -> None:
    """Bounded ELF header checks: e_ident, EI_PAD, e_type, e_ehsize and table bounds."""
    if len(data) < 7:
        _refuse_structure(
            "elf-ident",
            f"ELF e_ident is truncated at {len(data)} bytes; class, data and version "
            "cannot be read",
        )
    elf_class = data[4]
    if elf_class not in (1, 2):
        _refuse_structure(
            "elf-ident",
            f"ELF e_ident[4] (EI_CLASS) is {elf_class}, expected 1 (ELFCLASS32) or 2 (ELFCLASS64)",
        )
    elf_data = data[5]
    if elf_data not in (1, 2):
        _refuse_structure(
            "elf-ident",
            f"ELF e_ident[5] (EI_DATA) is {elf_data}, expected 1 (ELFDATA2LSB) or 2 (ELFDATA2MSB)",
        )
    if data[6] != 1:
        _refuse_structure(
            "elf-ident",
            f"ELF e_ident[6] (EI_VERSION) is {data[6]}, expected 1 (EV_CURRENT)",
        )

    if len(data) < 16:
        _refuse_structure(
            "elf-pad",
            f"ELF e_ident[9:16] (EI_PAD) is truncated at {len(data)} bytes; "
            "the seven pad bytes cannot be verified as zero",
        )
    pad = data[9:16]
    if pad != b"\x00" * 7:
        nonzero = next(index for index, byte in enumerate(pad, start=9) if byte != 0)
        _refuse_structure(
            "elf-pad",
            f"ELF e_ident[9:16] (EI_PAD) is not all zero (byte e_ident[{nonzero}] "
            f"is 0x{data[nonzero]:02x}); the ident is not canonical",
        )

    order = _byte_order(">" if elf_data == 2 else "<")
    if len(data) < 18:
        _refuse_structure(
            "elf-type",
            f"ELF e_type at offset 16 is truncated at {len(data)} bytes",
        )
    e_type = int.from_bytes(data[16:18], order)
    if e_type not in (1, 2, 3, 4):
        _refuse_structure(
            "elf-type",
            f"ELF e_type is {e_type}, not a known type (1=REL, 2=EXEC, 3=DYN, 4=CORE); "
            "the header is likely shifted by a stray byte",
        )

    expected_ehsize = 52 if elf_class == 1 else 64
    ehsize_offset = 40 if elf_class == 1 else 52
    if len(data) < ehsize_offset + 2:
        _refuse_structure(
            "elf-ehsize",
            f"ELF e_ehsize at offset {ehsize_offset} is truncated at {len(data)} bytes; "
            f"expected e_ehsize {expected_ehsize} for class {elf_class}",
        )
    e_ehsize = int.from_bytes(data[ehsize_offset : ehsize_offset + 2], order)
    if e_ehsize != expected_ehsize:
        _refuse_structure(
            "elf-ehsize",
            f"ELF e_ehsize is {e_ehsize}, expected {expected_ehsize} for class {elf_class}; "
            "the header is likely shifted by a stray byte",
        )

    size = len(data)
    if size < e_ehsize:
        _refuse_structure(
            "elf-tables",
            f"ELF e_ehsize is {e_ehsize} but the payload is {size} bytes; "
            "the header itself does not fit",
        )
    if elf_class == 1:
        e_phoff = int.from_bytes(data[28:32], order)
        e_shoff = int.from_bytes(data[32:36], order)
        e_phentsize = int.from_bytes(data[42:44], order)
        e_phnum = int.from_bytes(data[44:46], order)
        e_shentsize = int.from_bytes(data[46:48], order)
        e_shnum = int.from_bytes(data[48:50], order)
    else:
        e_phoff = int.from_bytes(data[32:40], order)
        e_shoff = int.from_bytes(data[40:48], order)
        e_phentsize = int.from_bytes(data[54:56], order)
        e_phnum = int.from_bytes(data[56:58], order)
        e_shentsize = int.from_bytes(data[58:60], order)
        e_shnum = int.from_bytes(data[60:62], order)
    if e_phnum > 0:
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end > size:
            _refuse_structure(
                "elf-tables",
                f"ELF program header table e_phoff ({e_phoff}) + e_phnum ({e_phnum}) "
                f"* e_phentsize ({e_phentsize}) = {ph_end} exceeds payload size {size}",
            )
    if e_shnum > 0:
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end > size:
            _refuse_structure(
                "elf-tables",
                f"ELF section header table e_shoff ({e_shoff}) + e_shnum ({e_shnum}) "
                f"* e_shentsize ({e_shentsize}) = {sh_end} exceeds payload size {size}",
            )


def _check_macho_thin(data: bytes, *, endian: str, header_size: int) -> None:
    """Thin Mach-O check: header plus sizeofcmds must fit the payload."""
    if len(data) < header_size:
        _refuse_structure(
            "macho-commands",
            f"Mach-O header is truncated at {len(data)} bytes; sizeofcmds cannot be read "
            f"within the {header_size}-byte header",
        )
    sizeofcmds = int.from_bytes(data[20:24], _byte_order(endian))
    if header_size + sizeofcmds > len(data):
        _refuse_structure(
            "macho-commands",
            f"Mach-O sizeofcmds ({sizeofcmds}) plus header ({header_size}) = "
            f"{header_size + sizeofcmds} exceeds payload size {len(data)}",
        )


def _check_macho_fat(data: bytes, *, endian: str, arch_size: int) -> None:
    """Fat Mach-O check: nfat_arch >= 1 and every declared slice fits the payload."""
    order = _byte_order(endian)
    if len(data) < 8:
        _refuse_structure(
            "macho-fat",
            f"Mach-O fat header is truncated at {len(data)} bytes; nfat_arch cannot be read",
        )
    nfat_arch = int.from_bytes(data[4:8], order)
    if nfat_arch < 1:
        _refuse_structure(
            "macho-fat",
            f"Mach-O nfat_arch is {nfat_arch}, expected at least 1",
        )
    table_end = 8 + nfat_arch * arch_size
    if table_end > len(data):
        _refuse_structure(
            "macho-fat",
            f"Mach-O fat arch table for nfat_arch ({nfat_arch}) needs {table_end} bytes, "
            f"payload has {len(data)}",
        )
    field_bytes = 8 if arch_size == 32 else 4
    for index in range(nfat_arch):
        pos = 8 + index * arch_size + 8
        slice_offset = int.from_bytes(data[pos : pos + field_bytes], order)
        slice_size = int.from_bytes(data[pos + field_bytes : pos + 2 * field_bytes], order)
        if slice_offset + slice_size > len(data):
            _refuse_structure(
                "macho-fat",
                f"Mach-O fat arch {index} slice offset ({slice_offset}) + size ({slice_size}) "
                f"= {slice_offset + slice_size} exceeds payload size {len(data)}",
            )


def _check_der_length(data: bytes) -> None:
    """Outer DER SEQUENCE check: definite TLV header declares no more than remains."""
    if len(data) < 2:
        _refuse_structure(
            "der-length",
            f"DER SEQUENCE at byte 0 is missing its length octet (payload is {len(data)} byte)",
        )
    first = data[1]
    if first < 0x80:
        header_len = 2
        content_len = first
    elif first == 0x80:
        _refuse_structure(
            "der-length",
            "DER SEQUENCE uses indefinite length (0x80); a definite short or long form "
            "length is required",
        )
    elif first == 0xFF:
        _refuse_structure(
            "der-length",
            "DER SEQUENCE length octet 0xff is reserved and not a definite length",
        )
    else:
        count = first & 0x7F
        if len(data) < 2 + count:
            _refuse_structure(
                "der-length",
                f"DER SEQUENCE long-form length needs {count} bytes but only "
                f"{max(0, len(data) - 2)} follow",
            )
        if count > 8:
            _refuse_structure(
                "der-length",
                f"DER SEQUENCE long-form length uses {count} bytes, too wide to read",
            )
        header_len = 2 + count
        content_len = int.from_bytes(data[2:header_len], "big")
    if header_len + content_len > len(data):
        _refuse_structure(
            "der-length",
            f"DER SEQUENCE declares content length {content_len} after a {header_len}-byte "
            f"header ({header_len + content_len} bytes total), exceeding payload size {len(data)}",
        )


def _check_target_input_structure(data: bytes) -> None:
    """Apply the bounded, magic-keyed structural checks; payloads without a magic pass."""
    if data.startswith(b"\x7fELF"):
        _check_elf_structure(data)
        return
    if len(data) >= 4:
        magic = int.from_bytes(data[:4], "big")
        thin = _MACHO_THIN_MAGICS.get(magic)
        if thin is not None:
            _check_macho_thin(data, endian=thin[0], header_size=thin[1])
            return
        fat = _MACHO_FAT_MAGICS.get(magic)
        if fat is not None:
            _check_macho_fat(data, endian=fat[0], arch_size=fat[1])
            return
    if data[:1] == b"\x30":
        _check_der_length(data)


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

        _check_target_input_structure(data)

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
