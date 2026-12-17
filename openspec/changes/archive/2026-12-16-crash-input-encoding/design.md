# Design

## Context

The crash-input proof loop proposes bytes through `write_target_input`
(`src/quarry_tools/target_input_tool.py`), the workflow runs them against the image target,
and the run's classification comes back as the next turn's evidence. The tool's contract is
`{encoding, content}` with `encoding ∈ {text, base64}`; `text` is UTF-8, `base64` is
`base64.b64decode(content, validate=True)`. A decode failure raises `ValueError`, which
the agent loop (`run_agent_loop`, `src/quarry_models/loop.py:976`) catches and feeds back as
the tool result — the turn survives, but nothing is stored and no run happens.

A live run captured ten decode failures. Six were a single lost character inside a uniform
base64 run (`AAAA…`, `////…`), leaving data length ≡ 1 (mod 4) — the one length no padding
can fix. One was raw binary sent under `base64`. The rest were an odd hex attempt, a
non-base64 string, and a fenced/whitespace payload. The model's own stated intent for each
payload is recorded in the run's agent log, so every failure is measurable against what the
model meant to send.

The deeper finding is below the decode layer: every *accepted* binary payload in that run
decoded to a structurally invalid ELF. The emitted head
`7f454c46 020101 00×10 0300 3e00 01` carries ten zero bytes after the three version bytes
where the canonical header has nine; the extra byte shifts every later field, so `e_type`
at offset 16 reads 768 instead of 3 (`ET_DYN`). The ident pad region itself (bytes 9–15)
stays all-zero, so a pad-only check does not see the slip — the shifted `e_type` and
`e_ehsize` are what expose it. Every run exited clean because the target rejected the broken
header before reaching the vulnerable code. Encoding tolerance does not touch this layer;
the composition grammar and the structural checks do.

## Goals

- Every encoding the tool accepts decodes to the exact bytes the model intended, or refuses
  with a reason the model can act on.
- A uniform run is declared as a number the tool expands, never transcribed by the model.
- A structurally broken payload is refused before storage, naming the field and the fix, so
  it never burns a run.
- No byte is ever guessed, inserted, deleted or substituted to make a payload decode or pass
  a check.
- The loop, the crash oracle, the run cap and quarantine are unchanged.

## Non-Goals

- No single-character repair of corrupted base64.
- No expression language, no evaluation, no general format validator.
- No repair of a broken header; a check refuses, it never guesses a byte.
- No change to the propose→run→feedback loop, the crash oracle, the run cap, or quarantine.

## Decisions

### Input schema shape — extend the enum; `parts` carries a parts list

The `encoding` enum becomes `{text, base64, hex, parts}`. The three string encodings keep
`{encoding, content}` with `content` a string. `parts` instead carries a `parts` field — an
ordered list of part objects — and does not use `content`. One decode dispatch keyed on
`encoding` selects the path; the schema declares `content` for the string encodings and
`parts` for `parts`, and `WriteTargetInputTool.run` enforces the pairing at runtime (as it
already validates `content` today). A separate per-encoding field for each would fork the
contract and the prompt; a polymorphic `content` (string or list) would fork its type and
weaken the schema the model is checked against. The additive `parts` field keeps one
dispatch and one string `content`.

### Where normalization, expansion and checks live — the tool, not the prompt

All byte fidelity lives in `WriteTargetInputTool.run`: normalization, `parts` expansion, the
size gate and the structural checks. The tool is the byte-fidelity chokepoint; these must be
deterministic and testable at the tool seam, not dependent on the model following prompt
guidance. The prompt names the encodings and the choice rule; it never performs a
transformation.

### The base64 normalization rule — safe, never a guess

Before decoding `base64`: a raw-byte guard first (refuse non-ASCII characters and control
characters other than whitespace — raw binary sent under `base64` is refused, not stripped
to bytes); then strip whitespace, code fences and characters outside the base64 alphabet;
complete missing padding; refuse a data length ≡ 1 (mod 4) (a lost character, not a padding
slip); decode with `validate=True`. Hex normalization strips whitespace only. No rule
inserts, deletes or substitutes a data character. Measured on the ten captured payloads this
recovers exactly two (the trailing-newline and the pad-slip) and refuses the raw-byte payload
and the run-losses instead of silently mutating them.

### The composition grammar — a fixed part vocabulary, expanded, never evaluated

`encoding: parts` declares an ordered `parts` list. Each part is exactly one of three kinds,
discriminated by `kind`:

- `{"kind": "hex", "value": "<hex digits>"}` — a hex fragment; whitespace stripped (the same
  rule as the `hex` encoding), even digit count required, decoded to bytes.
- `{"kind": "repeat", "byte": <int 0–255>, "count": <int ≥ 1>}` — one byte repeated `count`
  times. `byte` and `count` are declared, inspectable integers.
- `{"kind": "text", "value": "<string>"}` — the UTF-8 bytes of the string.

The tool expands the parts by concatenating each part's bytes in declared order; the result
is the candidate input, stored byte-identical with its sha256 and size recorded exactly as
for the other encodings.

Why this is not a language: the vocabulary is fixed at three literal part kinds. There are
no operators, no nesting, no expressions and no evaluation — the tool decodes each literal
part and concatenates, a total fold bounded by the size cap. A run's length is a number the
model emits once; the tool does the repetition, so the model never transcribes a uniform run
(the exact site of all six length failures). `ast.literal_eval` was measured and cannot be
the mechanism: it rejects concatenation (`+`), repetition (`*`) and `bytes()` calls, so it
covers none of the long-payload intents. The grammar is a tagged data format, not a
programming language; nothing in it computes beyond concatenation and repetition-by-count.

Decided edges:

- A `repeat` of `count` zero is refused (a run must contribute at least one byte). Every part
  carries intent; a zero run is noise that hides a miscomputed length, and refusing keeps
  declarations inspectable.
- An empty `parts` list is refused (a declaration needs at least one part); an empty payload,
  if ever wanted, is expressible as `text`.
- The expanded size is computed arithmetically from the parts (hex-fragment byte lengths +
  repeat counts + text UTF-8 lengths) and checked against `quarantine_max_target_input_bytes`
  BEFORE the payload is materialized, so a huge declared count is refused cheaply without
  allocating it. The refusal names the cap and the declared size.

### The structural sanity checks — a bounded, named list; refusal, never repair

Before storage, the tool applies a bounded, named list of structural checks to the decoded
or expanded bytes of ANY encoding. Checks are keyed on the payload's format magic; a payload
matching no known signature is stored unchecked (the list is bounded, not a universal
validator). Each refusal names the contradicted field and the fix and stores nothing; the
tool never repairs or guesses a byte. The checks refuse structural contradictions, not
intent: a structurally valid ELF for another architecture passes, and the run result informs
the model. The list:

ELF — when the bytes start with `\x7fELF`:

- `elf-ident` — `e_ident[4]` (class) ∈ {1, 2}, `e_ident[5]` (data) ∈ {1, 2}, `e_ident[6]`
  (version) == 1; otherwise the header cannot be read as declared.
- `elf-pad` — the ident pad `e_ident[9:16]` (EI_PAD, seven bytes) is all zero. The canonical
  ident carries nine zero bytes after the three version bytes when OSABI and ABIVERSION are
  zero (the last seven are EI_PAD).
- `elf-type` — `e_type` ∈ {1 REL, 2 EXEC, 3 DYN, 4 CORE}. This catches the measured slip: an
  extra ident pad byte keeps EI_PAD zero but shifts `e_type` to 768, which is not a known
  type.
- `elf-ehsize` — `e_ehsize` equals 52 (class 1) or 64 (class 2); a shifted header reads a
  wrong size.
- `elf-tables` — the declared tables fit the payload: with `e_phnum` > 0,
  `e_phoff + e_phnum × e_phentsize` ≤ size; with `e_shnum` > 0,
  `e_shoff + e_shnum × e_shentsize` ≤ size; and `e_ehsize` ≤ size.

Mach-O — on magic `feedface`/`feedfacf` (thin, either endianness) or `cafebabe`/`cafebabf`
(fat):

- `macho-commands` — thin: the header size (28 for 32-bit, 32 for 64-bit) plus `sizeofcmds`
  fits the payload (the load-command region does not extend past the bytes).
- `macho-fat` — fat: `nfat_arch` ≥ 1 and every declared arch slice `offset + size` fits the
  payload.

DER — when the first byte is `0x30` (SEQUENCE):

- `der-length` — the outer TLV's definite length (short or long form) is readable (its length
  bytes fit) and declares no more bytes than remain after the TLV header. A declared length
  shorter than the payload (trailing bytes) is not refused — trailing data can be intentional;
  only a header that declares more bytes than exist contradicts itself.

Each check is a few byte reads and integer comparisons; the list is closed (no open-ended
"validate the format"). A magic-keyed check can refuse a non-format payload that happens to
start with the magic and contradicts the length rules; the error names the check and the fix
(rebuild the header, or declare the payload in parts) so the model can re-emit.

### Exact error texts

`{...}` are runtime substitutions. Every refusal ends by stating nothing was stored.

- unknown encoding: `encoding must be one of ['base64', 'hex', 'parts', 'text'], got
  {encoding!r}; nothing was stored`
- raw bytes as base64: `content looks like raw bytes, not base64; encode them, or use
  encoding 'text' or 'hex'; nothing was stored`
- lost character (len ≡ 1 mod 4): `base64 length cannot decode (1 more than a multiple of 4);
  a character was likely lost in a repeated run — declare the run in parts, or use encoding
  'hex' or 'text'; nothing was stored`
- odd hex length: `hex content has {n} digits, an odd number; each byte needs two hex digits;
  nothing was stored`
- non-hex character: `content is not valid hex (character {ch!r} is not a hex digit); use
  only 0-9 and a-f; nothing was stored`
- base64 still invalid: `content is not valid base64 ({exc}); nothing was stored and no run
  result exists for it`
- unknown part kind: `part {i} has unknown kind {kind!r}; parts accept 'hex', 'repeat' or
  'text'; nothing was stored`
- repeat byte range: `part {i} byte must be an integer 0-255, got {v!r}; nothing was stored`
- repeat count: `part {i} declares a run of count {n}; a run must contribute at least one byte
  (count >= 1); nothing was stored`
- empty parts: `a parts declaration needs at least one part; nothing was stored`
- hex fragment: `part {i} hex fragment {problem}; nothing was stored` (odd digit count or a
  non-hex character, named)
- parts oversize: `parts expand to {n} bytes; the cap is {cap} bytes
  (quarantine_max_target_input_bytes); nothing was stored`
- structural (each names the field and the fix, e.g.): `ELF e_type is {v}, not a known type
  (1=REL, 2=EXEC, 3=DYN, 4=CORE); the header is likely shifted by a stray byte — rebuild it or
  declare the payload in parts; nothing was stored`. The other checks name their field
  (`elf-ident`, `elf-pad`, `elf-ehsize`, `elf-tables`, `macho-commands`, `macho-fat`,
  `der-length`) and the same fix.

### Tests build the failure shapes inline

Tests construct the failure shapes inline — uniform runs of `A` and `/` at data lengths
≡ 1, 2, 3 (mod 4); a raw-byte string with NUL and high-bit characters; trailing-newline,
fenced and pad-slip base64; odd-length and non-hex strings; a three-part declaration (hex
fragment + repeat + text tail); an unknown part kind; a zero-count repeat; an over-cap
declaration; the measured broken ELF head (extra ident pad byte, `e_type` 768) and a
canonical ELF core header — not the large captured bytes (one is 14 KB). Each maps to a
scenario. The existing unknown-encoding test used `hex` as its example and is updated to a
genuinely unknown encoding now that `hex` and `parts` are accepted.

### Prompt versioning — new template versions as the contract grows

The guidance ships as new template files, never an in-place edit of a shipped one (the
prompt registry loads `{role}/{name}.{version}.j2` by explicit version). The encoding-contract
build ships `crash_input.1.1.0.j2` naming `text`, `base64`, `hex` and the rule (text for text,
hex for short binary, base64 for long binary) and moves `CRASH_INPUT_PROMPT_VERSION` to
`1.1.0`. The grammar build ships `crash_input.1.2.0.j2` naming all four encodings and the
final rule (text for text, hex for short binary, parts for runs or headers, base64 for
compatibility) with a parts example, and moves the constant to `1.2.0`. The shipped `1.0.0`
and `1.1.0` files stay unchanged. The prompt requirement describes the final rendered prompt
(`1.2.0`); the encoding-contract build's `1.1.0` is the intermediate guidance for the
three-encoding contract.

## Risks

- A new input shape (`parts`) the model must learn is schema-mismatch exposure. Mitigated by
  the fixed three-kind vocabulary, a parts example in the prompt, and actionable errors that
  name the offending part; the tool validates its inputs at runtime and the loop feeds the
  error back without losing the turn.
- A mistyped run length becomes a declared, inspectable error rather than silent noise — an
  improvement, but a new surface. The arithmetic size gate refuses an over-cap declaration
  before allocating it.
- Magic-keyed checks can refuse a non-format payload that starts with a format magic and
  contradicts its length rules. Mitigated: the error names the check and the fix, the list is
  bounded and cheap, and the model can re-emit; a payload matching no signature is unchecked.
- The checks change behavior for structurally broken payloads that were previously accepted
  and stored: they are now refused before storage. That is the intended fix (a broken header
  never reaches a run), and it is a behavior change, not a regression for valid payloads.

## Migration

Additive. `parts` is a new encoding member and `hex` is added; existing `text`/`base64`
callers are unchanged. The structural checks apply to every encoding but refuse only
structural contradictions: a valid payload is unaffected, while a structurally broken payload
that was previously accepted-and-stored is now refused (the point of the change). The prompt
rolls forward `1.0.0` → `1.1.0` → `1.2.0`, each a new file. No data migration. Rollback is a
revert.
