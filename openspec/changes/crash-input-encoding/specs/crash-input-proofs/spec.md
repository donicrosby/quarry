## ADDED Requirements

### Requirement: The write tool decodes text, base64 and hex to the exact bytes

The `write_target_input` tool SHALL accept the encodings `text`, `base64` and `hex`, and
SHALL store exactly the bytes the declared encoding denotes: `text` as UTF-8, `base64` as
the decoded bytes, and `hex` as one byte per two hex digits. An accepted payload SHALL be
byte-identical to the decoded content, with its sha256 recorded.

#### Scenario: A text payload stores its UTF-8 bytes

- **WHEN** the tool is given `encoding: text` and a string content
- **THEN** the stored artifact's bytes are exactly the UTF-8 encoding of that string

#### Scenario: A hex payload decodes to the exact bytes

- **WHEN** the tool is given `encoding: hex` and an even-length string of hex digits
- **THEN** the stored artifact's bytes are exactly the bytes those hex digits denote

#### Scenario: A base64 payload decodes to the exact bytes

- **WHEN** the tool is given `encoding: base64` and a valid base64 string
- **THEN** the stored artifact's bytes are exactly the decoded bytes

#### Scenario: An accepted payload is byte-identical to the decoded content

- **WHEN** a payload is accepted under any of the three encodings
- **THEN** the stored bytes equal the decoded content byte for byte
- **AND** the artifact records their sha256 and size, and the tool result returns only the
  artifact id, hash and size

### Requirement: Base64 normalization is safe and never guesses a byte

Before decoding `base64`, the tool SHALL strip whitespace, code fences and characters that
cannot occur in valid base64, and SHALL complete missing padding. It SHALL refuse content
carrying a raw-byte signature rather than strip it to bytes, and SHALL NOT insert, delete
or substitute a data character to make content decode. Hex normalization SHALL strip
whitespace only.

#### Scenario: A base64 payload with a trailing newline decodes to the exact bytes

- **WHEN** a valid base64 payload carries a trailing newline
- **THEN** the newline is stripped and the stored bytes equal the decoded content exactly

#### Scenario: A fenced base64 payload decodes

- **WHEN** a valid base64 payload is wrapped in a code fence
- **THEN** the fence is stripped and the stored bytes equal the decoded content exactly

#### Scenario: A base64 payload missing one padding character is completed

- **WHEN** a base64 payload's data length requires two padding characters but it carries one
- **THEN** the padding is completed and the stored bytes equal the decoded content exactly

#### Scenario: A payload one character short in a uniform run is refused

- **WHEN** a base64 payload lost one character inside a uniform run, leaving its data length
  one more than a multiple of four
- **THEN** the tool refuses it naming the likely lost character and the fix (declare the run
  in `parts`, or use `hex`/`text`), and stores nothing
- **AND** it does not insert a character to make the payload decode

#### Scenario: A raw-binary-as-base64 payload is refused

- **WHEN** content declared `base64` carries a raw-byte signature (non-ASCII characters or
  control characters other than whitespace)
- **THEN** the tool refuses it naming the fix (encode the bytes, or use `text`/`hex`) and
  stores nothing, rather than stripping it to bytes

#### Scenario: Hex normalization strips whitespace only

- **WHEN** a hex payload carries whitespace between its digits
- **THEN** the whitespace is stripped and the bytes decode exactly
- **AND** no character other than whitespace is stripped from hex content

### Requirement: Decode failures are actionable and reach the model without losing the turn

Each decode refusal SHALL name its likely cause and its fix in the tool's error text, and
SHALL flow back through the loop's existing tool-failure feedback so the turn is not lost
to a crash, nothing is stored, and no run happens. An odd-length hex payload SHALL be
refused naming its digit count.

#### Scenario: An odd-length hex payload is refused with its count

- **WHEN** a hex payload has an odd number of digits
- **THEN** the tool refuses it naming the digit count and that each byte needs two hex
  digits, and stores nothing

#### Scenario: A non-hex character is refused with the fix

- **WHEN** hex content contains a character that is not a hex digit after whitespace is stripped
- **THEN** the tool refuses it naming the invalid character and the fix, and stores nothing

#### Scenario: An unknown encoding is refused

- **WHEN** the encoding field is not one of `text`, `base64`, `hex`, `parts`
- **THEN** the tool refuses it naming the accepted encodings, and stores nothing

#### Scenario: A decode error reaches the model as tool feedback

- **WHEN** the tool raises a decode refusal during a crash-input turn
- **THEN** the loop feeds the error text back as the tool result for the next turn
- **AND** the activity does not crash, nothing is stored, and no run happens

### Requirement: The crash-input prompt names the encodings and the choice rule

The rendered crash-input prompt SHALL list the encodings `text`, `base64`, `hex` and `parts`
and the rule for choosing among them: `text` for text, `hex` for short binary, `parts` for
anything with runs or headers, and `base64` kept only for compatibility. The guidance SHALL
ship as new template versions, never an in-place edit of a shipped one.

#### Scenario: The rendered prompt lists the encodings and the choice rule

- **WHEN** the crash-input prompt is rendered for a turn
- **THEN** it names `text`, `base64`, `hex` and `parts`
- **AND** it states the choice rule: `text` for text, `hex` for short binary, `parts` for
  anything with runs or headers, `base64` only for compatibility

#### Scenario: The guidance ships as a new template version

- **WHEN** the encoding guidance is added to the crash-input prompt
- **THEN** a new crash-input template version is added and rendered
- **AND** no previously shipped template file is edited in place

### Requirement: A parts declaration expands to the exact bytes without evaluation

The `write_target_input` tool SHALL accept `encoding: parts` with an ordered `parts` list
whose entries are exactly one of three kinds — a `hex` fragment, a `repeat` of one byte by a
declared count, or `text` — and SHALL expand them by concatenation in declared order to the
exact bytes, stored byte-identical with their sha256 recorded. The vocabulary SHALL be fixed
and validated by schema; the tool SHALL NOT evaluate expressions.

#### Scenario: A three-part declaration expands to the exact bytes

- **WHEN** a `parts` declaration lists a hex fragment, a repeat of one byte by a count, and a
  text tail, in that order
- **THEN** the stored bytes are the hex fragment's bytes, followed by the byte repeated count
  times, followed by the tail's UTF-8 bytes

#### Scenario: The stored artifact is byte-identical to the expansion

- **WHEN** a `parts` declaration is accepted
- **THEN** the stored bytes equal the concatenation of the expanded parts byte for byte
- **AND** the artifact records their sha256 and size, and the tool result returns only the
  artifact id, hash and size

#### Scenario: A uniform run is declared, never transcribed

- **WHEN** a payload needs a long uniform run of one byte
- **THEN** the model declares a `repeat` part with the byte and a count, and the tool expands
  the run to exactly count copies of that byte
- **AND** the model does not transcribe the run as a literal string

#### Scenario: An unknown part kind is refused before storage

- **WHEN** a part's `kind` is not one of `hex`, `repeat`, `text`
- **THEN** the tool refuses it naming the part and the accepted kinds, and stores nothing

#### Scenario: A repeat of count zero is refused

- **WHEN** a `repeat` part declares a count of zero
- **THEN** the tool refuses it naming the part and that a run must contribute at least one
  byte, and stores nothing

#### Scenario: A repeat byte outside the byte range is refused

- **WHEN** a `repeat` part's byte is not an integer in 0–255
- **THEN** the tool refuses it naming the part and the byte range, and stores nothing

#### Scenario: An empty parts list is refused

- **WHEN** a `parts` declaration carries an empty list
- **THEN** the tool refuses it naming that a declaration needs at least one part, and stores
  nothing

#### Scenario: A malformed hex fragment is refused naming the part

- **WHEN** a `hex` part has an odd digit count or a character that is not a hex digit
- **THEN** the tool refuses it naming the part and the problem, and stores nothing

#### Scenario: A declaration over the size cap is refused without allocating

- **WHEN** the parts' expanded size, computed from the fragment lengths, repeat counts and
  text lengths, exceeds `quarantine_max_target_input_bytes`
- **THEN** the tool refuses it naming the cap and the declared size, and stores nothing
- **AND** the refusal does not require materializing the expanded payload

### Requirement: Structural sanity checks refuse a broken header before storage

Before storing a candidate input, the tool SHALL apply a bounded, named list of structural
checks keyed on the payload's format magic (ELF, Mach-O, DER) to the decoded or expanded
bytes. Each refusal SHALL name the contradicted field and the fix and SHALL store nothing;
the tool SHALL NOT repair or guess a byte. A payload matching no known signature SHALL be
stored unchecked.

#### Scenario: The measured broken ELF is refused naming the shifted field

- **WHEN** an ELF payload carries an extra ident pad byte so that `e_type` reads 768 instead
  of a known type
- **THEN** the tool refuses it naming `e_type` and the likely shift, and stores nothing
- **AND** no run happens for it

#### Scenario: A canonical ELF core header passes

- **WHEN** an ELF payload has a canonical ident and a header whose fields are consistent with
  the payload length
- **THEN** the checks pass and the bytes are stored byte-identical with their sha256 recorded

#### Scenario: A non-canonical ELF ident pad is refused

- **WHEN** an ELF payload's ident pad (bytes 9–15) is not all zero
- **THEN** the tool refuses it naming the ident pad and the fix, and stores nothing

#### Scenario: A Mach-O load-command region beyond the payload is refused

- **WHEN** a Mach-O payload's header declares a load-command region that extends past the
  payload's bytes
- **THEN** the tool refuses it naming `sizeofcmds` and the fix, and stores nothing

#### Scenario: A DER length beyond the remaining bytes is refused

- **WHEN** a DER payload's outer TLV declares a length greater than the bytes that remain
  after its header
- **THEN** the tool refuses it naming the declared length and the fix, and stores nothing

#### Scenario: A payload matching no known signature is stored unchecked

- **WHEN** a payload's leading bytes match none of the known format signatures
- **THEN** no structural check applies and the bytes are stored byte-identical

#### Scenario: A structurally valid ELF of another architecture passes

- **WHEN** an ELF payload is structurally consistent but targets a different architecture
- **THEN** the checks pass (they refuse structural contradictions, not intent) and the bytes
  are stored

#### Scenario: A check never repairs a byte

- **WHEN** a structural check finds a contradiction
- **THEN** the tool refuses with a reason and stores nothing
- **AND** it does not modify, insert or guess a byte to make the payload pass
