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
- **THEN** the tool refuses it naming the likely lost character and the fix, and stores nothing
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

- **WHEN** the encoding field is not one of `text`, `base64`, `hex`
- **THEN** the tool refuses it naming the accepted encodings, and stores nothing

#### Scenario: A decode error reaches the model as tool feedback

- **WHEN** the tool raises a decode refusal during a crash-input turn
- **THEN** the loop feeds the error text back as the tool result for the next turn
- **AND** the activity does not crash, nothing is stored, and no run happens

### Requirement: The crash-input prompt names the encodings and the choice rule

The rendered crash-input prompt SHALL list the encodings `text`, `base64` and `hex` and the
rule for choosing among them: `text` for text, `hex` for short binary, and `base64` only for
long binary. The guidance SHALL ship as a new template version, never an in-place edit of a
shipped one.

#### Scenario: The rendered prompt lists the three encodings and the rule

- **WHEN** the crash-input prompt is rendered for a turn
- **THEN** it names `text`, `base64` and `hex`
- **AND** it states the choice rule: `text` for text, `hex` for short binary, `base64` only
  for long binary

#### Scenario: The guidance ships as a new template version

- **WHEN** the encoding guidance is added to the crash-input prompt
- **THEN** a new crash-input template version is added and rendered
- **AND** no previously shipped template file is edited in place
