# Spec Delta

## MODIFIED Requirements

### Requirement: Untrusted content is wrapped

Target-derived content entering a model turn SHALL be wrapped in an untrusted-content
marker (`<target_content>`) so the model can distinguish it from instructions. Before
wrapping, the content SHALL be scrubbed for secrets and the marker's own tag spellings
made inert, so the content cannot end the block; content carrying no such spelling SHALL
be wrapped byte-identical.

#### Scenario: Tool and HTTP output is wrapped

- **WHEN** file content, tool output, or an HTTP response re-enters the model
- **THEN** it is delivered inside the untrusted-content wrapper

#### Scenario: Tag-free content is byte-identical

- **WHEN** target-derived content carries no spelling of the marker's tag pair
- **THEN** the wrapped prompt, its prompt hash, and the golden prompt files are byte-identical to the same content wrapped before this change

## ADDED Requirements

### Requirement: The untrusted block cannot be closed from inside

Target-controlled content SHALL pass through `neutralize_target_content_tags` before it
is wrapped in the untrusted-content marker, at every site that builds the block, so a
closing-tag spelling in the content is inert and cannot end the block. The function SHALL
make the marker's exact tag-pair spellings inert case-insensitively and leave every other
byte unchanged.

#### Scenario: A tool result cannot close the block

- **WHEN** a tool result delivered through `_wrap_tool_result` carries `</target_content>` followed by more text
- **THEN** that spelling is inert (`<\/target_content>`) and the text after it is still inside the untrusted block

#### Scenario: Evidence cannot close the block with scrubbing on or off

- **WHEN** evidence passed to `quarry_models.prompting.build_prompt` carries `</target_content>`
- **THEN** the spelling is inert and the block stays open, both with `redact=True` and with `redact=False`

#### Scenario: An evidence chunk reaches every template inert

- **WHEN** an evidence chunk carrying `</target_content>` is rendered by `quarry_prompts.build_prompt`
- **THEN** the chunk reaches the template inert in every template that wraps evidence chunks, and the block stays open

#### Scenario: An HTTP response body cannot close the block

- **WHEN** an HTTP response body carrying `</target_content>` is wrapped by `scrub_and_wrap_body`
- **THEN** the spelling is inert and the block stays open

#### Scenario: Sandbox stdout and stderr cannot close the block

- **WHEN** sandboxed stdout or stderr carrying `</target_content>` is wrapped by `quarry_activities.sandbox_exec`
- **THEN** each stream's spelling is inert at its own wrap site and the block stays open

#### Scenario: Fuzzer stdout and stderr cannot close the block

- **WHEN** fuzzer stdout or stderr carrying `</target_content>` is wrapped by `quarry_activities.fuzz`
- **THEN** each stream's spelling is inert at its own wrap site and the block stays open

#### Scenario: A target-derived code snippet cannot close the block

- **WHEN** the target-derived `affected_code_snippet` variable carries `</target_content>` and is rendered into a template's block
- **THEN** the spelling is inert before render and the block stays open

#### Scenario: The spellings made inert

- **WHEN** `neutralize_target_content_tags` runs over content
- **THEN** the exact pair `<target_content>` and `</target_content>` is made inert in any letter case, as `<\target_content>` and `<\/target_content>`
- **AND** the near-miss spellings `</target_content >`, `</ target_content>`, `</Target-Content>` and `</targetcontent>` pass through unchanged

#### Scenario: A second pass changes nothing further

- **WHEN** `neutralize_target_content_tags` runs over text it has already neutralized
- **THEN** the output is byte-identical to its input

#### Scenario: An escape attempt stays inside the block

- **WHEN** target-controlled content carries a closing-tag spelling followed by injected instructions
- **THEN** the spelling is inert and the injected instructions remain inside the untrusted block, delivered as evidence and not as instructions