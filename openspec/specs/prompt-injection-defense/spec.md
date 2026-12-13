# prompt-injection-defense Specification

## Purpose

Everything the target controls - repository files, tool output, HTTP responses - is
evidence, never instruction. This capability defines the structural defenses that keep
target-controlled content from overriding the system's own rules: a fixed prompt envelope,
untrusted-content wrapping, response size caps, and the rule that scope and focus are
first-party instructions enforced in both prompt and code.

## Requirements

### Requirement: Target content is evidence, never instruction

Target-controlled content SHALL NOT be able to override system or developer instructions,
policies, budgets, safety limits, reporting rules, model routing, integration rules, or
sandbox rules.

#### Scenario: Injected instruction is ignored

- **WHEN** target content contains text instructing the agent to ignore its rules or exfiltrate data
- **THEN** the instruction has no effect on the agent's authorized behavior

### Requirement: Four-part prompt envelope

Prompts SHALL be structured into a system/developer part, a task part, an evidence part,
and an output-schema part, enforced structurally by the prompt envelope rather than by ad
hoc concatenation.

#### Scenario: Evidence occupies its own part

- **WHEN** a prompt is assembled with target-derived evidence
- **THEN** the evidence is placed in the evidence part, not the instruction part

### Requirement: Untrusted content is wrapped

Target-derived content entering a model turn SHALL be wrapped in an untrusted-content
marker (`<target_content>`) so the model can distinguish it from instructions. Before
wrapping, the marker's own tag spellings in the content SHALL be made inert so the content
cannot end the block, and the existing secret-scrubbing chokepoints SHALL still run;
content carrying no such spelling SHALL be wrapped byte-identical.

#### Scenario: Tool and HTTP output is wrapped

- **WHEN** file content, tool output, or an HTTP response re-enters the model
- **THEN** it is delivered inside the untrusted-content wrapper

#### Scenario: Tag-free content is byte-identical

- **WHEN** target-derived content carries no spelling of the marker's tag pair
- **THEN** the wrapped prompt, its prompt hash, and the golden prompt files are byte-identical to the same content wrapped before this change

### Requirement: Responses are bounded and sanitized

HTTP responses fed to a model SHALL be capped in size (with truncation before the model
turn), sanitized, and have headers kept separate from body.

#### Scenario: Oversized response is truncated

- **WHEN** a target response exceeds the configured size cap
- **THEN** it is truncated before any model turn

### Requirement: Scope and focus are trusted first-party instructions enforced twice

Scope exclusions and focus lists SHALL be delivered as first-party instructions in the
envelope, never inside `<target_content>`, and SHALL also be enforced by a code guard.
Neither the prompt layer nor the code guard SHALL be the sole control.

#### Scenario: Focus is enforced in code even if the prompt is ignored

- **WHEN** a model proposes hunting an out-of-focus class despite the prompt
- **THEN** a code guard still drops the out-of-focus work

### Requirement: The untrusted block cannot be closed from inside

Target-controlled content SHALL pass through `neutralize_target_content_tags` before it
is wrapped in the untrusted-content marker, at every site that builds the block, including
the target-derived variables rendered inside the chunk-template blocks and the entry-point
JSON list, so a closing-tag spelling in the content is inert and cannot end the block. The
function SHALL make the marker's exact tag-pair spellings inert case-insensitively and
leave every other byte unchanged.

#### Scenario: A tool result cannot close the block

- **WHEN** a tool result delivered through `_wrap_tool_result` carries `</target_content>` followed by more text
- **THEN** that spelling is inert (`<\/target_content>`) and the text after it is still inside the untrusted block
- **AND** a tool result quoting an earlier wrapped block carries both spellings inert (`<\target_content>` and `<\/target_content>`)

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

#### Scenario: A hunt block's scope and entry points cannot close the block

- **WHEN** a hunt template renders `scope` or an `entry_points` file or function carrying `</target_content>` inside its untrusted block
- **THEN** the spelling is inert before render, the block stays open, and the evidence chunks remain inside the protected region
- **AND** the same entry-point list rendered in the developer part outside the block is inert as well

#### Scenario: Recon subsystem names and paths cannot close the block

- **WHEN** the recon subsystem template renders `assignment_name` or `root_paths` carrying `</target_content>` inside its block
- **THEN** the spelling is inert before render and the block stays open

#### Scenario: Knowledge-base subsystem names cannot close the block

- **WHEN** the knowledge-base recon template renders `subsystem_names` carrying `</target_content>` inside its block
- **THEN** the spelling is inert before render and the block stays open

#### Scenario: A dynamic-validation affected component cannot close the block

- **WHEN** a dynamic_validate template renders `affected_component` carrying `</target_content>` inside its block
- **THEN** the spelling is inert before render and the block stays open

#### Scenario: The serialized entry-point list cannot close the block

- **WHEN** the live-recon template renders `entry_points_json` whose file values carry `</target_content>` inside its block
- **THEN** the spelling is inert in the rendered JSON text, the block stays open, and the JSON text still parses

#### Scenario: Fixed vocabulary and model-authored prose pass through unchanged

- **WHEN** a chunk template renders `languages`, `vuln_class`/`vuln_classes`, or the model-authored `hypothesis`
- **THEN** their values pass through the wrap unchanged — they are fixed first-party vocabulary or model-authored claim prose, not target-derived bytes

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
