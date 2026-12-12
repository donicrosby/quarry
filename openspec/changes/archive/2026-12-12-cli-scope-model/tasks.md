## 1. Validate ScopeExclusion kinds at parse time

- [x] Add a `VALID_SCOPE_EXCLUSION_KINDS` constant in `quarry/schemas.py` listing the
  recognized kinds: `route`, `path_glob`, `functional_area`, `vuln_class`, `command`,
  `binary`, `filesystem_path`, `note` (8 total). — reconciled: src/quarry/schemas.py:700 holds all 8 kinds
- [x] Add a Pydantic field validator on `ScopeExclusion.kind` that rejects unknown kinds
  with a message listing valid kinds. — reconciled: src/quarry/schemas.py:724 _validate_kind uses field_validator
- [x] Add a unit test in `tests/unit/test_agentic_schemas.py` that
  `ScopeExclusion(kind="made_up", ...)` raises `ValidationError`. — reconciled: test_scope_exclusion_unknown_kind_rejected, test_agentic_schemas.py:50
- [x] Add a unit test confirming all eight valid kinds parse without error. — reconciled: test_scope_exclusion_all_valid_kinds_parse, 8 parametrized kinds
- [x] Verify existing tests using `kind="note"` (`tests/unit/test_agentic_schemas.py:44`,
  `tests/unit/test_scope_exclusions.py:43`) still pass — `note` must be in the valid
  kinds set. — reconciled: kind="note" cases pass in the 57-test run of both files
- [x] Run `uv run pytest tests/unit/test_agentic_schemas.py
  tests/unit/test_scope_exclusions.py -q` — all tests pass. — reconciled: 57 passed

## 2. Implement binary exclusion kind in ToolRunner

- [x] Add a `kind == "binary"` branch in `_matches_scope_exclusion`
  (`src/quarry_tools/runner.py`) that resolves the command name from
  `inputs.get("command")` via `shutil.which` (bare names) or direct identity (absolute
  paths), then fnmatch-matches the resolved path against the exclusion value. — reconciled: runner.py:195-202; _resolve_binary does which/identity
- [x] Resolution SHALL occur within `_matches_scope_exclusion` itself — no separate
  `resolved_binary` key from downstream needed. — reconciled: resolved_binary is a local var; no such input key exists
- [x] When `shutil.which` cannot resolve a bare command name and it is not an absolute
  path, the exclusion SHALL NOT match (fail-open for missing resolution data). — reconciled: _resolve_binary returns None; fail-open test passes
- [x] Add unit tests in `tests/unit/test_runner_sandbox_scope_guard.py`:
  - `test_binary_exclusion_refuses_resolved_path` — `command="curl"` resolved to
    `/usr/bin/curl` blocked by `value="/usr/bin/curl"`
  - `test_binary_exclusion_allows_different_resolved_path` — `/usr/local/bin/curl`
    allowed when only `/usr/bin/curl` is excluded
  - `test_binary_exclusion_fail_open_unresolvable` — unresolvable bare name does not
    trigger the exclusion (fail-open)
  - `test_binary_exclusion_without_block_dynamic_does_not_refuse` —
    `block_dynamic=False` passes through — reconciled: all four exist at :156/:182/:204/:226 and pass
- [x] Run `uv run pytest tests/unit/test_runner_sandbox_scope_guard.py -q` — all tests pass. — reconciled: 18 passed

## 3. Implement filesystem_path exclusion kind in ToolRunner

- [x] Add a `kind == "filesystem_path"` branch in `_matches_scope_exclusion`
  (`src/quarry_tools/runner.py`) that matches `input_files` keys (for `run_in_sandbox`;
  that tool has no `path` input) against the exclusion value using fnmatch. — reconciled: runner.py:204-216 matches input_files keys
- [x] Add a separate `filesystem_path` pre-check at the static-path branch in
  `ToolRunner.run()` (`src/quarry_tools/runner.py:319`), BEFORE the existing
  `_resolve_path` escape check. This check SHALL iterate over
  `self._scope_exclusions` for `kind == "filesystem_path"` and return a refused
  `ToolCallRecord` on match. This preserves the invariant that static tools are
  unaffected by sandbox-scoped exclusions (`command`, `binary`). — reconciled: runner.py:401 pre-check, before _resolve_path at :414
- [x] Add unit tests in `tests/unit/test_tool_runner_guard.py`:
  - `test_filesystem_path_exclusion_blocks_read_file` — `read_file` to `.git/config`
    refused when `filesystem_path` value is `.git/**`
  - `test_filesystem_path_exclusion_blocks_sandbox_input_files` — `run_in_sandbox` with
    `input_files` key matching a `filesystem_path` exclusion is refused
  - `test_filesystem_path_exclusion_allows_unrelated_paths` — unrelated paths are not
    blocked
  - `test_filesystem_path_exclusion_absolute_path_blocked` — an absolute path matching
    the exclusion is blocked regardless of cwd — reconciled: 3 in test_tool_runner_guard.py:285-316; input_files one at scope_guard.py:267
- [x] Add an invariant-preservation test in
  `tests/unit/test_runner_sandbox_scope_guard.py`:
  - `test_command_exclusion_does_not_affect_static_tools` — a `kind="command"` exclusion
    does NOT block `read_file` (this test already exists at line 215; verify it still
    passes). — reconciled: lives at scope_guard.py:385 (not :215) and passes
- [x] Run `uv run pytest tests/unit/test_tool_runner_guard.py -q` — all tests pass. — reconciled: 15 passed

## 4. Add tiered sandbox confinement guard

- [x] In `sandbox.py`, add or clarify the module-level docstring to document the tiered
  confinement model: Tier 1 (`LocalSubprocessSandbox`) provides resource containment
  plus defense-in-depth via the command allowlist and workdir restriction, but shares
  the host kernel, filesystem, and network stack. Tier 2+ (`ContainerSandbox`,
  `K8sJobSandbox`) provides kernel-enforced isolation. — reconciled: src/quarry_activities/sandbox.py:15-32 documents the tiers
- [x] Ensure the existing workdir restriction (`_resolve_sandbox_cwd`,
  `_stage_input_files`) correctly rejects host paths outside the sandbox workdir for
  Tier 1 — these guards are defense-in-depth, not a kernel-enforced guarantee. — reconciled: sandbox.py:229-275 both raise ToolSecurityError on escape
- [x] Add a unit test verifying that a sandbox execution spec with a `cwd` pointing
  outside the workdir raises `ToolSecurityError` (if not already covered). — reconciled: test_cwd_escaping_work_dir_rejected, test_absolute_cwd_rejected cover it
- [x] Run `uv run pytest tests/integration/test_local_sandbox.py
  tests/unit/test_runner_sandbox_scope_guard.py -q` — all tests pass. — reconciled: 37 passed

## 5. Validate the change end-to-end

- [x] Run `npx openspec validate cli-scope-model --strict` — clean output. — reconciled: @fission-ai/openspec@2.2.0: "Change 'cli-scope-model' is valid"
- [x] Verify all parent citations: the spec references concrete code symbols in
  backticks, all source-file paths exist, all test-file paths exist. — reconciled: backticked symbols resolve; cited source and test paths exist
- [x] Run the full gate suite: `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run pyright`, `uv run pytest tests/unit -q -n 4`. — reconciled: ruff+format clean, pyright 0 errors, unit suite passed
- [x] Commit on branch `spec/cli-scope-model` with message
  `spec: enforce cli-scope-model scope exclusions and tiered sandbox confinement`
  (unique on the branch — must not duplicate the planner's landed spec-commit subjects). — reconciled: committed as 1b5ecac; built on impl/cli-scope-model
- [x] Try `gh auth setup-git` and push; park locally on failure and report the
  implementation commit SHA in run metadata. — reconciled: 1b5ecac merged in PR #85 (merge commit on main)
