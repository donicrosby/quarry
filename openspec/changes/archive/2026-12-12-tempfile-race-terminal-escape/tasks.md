# Tasks

## 1. Schema: enum members

- [x] 1.1 Add `tempfile_race` and `terminal_escape` to `VulnerabilityClass` enum in `src/quarry/schemas.py` — reconciled: schemas.py:121-122 defines TEMPFILE_RACE and TERMINAL_ESCAPE
- [x] 1.2 Verify focus machinery picks up both classes with no list edits: `resolve_focus()` defaults to `list(VulnerabilityClass)` (`src/quarry/panel_config.py:425`), so new enum members are automatically valid focus values, included in the default class set, and listed in the invalid-focus error (covered by `tests/unit/test_panel_config.py`) — reconciled: resolve_focus defined at panel_config.py:457, default = list(VulnerabilityClass) at :470; test_panel_config.py passed
- [x] 1.3 Verify that `VulnerabilityClass` string values match hunt template filenames (`tempfile_race` → `prompts/hunt/tempfile_race.1.0.0.j2`) — reconciled: hunt.py loads prompts/hunt/<class>.1.0.0.j2; both templates render

## 2. Deterministic scanner: tempfile_race

- [x] 2.1 Create `src/quarry_plugins/vuln_classes/tempfile_race.py` — reconciled: src/quarry_plugins/vuln_classes/tempfile_race.py present
- [x] 2.2 Implement regex patterns: predictable `/tmp/*` paths, `tempfile.mktemp()`, `os.tmpnam()`, `tmpnam()`, `mktemp` without `--tmpdir` — reconciled: _SHARED_TMP_PATH, _DEPRECATED_API, _MKTEMP_CALL, --tmpdir guard
- [x] 2.3 Implement `scan_file_for_tempfile_races()` and `scan_repo_for_tempfile_races()` activity — reconciled: both functions present in tempfile_race.py
- [x] 2.4 Implement `tempfile_match_to_candidate_finding()` converter (fingerprint, root cause key, evidence path) — reconciled: sets fingerprint, root_cause_key, evidence_path
- [x] 2.5 Register the activity via `@activity.defn` decorator — reconciled: tempfile_race.py:115 @activity.defn(name="scan-repo-for-tempfile-races")
- [x] 2.6 Unit tests: predictable path detected, deprecated API detected, safe patterns not flagged, binary files skipped — reconciled: tests/unit/test_tempfile_race_scanner.py 11 passed

## 3. Deterministic scanner: terminal_escape

- [x] 3.1 Create `src/quarry_plugins/vuln_classes/terminal_escape.py` — reconciled: src/quarry_plugins/vuln_classes/terminal_escape.py present
- [x] 3.2 Implement regex patterns: user input echoed via `print()`/`echo`/`printf`/`write()` to stdout/stderr without ANSI stripping — reconciled: _TERMINAL_SINK, _USER_INPUT, _ANSI_SANITIZER in terminal_escape.py
- [x] 3.3 Implement `scan_file_for_terminal_escapes()` and `scan_repo_for_terminal_escapes()` activity — reconciled: both functions present in terminal_escape.py
- [x] 3.4 Implement `terminal_match_to_candidate_finding()` converter — reconciled: sets fingerprint, root_cause_key, evidence_path
- [x] 3.5 Register the activity via `@activity.defn` decorator — reconciled: terminal_escape.py:108 @activity.defn(name="scan-repo-for-terminal-escapes")
- [x] 3.6 Unit tests: unsanitized print detected, sanitized output not flagged, binary files skipped — reconciled: tests/unit/test_terminal_escape_scanner.py 8 passed

## 4. Hunt templates

- [x] 4.1 Create `prompts/hunt/tempfile_race.1.0.0.j2` — model prompt for tempfile-race source→sink tracing — reconciled: prompts/hunt/tempfile_race.1.0.0.j2 present (10774 bytes)
- [x] 4.2 Create `prompts/hunt/terminal_escape.1.0.0.j2` — model prompt for terminal-escape injection tracing — reconciled: prompts/hunt/terminal_escape.1.0.0.j2 present (10410 bytes)
- [x] 4.3 Verify both templates render with the standard hunt context (via `build_prompt` unit test or manual render check) — reconciled: build_prompt render check OK for both with standard hunt context

## 5. Integration: workflow wiring

- [x] 5.1 Wire tempfile_race scanner into the scan workflow pre-hunt sweep (same pattern as SSRF scanner) — reconciled: run_scan.py:1091-1116 tempfile sweep, gated on class focus
- [x] 5.2 Wire terminal_escape scanner into the scan workflow pre-hunt sweep — reconciled: run_scan.py:1122-1147 terminal sweep, gated on class focus
- [ ] 5.3 Verify scanner candidates flow through validate/dedup/promotion pipeline end to end — NOT DONE: no workflow test exercises the sweep through validate/dedup/promotion

## 6. vulnerable-cli fixture extension

- [x] 6.1 Add `--write-temp` subcommand to `vulnerable-cli` that writes to a predictable `/tmp` path — reconciled: examples/vulnerable-cli/src/main.rs --write-temp writes /tmp/vulnerable-cli-tmp
- [x] 6.2 Add `--echo-input` subcommand that echoes user input to stdout without ANSI sanitization — reconciled: examples/vulnerable-cli/src/main.rs --echo-input prints argv unsanitized
- [x] 6.3 Add ground-truth entries to `tests/golden/ground_truth/vulnerable-cli.json` for both new vulns — reconciled: gt-tempfile-race-write-temp and gt-terminal-escape-echo-input entries present
- [x] 6.4 Integration tests: tempfile race proof via `input_files` pre-plant; terminal escape proof via injected ANSI verified in stdout — reconciled: test_vulnerable_cli.py pre-plant and ANSI-in-stdout tests passed
- [x] 6.5 Rebuild vulnerable-cli binary and verify existing tests still pass — reconciled: cargo build --release rebuilt; test_vulnerable_cli.py 11 passed; CI green

## 7. Validation and gates

- [x] 7.1 Run `uv run ruff check .` and `uv run ruff format --check .` (repo-wide, matching the CI gate) — reconciled: ruff check clean; ruff format --check 548 files formatted
- [x] 7.2 Run `uv run pyright` (strict, repo-wide) and `uvx --from 'vulture==2.16' vulture src ci/vulture_allowlist.py --min-confidence 60` — reconciled: pyright 0 errors; vulture 2.16 exit 0
- [x] 7.3 Run full unit test suite: `uv run pytest tests/unit -q` — reconciled: uv run pytest tests/unit -q: 2975 passed, 8 skipped
- [x] 7.4 Run integration tests: `uv run pytest tests/integration/test_vulnerable_cli.py -q` — reconciled: 11 passed outside the uid-1000 fork cap; CI integration shards green
- [x] 7.5 Run golden tests: `uv run pytest tests/golden -q` (verify new ground-truth entries) — reconciled: uv run pytest tests/golden -q → 59 passed
- [x] 7.6 Verify `npx --yes @fission-ai/openspec validate tempfile-race-terminal-escape --strict` exits 0, warning-free (config.yaml rules scalars are quoted) — reconciled: pinned openspec validate --strict → Change is valid

## 8. Landing

- [x] 8.1 Conventional commit, push, CI green — reconciled: 83019ae feat(scanners); PR #88 head b235ba4 13/13 checks success
- [x] 8.2 `npx --yes @fission-ai/openspec archive tempfile-race-terminal-escape --yes` — pending: performed by the close-out landing — archived through the CLI in this landing
