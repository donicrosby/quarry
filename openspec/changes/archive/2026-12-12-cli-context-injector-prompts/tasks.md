# Tasks: cli-context-injector-prompts

## 1. Server: StartScanRequest gains plugins_active field
- [x] 1.1 Add `plugins_active: list[str] | None = None` to `StartScanRequest` in `src/quarry_server/schemas.py` (VERIFIED current schema at b284af7:src/quarry_server/schemas.py:11-35) — reconciled: StartScanRequest.plugins_active: list[str] | None (schemas.py:37)
- [x] 1.2 In `src/quarry_server/routers/scans.py:start_scan()`, merge: if `body.plugins_active is not None`, use it; else fall back to `quarry_config.scan_defaults.plugins_active` (VERIFIED current merge point at b284af7:src/quarry_server/routers/scans.py:130) — reconciled: start_scan merges body.plugins_active else toml (scans.py:140-144)
- [x] 1.3 RED: test that posting `StartScanRequest` with `plugins_active: ["dummy"]` passes `["dummy"]` into the workflow input; test that omitting `plugins_active` uses the toml default — reconciled: test_server_honors_client_provided_plugins_active + toml-fallback test passed

## 2. QuarryClient: start_scan accepts plugins_active
- [x] 2.1 Add optional `plugins_active: list[str] | None = None` parameter to `QuarryClient.start_scan()` in `src/quarry_client/client.py` (VERIFIED current signature at b284af7:src/quarry_client/client.py:49-58) — reconciled: QuarryClient.start_scan plugins_active param (client.py:59)
- [x] 2.2 Pass `plugins_active` through in the POST JSON body alongside existing fields — reconciled: body["plugins_active"] sent only when not None (client.py:73-74)
- [x] 2.3 RED: unit test that the client POSTs the field when set and omits it when None — reconciled: test_client_posts_plugins_active_when_set + omits-when-none passed

## 3. CLI: quarry plugin list command
- [x] 3.1 Create `plugin_app = typer.Typer(help="Inspect installed plugins.")` and register it as `app.add_typer(plugin_app, name="plugin")` in `src/quarry_cli/main.py` — reconciled: plugin_app + add_typer(name="plugin") (main.py:48,59)
- [x] 3.2 Implement `@plugin_app.command("list")` that calls `load_plugins()` from `quarry_plugins.registry` (VERIFIED at b284af7:src/quarry_plugins/registry.py:20-37), iterates all plugins, and prints a tabular listing: name, type, version, and for context-injectors the attack_classes and priority — reconciled: plugin_list prints name/type/version; injectors + classes/priority (main.py:959)
- [x] 3.3 The command SHALL NOT require a running server (it loads entry-points locally) — reconciled: test_plugin_list_succeeds_without_server passed (dead server URL)
- [x] 3.4 RED: integration test with the two shipped OSS reference plugins installed — verify output includes `multitenant_isolation` and `template_injection` with correct attributes — reconciled: test_plugin_list_shows_all_installed_plugins asserts both OSS injectors

## 4. CLI: quarry plugin show command
- [x] 4.1 Implement `@plugin_app.command("show")` accepting a `name: str` argument — reconciled: plugin_show(name: str) command (main.py:983-984)
- [x] 4.2 Load the named plugin via `load_plugins()` lookup by `plugin.name`; if not found, print error and `raise typer.Exit(1)` — reconciled: missing name prints error and raises Exit(1) (main.py:991-995)
- [x] 4.3 Print all protocol attributes: name, version, plugin_type, attack_classes (if context-injector), priority (if context-injector), and the `inject_context` method signature/docstring for context-injector plugins — reconciled: show prints base attrs; injectors + attack_classes/priority/inject_context
- [x] 4.4 The command SHALL NOT require a running server — reconciled: show tests run via CliRunner with no server; exit 0
- [x] 4.5 RED: test `quarry plugin show multitenant_isolation` prints correct attributes; test `quarry plugin show opengrep` prints only name/version/type; test `quarry plugin show nonexistent` exits 1 — reconciled: test_plugin_show_* (injector, tool, missing) passed

## 5. CLI: --plugins-active flag on scan run
- [x] 5.1 Add `--plugins-active` option to `@scan_app.command("run")` in `src/quarry_cli/main.py`, typed as `str | None`, help describing comma-separated plugin names — reconciled: --plugins-active str|None flag, comma-separated help (main.py:112-119)
- [x] 5.2 Parse the flag: `plugins = [p.strip() for p in plugins_active.split(",") if p.strip()]` when set, `None` when omitted — reconciled: split/strip into list when set, None when omitted (main.py:137-139)
- [x] 5.3 Thread `plugins_active` through `_run_scan_command()` → `QuarryClient.start_scan(plugins_active=...)` → server — reconciled: run_scan -> _run_scan_command -> start_scan(plugins_active=) (main.py:157,280)
- [x] 5.4 RED: test that `quarry scan run --plugins-active foo,bar --repo /tmp/x` sends `["foo", "bar"]` in the API request; test that omitting the flag sends `None` — reconciled: test_scan_run_plugins_active_flag_forwards_list + without passed
- [x] 5.5 Verify benchmark runs still suppress: confirm `benchmark_local` and `benchmark_cybergym` paths do not accept or forward a `--plugins-active` flag (ASSUMED: these paths force empty, coder must verify existing `effective_plugins_active` guard is downstream of CLI override) — reconciled: benchmark cmds lack flag; effective_plugins_active [] at run_scan.py:635,4258

## 6. CLI: quarry context-injector preview command
- [x] 6.1 Create `ci_app = typer.Typer(help="Context-injector dry-run utilities.")` and register as `app.add_typer(ci_app, name="context-injector")` in `src/quarry_cli/main.py` — reconciled: ci_app + add_typer(name="context-injector") (main.py:49,60)
- [x] 6.2 Implement `@ci_app.command("preview")` accepting `--attack-class` (str, required) and `--repo-type` (str, required) — reconciled: preview --attack-class/--repo-type required options (main.py:1022)
- [x] 6.3 Validate `--attack-class` against `VulnerabilityClass` enum values (VERIFIED at b284af7:src/quarry/schemas.py); print valid classes and exit 1 on invalid input — reconciled: VulnerabilityClass(attack_class) else valid classes + Exit(1) (main.py:1045)
- [x] 6.4 Load all context-injector plugins, construct a synthetic `AgentTask` with dummy values for required fields id/scan_id/role/task_name plus scope (required fields per `src/quarry/schemas.py:771-775`), call `assemble_domain_context()` (VERIFIED at b284af7:src/quarry_plugins/budget.py:33-63), print the assembled context text and the list of contributing plugin names — reconciled: synthetic AgentTask + assemble_domain_context; prints text + names (main.py:1058)
- [x] 6.5 The command SHALL NOT require a running server — reconciled: test_preview_succeeds_without_server passed (dead server URL)
- [x] 6.6 RED: test `quarry context-injector preview --attack-class ssti --repo-type template-heavy` shows the template_injection block; test `--attack-class xss --repo-type generic` shows empty output — reconciled: test_preview_shows_domain_context... + empty-when-no-match passed

## 7. Verification and landing
- [x] 7.1 Ruff + pyright (strict) clean on all changed files — reconciled: ruff check + format clean; pyright strict 0 errors, 0 warnings
- [x] 7.2 `npx openspec validate cli-context-injector-prompts --strict` green — reconciled: @fission-ai/openspec@2.2.0 validate --strict: valid, exit 0
- [x] 7.3 Run existing tests to confirm no regression: `uv run pytest tests/ -x -q` — reconciled: split run: unit+golden 3034 passed; integration 316 passed, 8 sandbox fork failures on main
- [x] 7.4 Manual smoke: `quarry plugin list` prints at least the two OSS reference plugins — reconciled: quarry plugin list prints multitenant_isolation + template_injection
- [x] 7.5 Manual smoke: `quarry context-injector preview --attack-class ssti --repo-type template-heavy` prints a domain context block — reconciled: preview ssti/template-heavy prints "## Domain context: template_injection"
- [x] 7.6 Conventional commit + push — reconciled: conventional commit cc58d34 on main (change dir + code, PR-landed)
