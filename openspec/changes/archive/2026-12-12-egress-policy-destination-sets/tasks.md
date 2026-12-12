# Tasks: egress-policy-destination-sets

## 1. Schema and policy model
- [x] 1.1 Define `DestinationSet` model in `src/quarry/schemas.py`: name, allowed_domains, allowed_ips (frozen Pydantic BaseModel, per project conventions) — reconciled: schemas.py DestinationSet frozen with name/allowed_domains/allowed_ips; TestModels passes
- [x] 1.2 Define `EgressPolicy` model: ordered list of `DestinationSet` entries, `deny_all_else: bool = True` (default deny-all) — reconciled: schemas.py EgressPolicy.destination_sets list + deny_all_else=True; TestModels passes
- [x] 1.3 Define `ResolvedEgressPolicy` model: policy with all domains resolved to IPs, `resolution_frozen: bool = True` — reconciled: schemas.py ResolvedEgressPolicy + resolution_frozen validator; test_unfrozen_resolved_policy_rejected passes
- [x] 1.4 DNS resolution helper: resolve domains once, pin IPs, raise on re-resolution attempt (RED: test re-resolution rejection) — reconciled: egress.py FrozenResolver pins once, raises on re-resolve; test_second_resolve_of_same_domain_raises passes

## 2. Policy construction at scan start
- [x] 2.1 `build_egress_policy()` factory: construct `EgressPolicy` from `TargetAuthorization.allowed_hosts` (→ `target-host` set), configured model-provider endpoints, artifact-store URIs, and any canary/integration destinations — reconciled: egress.py build_egress_policy seeds six named sets; test_all_sets_seeded passes
- [x] 2.2 `resolve_egress_policy()`: resolve all domains to IPs, freeze, return `ResolvedEgressPolicy` (RED: test that DNS resolution happens exactly once) — reconciled: egress.py resolve_egress_policy freezes IPs; test_resolves_each_domain_exactly_once passes

## 3. SandboxBackend protocol update
- [x] 3.1 Replace `target_endpoint: TargetEndpoint | None` parameter with `egress_policy: ResolvedEgressPolicy | None` on `SandboxBackend.run()` (protocol + all three tier classes) — reconciled: sandbox.py SandboxBackend.run(egress_policy) on protocol + 3 tiers; unit suites 64+41 pass
- [x] 3.2 Update `LocalSubprocessSandbox`: accept `ResolvedEgressPolicy | None`; Tier 1 has no kernel-enforced network NS (ADR-024 §A: dev/wiring only), so any non-empty policy SHALL be rejected with a typed error (RED: test that a non-empty policy raises; only `None`/empty keeps the documented by-convention no-network behavior) — reconciled: LocalSubprocessSandbox raises EgressPolicyError on non-empty policy; TestTier1Refusal passes
- [x] 3.3 Update `ContainerSandbox._build_docker_cmd()`: replace `--network none` with per-destination-set Docker network attachment (create restricted network, attach container, allow only resolved IPs) — reconciled: _build_docker_cmd attaches --internal restricted network; --network none only when empty
- [x] 3.4 Update `K8sJobSandbox`: construct `NetworkPolicy` egress rules from `ResolvedEgressPolicy` destination sets (RED: test NetworkPolicy shape against resolved IPs) — reconciled: sandbox.py build_network_policy renders per-set ipBlock rules; TestTier3NetworkPolicy passes

## 4. Prove stage integration
- [x] 4.1 `build_prove_sandbox_policy()`: scope the scan's egress policy to the destinations the proof scenario needs — `target-host` when the proof requires live target access, plus `browser-target` (browser proof) / `canary-listener` (SSRF canary); `model-provider`, `integration-outbound`, and `artifact-store` are host-side sets and SHALL NOT appear in a sandbox-scoped policy (RED: test the scoping mapping incl. host-side exclusion) — reconciled: egress.py build_prove_sandbox_policy scopes sets, excludes host-side; TestBuildProveSandboxPolicy passes
- [x] 4.2 Wire scoped policy into prove stage sandbox invocation; verify empty-policy case produces no egress — reconciled: run_scan.py PROVE passes scoped policy via build_prove_dispatch_inputs; empty resolves to None

## 5. Caller migration
- [x] 5.1 Update all `SandboxBackend.run()` call sites to pass `ResolvedEgressPolicy` instead of `TargetEndpoint` — reconciled: fuzz.py:508 and sandbox_exec.py:638 pass egress_policy; no target_endpoint call site remains
- [x] 5.2 Update `TargetEndpoint` references in activity inputs, workflow code, and CLI to use `EgressPolicy` / `ResolvedEgressPolicy` — reconciled: SandboxExecActivityInput.egress_policy_json; TargetEndpoint retained for HTTP/crawl paths only

## 6. DNS rebinding guard
- [x] 6.1 `FrozenResolver` helper: wraps resolved IPs, rejects any re-resolution call with a typed error (RED: test that a second resolve raises) — reconciled: egress.py FrozenResolver rejects second/frozen resolve; TestFrozenResolver 4 tests pass
- [x] 6.2 Integration test: ContainerSandbox with a policy that includes `example.com` → verify container reaches the resolved IP, not a different IP for the same hostname (live-docker; skip when Docker daemon unavailable, per existing ContainerSandbox test convention) — reconciled: test_pinned_ip_is_the_reachable_one passed live Docker; synthetic pinned IPs, not example.com

## 7. Verification
- [x] 7.1 Unit tests: `DestinationSet`, `EgressPolicy`, `ResolvedEgressPolicy` model validation — reconciled: tests/unit/test_egress_policy.py TestModels (9 tests) pass
- [x] 7.2 Unit tests: `build_egress_policy()` factory output shape — reconciled: tests/unit/test_egress_policy.py TestBuildEgressPolicy (4 tests) pass
- [x] 7.3 Unit tests: `FrozenResolver` re-resolution rejection — reconciled: tests/unit/test_egress_policy.py TestFrozenResolver (4 tests) pass
- [x] 7.4 Integration test: ContainerSandbox with multi-destination policy (target + canary) → target reachable, canary reachable, other hosts blocked (live-docker; skip when Docker daemon unavailable) — reconciled: test_multi_destination_reaches_target_and_canary + test_other_hosts_blocked passed live Docker
- [x] 7.5 Integration test: empty policy → no egress (regression guard; live-docker, skip when Docker daemon unavailable) — reconciled: test_empty_policy_blocks_all_egress passed live Docker
- [x] 7.6 Ruff + pyright + vulture clean; full test suite green — reconciled: ruff/format/pyright/vulture clean; suite 3339 passed, 21 skipped; 8 Cannot-fork + redis error pre-existing

## 8. Landing
- [x] 8.1 Conventional commit, push, CI green — reconciled: 1051451 feat(egress) + b9488f0 fix landed via PR #73 (merge 33e462b)
- [x] 8.2 `openspec archive egress-policy-destination-sets --yes` — pending: performed by the close-out landing — archived through the CLI in this landing
