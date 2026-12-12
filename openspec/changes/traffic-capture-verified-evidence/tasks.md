# Tasks — traffic-capture-verified-evidence

## 1. Scaffold the mitmproxy addon module
- [x] Create `src/quarry_traffic/` package with `__init__.py` and addon module — reconciled: src/quarry_traffic/__init__.py + addon.py present
- [x] Define addon class implementing mitmproxy's `response()` hook — reconciled: RecordingAddon.response() at addon.py:67
- [x] Serialize exchange to canonical byte format (request line, headers, body, response line, headers, body) — reconciled: serialize_exchange at serialize.py:54
- [x] Compute SHA-256 digest of serialized exchange — reconciled: CaptureStore.write_blob computes SHA-256 (capture_store.py:61)
- [x] Write blob to capture store directory as `<sha256>.bin` — reconciled: CaptureStore.blob_path -> blobs/<sha256>.bin (capture_store.py:50)
- [x] Implement URL template normalization (uuid, integer, base64-token, ISO-date patterns) — reconciled: normalize_url_template: uuid/id/token/date (normalize.py:35-47)
- [x] Write unit tests: template normalization for each pattern class, blob write+hash, duplicate detection — reconciled: test_normalize_url_template (7 cases) + blob/dedup tests passed

## 2. Build the SQLite capture index
- [x] Create `CaptureIndex` class with schema: host, sha256, url_template, method, status_code, timestamp, byte_count, canary_callback (bool), hunt_task_id (nullable text) — reconciled: CaptureIndex._SCHEMA carries all nine columns (capture_index.py:21)
- [x] INSERT or UPDATE on capture (upsert by sha256 to avoid duplicates) — reconciled: blob dedup by sha256; new row per capture per delta scenario
- [x] Implement query methods: by_url_template, by_status_code, by_time_range, by_host, by_canary_callback — reconciled: by_url_template/status_code/time_range/host/canary_callback (+hunt)
- [x] Write unit tests: index insert, upsert dedup, query by template, query by time range, canary-flagged rows are queryable — reconciled: test_capture_index_queries + test_identical_content_dedups... passed

## 3. Wire proxy into the compose stack
- [x] Add mitmproxy service to docker-compose.yml (internal network, port 8788 not published) — reconciled: docker-compose.yml proxy service :8788, no ports: mapping
- [x] Mount capture store volume and addon script — reconciled: proxy volumes: traffic-capture + ./src:ro addon mount
- [x] Inject HTTP_PROXY/HTTPS_PROXY env vars into worker container definitions (quarry-control activity workers; browser workers when landed) — reconciled: worker env HTTP_PROXY/HTTPS_PROXY=http://proxy:8788
- [ ] Inject NO_PROXY env var listing model-provider hosts, Temporal server host, and auth hosts — NOT DONE: NO_PROXY lists providers, Temporal, local only; no auth-host entries
- [x] Verify traffic flows through proxy: integration test that sends known request, reads capture index, confirms blob exists — reconciled: test_http_request_is_proxied_and_captured passed (2 passed)
- [x] Verify NO_PROXY exclusions: infrastructure requests bypass proxy, agent requests do not — reconciled: test_no_proxy_exclusion_bypasses_the_proxy passed

## 4. Implement host-scoped export and reclamation
- [x] Build `export_host(host: str) -> Path` method that produces a tar of host's exchanges + blobs — reconciled: CaptureStore.export_host -> tar.gz with index.json + blobs
- [x] Build `reclaim(max_bytes: int)` method that deletes unreferenced blobs and index rows — reconciled: CaptureStore.reclaim deletes unreferenced blobs+rows
- [x] Write unit tests: export produces portable archive, reclaim ignores referenced blobs (mock index) — reconciled: test_export_host_produces_portable_archive + test_reclaim_* passed

## 5. Build the evidence store
- [x] Create `src/quarry_traffic/evidence.py` with `EvidenceStore` class — reconciled: EvidenceStore at src/quarry_traffic/evidence.py:138
- [x] Implement text-safe exchange serialization (headers as text, text bodies inline, binary bodies base64-encoded) — reconciled: serialize_exchange (text-safe, binary base64) reused by evidence
- [x] Implement staged write: serialize → scrub (see task 7) → write temp file → compute SHA-256 of redacted bytes → length check → atomic rename. The filename is the redacted digest — reconciled: write_evidence: scrub -> digest -> stage -> verify -> os.replace
- [x] Schema: `evidence_blobs` table (sha256, raw_capture_sha256, byte_count, redacted, scrubber_hit_count, quarantine, captured_at) and `finding_evidence_bindings` table (finding_id, evidence_sha256, bound_at) — reconciled: evidence_blobs + finding_evidence_bindings tables match (evidence.py:100)
- [x] Implement verify-on-read (stream through hashlib, compare against filename digest) — reconciled: read() recomputes digest; raises EvidenceVerificationError
- [x] Implement writer-lock using fcntl.flock: snapshot holds LOCK_EX; reclamation tries LOCK_NB and skips if held — reconciled: SnapshotLock LOCK_EX; reclaim try_acquire LOCK_NB (locks.py:24)
- [x] Write unit tests: staged write happy path, digest mismatch rejection (over redacted bytes), length mismatch rejection, verify-on-read failure, lock held → reclamation skips, lock released → reclamation proceeds — reconciled: 6 named cases green in test_evidence_store + test_traffic_capture

## 6. Wire finding-binding snapshot
- [x] Implement `snapshot_for_finding(exchange_refs: list[str], finding_id: str)` — reads capture blobs, applies scrub, writes to evidence store under writer lock using redacted digest as filename — reconciled: snapshot_for_finding scrubs, locks, names blob by redacted digest
- [x] Record finding↔evidence binding in `finding_evidence_bindings` table — reconciled: finding_evidence_bindings insert; binds(finding_id) returns digests
- [x] Store `raw_capture_sha256` in evidence index for traceability — reconciled: raw_capture_sha256 recorded; referenced_capture_digests() reads it
- [ ] Write unit tests: snapshot copies blobs (redacted), lock held during copy, evidence survives capture reclaim, raw_capture_sha256 recorded, finding↔evidence binding queryable — NOT DONE: no test asserts the writer lock is held during the copy; 4/5 cases covered

## 7. Integrate secret-redaction into evidence storage
- [x] Implement text-safe exchange serialization for evidence path (binary body parts base64-encoded) — reconciled: serialize_exchange binary-body base64 marker (serialize.py:43)
- [x] Pass serialized exchange text through a per-run `Scrubber` instance (`Scrubber.scrub(text: str) -> ScrubResult`) before staged write; register runtime API keys via `Scrubber.register_secret()` where available — reconciled: EvidenceStore(scrubber=) per-run; test_registered_runtime_secret... green
- [x] Redaction runs BEFORE digest computation: the evidence filename is the SHA-256 of redacted bytes — reconciled: digest computed over redacted bytes (evidence.py:232)
- [x] Record `redacted=True`, `scrubber_hit_count=N`, and `raw_capture_sha256` in evidence index — reconciled: redacted=1, scrubber_hit_count, raw_capture_sha256 columns recorded
- [x] Write unit tests: scrubber applies to evidence text (auth headers, API keys, registered secrets redacted), binary body base64 is preserved unredacted, redacted digest ≠ raw digest, capture blobs remain unredacted, raw_capture_sha256 traceable — reconciled: scrub/binary/digest/capture-unredacted/raw-trace tests green

## 8. Apply quarantine policy to evidence artifacts
- [x] Set quarantine=True on evidence artifact creation (per proof-artifact-quarantine spec) — reconciled: INSERT sets quarantine=1 (evidence.py:293)
- [x] Enforce no-exec on stored evidence — reconciled: clear_execute_bits(final) after rename (evidence.py:288)
- [x] Enforce size limits per ArtifactKind before staged write — reconciled: enforce_artifact_size(EVIDENCE_KIND, length) before write
- [x] Refuse remote backend writes for quarantined evidence without explicit opt-in — reconciled: require_local_quarantine_backend with settings-resolved backend
- [x] Write unit tests: quarantine flag set, exec bit cleared, oversize rejected, remote write refused — reconciled: test_quarantine_policy/oversize/remote-refused passed

## 9. Ingest canary callbacks into capture index (B10 consumer)
- [x] Implement worker-side activity consumer that reads `SandboxExecCapture.canary_callbacks` (safe-field entries: `method`, `path` length-capped ≤2048, `source_ip`, `timestamp`) from the `sandbox-exec` activity return — reconciled: ingest_canary_callbacks_activity; run_scan dispatches at :3314
- [x] For each callback, INSERT a row in the capture index with `canary_callback=True` and the originating `hunt_task_id` — reconciled: add_canary_callback(..., hunt_task_id) sets canary_callback=1
- [x] The capture-index write is owned by this lane's activity consumer — the B10 listener returns callbacks in-memory and does NOT write to SQLite — reconciled: canary.py/activity own the write; listener stays in-memory
- [ ] Write integration test: simulate a `sandbox-exec` return with populated `canary_callbacks`, verify rows appear in capture index with `canary_callback=True` and correct `hunt_task_id`, queryable alongside proxied traffic — NOT DONE: no integration test drives SandboxExecCapture.canary_callbacks through the activity

## 10. Reconcile proxy-bypass refusal with egress-policy-destination-sets
- [x] **Note**: `egress-policy-destination-sets` @ 280689f has sandbox-tier enforcement only (ContainerSandbox IP pinning, K8sJobSandbox NetworkPolicy); its destination sets do not include a worker-container agent-HTTP policy. This task records the gap and defers enforcement until the egress spec is extended to cover agent-HTTP at the worker container. — reconciled: design.md 'Agent HTTP scope and proxy funnel' records gap + deferral
- [ ] Ensure the NO_PROXY exclusion list (model-provider, Temporal, auth hosts) and the destination-set exclusion list are reconciled (every NO_PROXY host has a corresponding destination-set entry where enforcement applies) — NOT DONE: no config/test maps NO_PROXY hosts to destination sets; policy seeds target-host only
- [x] Add a non-blocking integration note in this change's design.md and defer the enforcement task until the egress spec covers agent-HTTP — reconciled: design.md Agent HTTP scope carries the non-blocking integration note

## 11. Validate, commit, and push
- [x] Run `npx -y @fission-ai/openspec validate traffic-capture-verified-evidence --strict` — must be clean (EXIT=0) — reconciled: @fission-ai/openspec@2.2.0 --strict: valid, exit 0
- [x] Confirm spec deltas match shipped `src/` surface (`http_request` tool) and planned surfaces are marked "Status: planned" — reconciled: delta cites src/quarry_tools/http_tool.py; browser 'Status: planned'
- [x] Commit all openspec files on branch `spec/traffic-capture-verified-evidence` — reconciled: 14e7676 carries the change dir on main (landed via PR #111)
- [ ] Report tip SHA — NOT DONE: superseded (work lands through per-task checkouts and pull requests)
- [ ] Try `gh auth setup-git` + push; park locally on failure — NOT DONE: superseded (landed via PR #111; no spec/ ref exists to push)

## Notes
- Browser-worker proxy integration (scenario `browser-worker-is-proxied`) is gated on `spec/browser-worker-playwright` landing; the scenario is marked "Status: planned" and no browser-worker implementation task is active in this change.
- The four regex pattern classes in design.md (UUID, integer, base64-token, ISO-date) are architectural specification. The non-goal "not defining exact parameter-pattern regexes" means the precise regex strings are an implementation detail, not specified here.
