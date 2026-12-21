# LAPO Multi-Agent Supervision Upgrade — Master Progress Tracker

> **Purpose:** Single source of truth on disk for the multi-phase upgrade roadmap, active phase, completed deliverables, test evidence, and exact next steps so every session resumes immediately with zero context loss.

- **Architecture Proposal:** `LAPO_MCP_MULTI_AGENT_SUPERVISION_UPGRADE_PROPOSAL.md`
- **Engineering Decision Map:** `GEMINI DECISION.md`
- **Target Workspace:** `E:\LAPO_project\LAPO_1.6.0_Final` (alias: `lapo_1.6.0_final`)
- **Base Version:** LAPO `1.6.0` | **MCP Contract Version:** `1.0`
- **Last Updated:** 2026-12-17

---

## Phase Status Overview

| Phase | Title | Status | Core Deliverables | Test Gate |
|---|---|---|---|---|
| **Phase 0** | Baseline Stabilization & Audit | **COMPLETED** | Fixed `live_request_manager.py`, isolated `LAPO_DATA_DIR` in tests, synced 12-tool v1.6.0 contract, verified `service.py`/`server.py` | 291 passed (main) + 4 passed (`.venv_mcp`) = **295 passed** |
| **Phase 1** | Versioned MCP Contract, Multi-Identity Auth & Secure Vault (DPAPI) | **COMPLETED** | `lapo/mcp/credentials.py`, `lapo/mcp/identities.py`, `http_auth.py` principal binding, `policies.py` hard observer denial, `lapo_get_capabilities` + `lapo_contract: "1.0"` | **299 passed** (main) + **13 passed** (`.venv_mcp`) |
| **Phase 2** | Durable Activity Journal, File Revisions & Diffs | **COMPLETED** | `lapo/review/models.py`, `lapo/review/journal.py`, normalized provider-neutral events in `lapo/events.py`, `file_edit_tools.py`, `orchestrator.py`, `phase_gate.py`, `mcp/service.py`, `tests/test_v160_phase2_activity_journal.py` | **305 passed, 5 skipped** (main env) |
| **Phase 3** | Isolated Multi-Agent Review Room & Observer MCP Surface | **COMPLETED** | Review policy, append-only Review Room, schema-validated findings, observer tools/resources, legacy read-scope enforcement + Pre-Phase 4 live vault wiring & hardening | **332 passed, 8 skipped** (main) + **24 passed** (`.venv_mcp`) |
| **Phase 4** | Finding Arbiter, Live Request Bridge & Anti-Flood Controls | **COMPLETED** | `lapo/review/arbiter.py`, `lapo/review/bridge.py`, backward-compatible `LiveUserRequest` extensions, safe-boundary delivery | **343 passed, 8 skipped** (main) + **24 passed** (`.venv_mcp`) |
| **Phase 5** | CLI & GUI Multi-Agent Review / Authority Controls | **COMPLETED — VERIFIED** | `lapo/cli_review.py` (`lapo review ...`), atomic `save_live_request_policy` / `update_policy`, `lapo/ui/review_panel.py` (`Multi-Agent Review` tab in `MainWindow`) | Operator-confirmed green: targeted Phase 5 test + full suite + MCP regression suite (2026-12-16) |
| **Phase 6** | Internal Observer Runner (Dynamic N-Observers), Review Scheduler & Review Gate | **COMPLETED — VERIFIED** | Provider adapters (`openai`, `gemini`, `openai_compatible`), unified `ReviewRoom` path + `evidence_digest`-scoped cycles, journal-backed Runner, debounced Scheduler, Review Gate modes, `SettingsDialog` Multi-Agent Review tab, slim `ReviewPanel`, tests & operator guide | Operator-confirmed: 23 targeted + **367 passed, 8 skipped** (full suite) + **16 passed, 8 skipped** (MCP regression) (2026-12-17) |

---

## Detailed Log

### Phase 0 — COMPLETED
- Audited existing `lapo/mcp/` implementation (`policies.py`, `registry.py`, `http_auth.py`, `firewall_helper.py`, `manager.py`, `service.py`, `server.py`).
- Fixed test regressions from v1.6.0 decoupled `LAPO_DATA_DIR`, 5th tab in `SettingsDialog`, and 12-tool MCP contract.
- Prevented `test_mcp_manager_command_hygiene_and_user_settings_no_secrets` from mutating the live user `mcp_registry.json`.
- Verified **291 passed** in main Python env and **4 passed** in `.venv_mcp` (`test_v160_mcp_stdio_e2e.py`, `test_v160_mcp_http_e2e.py`).

### Phase 1 — COMPLETED
**Verified Test Gate:** **299 passed, 5 skipped** (main Python env) + **13 passed** (`.venv_mcp`: STDIO E2E, HTTP E2E, Phase 1 multi-identity Streamable HTTP E2E).
**Completed Files:**
- [x] `lapo/mcp/credentials.py` — Out-of-workspace encrypted vault (Windows DPAPI + POSIX `0o600` fallback), category separation (`mcp_tokens`, `provider_api_keys`), rotation, revocation, secret-free audit log.
- [x] `lapo/mcp/identities.py` — `McpPrincipal`, roles (`observer`, `executor`, `admin`, `external_mcp_client`), built-in templates (`observer:gpt`, `observer:gemini`, `executor:local`, `admin`, `external_mcp_client`), `McpIdentityRegistry` / `ObserverSessionRegistry`, `contextvars` request binding.
- [x] `lapo/mcp/http_auth.py` — Multi-identity constant-time Bearer token resolution -> `McpPrincipal` in `contextvars` + backward-compatible legacy single-token mode.
- [x] `lapo/mcp/policies.py` — Added `lapo_get_capabilities` to read-only tools + hard role-level denial blocking `observer` from all write/patch/delete/check tools even under `workspace_full_access`.
- [x] `lapo/mcp/registry.py` — Per-principal workspace access scoping (`allowed_workspaces`) + principal propagation.
- [x] `lapo/mcp/service.py`, `lapo/mcp/server.py`, `lapo/mcp/__init__.py` — `LAPO_MCP_CONTRACT_VERSION = "1.0"`, `lapo_get_capabilities`, principal enforcement, backward-compatible STDIO/HTTP server wiring & `--role`/`--actor-id` flags.
- [x] `tests/test_v160_phase1_credentials_identities.py` + synced `tests/test_v160_mcp_service.py` for additive `lapo_get_capabilities`.

### Phase 2 — COMPLETED
**Verified Test Gate:** **305 passed, 5 skipped** in main Python environment (`tests/test_v160_phase2_activity_journal.py` green across all 6 test suites).
**Completed Files (All on Disk):**
- [x] `lapo/review/__init__.py` — Public exports for `lapo.review`.
- [x] `lapo/review/models.py` — Provider-neutral schemas (`ACTIVITY_SCHEMA_VERSION = "1.0"`, `ActivityEvent`, `FileRevisionRecord`, `FileDiffRecord`, `NORMALIZED_ACTIVITY_EVENT_TYPES`).
- [x] `lapo/review/journal.py` — Thread-safe, append-only `ActivityJournal` (`activity.jsonl`, `revisions_index.json`, `snapshots/`, `diffs/`), monotonic `event_seq` with restart recovery, `read_events` cursor replay, SHA-256 revisions, bounded unified diffs, strict CoT/secret scrubbing, and `attach_event_bus()`.
- [x] `lapo/events.py` — Added additive normalized `EventType` entries (`PROJECT_STARTED`, `FILE_COMMITTED`, `VERIFICATION_STARTED`, `LIVE_REQUEST_DELIVERED`, `LIVE_REQUEST_RESOLVED`, `PHASE_COMPLETION_PROPOSED`, `PHASE_COMPLETED`, `PHASE_BLOCKED`, `EXECUTOR_INTERRUPTED`).
- [x] `lapo/tools/workspace_tools.py` — Accepted optional `activity_journal` in `WorkspaceTools.__init__`.
- [x] `lapo/tools/file_edit_tools.py` — Added `_record_committed_change()` and wired post-commit revision recording + `FILE_COMMITTED` emission into `perform_safe_write`, `patch_file`, `multi_patch_file`, `append_file`, `delete_file`, and `restore_backup`.
- [x] `lapo/core/orchestrator.py` — Instantiated `self.activity_journal` under `config.orchestrator_dir / "review_journal"`, attached it to `self.events`, passed it to `WorkspaceTools`, and emitted `PROJECT_STARTED` and `EXECUTOR_INTERRUPTED`.
- [x] `lapo/core/phase_gate.py` — Emitted `PHASE_COMPLETION_PROPOSED`, `LIVE_REQUEST_RESOLVED`, `VERIFICATION_STARTED`, `PHASE_BLOCKED`, and `PHASE_COMPLETED` at gate transitions.
- [x] `lapo/mcp/service.py` — Wired `ActivityJournal` into `write_file`, `patch_file`, and `delete_file` (post-commit only, returning additive `file_revision_id` + `content_hash`) and enabled `"activity_journal": True` in `lapo_get_capabilities`.
- [x] `tests/test_v160_phase2_activity_journal.py` — Full unit & integration coverage (restart monotonic replay, CoT/secret scrubbing, revision hashes & bounded diffs, sensitive file isolation, failed-write non-emission, MCP write/patch/delete revision recording, zero Strata/MCP SDK dependency).

### Phase 3 — COMPLETED

**Implemented in the workspace:**
- [x] `lapo/review/policy.py` — Fail-closed review policy, authenticated Observer/Admin permission checks, path and event allowlists/denylists, case-insensitive secret-path denies, workspace/run isolation, per-reviewer quotas and message-rate limits.
- [x] `lapo/review/room.py` — Project/run/phase-scoped append-only findings, messages and suggestion records; independent-first visibility; per-observer attribution; idempotency; schema-versioned JSON Schema validation; event/revision/run/phase/path/hash/snapshot integrity checks; quote-range validation; stale evidence detection.
- [x] `lapo/mcp/service.py` — Activity, revision, diff, review-board, finding, discussion and non-delivered suggestion service methods; stable journal run-ID restoration; path-scope enforcement on legacy read/list tools; Observer-specific capability advertisement.
- [x] `lapo/mcp/server.py` — Seven Observer review tools and read-only project resources, registered only when an active Observer/Admin identity has `observe_project`; legacy 12-tool surface remains unchanged when no review identity exists.
- [x] `tests/test_v160_phase3_review_room.py` — Unit coverage authored for policy, independent-first privacy, cross-observer path isolation, spoofing, schema rejection, stale evidence, cross-run rejection, tampered snapshots, idempotency, discussion attribution, suggestion non-delivery, service capabilities, legacy read/list path filters and activity filtering.
- [x] `tests/test_v160_phase3_mcp_e2e.py` — MCP SDK v2 HTTP E2E coverage authored for Observer tool registration, read-only role restrictions, independent completion/shared discussion and absence of Phase 3 tools for Executor-only registries.
- [x] `docs/multi_agent_upgrade/PHASE3_REVIEW_ROOM.md` and `examples/multi_agent_review_policy.example.json` — Operator policy example and implementation contract.

**Implementation ownership / conflict handoff:**
- **Phase 3 implementation owner: GPT (OpenAI / ChatGPT).** The Phase 3 implementation in this workspace — including `lapo/review/`, the Phase 3 changes in `lapo/mcp/service.py` and `lapo/mcp/server.py`, its tests, documentation and policy example — was authored and integrated by GPT.
- Gemini must treat these Phase 3 files and changes as the GPT-authored baseline. Do not overwrite or regenerate them during a conflict resolution. Review the diff and merge only the intended non-conflicting changes; ask for reconciliation where behavior or security boundaries differ.
- The Windows Snapshot newline/hash correction in `lapo/models.py` and its regression test were also applied by GPT while resolving the first full-suite failures.

**Verification results reported by the operator — 2026-12-16:**
- [x] Main-environment complete suite: `pytest -v` — **327 passed, 7 skipped, 1 warning** (31.57s). No test failures remained. This full-suite run includes the Phase 3 Review Room unit tests.
- [x] Existing MCP regression suites in `.venv_mcp`: `test_v160_mcp_stdio_e2e.py`, `test_v160_mcp_http_e2e.py`, `test_v160_phase1_credentials_identities.py`, and `test_v160_phase2_activity_journal.py` — **19 passed**.
- [x] Phase 3 MCP-specific E2E in `.venv_mcp`: `tests/test_v160_phase3_mcp_e2e.py` — **2 passed** (1.32s). Both authenticated-observer registration and executor-only exclusion tests passed.

**Verification status — ALL GATES PASSED:**
- [x] Phase 3 MCP-specific E2E gate completed; no further Phase 3 test gate remains.
- [x] Phase 3 marked **COMPLETED** on 2026-12-16.

**Verification note:** Test results above were executed by the operator and reported to GPT; GPT did not execute pytest in this editing session. The single warning in the full-suite run was Starlette's `PendingDeprecationWarning` recommending `python_multipart` instead of `multipart`; it did not fail a test.

**CRITICAL HANDOFF RULES:**
1. Keep `lapo/review/` independent from `lapo/supervision/` (Laya), Strata telemetry and the MCP SDK at import time; Python >= 3.10 compatibility remains required.
2. Do NOT duplicate `FILE_COMMITTED` events: `file_edit_tools.py` sets `_journaled: True` after `journal.record_file_revision(..., emit_event=True)` so `attach_event_bus` skips double-appending.
3. Never persist `THINKING_DELTA`, `CONTENT_DELTA`, `reasoning_content`, raw tokens or credential/private-key file contents to the journal, snapshots or diffs.
4. Keep all edits targeted; do not revert Phase 1 credentials/identity/auth changes or Phase 2 journal/event wiring.
5. Phase 3 suggestions are records only. Do not write `user_request.json`, inject Executor prompts or deliver Live Requests before Phase 4 arbitration and LAPO authority checks exist.
6. Preserve GPT's Phase 3 implementation attribution and inspect diffs before any Gemini-authored changes are merged into these files.

### Pre-Phase 4 Hardening & Live Vault Integration (Gemini, Additive over Phase 3 Baseline)
Targeted non-conflicting fixes and live wiring applied on top of GPT's verified Phase 3 baseline to prepare the runtime for Phases 4, 5, and 6:
- [x] `lapo/mcp/identities.py` — Added `load_all_from_credential_store()`, `attach_credential_store()`, and `reload_from_credential_store()` with `(mtime_ns, st_size, st_ino)` hot-reload strictly scoped to `mcp_tokens` (never `provider_api_keys`), fail-closed handling for malformed/corrupt/removed vaults, and live token rotation/revocation without server restart.
- [x] `lapo/mcp/http_auth.py` — Added optional `legacy_token_principal` to `BearerTokenAuthMiddleware` so CLI `--auth-token` + `--role` / `--actor-id` binds the requested server-side principal (while preserving default `external_mcp_client` when omitted) and checks `is_active()`.
- [x] `lapo/mcp/server.py` & `lapo/mcp/manager.py` — Wired live out-of-workspace `CredentialStore` loading (`<LAPO_DATA_DIR>/credentials/vault.json` by default in `streamable-http` CLI/GUI mode, plus `--credential-vault` and `--no-credential-vault` flags). Programmatic `build_streamable_http_app(...)` calls stay isolated from the host user vault unless `credential_vault_path` or `load_default_vault=True` is passed. Phase 3 observer tools/resources activate automatically once an active observer/admin token exists in `mcp_tokens`, while legacy 12-tool behavior remains unchanged when no active vault token is present.
- [x] `lapo/review/policy.py` — Fixed `"admin"` / `"admin:<id>"` key normalization in `ReviewPolicy.from_dict()` and `observer_policy()` so `observers.admin.allowed_paths` enforces path restrictions on non-sensitive out-of-scope files.
- [x] `lapo/review/room.py` — Updated `submit_review()` finding branch to recompute `review_stage` after appending the final completing finding so callers immediately observe `"cross_review"`.
- [x] `lapo/mcp/service.py` — Scrubbed local `workspace_dir` from `get_phase_plan()` and `list_locks()` responses for `observer` principals (matching `get_status()`).
- [x] Regression tests added in `tests/test_v160_phase1_credentials_identities.py`, `tests/test_v160_phase3_review_room.py`, and `tests/test_v160_phase3_mcp_e2e.py`.
- [x] **Pre-Phase 4 verification passed (reported by operator):** **332 passed, 8 skipped** (main env) + **24 passed** (`.venv_mcp`).

### Phase 4 — Finding Arbiter, Live Request Bridge & Anti-Flood Controls (Gemini — COMPLETED)
- [x] `lapo/models.py` — Extended `LiveUserRequest` with backward-compatible fields (`origin_type`, `origin_actor_id`, `finding_ids`, `authority_policy_id`, `evidence_revision_ids`, `priority`, `dedupe_key`, `delivery_state`, `delivery_policy`). Legacy JSON payloads deserialize cleanly with `origin_type="user"`.
- [x] `lapo/core/live_request_manager.py` — Added controlled internal arbiter enqueue channel (`enqueue_arbiter_request`, `has_in_flight_observer_request`, `get_in_flight_observer_requests`, `supersede_observer_request`), strictly isolated from `user_request.json` and enforcing max-1-in-flight observer request per project; updated `pop_undelivered_for_phase(..., boundary=...)` to honor `safe_tool_boundary`, `after_current_turn`, `before_phase_completion`, and `manual` delivery policies while emitting `LIVE_REQUEST_DELIVERED`.
- [x] `lapo/review/arbiter.py` — Implemented `ArbiterPolicy`, `MergedFindingGroup`, `ArbitrationDecision`, and `FindingArbiter` (strictly isolated from Laya, Strata, and MCP SDK) supporting all 7 authority modes (`user_only`, `single_owner`, `primary_with_fallback`, `consensus`, `coordinator_only`, `manual_approval`, `disabled`), root-cause merging & deduplication, conflict detection (`needs_user_decision`), ActivityJournal snapshot/latest-revision freshness verification, full anti-flood controls (max-1-in-flight, cooldown, debounce, phase/project/observer budgets, prompt cap, `pause_observer_requests`), and durable state/audit logs (`arbiter_state.json`, `arbiter_decisions.jsonl`).
- [x] `lapo/review/bridge.py` & `lapo/review/__init__.py` — Implemented `ReviewLiveRequestBridge` connecting `ReviewRoom` artifacts, `ActivityJournal`, `FindingArbiter`, and `LiveRequestManager`, with pre-delivery stale evidence superseding, manual proposal approval/rejection, pause/resume, and resolution syncing.
- [x] `lapo/core/orchestrator.py`, `lapo/core/orchestrator_session.py`, `lapo/core/phase_gate.py` — Wired `ProjectOrchestrator.review_bridge` into safe turn boundaries (`safe_tool_boundary`, `phase_start`, `before_phase_completion`) and synced resolved request IDs back to the arbiter on phase-gate acknowledgement.
- [x] `examples/multi_agent_review_policy.example.json` — Added fail-closed `live_request_policy` reference configuration (`authority_mode: "user_only"`).
- [x] `tests/test_v160_phase4_arbiter_bridge.py` — Added comprehensive Phase 4 test suite covering backward compatibility, `user_request.json` isolation, all 7 authority modes, root-cause merging, conflict escalation, stale evidence superseding, anti-flood controls, and safe-boundary delivery.
- [x] **Phase 4 verification passed (reported by operator):** **343 passed, 8 skipped** (main env) + **24 passed** (`.venv_mcp`).

### Phase 5 — CLI & GUI Multi-Agent Review / Authority Controls (Gemini — COMPLETED, Operator-Verified)
- [x] `lapo/review/arbiter.py`, `lapo/review/bridge.py`, `lapo/review/__init__.py` — Added atomic `save_live_request_policy()` (preserving unrelated `review_policy.json` keys) and `ReviewLiveRequestBridge.update_policy(..., persist=True, actor_id=...)` with policy-update audit entries.
- [x] `lapo/cli_review.py`, `lapo/cli_parser.py`, `lapo/cli.py` — Added `lapo review` subcommand suite (`status`, `proposals`, `evaluate`, `approve`, `reject`, `pause`, `resume`, `authority`) with human-readable and `--json` output modes.
- [x] `lapo/ui/review_panel.py`, `lapo/ui/main_window.py` — Added dedicated `ReviewPanel` (`Multi-Agent Review` tab in `MainWindow.left_notebook`, completely separate from Laya) providing live Authority/Delivery policy controls, Pause/Resume toggle, `Evaluate Now`, proposals/conflicts table with detail preview, and Approve/Reject actions.
- [x] `tests/test_v160_phase5_cli_gui_review.py` — Added Phase 5 unit & UI test suite covering atomic policy persistence, CLI subcommands, `user_request.json` isolation, `ReviewPanel` interactions, and AST import isolation from Laya/Strata/MCP SDK.

**Verification results — executed by the operator and reported on 2026-12-16:**
- [x] `pytest -v tests/test_v160_phase5_cli_gui_review.py` — green.
- [x] `pytest -v` — green.
- [x] `pytest -v tests/test_v160_mcp_stdio_e2e.py tests/test_v160_mcp_http_e2e.py tests/test_v160_phase1_credentials_identities.py tests/test_v160_phase2_activity_journal.py tests/test_v160_phase3_mcp_e2e.py` — green.
- [x] Phase 5 verification gate accepted as complete. These commands were run by the operator; GPT did not execute them in this session.

### Phase 6 — Internal Observer Runner, Review Scheduler & Review Gate (GPT Baseline + Gemini Integration Hardening — COMPLETED, Operator-Verified)

**Implemented files and behavior:**
- [x] `lapo/review/providers/base.py`, `openai_provider.py`, `gemini_provider.py` — OpenAI Chat Completions JSON mode (`max_completion_tokens`) and Gemini generateContent JSON adapters; credentials read from the external `provider_api_keys` vault bucket; bounded timeout/retry; proxy-policy enforcement; sanitized errors.
- [x] `lapo/review/scheduler.py` and Journal cursor watcher — Bounded debounce scheduler for Executor and external MCP file commits, verification results and phase-completion proposals; 30-second per-phase minimum interval for ordinary events; ignores token/content deltas; stoppable and unsubscribe-safe.
- [x] `lapo/review/runner.py` — Internal Runner uses only globally latest committed ActivityJournal revisions that belong to the current run/phase and observer-allowed paths; never falls back to older revisions after deletes or unavailable snapshots; redacts known provider tokens before transport; GPT/Gemini independent-first review followed by cross-review; validates evidence revision IDs, SHA-256 hashes and line ranges before appending findings to ReviewRoom; durably checkpoints per-observer Cross-Review completion in external `observer_runner_state.json` so failed peers can retry without re-running successful peers; delegates all Live Request decisions to the existing Arbiter/Bridge.
- [x] `lapo/review/gate.py` and `lapo/core/phase_gate.py` — Optional `off`, `advisory`, `required_findings_resolved`, `required_owner_review`, and `manual` completion modes. Default remains `off`; required modes fail closed; manual approvals expire when the current phase revision fingerprint changes.
- [x] `lapo/core/orchestrator.py`, `lapo/events.py` — Optional Runner lifecycle, event scheduling and clean subscriber unregistration. Provider failures remain isolated from the primary Executor.
- [x] `lapo/ui/review_panel.py`, `lapo/ui/main_window.py` — GUI settings for enabling Runner, provider model names, Vault Credential IDs and Review Gate mode; manual Phase Gate approval. GUI never stores or displays provider API keys and confirms source-sharing before enabling automatic review.
- [x] `examples/multi_agent_review_policy.example.json` — Safe defaults: Runner disabled, both providers disabled, Review Gate off, and existing Live Request authority remains `user_only`.
- [x] `docs/multi_agent_upgrade/PHASE6_OBSERVER_RUNNER.md` — Operator setup, Vault key registration, data-flow, privacy boundary, Review Gate behavior and verification instructions.
- [x] `tests/test_v160_phase6_observer_runner.py` — Provider configuration/transport, key redaction, JSON response parsing, scheduler filtering, manual approval fingerprint invalidation, and end-to-end mocked independent-first/cross-review flow.

**Operator-run verification results — 2026-12-16:**
- [x] `python -m compileall -q lapo tests/test_v160_phase6_observer_runner.py` — completed with no syntax errors (quiet success).
- [x] Import smoke check for PhaseReviewGate, ReviewLiveRequestBridge, ProjectOrchestrator, LiveRequestManager, WorkspaceTools and TOOLS_SCHEMA — `IMPORT SMOKE: OK`.
- [x] Targeted Phase 6 + Phase 5 regression: `python -m pytest -v tests/test_v160_phase6_observer_runner.py tests/test_v160_phase5_cli_gui_review.py` — **20 passed**.
- [x] Main-environment complete suite: `python -m pytest -v` — **364 passed, 8 skipped, 1 warning** (32.75s).
- [x] MCP regression: `python -m pytest -v tests/test_v160_mcp_stdio_e2e.py tests/test_v160_mcp_http_e2e.py tests/test_v160_phase1_credentials_identities.py tests/test_v160_phase2_activity_journal.py tests/test_v160_phase3_mcp_e2e.py` — **16 passed, 8 skipped, 1 warning** (0.56s).
- [x] The warning in both full and MCP runs is Starlette's `PendingDeprecationWarning` recommending `python_multipart` instead of `multipart`; it did not fail a test.
- [x] All commands above were executed by the operator and reported to GPT. GPT did not execute local pytest in this session.

**Phase 6 Integration Hardening & Dynamic N-Observer Upgrade (Gemini — 2026-12-17):**
- [x] **Unified `ReviewRoom` Storage Path:** Added `resolve_review_room_dir(orchestrator_dir)` in `lapo/review/room.py` (exported in `lapo/review/__init__.py`) and wired `lapo/mcp/service.py`, `lapo/review/runner.py`, `lapo/review/bridge.py`, and `lapo/review/gate.py` to the exact same `<orchestrator_dir>/review_room` store (removing the extra `<workspace_identity>` suffix in MCP service).
- [x] **Digest-Scoped Review Cycles:** Added `evidence_digest` cycle scoping and `active_cycles.json` persistence (`activate_cycle` / `_load_active_cycle_digest`) in `lapo/review/room.py`, passed `digest` from `lapo/review/runner.py`, and scoped `_current_stage` independent-completion checks to the active `evidence_digest` so revised files within the same phase restart cleanly in `independent_review`.
- [x] **Dynamic N-Observer & `openai_compatible` Support:** Removed hardcoded `("gpt", "gemini")` assumptions across `lapo/review/providers/base.py`, `lapo/review/runner.py` (added dynamic `_make_observer_principal` for arbitrary `observer:<id>`), and `lapo/review/gate.py` (switched board reads to `admin` and default owner to first entry in `required_independent_observers`). Added `openai_compatible` / `openai-compatible` provider type support.
- [x] **Settings Consolidation & Slim `ReviewPanel`:** Created `lapo/ui/review_settings_tab.py` (strictly isolated from Laya/Strata/MCP SDK) and integrated it as Tab 6 (`Multi-Agent Review`) in `lapo/ui/settings_dialog.py` and `lapo/ui/window_config_helpers.py` for full policy, gate, and dynamic N-observer CRUD. Refactored `lapo/ui/review_panel.py` and `lapo/ui/main_window.py` to a focused live-status/actions panel with a direct `⚙ Settings...` button.
- [x] **Regression Tests Updated & Expanded:** Added 3 new Phase 6 tests in `tests/test_v160_phase6_observer_runner.py` (`test_review_room_evidence_digest_separates_cycles_and_unifies_path`, `test_internal_runner_supports_dynamic_n_observers_including_openai_compatible`, `test_review_settings_tab_isolation_and_custom_observer_persistence`); updated `tests/test_v160_phase3_review_room.py` for `resolve_review_room_dir` and `tests/test_v150_release_readiness.py` for the 6th `SettingsDialog` tab.

**Operator-run verification results — 2026-12-17 (Post-Hardening):**
- [x] `python -m compileall -q lapo tests/test_v160_phase6_observer_runner.py` — completed with no syntax errors (quiet success).
- [x] Targeted Phase 6 + Phase 5 regression: `python -m pytest -v tests/test_v160_phase6_observer_runner.py tests/test_v160_phase5_cli_gui_review.py` — **23 passed**.
- [x] Multi-phase Review + Settings regression: `pytest tests/test_v160_phase3_review_room.py tests/test_v160_phase3_mcp_e2e.py tests/test_v160_phase4_arbiter_bridge.py tests/test_v160_phase5_cli_gui_review.py tests/test_v160_phase6_observer_runner.py tests/test_v130_settings.py` — **69 passed, 3 skipped, 1 warning**.
- [x] Main-environment complete suite: `python -m pytest -v` — **367 passed, 8 skipped, 1 warning** (33.33s).
- [x] MCP regression: `python -m pytest -v tests/test_v160_mcp_stdio_e2e.py tests/test_v160_mcp_http_e2e.py tests/test_v160_phase1_credentials_identities.py tests/test_v160_phase2_activity_journal.py tests/test_v160_phase3_mcp_e2e.py` — **16 passed, 8 skipped, 1 warning** (0.59s).
- [x] Phase 6 integration hardening and test gates accepted as **COMPLETED — VERIFIED** on 2026-12-17.

## Immediate Next Step
1. Operator manual GUI inspection of `ReviewPanel` and `SettingsDialog` -> `Multi-Agent Review` tab (UX, layout, workflow, and any follow-up adjustments).
2. Optional live-provider smoke test with real Vault-backed observer API keys (OpenAI / Gemini / OpenAI-compatible endpoint).
3. Capture any operator feedback or Phase 7 scope items based on live GUI review.
