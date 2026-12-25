# Changelog
All notable changes to **LAPO (Local AI Project Orchestrator)** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
---
## [1.6.5] - 2026-12-25
> Security & reliability hardening release closing terminal bypass, memory-buffering, and verification TOCTOU gaps across Windows and POSIX environments.

### Security / Hardening
- **Stage 1 — Terminal Internal-State Guard & Process-Tree Hardening (`lapo/core/terminal_security.py`, `lapo/core/process_tree.py`, `lapo/core/terminal_runner.py`):**
  - Hardened `is_protected_orchestrator_mutation()` against PowerShell/Bash obfuscation, path/quote evasion, and external state-root references across all terminal profiles (including `trusted_full_access`).
  - Hardened process-tree termination and Windows Job Object isolation so timed-out or stopped commands cleanly terminate descendant processes without leaking background workers.
- **Stage 2 — Streaming Disk-Backed Locked-File Snapshots & Fail-Closed Restore (`lapo/tools/workspace_security.py`, `lapo/tools/workspace_tools.py`, `lapo/core/worktree_inspector.py`):**
  - Replaced in-memory `Path.read_bytes()` locked-file snapshots with canonical disk-backed streaming snapshots (`LockedFileSnapshot` under `<state_dir>/_lock_snapshots/`) using bounded 64 KiB chunked I/O and streaming SHA-256 verification.
  - Eliminated silent skipping of locked files larger than `max_file_size_bytes` and converted `snapshot_workspace_files()` / `compute_worktree_fingerprint()` to streaming chunked hashing.
  - Enforced strict **fail-closed** (`LockedFileSnapshotError`) semantics on missing/symlinked locked files, pre-execution hash mismatches against `locks.json`, storage I/O errors, missing/tampered `manifest.json`, and corrupted snapshot blobs — forbidding unverified auto-restores — with guaranteed `finally` cleanup.
- **Stage 3 — Verification Run Manifest & TOCTOU Integrity Guard (`lapo/core/verification_manifest.py`, `lapo/core/verification_manager.py`, `lapo/core/phase_manager.py`):**
  - Added `VerificationManifest` (`<state_dir>/verification_manifest.json`) automatically pinned on `PhaseManager.create_plan()` (and via `VerificationManager.pin_phase_verification()`), recording canonical phase verification command lists and streaming SHA-256 digests of referenced workspace scripts/configs.
  - Enforced pre-run fail-closed rejection (`VERIFICATION_MANIFEST_TAMPERED`) if pinned commands or verification scripts were modified/deleted before execution.
  - Enforced post-run live TOCTOU detection (`VERIFICATION_TOCTOU_VIOLATION`) that invalidates a verification result (`passed=False`, `status="failed"`, never cached) **even when `exit_code == 0`** if any referenced verification script/config or pinned file was mutated during execution.
  - Added `PhaseManager.verify_plan_integrity()` to detect on-disk tampering of `phase_execution_plan.json` against canonical `plan_id`.

### Added
- **Stage 1–3 Regression Suites:**
  - `tests/test_v165_stage1_terminal_and_job_hardening.py`
  - `tests/test_v165_stage2_streaming_snapshots.py`
  - `tests/test_v165_stage3_verification_toctou.py`

---
## [1.6.4] - 2026-12-25
> Operator-control, Vision ergonomics, and terminal-lock hardening release. Adds the **Executor Requests** tab with Laya triage & MCP admin approval, configurable Vision resize/JPEG quality settings, and a hard terminal guard blocking `.orchestrator/` tampering across all terminal profiles.

### Added
- **Structured Executor Requests & Laya Triage (`lapo/core/executor_request_manager.py`, `lapo/supervision/supervisor.py`, `lapo/tools/tool_schemas.py`, `lapo/tools/workspace_tools.py`):**
  - Added the `request_locked_file_edit(path, reason, severity, proposed_change)` tool so the Executor can formally request an unlock for finalized locked files instead of stalling or attempting workarounds.
  - Added `LayaSupervisor.triage_executor_request()` (with deterministic heuristic fallback) to classify requests as `actionable`, `ignorable`, or `review`, plus workspace policy `executor_request_policy` (`manual_approval` | `auto_reject_ignorable`).
  - Added the **Executor Requests** tab (`lapo/ui/executor_requests_panel.py`, wired into `main_window.py` & `session_controller.py`) with Laya triage badges, full details viewer, **Approve & Unlock** (moves file to Repair Queue + enqueues a Live Request), and **Reject** actions.
- **MCP Admin Executor-Request Tools (`lapo/mcp/policies.py`, `lapo/mcp/service.py`, `lapo/mcp/server.py`):**
  - Added `lapo_list_executor_requests` (read-only) and `lapo_decide_executor_request` (requires non-legacy principal with `manage_review_decisions`; strictly denied to observers).
  - Surfaced `executor_requests` (`pending_count`, `policy`) in `lapo_get_status`.
- **Configurable Vision Resize & Quality (`lapo/core/multimodal.py`, `lapo/config.py`, `lapo/tools/vision_tools.py`, `lapo/ui/settings_dialog.py`):**
  - Added `vision_max_image_dim` (`0` = original or `256..2048` px, default `1280`; raised max ceiling from `1536` to `2048`) and `vision_jpeg_quality` (`40..95`, default `85`) in `RuntimeConfig`, Settings UI (General & Engine tab), and live settings hot-reload.
- **Regression Suite (`tests/test_v164_executor_requests_vision_and_security.py`):** Added unit and integration tests covering custom Vision resize/quality, config bounds, `request_locked_file_edit` + approval/auto-reject flows, terminal internal-state guard, and MCP admin/observer RBAC.

### Security / Fixed
- **Hard Terminal Internal State Guard (`lapo/core/terminal_security.py`, `lapo/core/terminal_runner.py`):** Added `is_protected_orchestrator_mutation()` enforced before the approval gate across all terminal profiles (including `trusted_full_access`). Blocks any `run_terminal` command attempting to access `.orchestrator/quarantine` or mutate `.orchestrator/`, `locks.json`, `repair_queue.json`, `executor_requests.json`, or `user_request.json`.
- **Actionable Lock Rejection Guidance (`lapo/core/file_lock_manager.py`):** Updated `LOCKED FILE REJECTION` messages to explicitly direct the Executor to `request_locked_file_edit`.

---
## [1.6.3] - 2026-12-23
> Hotfix release resolving MCP/LAPO state-directory resolution drift (`state_dir` fallback & registry sync) so `lapo_get_usage`, `lapo_get_report`, and `lapo_get_phase_plan` reliably read active workspace telemetry and reports. No changes to Observer role security boundaries or TeamHub trust model.

### Fixed (Hotfix)
- **State Directory Fallback (`lapo/config.py`, `lapo/mcp/service.py`):** Added `state_dir_has_runtime_artifacts()` and automatic fallback in `StateStorageConfig.resolve_state_root()` and `LapoMcpService._effective_state_storage()`. When a workspace's external `state_dir` (in `LAPO_DATA_DIR` or `mcp_registry.json`) exists but contains no runtime artifacts (`usage.json`, `phase_execution_plan.json`, `state.json`, `reports/`, etc.) while `<workspace>/.orchestrator/` contains real session state, LAPO now falls back cleanly to `<workspace>/.orchestrator/`.
- **Stale `state_dir` Sync in MCP Registry (`lapo/mcp/manager.py`):** `McpServerManager.sync_registry()` now updates the active workspace's persisted `state_dir` whenever state storage settings change instead of leaving the original `state_dir` locked forever.

### Added
- 3 regression tests in `tests/test_v162_mcp_workspace_routing_diagnostics.py` covering empty external `state_dir` fallback in `LapoMcpService`, `StateStorageConfig(storage_mode="lapo_data")` fallback with an empty external folder, and `sync_registry()` updating stale `state_dir` entries.
- **Flower Benchmark & Hotfix Live Verification Report (`docs/benchmarks/flower-v1.6.3-huihui-qwen4.md`):** Recorded the 9-phase 3D Flower run (`qwen4-35b-a3b-custom-huihui-iq3-xxs` on Strata `0.2.38` / Control `0.1.90` / Engine `0.1.89` + Laya `0.6.0` active: `58.45 min`, `224` requests, `0` errors/retries/compactions, `116.25 tok/s` weighted decode, `96.59%` KV prompt reuse, `62.01%` `dflash2` draft acceptance, `65/65` automated tests) together with live MCP verification of the `v1.6.3` state-dir fallback on that workspace.

### Verification
- **Full Automated Python Suite (`pytest -q`):** `501 passed, 8 skipped, 0 failed`.
- **TeamHub Local TLS 1.3 & Security Smoke (`python -m tools.team_smoke`):** `12/12 PASSED`.
- **Observer Fault-Injection Smoke (`python -m tools.observer_smoke --mode mock`):** `9/9 PASSED`.
- **VS Code Extension (`typecheck`, `npm test`, `npm run build`):** `12/12 PASSED` (extension version remains `1.6.0`).
- **Package Smoke (wheel/sdist + isolated venv install/import):** `passed` (`lapo.__version__ == "1.6.3"`).
- **Live MCP Hotfix Verification (`E:\Flower_1.6.2`):** Verified `lapo_version == "1.6.3"`, automatic `state_dir` resolution to `.orchestrator`, and full live output from `lapo_get_status`, `lapo_get_usage`, `lapo_get_report` (`final_report.json` & `final_report.md`), and `lapo_get_phase_plan`.

---
## [1.6.2] - 2026-12-22
> Reliability release focused on deterministic multi-agent phase review, fail-fast Reviewer health checks, and honest review-state reporting. No changes to Observer role security boundaries or TeamHub trust model.

### Fixed
- **Review Gate Startup & Scheduling (lapo/review/gate.py):** The required Lead Reviewer gate now checks the internal Observer Runner startup result and scheduler acceptance. Missing required providers, invalid runner configuration, and scheduling failures return an actionable error immediately instead of consuming the full approval timeout; failure reasons are persisted on the approval request and surfaced in MCP status.
- **No False Approval for Skipped Reviews (lapo/review/gate.py):** skipped_by_laya_tier, no_evidence, disabled, and configuration-error outcomes can no longer satisfy pass_plus_lead_reviewer. Automatic approval requires a completed reviewed result with an unchanged evidence digest and no pending blocking proposals.
- **Lead Reviewer Cohort Integrity (lapo/review/runner.py, lapo/review/gate.py):** When pass_plus_lead_reviewer is enabled, a configured Lead Reviewer is retained in the phase's Laya-selected cohort and added to that cohort's independent-review requirements. Automatic Gate approval now requires the Lead to be both selected and explicitly required in the completed review result; an advisory-only Lead cannot satisfy the gate.
- **MCP Phase-Binding Diagnostics (lapo/mcp/service.py):** MCP file revisions now return their assigned phase_id; writes made without an active Phase Plan return a clear warning that the phase-based Observer Runner will not auto-schedule them.
- **Multi-Workspace Routing Diagnostics (lapo/mcp/registry.py):** `lapo_list_workspaces` now identifies the server's primary workspace separately from the configured default and emits a structured warning/recommended alias when they differ. The configured default is never changed automatically.
- **Observer Runner Health Observability (lapo/review/runner.py, lapo/mcp/service.py):** Safe startup health (running, disabled, missing required providers, or configuration failure), configured/required/missing observer IDs, per-observer results, and a redacted error summary are persisted and surfaced through lapo_get_status.
- **Provider Failure & Partial Review Recovery (lapo/review/runner.py, lapo/review/gate.py):** Scheduled Runner exceptions are persisted as phase-scoped failures; current-digest incomplete or partial review results and Lead Provider failures now stop the Gate with actionable diagnostics instead of waiting for the approval timeout. Per-observer outcome summaries are exposed through MCP status.

### Added
- Regression coverage for missing-provider health persistence, fast failure when the Observer Runner cannot start, rejection of Laya-skipped auto-approval, Lead Reviewer retention across Laya tiers, MCP phase-binding warnings, and MCP health visibility.

### Verification
- **Full Automated Python Suite (`pytest -q`):** `498 passed, 8 skipped, 0 failed`.
- **TeamHub Local TLS 1.3 & Security Smoke (`python -m tools.team_smoke`):** `12/12 PASSED`.
- **Observer Fault-Injection Smoke (`python -m tools.observer_smoke --mode mock`):** `9/9 PASSED`.
- **VS Code Extension (`typecheck`, `npm test`, `npm run build`):** `12/12 PASSED` (extension version remains `1.6.0`).
- **Package Smoke (wheel/sdist + isolated venv install/import):** `passed` (`lapo.__version__ == "1.6.2"`).
- **Live Strata 0.2.38 / Qwen4 E2E:** optional live verification not run in this automated build.

---
## [1.6.1] - 2026-12-21
> Maintenance release focused strictly on **official Strata (`v0.2.36`)** and **Strata-HotRod (`quad.v3.1`)** telemetry normalization and compatibility regression coverage. No new inference engine, no HotRod engine porting, and no changes to LAPO's core orchestration, TeamHub, MCP, or security models.

### Fixed
- **F-01 — Newest Request Selection & Strata `0.2.36` Request Fields (`lapo/adapters/strata_capabilities.py`):**
  - Replaced hardcoded `raw_reqs[-1]` selection in `normalize_strata_metrics()` with `_select_latest_request_entry()`, which selects the newest request by timestamp (`time`, `timestamp`, `ts`, `finished_at`, `created_at`, `started_at`) when present and defaults to newest-first (index `0`) to match both official Strata (`v0.2.36`) and Strata-HotRod (`hist[::-1]`), while supporting explicit `request_order="oldest_first"` overrides.
  - Added canonical mapping for Strata `v0.2.36` request fields: `duration_s` -> `latest_duration_ms` and `finish` -> `latest_status`, while preserving the strict non-content privacy allowlist.
- **F-02 — Strata `v0.2.36` & HotRod `live` / `slots` Telemetry Normalization (`lapo/adapters/strata_capabilities.py`):**
  - Added explicit aliases for current official Strata (`v0.2.36`) and Strata-HotRod `live` metrics (`queued` -> `queued_requests`, `phase`, `prompt_tokens`, `prompt_read` -> `prompt_read_tokens`, `prompt_total` -> `prompt_total_tokens`, `reused` -> `reused_tokens`, `generated` -> `generated_tokens`, `max_tokens`, `elapsed_s`, `tok_s` -> `decode_tok_s`, `tok_s_mean` -> `decode_tok_s_mean`, `prefill_tok_s_mean` -> `prefill_tok_s`, plus bounded concurrency counters `parallel`, `running`, `waiting`, `outside_slots`, `admitting`).
  - Added slot entry normalization for `slot` -> `id`, `generated` -> `generated_tokens`, `held_tokens`, and `elapsed_s` without conflating instantaneous vs. average rates or fabricating zeroes for absent fields.

### Added
- **Strata `v0.2.36` & HotRod `quad.v3.1` Compatibility Regression Suite (`tests/test_v161_strata0236_and_hotrod_compat.py`):**
  - Added 7 offline regression tests covering `F-01` (HotRod newest-first, official Strata `0.2.36` newest-first with `duration_s`/`finish`, timestamped oldest-first, and privacy redaction), `F-02` (`live` and `slots` aliases + semantic separation), `F-03` (fail-closed `unknown` capabilities when HotRod omits `engine_family`), `F-04` (Strata `v0.2.35+` streaming tool-call after `</think>` with `min_p=0.0`), and `F-05` (component version provenance keeping App `0.2.36` / Control `0.1.87` / Engine `0.1.84` distinct).

### Verification
- **Targeted Provider/Adapter/Telemetry Suites:** `84 passed` (`test_v161_strata0236_and_hotrod_compat.py` + existing Strata/Qwen4/HotRod/metrics/compat suites).
- **Full Automated Python Suite (`pytest -q`):** `485 passed, 9 skipped, 0 failed`.
- **Live Verification (`Strata v0.2.36` / Control `0.1.87` / Engine `0.1.84` on `qwen4-35b-a3b-gsq-rco-iq3_xxs`):** Confirmed `reachable=True`, `detected_context_tokens=524288`, `engine_version=0.1.84`, `provider=strata`, `engine_family=qwen4`, and streaming reasoning + `tool_calls` execution.

---
## [1.6.0] - 2026-12-20
### Added
- **Official Multi-Workspace MCP Server (`lapo/mcp/`):**
  - Added official Python MCP SDK v2 server (`lapo/mcp/server.py`) supporting Local STDIO and Remote Streamable HTTP transports, Multi-Workspace live-reloading registry (`registry.py`), built-in/custom access rule profiles (`policies.py`), live SSE activity stream (`/events`), and subprocess lifecycle manager (`manager.py`) targeting isolated `.venv_mcp` (keeping core Python `>=3.10` zero-MCP-dependency).
  - Added out-of-workspace encrypted `CredentialStore` (`credentials.py`, Windows DPAPI / POSIX `0600` fallback with strict category separation and secret-free audit log) and multi-identity Bearer authentication (`identities.py`, `http_auth.py`) with hard role-level observer guardrails and per-principal semantic permission enforcement (`Identity Permission ∩ Workspace Rule`).
- **TeamHub Multi-Machine AI Collaboration (`lapo/team/`, `lapo/ui/team_hub_tab.py`):**
  - **Phase C1 (Zero-Setup Auto-TLS 1.3 & Observer Hub):** Added ECDSA P-256 Auto-TLS certificate generation (`tls.py`, with automatic `.venv_mcp` and Windows Git `openssl.exe` fallbacks), strict pre-auth SHA-256 certificate pinning (`PinnedTlsHttpClient` aborting with zero leaked bytes on mismatch), single-use `lapo-invite://v1` pairing codes (`registry.py`), live presence heartbeats, immediate revocation (HTTP `401` + SSE `event: revoked`), `Delete Device` / `Delete Invite` / `Clear Inactive` cleanup controls, and LLM Data Egress Policies (`local_only`, `lan_private`, `any`).
  - **Remote AI Helper (`lapo/team/client_helper.py`):** Added `TeamClientHelper` and the **Assist Connected Team Host** workflow in Desktop GUI so paired team members running their own local/LAN AI models (Strata, LM Studio, Ollama, vLLM) can actively watch Host revisions over pinned TLS 1.3, enforce `llm_egress_policy`, and deliver evidence-bound findings + Live Request suggestions directly into the Host's `ReviewRoom` and `FindingArbiter`.
  - **Phase C2 (Canonical Protection):** Added isolated member session workspaces (`git worktree` / Managed Snapshot in `sessions.py`), monotonic fencing-token `CollaborationLeaseManager` (`leases.py`), 11-step `PromotionService` with pre-promotion backups, compensating rollback & startup crash recovery (`promotion.py`), and opt-in One-Way Read-Only Pull Mirror with SHA-256 integrity verification (`mirror.py`).
- **Official VS Code Thin Client Extension (`vscode-extension/`):**
  - Added `lapo-vscode-1.6.0.vsix` featuring Contract 1.0/1.1 negotiation, native Phase Plan / File Locks / Multi-Agent Review tree views, native read-only Revision Diffs, live SSE activity streaming, OS-backed `SecretStorage` token handling, strict pre-auth **Pinned TLS 1.3** (`pinnedHttp.ts`), and the **`LAPO: Pair with TeamHub Host (Invite URI)`** command.
- **Multi-Agent Supervision & Isolated Review Room (`lapo/review/`, `lapo/cli_review.py`, `lapo/ui/review_panel.py`):**
  - Added durable, sequence-numbered `ActivityJournal` with commit-verified SHA-256 file revisions, bounded unified diffs, CoT/secret scrubbing, idempotent event replay (`idempotency_key`), and shared cross-instance/inter-process locking (`.journal.lock`).
  - Added isolated `ReviewRoom` enforcing independent-first multi-observer review before cross-review discussion, `FindingArbiter` with authority policies (`user_only`, `single_owner`, `primary_with_fallback`, `consensus`, `manual_approval`, `coordinator_only`, `disabled`), durable outbox recovery (`pending_journal_events`), `ReviewLiveRequestBridge`, `PhaseReviewGate`, and autonomous `ObserverRunner`.
  - Added `lapo review ...` CLI subcommands (with structured `--json` output) and the Desktop GUI **Multi-Agent Review** panel (`ReviewPanel`) with cross-process run synchronization.
- **Standalone Verification & Smoke Test Suites (`tools/observer_smoke/`, `tools/team_smoke/`):**
  - Added deterministic multi-agent observer fault-injection smoke suite (`9/9` mock scenarios + `8` live Strata E2E scenarios) and TeamHub TLS 1.3 / RBAC / Phase C2 / Multi-Member AI collaboration smoke suite (`12/12` sim, `5/5` real uvicorn subprocess, and `4/4` live Host probe).
- **Strata Desktop `/api/native` Telemetry Support (`lapo/adapters/strata_adapter.py`, `lapo/adapters/strata_capabilities.py`):**
  - Added safe local fallback to Strata Desktop's `/api/native` (`instances[i].metrics`) when `/metrics` returns an SPA HTML proxy page, enabling `Telemetry Availability: complete`, exact engine version discovery, and full hardware telemetry (`cpu_pct`, `gpu_power_w`, VRAM, PCIe, decode tok/s, prompt reuse, draft acceptance).
### Fixed
- **Cross-Process Live Request Sync (`lapo/core/live_request_manager.py`):** Added lightweight `(mtime_ns, size)` disk synchronization so Live Requests enqueued by the `lapo.mcp` subprocess (e.g., from remote TeamHub AI helpers or VS Code) are immediately visible to a running `ProjectOrchestrator` without clobbering local delivery/resolution state.
- **Windows Auto-TLS Packaging (`requirements.txt`, `pyproject.toml`, `run_windows.bat`, `lapo/team/tls.py`):** Added `cryptography>=42.0.0` to core/MCP requirements and added `.venv_mcp` + Git-for-Windows `openssl.exe` fallbacks so `Ensure Cert` works reliably out of the box on Windows.
- **DEF-01 (Final-Phase Concurrency Gate):** Added `executor_lifecycle_lock` and fail-closed `_accepting_observer_requests` gate (backward-compatible with `ProjectOrchestrator.__new__`) across `orchestrator.py`, `phase_gate.py`, and `bridge.py` to prevent late observer requests from being orphaned during final phase verification/closure.
- **DEF-02 (Arbiter/Journal Split & CLI Reject JSON):** Persisted rejection events in a durable Arbiter outbox with idempotent `ActivityJournal` replay and structured JSON error reporting (`ok=false`, `arbiter_rejected=true`, `journal_written=false`, `recovery_queued=true`) in `lapo review reject --json`.
- **DEF-03 & DEF-06 (Prometheus Metric Precedence & GPU Aggregation):** Prioritized `vllm:prompt_tokens_total` over `vllm:prefix_cache_queries_total`; eliminated fabricated GPU 0 attribution for unlabelled series; flagged duplicate `(gpu_id, field)` collisions in `ambiguous_gpu_metrics`; avoided `None` hardware keys; preserved actual scrape endpoint provenance.
- **DEF-04 (UsageLedger Telemetry Parity):** Unified phase and session counter-epoch delta semantics (`_evaluate_counter_epoch`, fail-closed when `since` is absent), eliminated duplicate `epoch_status=unknown` observations, and propagated `cpu_pct` and `gpu_power_w` into `system_hardware_snapshot`, `has_hw`, and `hardware_sample`.
- **DEF-05 & RISK-04 (Tk GUI Shutdown & Auto-Refresh Sync):** Guarded worker `root.after` and `_set_running_ui_state` against closing/destroyed Tk roots, explicitly initialized `_final_review_done_event`, dismissed late `FinalReviewDialog` instances prior to `root.destroy()`, and synchronized `ReviewPanel` auto-refresh timers on external CLI pause/resume.
- **MCP Audit Integrity & Principal Permissions (`T-01`, `T-02`):** Enforced required semantic permissions for all non-legacy principals across every core MCP tool, added process-wide workspace write serialization, and surfaced explicit `audit_write_failed` errors whenever `ActivityJournal` recording fails on MCP file mutations.
### Verification
- **Automated Python Regression Suite (`pytest -q`):** `479 passed, 0 failed` (covering Core, Strata telemetry, Laya supervision, Multi-Agent Review, TeamHub C1/C2, Remote AI Helpers, CLI/GUI, and STDIO/Streamable HTTP MCP suites).
- **TeamHub Smoke Suites (`tools.team_smoke`):** `12/12` TLS 1.3 security & multi-AI collaboration scenarios (`sim`), `5/5` real `uvicorn` subprocess checks (`host-subprocess`), and `4/4` live Host probes (`live`).
- **Multi-Agent Observer Smoke Suites (`tools.observer_smoke`):** `9/9` deterministic fault-injection scenarios (`mock`) and `8/8` live Strata E2E scenarios (`strata-e2e`).
- **VS Code Extension (`vscode-extension/`):** `npm run typecheck`, `12/12` Node unit & live TLS 1.3 pinning tests (`npm test`), and `lapo-vscode-1.6.0.vsix` package build verified.
---
## [1.5.0] - 2026-12-14
### Added
- **Optional Local Laya Supervision Layer (`lapo/supervision/`, `tools/laya_sidecar/`):**
  - Added loopback-only HTTP client (`client.py`), typed config/decision models (`models.py`), conservative policy engine (`policy.py`), and lifecycle-managed `LayaSupervisor` (`supervisor.py`) supporting `disabled`, `shadow`, and `active` modes.
  - Added isolated CPU sidecar server (`tools/laya_sidecar/server.py`, stdlib `ThreadingHTTPServer` calling `laya.Agent(vegaml=True, device="cpu")`), bundled VegaAgent calibration artifacts (`cal_combined.json`), and pinned sidecar requirements (`tools/laya_sidecar/requirements.txt`).
  - Added adaptive Qwen4 `reasoning_effort` mapping (opt-in via `apply_reasoning_control` and `allow_certain_review_effort`) and PowerShell pre/post supervisory signals with in-memory pre-check caching (`_ps_pre_cache`) and optional `skip_clean_ps_post` fast-skip. All intervention flags default to off (`mode="disabled"`, `block_destructive=false`).
- **Desktop GUI & CLI Supervision Controls (`lapo/ui/settings_dialog.py`, `lapo/ui/main_window.py`, `lapo/cli_parser.py`, `lapo/cli_config.py`):**
  - Added **Laya Supervision** tab in `SettingsDialog` with one-click local path auto-detection, safe `UserSettings.default_laya` persistence (never serializing `X-Laya-Token`), and live footer status badge (`Laya: ...`).
  - Added `--laya-*` CLI flags, live active-phase log badges (`[LOG-P#/N]`) in `CliEventPrinter`, and live terminal window title updates.
- **Validation Report, Release Notes & Regression Suites:**
  - Added `docs/benchmarks/laya-validation.md` (Flower controlled `N=1` run + independent OpsDesk 9-phase run with explicit browser/CSV disclosures) and `docs/releases/v1.5.0.md`.
  - Added 18 new unit & mock integration tests across `tests/test_v150_laya_supervision.py`, `tests/test_v150_laya_integration.py`, and `tests/test_v150_release_readiness.py` (`273 passed` total).
### Fixed
- **Strata SSE Leading Keep-Alive Parsing (`lapo/adapters/strata_adapter.py`):** Fixed live streaming and fallback SSE handling when servers emit leading `: keep-alive` comment lines prior to `data:` chunks.
- **Dynamic Package Smoke CI Check (`.github/workflows/ci.yml`):** Replaced hardcoded `1.4.9` version assertion in `package-smoke` with dynamic verification against `pyproject.toml` and installed package metadata.
### Changed
- **Documentation & Roadmap Alignment (`README.md`, `README.fa.md`):** Documented Laya responsibility boundaries, code defaults vs tested active profile, wheel/sidecar packaging boundaries, and the post-v1.5.0 **MCP Server** roadmap.
### Packaging Note
- `local_ai_project_orchestrator-1.5.0-py3-none-any.whl` and `.tar.gz` include LAPO core, GUI/CLI, and `lapo/supervision` client modules, while excluding `tools/laya_sidecar/` (~16 MB calibration artifacts) to keep core installs lightweight. Sidecar users should use a source checkout or the companion `laya-sidecar-v1.5.0.zip` GitHub Release asset.
### Verification & Evidence Classification
- **Automated Offline Tests:** `273 passed` locally on Windows (Python 3.11.9) and across GitHub Actions matrix (Ubuntu & Windows, Python 3.10–3.12).
- **Live Isolated CPU Sidecar Check:** 5/5 checks passed against `.venv_laya` (`laya 0.6.0`, `vegaml 0.20.8`, `torch 2.15.0+cpu`, `transformers 5.27.1`): `/health`, `shadow` non-mutation, `active` task gating, `active` PowerShell pre-check (`block_destructive=false`), and safe fallback preserving deterministic `HIGH` risk when unreachable.
- **Initial Workload Experiments (Preliminary, `N=1`):** Flower controlled run (`-63.5%` wall-clock, `-92.7%` reasoning tokens, `-75.7%` completion tokens, 0 vs 2 watchdogs); independent OpsDesk run (2,310.6 s, 0 retries/errors/watchdogs, 95.74 s real CPU sidecar overhead [4.1%], 86/86 passing Node.js unit/static tests — browser E2E testing not passed; UI New Incident issue and CSV date-header case defect disclosed).
---

## [1.4.9] - 2026-12-13
### Added
- **Provider-Neutral Compatibility & Endpoint Diagnostics Core (`lapo/adapters/provider_compat.py`, `lapo/models.py`):**
  - Extended `RuntimeCapabilities` additively with `capability_methods` (`provider_declared`, `detected`, `verified`, `runtime_rejected`, `unknown`, `not_tested`) while maintaining 100% backward compatibility with `v1.4.8` serialized dicts.
  - Added endpoint-aware HTTP error classification (`classify_endpoint_http_error`), RFC 7231 `Retry-After` parsing (`parse_retry_after_seconds`), narrow HTTP 400/422 optional-parameter rejection detection (`detect_rejected_optional_param`), centralized secret/URL redaction (`sanitize_url`, `redact_secrets`, `redact_credentials_for_journal`), and internal read-only `StrataAdapter.diagnose_endpoint(run_live_probe=False)`.
- **Additive Usage Ledger Metadata (`lapo/core/usage_ledger.py`, `lapo/core/orchestrator.py`):** Added backward-compatible `sanitized_endpoint`, `provider_category` (`strata` / `local_openai_compatible` / `remote_openai_compatible`), `telemetry_status` (`available` / `not_applicable` / `unavailable` / `unsupported`), and categorized `provider_error_counts` to `usage.json`.
- **v1.5.0 Architectural Proposal (`docs/v1.5.0-hybrid-routing-design.md`):** Documented the deferred design for Named Inference Profiles, `credential_ref` secret hygiene, phase-boundary hybrid routing, and public `lapo diagnose` CLI/GUI UX.
- **Deterministic Offline Mock HTTP/SSE Regression Suites (`tests/test_v149_*.py`):** Added 35 new offline tests across `test_v149_provider_compat.py`, `test_v149_http_and_isolation.py`, `test_v149_sse_and_tools.py`, and `test_v149_security_and_ledger.py` (`255 passed` total).
### Fixed
- **Strict Strata Leakage Isolation (`lapo/adapters/strata_adapter.py`, `lapo/adapters/strata_capabilities.py`):**
  - Stopped running local `strata` CLI inventory/version queries and Strata-only HTTP probes (`/props`, `/slots`, `/status`, `/tokenize`, `/metrics`, `/unload`) against remote HTTPS APIs and non-Strata local OpenAI-compatible servers (LM Studio, Bionic, Ollama, vLLM).
  - Fixed `_detect_provider()` so generic `/props` servers are no longer misclassified as `strata` merely because `strata` CLI exists in local `PATH`.
- **Endpoint-Aware HTTP Error Handling & Narrow Compatibility Retries (`lapo/adapters/strata_adapter.py`):**
  - Fail fast with `NonRetryableAPIError` on deterministic HTTP `401`, `403`, `404`, `405`, and `501` responses from `/chat/completions` without wasting retry loops or issuing Strata recovery probes.
  - Separated HTTP `404`/`405`/`501` on `/models` (`models_endpoint_unsupported`) from `/chat/completions` readiness so servers without `/models` remain usable when a model ID is configured.
  - Respected HTTP `429` `Retry-After` headers (delta-seconds and HTTP-date) without firing extra `/status` or `/models` probes.
  - Added single, logged compatibility retries on explicit HTTP `400`/`422` rejections of optional `stream_options`, `seed`, `reasoning_effort`, `reasoning_budget_tokens`, `max_tokens` -> `max_completion_tokens`, and `tools`/`tool_choice` fallback (strictly scoped to `tool_protocol="auto"` when text-tool support is enabled; never in strict `native` mode).
- **SSE Streaming, Non-Streaming & Multi-Tool-Call Hardening (`lapo/adapters/strata_adapter.py`, `lapo/core/turn_executor.py`):**
  - Distinguished legitimately completed streams from empty, malformed, mid-stream error (`data: {"error": ...}`), or prematurely truncated streams (no `finish_reason` and no `[DONE]`).
  - Preserved independent identity for multiple streamed `tool_calls` even when `index` is omitted or reused across distinct tool-call IDs, normalized dict-typed `arguments` safely in both streaming/non-streaming responses and `turn_executor.py`, and handled mislabeled `Content-Type` SSE payloads.
- **Targeted Credential Redaction (`lapo/core/recovery_manager.py`, `lapo/core/usage_ledger.py`, `lapo/config.py`):**
  - Stripped URL `user:pass@` userinfo and sensitive query parameters (`api_key`, `key`, `token`, etc.) from `usage.json` and `RuntimeConfig.to_safe_dict()` (including proxy URLs).
  - Redacted configured API keys, Bearer headers, and URL credentials in `journal.json` while strictly preserving ordinary conversation history, code, and tool outputs required for crash recovery.
### Changed
- **Provider-Neutral Wording Polish (`lapo/ui/main_window.py`, `lapo/cli_parser.py`, `lapo/cli_config.py`):** Updated Strata-only connection header and CLI help wording to reflect Local AI & OpenAI-compatible APIs without expanding public CLI/GUI surface area.
### Verification & Evidence Classification
- **Automated Offline Tests:** `255 passed` locally on Windows (Python 3.11; 220 baseline + 35 new deterministic mock HTTP/SSE, isolation, security, and proxy-routing tests) + isolated wheel build/install smoke test (`1.4.9`).
- **Live Local OpenAI-Compatible Server Validation:** Verified live against local Bionic OpenAI-compatible server (`http://127.0.0.1:1234/v1`): discovered 10 API models with zero Strata CLI leakage and passed opt-in live streaming probe (`chat_completions=verified`, `streaming=verified`) on `qwen2.5-coder-7b-instruct@q8_0`.
- **Live Remote HTTPS Proxy Routing Validation:** Verified live against `https://api.openai.com/v1` routed via primary proxy `192.168.1.3:38861` (with fallback `192.168.1.6:33877` verified reachable): confirmed clean `remote_openai_compatible` classification and immediate HTTP `401` fail-fast (`auth_rejected`) with zero Strata probes.
- **Authenticated Cloud Completion & Live Strata Server:** Not performed live in this release (no cloud API key configured; local Strata server idle); full Strata/Qwen4/HotRod and cloud protocol coverage verified via deterministic offline unit & mock-server tests.
---
## [1.4.8] - 2026-12-10
### Added
- **Qwen4 Reasoning & Sampling Hardening (`lapo/adapters/strata_adapter.py`, `lapo/config.py`, `lapo/ui/settings_dialog.py`):**
  - Rejects incompatible combinations of effective `reasoning_effort` and `reasoning_budget_tokens` on verified Strata Qwen4 runtimes with an actionable `ValueError` before making any HTTP call (preserving unrelated providers' behavior and keeping `reasoning_budget` capability-gated).
  - Automatically skips built-in Qwen4 **Thinking-mode** sampling defaults when effective `reasoning_effort="none"` explicitly disables thinking, logging the skip while preserving explicit user `sampling_overrides`.
  - Tightens `normalize_sampling_overrides` to reject non-finite floats (`NaN`, `+Infinity`, `-Infinity`), booleans, and invalid numeric types with key-specific error messages.
  - Adds concise Settings Dialog help text clarifying Qwen4 Thinking Sampling scope, temperature neutrality (`0.15`), and `reasoning_effort=none` behavior.
- **Accurate `/metrics` Diagnostics & Capability Separation (`lapo/adapters/strata_adapter.py`, `lapo/adapters/strata_capabilities.py`, `lapo/core/usage_ledger.py`):**
  - Separates telemetry availability from endpoint capability: Strata Desktop HTML proxy responses, empty bodies, invalid JSON, Prometheus text, timeouts, and connection failures keep `metrics_json="unknown"` instead of marking it `unsupported`, reserving `unsupported` for confirmed non-HTML HTTP `404`/`405`/`501` responses.
  - Persists a sanitized additive `strata_metrics_fetch` diagnostic record (`status`, `reason`, `content_type`, `http_status`, `endpoint`, `checked_at`) in `usage.json` and final reports without storing HTML bodies, headers, query secrets, or raw URLs.
- **Standalone Read-Only Benchmark Evidence Capture (`lapo/benchmark_capture.py`):** Optional stdlib-only CLI (`python -m lapo.benchmark_capture`) for multi-GPU `nvidia-smi` interval sampling (explicitly reporting sampled maxima/averages), read-only Strata CLI metadata capture (`shell=False`, no path/secret leaks), SHA-256 artifact hashing, strict separation of `operator_declared_mode` vs. `observed_runtime_mode`, and allowlisted `usage.json` joining.
- **Deterministic Benchmark Artifact Validator (`lapo/benchmark_artifacts.py`):** Read-only validator (`python -m lapo.benchmark_artifacts validate`) checking `usage.json` schema/phase completion, HTML shell, JSON `importmap`, inline ES module presence, external CDN vs. local references, SHA-256 hashes, optional syntax-only `node --check`, and explicit separation of `missing_evidence` vs. `checks_failed`. Added this validator to Phase 9 `verification_commands` in the Qwen4 benchmark preset.
- **Focused v1.4.8 Regression Suites (`tests/test_v148_*.py`):** Added 25 new offline tests across `test_v148_qwen4_reasoning_policy.py`, `test_v148_metrics_diagnostics.py`, `test_v148_benchmark_evidence.py`, and `test_v148_benchmark_artifacts.py` (`220 passed` locally).
### Changed
- **Benchmark Methodology & Documentation Accuracy (`README.md`, `README.fa.md`):** Preserved historical v1.4.7 `usage.json` and HTML artifacts untouched; labeled existing runs as `N=1` operator-declared configurations, clarified `completion_tokens / elapsed_seconds` end-to-end throughput, removed unlogged GPU temperature/power figures and uncited `test_bundle.py` claims from the historical table, and disclosed external `unpkg.com` Three.js CDN imports.
### Verification & Evidence Classification
- **Automated Offline Tests:** `220 passed` locally on Windows (Python 3.11) + isolated wheel build/install smoke test (`1.4.8`).
- **Platform CI Matrix:** Passed 7/7 checks on GitHub Actions PR #1 (Ubuntu & Windows on Python 3.10, 3.11, and 3.12 + isolated `package-smoke` wheel install check for `1.4.8`).
- **Live Strata Validation:** Historical v1.4.7 runs validated Strata `q4_lite 0.1.77` end-to-end execution with `reasoning_effort="xhigh"`; v1.4.8 wire checks for `none`/`low`/`medium`/`high` and effort+budget rejection were verified via offline unit tests (not re-run against a live Strata server in this release).
- **Hardware Benchmark Evidence:** Historical v1.4.7 `usage.json` files contain no machine-captured GPU telemetry (`system_hardware_snapshot: null`); future runs can attach audited samples via `python -m lapo.benchmark_capture`.
- **Browser / WebGL Validation:** `lapo.benchmark_artifacts validate --check-js-syntax` confirmed valid HTML/importmap structure and `node --check` JS syntax on both archived HTML deliverables; automated headless browser/WebGL runtime testing is not part of the Python test suite.
---
## [1.4.7] - 2026-12-10
### Added
- **Narrow Strata `q4_lite` (`>= 0.1.77`) Qwen4 `reasoning_effort` Compatibility (`lapo/adapters/strata_capabilities.py`, `lapo/adapters/strata_adapter.py`):** Added read-only Strata CLI engine-family version inspection (`q4_lite`) and exact-model Qwen4 capability gating so `reasoning_effort` (`none`..`xhigh`) is sent cleanly to Strata Qwen4 `q4_lite >= 0.1.77` (plus an explicit `strata_qwen4_effort_opt_in` escape hatch for unverified versions) without relaxing guards for other models, engines, or `reasoning_budget_tokens`.
- **Opt-In Qwen4 Thinking Sampling Profile (`RuntimeConfig`, CLI, Desktop GUI):** Added `qwen4_sampling_profile: bool = False` (plus `sampling_overrides`), `--temperature`, `--qwen4-sampling-profile`, `--strata-qwen4-effort-opt-in`, and a **Qwen4 Thinking Sampling** checkbox in `SettingsDialog` (default off; preserves LAPO's default `temperature=0.15` and keeps `to_safe_dict()` unchanged unless enabled). When enabled on Qwen4, injects recommended Thinking-mode sampling defaults (`top_p=0.95`, `top_k=20`, `min_p=0.0`, `presence_penalty=0.0`, `repetition_penalty=1.0`).
- **Qwen4 Strata Compatibility Regression Suite (`tests/test_qwen4_strata_compat.py`):** Added 8 new offline tests covering `q4_lite` version parsing, exact-model gating, cross-provider/non-Qwen4 isolation, opt-in Qwen4 sampling injection, streaming `</think>` immediately followed by code fences, `SettingsDialog` checkbox persistence/toggling, and honest `unavailable` telemetry when `/metrics` returns HTML (`195 passed`).
- **Reproducible Qwen4 Benchmark Artifacts (`examples/qwen4-strata-benchmark/`):** Included sanitized LAPO preset JSON, raw `usage.json` ledgers, and unedited standalone Three.js HTML outputs comparing Strata `Loop (2 steps)` vs. `DFlash2` on an identical 9-phase project.
### Changed
- **Documentation & Release Metadata Sync:** Updated package metadata, CI wheel smoke-test assertion, SVG banner, and English/Persian READMEs to `1.4.7`, adding the full Qwen4 Strata benchmark comparison table (speed, KV cache reuse, reasoning token share, and observed GPU thermal/power draw).
---
## [1.4.6] - 2026-12-08
### Added
- **Optional Sampling Seed (`seed: Optional[int] = None`):** Added opt-in deterministic seed support across `RuntimeConfig`, `StrataAdapter` (omitted from API payloads unless configured; preserves explicit `0`), CLI (`--seed`), and the Desktop Settings Dialog to support reproducible tool calling on Strata 0.2.29 without imposing `seed` on other OpenAI-compatible APIs.
- **Regex Hint on Literal `search_text` Misses (`lapo/tools/workspace_tools.py`):** When `search_text` runs in literal mode (`is_regex=false`), returns 0 matches, and detects regex operators (`|`, `\.`, `\d`, `.*`, etc.), the response now includes a non-breaking `hint` suggesting `is_regex=true`.
- **Strata 0.2.29 Compatibility & Regression Suite (`tests/test_v146_strata0229_and_seed.py`):** Added 7 new offline tests covering explicit `temperature` + optional `seed` tool-call payloads, CLI/config seed roundtrip, realistic Strata `0.2.29` `/metrics` fixtures with separated `app`/`control`/`engine` versions (`0.2.29` / `0.1.77` / `0.1.72` + `dflash2`/`mtp` + `hotrod_qwen` `looper.v2`), thinking blocks immediately followed by code fences (streaming & non-streaming), 128-character custom model IDs, `stream_options={"include_usage": True}` 400/422 fallback, and `search_text` regex hints (187 passed).
### Changed
- **Preserved History Prefix Immutability & v1.4.5 Telemetry Semantics:** Kept `UsageLedger` epoch handling (`matched` / `reset` / `unknown`) and history prefix stability intact (validated across a 19.9-hour, 505-request session achieving 97.24% KV prompt cache reuse).
- **Documentation & Strata 0.2.29 Operational Notes:** Synchronized package metadata, CI version assertion, SVG banner, and English/Persian READMEs to `1.4.6`, including operational guidance for Strata 0.2.29 concurrent Vision requests on NVIDIA and post-crash update recovery.
---
## [1.4.5] - 2026-12-07
### Fixed
- **Strict Counter Delta & Missing-Baseline Safety (`lapo/core/usage_ledger.py`):** Rewrote `_counter_delta_opt` so missing baselines, `bool` values, non-finite floats, and counter regressions always return `None` instead of silently substituting `0` or clamping negative deltas, while preserving legitimate `0 -> 0` deltas.
- **Explicit Session Epoch Classification (`matched` / `reset` / `unknown`):** Normalized `strata_metrics_start` in `mark_started` and updated `record_strata_metrics_end` so missing `since` timestamps classify as `epoch_status="unknown"` (preventing `None == None` false matches), epoch resets or counter regressions invalidate all session counter deltas rather than computing against an empty `{}` baseline, and per-counter missing baselines only nullify that counter.
- **Zero Hit-Rate & Expert Count Normalization (`lapo/core/usage_ledger.py`, `lapo/adapters/strata_capabilities.py`):** Replaced falsy `or` fallbacks with explicit `is None` checks so valid `0.0` `hit_rate` values survive into final reports, and read `experts_total` consistently from normalized engine metadata.
- **Accurate Final Report Telemetry Availability (`build_inference_engine_summary`):** Restricted `availability="complete"` to sessions with matched core deltas (`prompt_tokens` and `output_tokens`) plus hardware telemetry, and added an explicit Markdown/JSON observation whenever `epoch_status == "unknown"`.
- **GitHub Actions Smoke-Test Version Check (`.github/workflows/ci.yml`):** Synchronized CI smoke-test version check with `1.4.5`.
### Added
- **Telemetry Correctness Regression Tests (`tests/test_v144_strata_and_hotrod.py`):** Added 7 new tests covering session epoch resets, missing `since` (`unknown`), missing counter baselines, partial metrics, legitimate zero deltas, preserved `0.0` hit-rate, and `experts_total` normalization (180 passed).
### Changed
- **Version & Documentation Sync:** Synchronized package metadata, CI workflow, SVG banner, and English/Persian READMEs to `1.4.5`.
---
## [1.4.4] - 2026-12-07
### Added
- **Capability-Driven Strata Runtime Inspection (`lapo/adapters/strata_capabilities.py`, `lapo/adapters/strata_adapter.py`):** Added normalized tri-state (`supported` / `unsupported` / `unknown`) capability detection with explicit per-claim sources, separate component version reporting (`app`, `control`, `engine`, `service`), exact-model matching without first-model capability leakage, and Qwen4 serving/API readiness checks without hard-coding context ceilings or duplicating upstream `LOOP_READY` tables.
- **Optional Global & Per-Phase Reasoning Controls (`lapo/models.py`, `lapo/config.py`, `lapo/core/orchestrator.py`, GUI & CLI):** Added validated, capability-gated `reasoning_effort` (`none`..`xhigh`, `inherit`) and `reasoning_budget_tokens` (`0` preserved explicitly, `None` omitted) with phase-over-global policy resolution at the single central `chat_completion()` call site.
- **Backward-Compatible HotRod `looper.v2` Metrics & Per-Phase Telemetry (`lapo/core/usage_ledger.py`, `lapo/core/orchestrator_session.py`):** Added defensive JSON `/metrics` normalization (rejecting Prometheus text and keeping absent fields as `None`), low-overhead phase-start/phase-end telemetry (`phase_engine_telemetry`) with `since` epoch-reset handling and gauge-vs-counter separation, `Inference Engine & Resource Summary` reporting, and strict privacy filtering (no raw prompt/output/headers or large `timeline`/`residency` arrays persisted).
- **Read-Only Model File Diagnostic (`strata scan`):** Added explicit user-invoked `Inspect Model Files...` in `SettingsDialog` and `lapo scan-model <path>` in CLI using `shell=False`, `stdin=DEVNULL`, and defensive JSON/JSONL parsing without `--verify sha` or automatic downloads/launches.
- **Regression Suite (`tests/test_v144_strata_and_hotrod.py`):** Added deterministic offline tests covering Qwen4 readiness, reasoning policy validation/gating, HotRod `looper.v2` metrics, phase epoch resets, read-only model scans, profile compatibility, and GUI/CLI round-trips (173 passed).
### Changed
- **Honest LAPO Execution Profiles (`lapo/config.py`, `lapo/ui/settings_dialog.py`, CLI):** Introduced `LAPO_EXECUTION_PROFILES` and relabeled the selector to `LAPO Execution Profile` with explicit guidance clarifying that presets configure LAPO-side context/output budgets and safeguards only (while preserving `STRATA_HOTROD_PROFILES` as a backward-compatible alias and warning when a preset's context exceeds detected server capacity).
- **Version & Documentation Sync:** Synchronized package metadata, SVG banner, and English/Persian READMEs to `1.4.4`.
---
## [1.4.3] - 2026-12-04

### Added
- **Desktop GUI & Live Hot-Reload for `write_compaction_min_chars`:** Wired `write_compaction_min_chars` end-to-end across `default_project_settings_state`, `apply_config_dict_to_state`, `build_runtime_config`, `SettingsDialog` (`Write Compact Min` input + reset + validation), and `ProjectOrchestrator.apply_live_settings`.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Automated `pytest -q` across Python 3.10–3.12 on Ubuntu (`xvfb-run`) and Windows, plus an isolated wheel build & install smoke-test job.
- **Regression Tests (`tests/test_v143_improvements.py`):** Added coverage for exact `4000` vs `4001` compaction boundary, `append_file` `content` parameter validation, GUI config helper preservation, `SettingsDialog` roundtrip, and `apply_live_settings` hot-reload (`157 passed`).

### Fixed
- **Strict `content` Validation in `append_file` (`lapo/tools/file_edit_tools.py`):** Replaced raw `str(args.get('content', ''))` coercion with `_validate_required_str_param(args, 'content', allow_empty=True)` so missing, `null`, or non-string `content` values return structured JSON errors instead of appending `'None'`.

### Changed
- **Version & Documentation Sync:** Bumped package metadata, SVG banner, and bilingual READMEs to `1.4.3`.

---

## [1.4.2] - 2026-12-04
### Added
- **Configurable Write Compaction Threshold (`write_compaction_min_chars`, default `4000`):** Added an independent `RuntimeConfig` setting passed to `sanitize_assistant_message_with_metrics` so small written files stay intact in assistant history (avoiding redundant follow-up `read_file` calls) without modifying global context compaction (`compaction_threshold_pct`).
- **Structured Parameter Validation (`lapo/tools/file_edit_tools.py`, `lapo/tools/skill_manager.py`):** Added `_validate_required_str_param` across `write_file`, `patch_file`, `multi_patch_file`, `append_file`, `delete_file`, `restore_backup`, `list_skills`, and `read_skill` to return structured JSON errors (`missing_required_parameter`, `invalid_parameter_type`, `invalid_parameter_value`) instead of raw Python `KeyError` messages.
- **Regression Tests:** Added `tests/test_v142_improvements.py` covering threshold size bands, config roundtrip, structured parameter errors, uniform skill `read_paths`, ambiguity `candidates`, and path-traversal blocking (`152 passed`).
### Changed
- **Uniform `list_skills` / `read_skill` Resolution:** `list_skills` now always emits `read_skill`-ready `read_paths` (including at the skills root `.`), and `_find_matching_skill_files` resolves `skills_root` reliably before computing relative paths.
- **Package Metadata:** Bumped version to `1.4.2` in `pyproject.toml` and `lapo/__init__.py`.
---
## [1.4.1] - 2026-12-04
### Fixed
- **Accurate Write Compaction Receipts (`lapo/core/orchestrator_guards.py`):** Distinguished native `write_file` tool calls (`WRITE STATUS: PENDING` prior to execution) from already-persisted inline `<file>` writes (`WRITE STATUS: SUCCESS`), and only marked inline files that actually wrote to disk.
- **Phase Editor `report_paths` Persistence (`lapo/ui/phase_editor.py`):** Preserved and editable `report_paths` configuration inside the desktop GUI phase editor.
- **Post-Green Worktree Fingerprint Check:** Verified worktree fingerprint consistency after passing checks so silent mutations between checks and `complete_phase` are caught.
- **Probe Hash Tracking & Rewrite Reason:** Hardened repeated read/probe stall tracking with content/probe hashing and improved Large-File Rewrite Guard `rewrite_reason` handling.
- **Regression Tests:** Added `tests/test_v141_fixes.py`.
---
## [1.4.0] - 2026-12-03
### Added
- **Atomic File Editing Tools:**
  - `multi_patch_file`: Apply multiple non-overlapping targeted patches in a single atomic call with ambiguity/overlap validation and optional `expected_sha256` optimistic concurrency protection.
  - `append_file`: Safely append content to existing or new files with `ensure_newline` handling, safety checks, and automatic backups.
- **Large-File Rewrite Guard:** Prevents unintended full-file rewrites on large existing files unless `allow_full_rewrite=true` (with `rewrite_reason`) is explicitly supplied, guiding models toward `multi_patch_file`, `patch_file`, or `append_file`.
- **Phase-Mode Read-Only Enforcement:** Hardened `audit` and `verify` phase modes with `report_paths` allowlists and terminal mutation detection (`tests/test_v140_phase_mode_and_postgreen.py`).
- **Terminal Log Offloading:** Long `run_terminal` outputs are truncated cleanly in tool payloads while writing complete output to `.orchestrator/logs/terminal_*.log`, readable via `read_file`.
- **Smart Skills Path Resolution (`lapo/tools/skill_manager.py`):** Added subdirectory `read_paths` in `list_skills` and safe unique-filename fallback resolution (with `candidates` on collisions) in `read_skill`.
- **Modular `lapo/tools/` Architecture:** Extracted `file_edit_tools.py`, `vision_tools.py`, and `skill_manager.py` out of `workspace_tools.py`.
- **Regression Tests:** Added `tests/test_v140_file_tools.py`, `tests/test_v140_compaction_receipt.py`, and `tests/test_v140_phase_mode_and_postgreen.py`.
### Changed
- **Clean Workspace Live Requests (`lapo/core/live_request_manager.py`):** Moved `user_request.json` creation and archiving into `.orchestrator/requests/` (with legacy root fallback) so target workspace `git status` and `worktree_fingerprint` stay clean.
- **Streamlined `lapo/tools/workspace_tools.py`:** Refactored from 1,000+ lines into a focused dispatcher with full backward-compatible delegation.
### Fixed
- **Missing Type Import:** Added missing `Tuple` import in `lapo/core/live_request_manager.py`.
- **Windows Tkinter Test Stability:** Stabilized `tests/test_v130_final_polish.py` teardown and rapid `tk.Tk()` initialization retries on Windows.
---
## [1.3.2] - 2026-12-02
### Fixed
- **Verification Cache Safety (`tests/test_v132_cache_safety.py`):** Restricted default verification caching to local reproducible runners and enforced pre/post worktree fingerprint verification.
- **Visual Evidence Integrity (`tests/test_v132_visual_evidence.py`):** Required a meaningful completed assistant reply and sanitized endpoint identity before recording reusable SHA-256 visual evidence.
- **Unverified Visual Decode Tracking (`tests/test_v132_unverified_decode.py`):** Recorded local `IMAGE_DECODE_ERROR` events in `unverified_visual_checks` and final phase reports.
- **Vision Capability Metadata Matching (`tests/test_v132_vision_metadata_matching.py`):** Kept vision capability `UNKNOWN` when the configured model ID does not match `/v1/models`.
- **Resume Checkpoint Modal Focus (`tests/test_v132_resume_modal_focus.py`):** Wired the Resume checkpoint picker to shared modal focus helpers without duplicate `grab_set` calls.
---
## [1.3.1] - 2026-12-02
### Added
- **Vision Inspection & Reliability (`tests/test_v131_vision_inspect_image.py`, `tests/test_v131_vision_reliability.py`):** Added `inspect_image` multimodal tool, capability probing (`props.modalities.vision`), graceful text-only visual skip logging, and SHA-256 visual evidence caching.
- **Smart Verification & Phase Handoff (`tests/test_v131_smart_verification_and_handoff.py`):** Added smart verification caching and cleaner cross-phase context handoff.
### Fixed
- **Windows 11 Modal Focus (`tests/test_v131_modal_focus.py`):** Fixed dialog focus and z-order stacking behavior for modal popups on Windows 11.
---
## [1.3.0] - 2026-11-30
### Added
- **Multi-Profile Terminal Execution (`tests/test_v130_terminal_full_access.py`):** Introduced `TerminalConfig` with three explicit profiles (`restricted`, `approved_full_access`, `trusted_full_access`), configurable shell/timeout, secret redaction, and `locked_file_policy` (`auto_restore`, `warn_only`, `quarantine`).
- **Atomic Backup & Rollback (`tests/test_v130_backup_rollback.py`):** Added `BackupConfig` with automatic Phase Milestone snapshots, periodic timed snapshots, instant rollback/rollforward, and automatic `pre_rollback` safety copies.
- **Unified Settings Architecture (`tests/test_v130_settings.py`):** Separated global `UserSettings` from per-project `.orchestrator/project_settings.json` (never persisting API keys or secrets).
- **Desktop UI Overhaul & Final Polish (`tests/test_v130_final_polish.py`):** Added `TreeviewEnhancer` (zebra striping, natural sorting, column autofit), UTF-8 BOM-safe JSON loading, and symbol-embedded compaction stubs.
---
## [1.2.0] - 2026-11-29
### Added
- **Single-File `search_text`:** Added targeted search within an individual file path in addition to directory searches.
- **Explicit Anti-Mimicry Compaction Stub:** Updated compacted write placeholders so models cannot confuse stubs with real code content.
- **Anti-Thrashing & Read/Probe Stall Guards:** Added configurable `max_same_file_edits` and `max_read_probe_streak` loop-prevention guards.
- **Terminal Lock Protection & Windows UTF-8 PowerShell:** Automatically detected and restored locked-file mutations from `run_terminal` and enforced UTF-8 I/O wrapping on PowerShell (`tests/test_v120_improvements.py`).
---
## [1.1.1] - 2026-11-28
### Added
- **Shrink Guard & `restore_backup`:** Blocked accidental severe file truncation during overwrites and exposed per-file backup restoration (`tests/test_v111_guards.py`).
- **Chunked `read_skill`:** Added `start_line` / `end_line` chunked reading for large skill documents.
- **TypeScript / JavaScript AST Map:** Extended compaction AST summaries to cover TS/JS symbols alongside Python.
- **Thrashing Guard & GUI Exit Confirmation:** Added repeated-edit detection and safe confirmation before closing active desktop sessions.
---
## [1.1.0] - 2026-11-25
### Added
- **Strata HotRod Profiles & Live Telemetry:** Built-in inference presets (`gyro_m_256k_native`, `gyro_m_512k`, `coder_iq1_m_128k`, `coder_iq1_m_64k`, `coder_iq1_m_64k_mtp_int8`) and Strata `0.1.67` live engine telemetry (`tests/test_v110_hotrod.py`).
- **Append-Only History Hygiene:** Automatic stripping of past reasoning traces and compaction of large file writes with usage ledger savings tracking.
- **Thought Watchdog & AST Compaction:** Guarded against runaway reasoning loops and injected AST symbol maps during full context compaction.
- **`delete_file` Tool:** Added lock-aware, backup-safe file deletion.
---
## [1.0.3] - 2026-11-23
### Fixed
- **Universal Reasoning Stream Parser:** Improved streaming adapter parsing across OpenAI-compatible servers returning reasoning/thinking tokens in differing field formats.
---
## [1.0.2] - 2026-11-19
### Added
- **Proxy Failover & Private LAN Bypass:** Added primary/fallback TCP-probed proxy failover controls in GUI/CLI while automatically bypassing loopback and private LAN/MikroTik endpoints (`tests/test_proxy_and_bootstrap.py`).
- **Autonomous Dependency Bootstrap:** Enabled pre-flight `npm` / `pip` installation routed through the active proxy in `VerificationManager`.
---
## [1.0.1] - 2026-11-19
### Added
- **Streaming Progress & Recovery (`tests/test_v101_improvements.py`):** Added live tool-argument streaming progress indicators, ANSI log sanitization, and anti-loop truncated-JSON recovery messages.
### Fixed
- **Desktop Layout Clipping:** Fixed GUI footer and live request bar clipping on initial window open.
---
## [1.0.0] - 2026-11-19
### Added
- **Initial Public Release of LAPO (Local AI Project Orchestrator):**
  - Phased execution engine (`phase_execution_plan.json`) with verification gates (`run_checks`, `complete_phase`) and atomic file locking (`locks.json`).
  - Resumable session recovery (`journal.json`, `state.json`), context compaction, usage ledger, and live mid-run user requests.
  - Desktop GUI (Tkinter) + CLI interface supporting local OpenAI-compatible LLM endpoints.
  - MIT License and bilingual English/Persian documentation.
---
[1.4.3]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.3.2...v1.4.0
[1.3.2]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Kingphoenix666/LAPO---Local-Ai-Project-Orchestrator/releases/tag/v1.0.0
