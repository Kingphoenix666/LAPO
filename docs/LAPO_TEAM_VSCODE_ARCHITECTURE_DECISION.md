# LAPO — Architecture Decision Record: Team Collaboration & VS Code Extension

**Document ID:** `ADR-001-TEAM-VSCODE`  
**Status:** `APPROVED ARCHITECTURAL DIRECTION — GATE A-FINAL IN VERIFICATION`  
**Date:** 2026-12-18  
**Baseline:** `LAPO v1.6.0 Base` (`E:\LAPO_project\LAPO_1.6.0_Final`)  
**Signatories:** Project Owner, GPT (Independent Reviewer), Gemini (Implementation Lead)  
**Supersedes:** Draft proposals `docs/GPT_REVIEW_TEAM_COLLABORATION_VSCODE_COMPLETE.md` and preliminary spec.

---

## 1. Joint Three-Party Agreement

> We approve the proposed architecture for LAPO's upcoming expansion: **VS Code as a TypeScript Thin Client** over Python Core, and **Team Collaboration as a Hub-and-Spoke architecture** with a single Canonical Project Folder on the Host and isolated Session Workspaces per member.
>
> Before starting Phase B1, **Gate A-Final** must pass with real execution evidence covering `.venv_mcp` E2E tests, multi-process Journal/Workspace concurrency (`CON-PROC-01`), write-ahead crash recovery (`CON-CRASH-01`), expanded server-side permission matrix (`SEC-IDENT-01`), and explicit Legacy single-token exclusion from Remote Team mode (`SEC-IDENT-02`).
>
> In **Phase B1**, CAS (`expected_sha256` / `expected_revision_id`) is mandatory for all Remote Write operations (optional only for local Contract 1.0 backward compatibility), Idempotency is enforced with payload-conflict detection, and SSE (`/events`) covers cursor reconnect, `resync_required`, backpressure, and token revocation termination.
>
> In **Phase B2**, the VS Code Extension starts with a Read-Only MVP (Status, Phases, Locks/Repair Queue, Activity, Native Diff) and adds permission-gated Review/Control actions with Webview CSP hardening and zero secrets in settings/logs/DOM.
>
> In **Phase C1**, standard TLS 1.3 (`--auto-tls` ECDSA P-256) with Certificate Fingerprint Pinning (checked strictly before sending any Bearer token) and single-use short-lived Invite Codes are delivered in Team Observer mode (zero Remote Write).
>
> In **Phase C2**, member edits remain strictly inside isolated Session Workspaces and enter the Canonical Workspace exclusively via the 11-step Promotion protocol with `change_set_sha256`-bound Approval, Fencing Token Lease, Pre-Promotion Backup, and Recovery Journal. One-Way Read-Only Pull Mirror is strictly optional and opt-in.
>
> Each phase has an independent Test Gate and Go/No-Go sign-off before the next phase begins.

---

## 2. Locked Architectural Decisions (All 15 Clarifications Incorporated)

### 2.1 Security, Identity & Legacy Boundary (`T-01`, `SEC-IDENT-01..02`)
1. **Effective Permission Formula:**  
   `Effective Permission = Identity Permission ∩ Workspace Rule ∩ Path Scope ∩ Session Ownership ∩ Operation Policy ∩ Approval State`
2. **Fail-Closed Defaults:** Explicit empty `permissions=()`, unknown permissions, and any future MCP tool not mapped in `MCP_TOOL_REQUIRED_PERMISSIONS` fail closed. `observer` role is hard-blocked from all mutating, check, and control tools regardless of workspace rule.
3. **Legacy Single-Token Isolation:** Legacy single-token mode is strictly forbidden in Remote Team Host mode (`BearerTokenAuthMiddleware(allow_legacy_tokens=False)`). Every remote member and device must authenticate with an explicit non-legacy principal (`member_id`, `device_id`, `token_id`).
4. **LLM Data Egress Policy (`llm_egress_policy`):**
   * Allowed values: `local_only` (default — only loopback/same-host inference endpoints permitted on the client), `lan_private` (private RFC1918/VPN endpoints explicitly approved by Owner), `any` (cloud/external APIs, requires explicit Owner opt-in and audit log entry).
   * `read_allow_globs` is enforced server-side **before** any file read, Remote Adapter fetch, or Pull Mirror download. Read access does not imply unrestricted LLM exfiltration.

### 2.2 Multi-Process Concurrency & Crash Recovery (`T-02`, `CON-PROC-01`, `CON-CRASH-01`)
5. **Inter-Process Locking:** Both `ActivityJournal` (`.journal.lock`) and `LapoMcpService` workspace mutations (`.mcp_write.lock`) use shared reentrant thread + OS inter-process file locks (`msvcrt` on Windows, `fcntl` on POSIX).
6. **Write-Ahead Pending Audit Ledger & Reconciliation:** Every MCP file mutation writes a `PREPARED` entry (`operation_id`, `path`, `expected_sha256`, `previous_sha256`, `deleted`, `actor_id`) to `mcp_pending_audits.json` before mutating disk.
   * If `ActivityJournal` fails after disk mutation, the response explicitly returns `ok=False`, `status="audit_write_failed"`, `operation_id`, `file_mutated=True`, `journal_written=False`, `reconciliation_required=True`.
   * `reconcile_pending_audits()` replays missing revisions idempotently (`idempotency_key="mcp_op:<operation_id>"`) when disk matches `expected_sha256`, aborts cleanly when disk still matches `previous_sha256` (crash pre-mutation), and flags `manual_reconciliation_required` without clobbering disk if disk diverged.

### 2.3 Contract 1.1, CAS, Idempotency & SSE (Phase B1)
7. **CAS Contract:**
   * Mandatory on all Remote Team Write/Patch/Delete requests; optional only for local Contract 1.0 legacy callers.
   * Supports `expected_sha256` (exact UTF-8 file byte SHA-256; `""` or `"__absent__"` asserts file must not exist for create) and/or `expected_revision_id`. If both are supplied, **both** must match. Mismatch returns `base_revision_mismatch` with current state and zero disk mutation.
8. **Idempotency Contract:**
   * Unique scope: `(workspace_alias, actor_id, tool_name, idempotency_key)`.
   * Persisted payload digest + final result with configurable retention window.
   * Same key + same payload digest -> replays stored result without re-executing.
   * Same key + different payload digest -> fails closed with `idempotency_key_conflict`.
9. **SSE Event Stream (`GET /events`):**
   * Cursor scoped per workspace (`event_seq`). `Last-Event-ID` header takes precedence over `after_seq` query parameter (if both are present and disagree, `Last-Event-ID` wins and is logged).
   * Clients deduplicate by `(event_id, event_seq)`; filtered permission gaps are normal and non-fatal; if cursor predates retained history, server emits `event: resync_required`.
   * Active streams revalidate token/revocation status on every heartbeat/poll tick and terminate promptly upon revocation.
   * Bounded per-client queue with backpressure drop/resync; heartbeats are never written to `ActivityJournal`; payloads never expose secrets.
   * VS Code Extension uses a Node/fetch streaming SSE client supporting `Authorization: Bearer` headers (not browser `EventSource`).
10. **Execution Bridge Security (`lapo/core/execution_bridge.py`):**
    * State-dir IPC strictly confined with symlink checks, schema validation, `request_id`, `actor_id`, `issued_at`, `expires_at`, monotonic sequence, single-execution deduplication, and no shell string construction. Cannot spawn duplicate parallel Executor processes.

### 2.4 VS Code Extension (Phase B2)
11. **Thin Client & Webview Hardening:**
    * Connects to an existing local/remote LAPO endpoint (no implicit uncontrolled spawning in MVP).
    * Token stored exclusively in `vscode.ExtensionContext.secrets` (`SecretStorage`); never in `settings.json`, workspace files, logs, or Webview DOM.
    * Nonce-based strict CSP in Webviews, zero external CDN scripts, local resource roots locked, all Webview->Extension messages schema-validated.
    * Native VS Code TreeViews for Phases, Locks (including existing `FileLockManager` Repair Queue from `lapo_list_locks`), and Review Board; native Diff Editor (`lapo-rev://`); Webview reserved for interactive Activity/Control panel.
    * Workspace Trust enforced: Untrusted Workspaces allow non-sensitive read-only inspection only; all Check, Approval, and Write controls are blocked. Server remains authoritative.

### 2.5 Auto-TLS, Certificate Pinning & Invite Lifecycle (Phase C1)
12. **Zero-Certificate-Setup TLS (`--auto-tls`):**
    * Note: Automates certificate generation and HTTPS binding (does not magically bypass OS firewalls/NAT/routing, which are documented clearly in Host setup).
    * Generates ECDSA P-256 cert + private key under `<LAPO_DATA_DIR>/tls/` with restricted user-only file ACL; computes canonical `SHA-256` DER fingerprint.
    * Client handshake order: Parse Invite -> TLS Handshake -> Verify DER SHA-256 Pin -> **Abort immediately on mismatch before sending any Bearer token** -> Redeem short-lived single-use Pairing Token -> Receive dedicated `device_id` + `device_token` -> Pairing Token immediately invalidated.
    * Certificate rotation requires explicit re-pin/re-pair; never silently accepts an unknown cert.
    * `--behind-tls-proxy` permits HTTP binding **strictly on loopback (`127.0.0.1`/`::1`)** with explicit trusted-proxy IP allowlist; never exposes plaintext HTTP on LAN/public interfaces.

### 2.6 Isolated Sessions, Lease Fencing, Pull Mirror & 11-Step Promotion (Phase C2)
13. **Session Isolation & Dirty Canonical Handling:**
    * Stored under `<LAPO_DATA_DIR>/sessions/<ws_hash>/<session_id>/` (`secrets.token_urlsafe(24)`), never inside OS `%TEMP%` or the Canonical folder.
    * **Git repositories:** Preflight checks for clean Canonical working tree. If clean, creates an isolated `git worktree` on `lapo/session/<session_id>` pinned to `base_commit`. If Canonical has uncommitted/untracked edits, either blocks with `canonical_dirty` or creates an explicit hashed Working-Tree Snapshot base (configurable; default fail-closed clean-tree check or explicit snapshot base). Git hooks/submodules/symlinks are excluded from untrusted execution.
    * **Non-Git repositories:** Managed Snapshot built from a consistent locked view enforcing both `read_allow_globs` and secret denylists + symlink checks + `manifest.json` SHA-256.
14. **Collaboration Lease with Fencing Token:**
    * `CollaborationLeaseManager` issues leases scoped to contested Canonical resources (especially Promotion) with `lease_id`, `owner_actor_id`, `device_id`, `session_id`, `resource_scope`, `issued_at`, `expires_at`, `ttl_seconds`, and a strictly monotonic **`fencing_token`**.
    * Any late write/promotion request carrying an expired or lower `fencing_token` is rejected immediately.
15. **Optional One-Way Read-Only Pull Mirror:**
    * Strictly **opt-in**, read-only convenience view (Host -> Client) over `read_allow_globs` with secret exclusion, symlink/junction checks, Windows case-collision checks, size/file caps, Tombstone deletes, consistent snapshot manifests, and client-side Blob SHA-256 verification. Never accepted as a write/promotion source.
16. **11-Step Promotion Protocol (Staged Apply + Compensating Rollback + Crash Recovery):**
    1. **Freeze:** Transition Session `ACTIVE -> VALIDATING`; block new Session writes.
    2. **Manifest:** Compute complete Create/Modify/Delete/Rename manifest with exact before/after SHA-256 and compute canonical `change_set_sha256`.
    3. **Scope Validation:** Enforce path allowlist/denylist, symlink/junction rejection, Windows case-collision check, and secret scan.
    4. **Promotion Lock:** Acquire Canonical Promotion Lease with monotonic `fencing_token`.
    5. **Base Revalidation:** Verify Canonical base revision and per-file hashes match Session base; any mismatch -> `CONFLICT` (never silent overwrite).
    6. **Verification:** Run allowlisted/plan checks inside Session Workspace (`shell=False`, sanitized environment stripping all Host secrets/tokens, strict CPU/memory/timeout limits; explicit disclosure of OS process-level non-sandbox boundary).
    7. **Approval Binding:** Authorized Approver (distinct from Submitter when independent review is required; Owner override audited) signs off on the exact `change_set_sha256` + verification evidence. Any subsequent edit invalidates the approval.
    8. **Pre-Promotion Backup:** Capture recoverable `pre_promotion` snapshot via `BackupManager` and record `backup_id`.
    9. **Prepare Journal:** Persist `promotion_journal.json` with `PREPARED`, `promotion_id`, `change_set_sha256`, `base_revision`, `backup_id`, `fencing_token`, and `idempotency_key`.
    10. **Staged Apply & Verify:** Apply staged files sequentially with per-file progress journaling and short Windows handle retry; verify post-apply SHA-256. On any mid-apply failure, run compensating rollback (never overwriting unrelated post-crash edits) or mark `FAILED_RECOVERABLE`.
    11. **Finalize:** Record Canonical `ActivityJournal` revision/event (`change_scope="canonical"`), mark Promotion `COMMITTED` and Session `PROMOTED`, release Lease, and allow cleanup only per retention policy.
    * **Host Startup Recovery:** Inspects any `PREPARED`, `APPLYING`, or `FAILED_RECOVERABLE` promotion records and safely resumes, rolls back, or escalates to manual recovery without clobbering unrelated changes.
    * **Offline Policy:** Remote Write is strictly disabled while Host is offline; Pending Sessions remain recoverable on Host across restarts; Host Backup covers Canonical, Sessions, ActivityJournal, Promotion Journal, Member Registry, and TLS metadata.

---

## 3. Phase Gates & Execution Order

| Gate / Phase | Scope | Exit Requirement |
|---|---|---|
| **Gate A-Final** *(current)* | Inter-process `.mcp_write.lock`, write-ahead `mcp_pending_audits.json` + `reconcile_pending_audits()`, strict `permissions=()` fail-closed, `allow_legacy_tokens=False`, full tests (`SEC-IDENT-01..02`, `CON-PROC-01`, `CON-CRASH-01`) + `.venv_mcp` E2E run. | All tests Pass in `.venv_mcp` (`0 failed`), recorded run log, verified `v1.6.0 Base` backup. |
| **Phase B1** | Contract `1.1`: Mandatory Remote CAS, full Idempotency Store, Control/Review Tools with separate permissions, `/events` SSE with `Last-Event-ID`/revocation/backpressure, secure `execution_bridge.py`. | `CAS-01..02`, `IDEM-01..02`, `SSE-01..02`, `SEC-*` Pass + GPT sign-off. |
| **Phase B2** | `vscode-extension/`: Read-Only MVP -> Permissioned Review & Control Panel, SecretStorage, Nonce CSP Webview, Native Diff, Workspace Trust, `.vsix` build. | `IDE-01..04` + Windows/Linux tests + GPT sign-off. |
| **Phase C1** | `lapo/team/`: `--auto-tls` (ECDSA P-256 + Pinning), single-use Invite Pairing, Member/Device/Token Registry, Presence Heartbeat, Team Hub GUI (Observer mode only). | `TLS-01..03`, `SEC-IDENT-02`, multi-client Observer E2E + GPT sign-off. |
| **Phase C2** | `SessionManager` (Worktree/Snapshot), `CollaborationLeaseManager` (Fencing Token), `RemoteWorkspaceAdapter`, Optional Pull Mirror, 11-Step `PromotionService` + Crash Recovery. | `SES-01..03`, `LEASE-01`, `MIR-01..02`, `PRO-01..04`, `RUN-01..02` + 2-machine E2E + Final Audit. |
