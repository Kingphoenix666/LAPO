<p align="center"><img src="assets/lapo-banner.svg" alt="LAPO Banner" width="760" /></p>

<h1 align="center">LAPO — Local AI Project Orchestrator</h1>

<p align="center"><strong>Long-horizon, phase-gated autonomous coding orchestrator with Multi-Agent Review, TeamHub TLS 1.3 Collaboration, MCP Server &amp; VS Code Thin Client</strong></p>

<p align="center"><a href="https://github.com/Kingphoenix666/LAPO/releases/tag/v1.6.5"><img src="https://img.shields.io/badge/Release-v1.6.5-2563EB?style=flat-square" alt="Release" /></a> <a href="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml"><img src="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml/badge.svg" alt="CI" /></a> <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" /></a> <a href="tests/"><img src="https://img.shields.io/badge/Tests-566%20passed-16A34A?style=flat-square" alt="Tests" /></a> <a href="#quick-start"><img src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI%20%2B%20MCP-0F766E?style=flat-square" alt="Interface" /></a></p>

<p align="center">
  <code>566 passed · 8 skipped · 0 failed</code> &nbsp;·&nbsp;
  <code>TeamHub TLS 1.3 Smoke: 12/12</code> &nbsp;·&nbsp;
  <code>Observer Smoke: 9/9</code> &nbsp;·&nbsp;
  <code>VS Code Tests: 12/12</code>
</p>

<p align="center">
  <strong>English</strong> &nbsp;|&nbsp;
  <a href="README.fa.md"><strong>فارسی (Persian)</strong></a> &nbsp;|&nbsp;
  <a href="CHANGELOG.md"><strong>Changelog</strong></a> &nbsp;|&nbsp;
  <a href="docs/releases/v1.6.5.md"><strong>v1.6.5 Release Notes</strong></a> &nbsp;|&nbsp;
  <a href="docs/MULTI_AGENT_REVIEW_GUIDE.md"><strong>Multi-Agent Guide</strong></a> &nbsp;|&nbsp;
  <a href="docs/benchmarks/laya-validation.md"><strong>Laya Benchmark</strong></a> &nbsp;|&nbsp;
  <a href="SECURITY.md"><strong>Security</strong></a>
</p>

---

## Why LAPO?

Local OpenAI-compatible LLMs (**Strata Engine**, **llama.cpp**, **Ollama**, **LM Studio**, **vLLM**) are powerful, but on real multi-hour engineering projects they often overwrite large files, drift out of context, loop on broken builds, or declare victory before tests pass.

**LAPO** wraps any OpenAI-compatible model in a deterministic engineering harness: **phased execution plans**, **atomic multi-hunk patching**, **verification gates**, **SHA-256 file locking**, **automatic snapshot rollbacks**, an isolated **Multi-Agent Review Room**, **optional CPU-sidecar Laya supervision**, and **TeamHub** — allowing multiple teammates running their own local AI models (or VS Code) to collaborate safely over **pinned TLS 1.3**.

---

## System Architecture at a Glance

```mermaid
flowchart LR
    subgraph Host["Host Machine — LAPO Core v1.6.5"]
        Exec["Primary Executor LLM<br/>Strata / llama.cpp / Ollama / LM Studio"]
        Core["LAPO Orchestrator<br/>Phase Gates · Atomic Patch · SHA-256 Locks · Snapshots"]
        Laya["Laya CPU Sidecar — Optional<br/>Adaptive Effort · PowerShell Guard"]
        Journal["ActivityJournal + ReviewRoom<br/>Immutable Revisions · Independent-First · FindingArbiter"]
        MCP["Official MCP & TeamHub Server<br/>STDIO + Streamable HTTP · Auto-TLS 1.3 · RBAC"]

        Exec <--> Core
        Core -.-> Laya
        Core --> Journal
        Journal -->|"Safe Live Request"| Core
        Journal <--> MCP
    end

    subgraph Remote["Remote Collaborators & IDEs — Pinned TLS 1.3"]
        Member["Teammate LAPO Desktop<br/>TeamClientHelper + Local GPU LLM<br/>Enforces llm_egress_policy"]
        VSCode["VS Code Thin Client<br/>lapo-vscode-1.6.0.vsix<br/>SSE · Diffs · Invite Pairing"]
        ExtMCP["External MCP Clients<br/>Claude / Cursor / Custom Agents"]
    end

    Member <==>|"SHA-256 Pinned TLS 1.3"| MCP
    VSCode <==>|"SHA-256 Pinned TLS 1.3"| MCP
    ExtMCP <-->|"Bearer Token / STDIO"| MCP
```

---

## Core Capabilities

| Pillar | What LAPO Enforces |
| :--- | :--- |
| **Phased Execution &amp; Verification Gates** | Executes structured multi-phase plans (`phase_execution_plan.json`), runs real checks (`pytest`, `tsc`, `eslint`) via `run_checks`, and atomically locks verified files (`locks.json`) upon `complete_phase`. |
| **Large-File Safe Editing** | `patch_file`, atomic `multi_patch_file` (built for 50–100 KB+ files), and `append_file` guarded by **Large-File Rewrite Guard**, **Shrink Guard**, and automatic pre-edit backups. |
| **Append-Only Context Hygiene** | Strips historical `<think>` blocks, condenses large file writes into lightweight status receipts (`WRITE STATUS: PENDING / SUCCESS`) to preserve **93–95%+ KV prefix cache reuse**, and runs **Thought Watchdog**, **Anti-Thrashing**, and **Read/Probe Stall** guards. |
| **Multi-Agent Review &amp; Finding Arbiter** | Independent-first peer review (`ReviewRoom`) prevents groupthink; `FindingArbiter` merges duplicates, detects conflicts, verifies SHA-256 evidence freshness, and delivers at most one safe `Live Request` per boundary. |
| **TeamHub Multi-Machine AI Collaboration** | Zero-setup **Auto-TLS 1.3** (ECDSA P-256) with strict pre-auth SHA-256 certificate pinning, single-use `lapo-invite://v1` codes, `TeamClientHelper` (**Start Assisting Host**), `llm_egress_policy`, isolated C2 sessions, fencing leases, 11-step promotion, and one-way Pull Mirror. |
| **Official MCP Server &amp; VS Code Extension** | Official Python MCP SDK v2 (`.venv_mcp`), Multi-Workspace hot-reloading registry, encrypted DPAPI/POSIX `0600` Credential Vault, live `/events` SSE stream, and thin VS Code extension (`lapo-vscode-1.6.0.vsix`). |
| **Terminal Security, Proxy &amp; Rollback** | Three terminal profiles (`restricted`, `approved_full_access`, `trusted_full_access`), locked-file restoration (`auto_restore` / `warn_only` / `quarantine`), TCP-probed proxy failover, and milestone + periodic snapshots with instant rollback. |

---

## What's New in v1.6.5

LAPO 1.6.5 hardens terminal isolation, locked-file snapshotting, and verification integrity against bypass and TOCTOU attacks:

- **Terminal Guard &amp; Process-Tree Hardening (Stage 1):** Closes shell quoting/obfuscation bypasses against `.orchestrator/` and strengthens Windows Job Object / process-tree cleanup on timeout or stop.
- **Streaming Disk-Backed Locked-File Snapshots (Stage 2):** Replaces in-memory `read_bytes()` snapshotting with 64 KiB chunked disk streaming (`LockedFileSnapshot` + `manifest.json`), protects large locked files above `max_file_size_bytes`, and fails closed (`LockedFileSnapshotError`) on missing files, hash mismatches, or corrupted snapshots.
- **Verification Run Manifest &amp; TOCTOU Guard (Stage 3):** Pins phase verification commands and referenced workspace scripts/configs in `<state_dir>/verification_manifest.json` (`VerificationManifest`); pre-run tampering fails closed, and mid-run script/config mutations invalidate the run (`VERIFICATION_TOCTOU_VIOLATION`) even when `exit_code == 0`.

See [v1.6.5 Release Notes](docs/releases/v1.6.5.md) for full details.

---

## What's New in v1.6.4

LAPO 1.6.4 adds operator-controlled locked-file repair requests, configurable Vision image sizing, and hard terminal lock protection:

- **Executor Requests Tab &amp; Laya Triage:** The Executor can formally request an unlock via `request_locked_file_edit(path, reason, severity, proposed_change)`. Laya triages each request (`actionable` / `ignorable` / `review`), and operators (GUI **Executor Requests** tab) or MCP Admins (`lapo_list_executor_requests`, `lapo_decide_executor_request`) can **Approve &amp; Unlock** into the Repair Queue + Live Request, or **Reject** with one click.
- **Configurable Vision Resize &amp; Quality:** Control `vision_max_image_dim` (`0` = original or `256..2048` px, default `1280`) and `vision_jpeg_quality` (`40..95`, default `85`) in Settings (General &amp; Engine) and live hot-reload.
- **Hard Terminal Internal-State Guard:** `run_terminal` blocks any command attempting to access `.orchestrator/quarantine` or mutate `.orchestrator/`, `locks.json`, `repair_queue.json`, `executor_requests.json`, or `user_request.json` across all terminal profiles (including `trusted_full_access`).

See [v1.6.4 Release Notes](docs/releases/v1.6.4.md) for full details.

---

## What's New in v1.6.3 (Hotfix)

LAPO 1.6.3 is a focused hotfix release on top of v1.6.2 resolving MCP state-directory resolution drift:

- **Automatic State-Directory Fallback:** When an external `state_dir` in `mcp_registry.json` or `LAPO_DATA_DIR` contains no runtime artifacts (`usage.json`, `phase_execution_plan.json`, `reports/`, etc.) while `<workspace>/.orchestrator/` holds active state, LAPO automatically falls back to `<workspace>/.orchestrator/` so `lapo_get_usage`, `lapo_get_report`, and `lapo_get_phase_plan` return real session data.
- **Registry Sync Fix:** `McpServerManager.sync_registry()` now updates a workspace's stored `state_dir` whenever state storage settings change.

See [v1.6.3 Hotfix Release Notes](docs/releases/v1.6.3.md) and the [v1.6.3 Flower Benchmark &amp; Hotfix Live Report](docs/benchmarks/flower-v1.6.3-huihui-qwen4.md).

---

## What's New in v1.6.2

LAPO 1.6.2 hardens the boundary between the Executor, internal Observer Runner, Laya routing, and the phase-completion Gate:

- Required Reviewer startup and scheduling are checked before entering a long approval wait; missing providers and configuration failures return actionable diagnostics.
- Skipped or evidence-free reviews cannot auto-approve a phase. The configured Lead Reviewer must be part of the actual independent-review cohort, including when Laya routing is active.
- Provider failures, partial reviews, and Runner exceptions are recorded per phase and surfaced through MCP status.
- MCP writes without an active Phase Plan return an explicit warning that phase-based automatic review will not be scheduled.
- Multi-workspace discovery distinguishes the server-primary workspace from the configured default and warns if their aliases differ; no implicit default change is made.

Observer identities remain read-only. They can inspect and submit evidence-bound findings, but cannot write project files, execute checks, or control the Executor. See [v1.6.2 Release Notes](docs/releases/v1.6.2.md).

---

## What's New in v1.6.0

### 1. TeamHub — Multi-Machine AI Collaboration over Pinned TLS 1.3 (`lapo/team/`)

Multiple developers running their own local models (Strata, Ollama, LM Studio) can pair securely with a Host project and actively assist the Host's Executor without exposing secrets or granting direct write access to the Canonical folder.

```mermaid
sequenceDiagram
    autonumber
    participant H as Host LAPO --team-host --auto-tls
    participant C as Teammate LAPO TeamClientHelper
    participant L as Teammate Local AI Strata/Ollama

    H->>C: Share single-use lapo-invite://v1 with cert_sha256 + llm_egress_policy
    C->>H: TLS 1.3 Handshake + Verify DER SHA-256 Pin - 0 bytes sent if mismatch
    C->>H: POST /api/v1/team/pair -> Receive encrypted device_token as Observer
    C->>C: Validate Local AI URL against Host llm_egress_policy
    loop While Host Project Runs
        C->>H: Heartbeat + Poll /api/v1/review/activity & /file-revision
        C->>L: Review committed Host revision locally
        L-->>C: Structured JSON finding + fix recommendation
        C->>H: POST /api/v1/review/findings + /suggestions
        H->>H: FindingArbiter evaluates authority/consensus -> Queues Live Request
    end
```

* **Phase C1 (Zero-Setup TLS 1.3 &amp; Observer Hub):** Automatic ECDSA P-256 cert generation (with `.venv_mcp` and Windows Git `openssl.exe` fallbacks), strict pre-auth SHA-256 pinning (`TlsPinMismatchError` leaks **0 bytes**), single-use `lapo-invite://v1` codes (raw pairing token never persisted on disk), live Presence Heartbeats, immediate revocation (HTTP `401` + SSE `event: revoked`), and GUI **`Delete Device` / `Delete Invite` / `Clear Inactive`** controls.
* **Remote AI Helper (`TeamClientHelper`):** Built directly into **Settings → Team Hub** (**Start Assisting Host**), enforcing the Host's `llm_egress_policy` (`local_only`, `lan_private`, `any`) before any source snippet leaves the client.
* **Phase C2 (Canonical Protection):** Isolated edit sessions (`git worktree` or Managed Snapshot), monotonic fencing-token `CollaborationLeaseManager`, 11-step `PromotionService` with pre-promotion backups + compensating rollback + startup crash recovery, and opt-in One-Way Read-Only Pull Mirror with SHA-256 blob verification.

### 2. Multi-Agent Supervision &amp; Isolated Review Room (`lapo/review/`)

```mermaid
flowchart LR
    A["Executor Commit<br/>write_file / patch_file"] --> B["ActivityJournal<br/>SHA-256 Snapshot + Diff"]
    B --> C["Stage A: Independent Review<br/>Observers isolated — no groupthink"]
    C --> D["Stage B: Cross-Review<br/>Unlocks after required passes finish"]
    D --> E["FindingArbiter<br/>Dedupe · Conflict Check · Authority Policy"]
    E -->|"Approved"| F["ReviewLiveRequestBridge<br/>Max 1 In-Flight Safe Boundary Request"]
    E -->|"Conflict / Manual"| G["Operator Review Panel / CLI<br/>Approve or Reject Proposal"]
    F --> H["Host Executor Applies Fix"]
```

* Supports internal API-backed observers (OpenAI, Gemini, OpenAI-compatible local/LAN/cloud routers with per-agent proxy &amp; Laya tier routing) and external MCP/TeamHub observers.
* Seven explicit authority modes: `user_only` *(default)*, `manual_approval`, `single_owner`, `primary_with_fallback`, `consensus`, `coordinator_only`, and `disabled`.
* Full configuration reference: **[Multi-Agent Review Guide (EN)](docs/MULTI_AGENT_REVIEW_GUIDE.md)** · **[راهنمای فارسی](docs/MULTI_AGENT_REVIEW_GUIDE.fa.md)**.

### 3. Official Multi-Workspace MCP Server &amp; VS Code Extension (`lapo/mcp/`, `vscode-extension/`)

* **Multi-Workspace MCP Server (SDK v2):** STDIO and authenticated Streamable HTTP inside isolated `.venv_mcp`, hot-reloading Multi-Workspace Registry, custom access rules, encrypted out-of-workspace Credential Vault (Windows DPAPI / POSIX `0600`), live `/events` SSE stream, and `Identity Permission ∩ Workspace Rule` enforcement.
* **VS Code Thin Client (`lapo-vscode-1.6.0.vsix`):** Contract 1.0/1.1 negotiation, native Phase Plan, File Locks, Multi-Agent Review views, read-only Revision Diffs, OS `SecretStorage` token security, **Pinned TLS 1.3** (`lapo.tlsCertSha256`), and **`LAPO: Pair with TeamHub Host (Invite URI)`**.
* **Strata Desktop `/api/native` Telemetry &amp; Cross-Process Sync:** Complete local Strata hardware telemetry (`cpu_pct`, `gpu_power_w`, VRAM, decode `tok/s`, KV reuse), plus cross-process `LiveRequestManager` disk sync so MCP/TeamHub requests reach a running GUI orchestrator immediately.

---

## Verification &amp; Test Coverage (v1.6.0)

| Suite | Command | Result | What It Proves |
| :--- | :--- | :---: | :--- |
| **Full Python Regression Suite** | `pytest -q` | **479 passed, 0 failed** | Core orchestrator, Strata telemetry, Laya, MCP STDIO/HTTP, Multi-Agent Review, TeamHub C1/C2, GUI/CLI |
| **TeamHub TLS 1.3 &amp; Multi-AI Suite** | `python -m tools.team_smoke` | **12 / 12 PASS** | Auto-TLS 1.3 pinning (0-byte leak), wrong/legacy token `401`, proxy spoof `401`, invites, revocation (HTTP + SSE), IP allowlist, RBAC, Phase C2, Pull Mirror, **T11 Remote AI Helper**, **T12 2/2 Multi-Member Consensus** |
| **TeamHub Real `uvicorn` Subprocess** | `python -m tools.team_smoke --mode host-subprocess` | **5 / 5 PASS** | Real `lapo.mcp --team-host --auto-tls` child process over TLSv1.3 |
| **TeamHub Live Host Probe** | `python -m tools.team_smoke --mode live` | **4 / 4 PASS** | Verified live against running LAPO Desktop Host (`TLSv1.3`, pin check, auth gate, real invite pairing) |
| **Multi-Agent Observer Smoke** | `python -m tools.observer_smoke --mode mock` | **9 / 9 PASS** | Timeouts, quorum degradation, HTTP `429`/`404`/`500` retries, truncation, conflict escalation |
| **Live Strata E2E Multi-Agent** | `python -m tools.observer_smoke --mode strata-e2e` | **8 / 8 verified** | Live Qwen4 + Strata multi-agent review &amp; Live Request fix loop |
| **VS Code Extension Suite** | `cd vscode-extension && npm test` | **12 / 12 PASS** | Contract negotiation, CSP/redaction, live MCP/SSE reconnect, **Pinned TLS 1.3 &amp; Invite Pairing** |

---

## Laya Supervision Benchmark — SWE-bench Live (v1.5.0)

Primary controlled A/B evaluation of **LAPO + Qwen4 (`qwen4-35b-a3b-gsq-rco-iq3_xxs`) + Strata `0.1.79`** on 5 verified (`GOLD=PASS`) tasks from `microsoft/SWE-bench-Live/MultiLang` (official Docker harness). Full methodology, per-task results, exclusions, and caveats are in **[docs/benchmarks/laya-validation.md](docs/benchmarks/laya-validation.md)**.

> **Headline:** Laya ON resolved **4/5 tasks (80.0%)** vs. **2/5 (40.0%)** with Laya OFF (**+40 pp**), while cutting aggregate wall-clock time by **19.7%** (including 10.0 min of CPU sidecar time) and reasoning tokens by **57.5%**. *Small-sample controlled result (`N=5`), not a universal performance guarantee.*

```mermaid
xychart-beta
    title "SWE-bench Live Official Resolved Rate (5 Verified Tasks)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Resolved (%)" 0 --> 100
    bar [40, 80]
```

```mermaid
xychart-beta
    title "Aggregate Reasoning Tokens (Thousands — Lower Is Better)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Tokens (K)" 0 --> 350
    bar [323.3, 137.3]
```

```mermaid
xychart-beta
    title "Aggregate Wall-Clock Time (Minutes, Incl. Sidecar CPU Overhead)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Minutes" 0 --> 110
    bar [101.8, 81.7]
```

| Aggregate Metric (5 Paired Tasks) | Laya OFF | Laya ON | Change (ON vs. OFF) |
| :--- | ---: | ---: | ---: |
| **Official resolved rate** | `2 / 5 (40.0%)` | **`4 / 5 (80.0%)`** | **+2 tasks / +40 pp** |
| **Total wall-clock time** | `101.8 min` | **`81.7 min`** | **−19.7%** |
| **Reasoning (thinking) tokens** | `323,293` | **`137,250`** | **−57.5%** |
| **Cumulative prompt tokens** | `12.10M` | `13.41M` | `+10.8%` |
| **Model requests** | `273` | `299` | `+9.5%` |

**Per-task outcomes:** `openai-agents-js` PASS/PASS · `less.js` FAIL/PASS · `preact` FAIL/PASS · `base-ui` FAIL/FAIL · `adm-zip` PASS/PASS.

---

## Quick Start

### 1. Install from Source

```bash
git clone https://github.com/Kingphoenix666/LAPO.git
cd LAPO
pip install -e .
```

Or install a prebuilt `.whl` directly from [GitHub Releases](https://github.com/Kingphoenix666/LAPO/releases/tag/v1.6.0).

### 2. Launch LAPO

```bash
lapo                  # Launches Desktop GUI (or double-click `run_windows.bat` on Windows)
```

### 3. Optional: Enable MCP Server &amp; TeamHub Host (`.venv_mcp`)

```powershell
# Create isolated Python 3.11+ environment for official MCP SDK v2
py -3.11 -m venv .venv_mcp
.\.venv_mcp\Scripts\pip.exe install -r tools\mcp_server\requirements.txt
```

Then in **LAPO Desktop → Settings → Team Hub**:
1. Check **Enable TeamHub Host Mode** + **Auto-TLS 1.3 (ECDSA P-256 + SHA-256 Pinning)** and click **Ensure Cert**.
2. Start the MCP server in **Settings → MCP &amp; State**.
3. Generate a single-use `lapo-invite://v1?...` code and share it privately with a teammate.
4. On the teammate's LAPO Desktop (**Settings → Team Hub**): paste the Invite Code → **Pair &amp; Save Token to Vault** → click **Start Assisting Host (AI Helper)**.

### 4. Optional: Install the VS Code Extension

```powershell
code --install-extension lapo-vscode-1.6.0.vsix --force
```

Press `Ctrl+Shift+P` → **`LAPO: Pair with TeamHub Host (Invite URI)`** to connect over pinned TLS 1.3 (or **`LAPO: Connect to Server`** for local HTTP).

### 5. Optional: Isolated Laya CPU Sidecar (`.venv_laya`)

```powershell
py -3.11 -m venv .venv_laya
.\.venv_laya\Scripts\pip.exe install -r tools\laya_sidecar\requirements.txt
```

Configure in **Settings → Laya Supervision → Auto-Detect Local LAPO Sidecar Paths** (`disabled` / `shadow` / `active`).

### 6. Run Verification &amp; Smoke Suites

```bash
pytest -q                                         # Full 479-test regression suite
python -m tools.team_smoke                        # 12/12 TeamHub TLS 1.3 & Multi-AI scenarios
python -m tools.team_smoke --mode host-subprocess # 5/5 Real uvicorn TeamHost checks
python -m tools.observer_smoke --mode mock        # 9/9 Multi-Agent Observer fault-injection suite
```

---

## Key Configuration &amp; Workspace Layout

<details>
<summary><strong>Runtime Configuration Reference (<code>RuntimeConfig</code>) &amp; <code>.orchestrator/</code> Layout</strong></summary>

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `context_setting` | `"auto"` | Auto-detected engine context ceiling or explicit token budget (`64K`, `256K`, `512K`). |
| `compaction_threshold_pct` | `0.75` | Triggers full conversation compaction at 75% of ceiling. |
| `write_compaction_min_chars` | `4000` | Condenses large `write_file` payloads in history into compact status receipts (hot-reloadable). |
| `large_file_rewrite_min_bytes` / `min_lines` | `15360` / `300` | Guards large files against full rewrites in favor of `multi_patch_file`. |
| `max_same_file_edits` / `max_read_probe_streak` | `4` / `6` | Anti-thrashing and read/probe stall guards. |
| `terminal.profile` | `"restricted"` | `restricted`, `approved_full_access`, or `trusted_full_access`. |
| `terminal.locked_file_policy` | `"auto_restore"` | `auto_restore`, `warn_only`, or `quarantine`. |
| `backup.periodic_interval_value` | `30` min | Periodic workspace snapshots alongside phase milestones. |
| `mcp.team_host_mode` / `auto_tls` | `false` / `true` | Enables TeamHub Host mode over ECDSA P-256 TLS 1.3 (disables legacy single-token auth). |

```text
<workspace>/
└── .orchestrator/                  # Or decoupled under <LAPO_DATA_DIR>/state/
    ├── project_settings.json       # Per-project runtime settings (zero secrets)
    ├── phase_execution_plan.json   # Phase goals, verification commands & status
    ├── locks.json                  # SHA-256 locked files owned by completed phases
    ├── journal.json                # Resumable conversation history
    ├── review_policy.json          # Multi-Agent Review & FindingArbiter policy
    ├── review_journal/             # Append-only ActivityJournal & immutable snapshots
    ├── review_room/                # Isolated findings, discussions & suggestions
    ├── usage.json                  # Token, KV cache & hardware telemetry ledger
    ├── backups/                    # Automatic per-file edit & milestone backups
    └── reports/                    # Phase verification & audit artifacts
```

</details>

<details>
<summary><strong>Historical Releases &amp; Benchmarks (v1.5.0, v1.4.8 Three-Config Benchmark, v1.4.3–v1.4.9)</strong></summary>

* **v1.5.0 — Laya CPU Supervision Layer:** Added optional loopback-only Laya sidecar (`disabled` / `shadow` / `active`), adaptive Qwen4 `reasoning_effort` mapping, PowerShell pre/post guard with caching &amp; clean-exit fast-skip, and Strata SSE keep-alive fix. Full details in [`docs/releases/v1.5.0.md`](docs/releases/v1.5.0.md) and [`docs/benchmarks/laya-validation.md`](docs/benchmarks/laya-validation.md).
* **v1.4.9 — Universal OpenAI-Compatible Transport:** Strict Strata probe isolation (LM Studio, Ollama, Bionic, vLLM, cloud APIs), endpoint-aware HTTP fail-fast &amp; narrow compatibility retries, SSE multi-tool hardening, and targeted credential redaction.
* **v1.4.8 — Qwen4 + Strata End-to-End Orchestration Benchmark (`N=1` per config):** Across 3 unattended 9-phase runs (`27/27` completed phases, `581` model requests, `752` tool calls, `0` errors/retries/compactions, `93.99%–95.57%` KV prefix reuse, `3,995,686` history characters compacted). Full archived deliverables, SHA-256 checksums, and caveats in [`examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md`](examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md).
* **v1.4.3–v1.4.7:** Strata `q4_lite` `reasoning_effort`, opt-in Qwen4 Thinking sampling profile, deterministic `seed`, read-only `lapo.benchmark_capture` &amp; `lapo.benchmark_artifacts`, `write_compaction_min_chars` hot-reload, and GitHub Actions CI. See [`CHANGELOG.md`](CHANGELOG.md) for the complete log.

</details>

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| **[Multi-Agent Review Guide (EN)](docs/MULTI_AGENT_REVIEW_GUIDE.md)** · **[فارسی](docs/MULTI_AGENT_REVIEW_GUIDE.fa.md)** | Complete guide to Review Room, Authority Modes, Vault keys, and configuration recipes. |
| **[TeamHub Smoke Test Guide](docs/TEAMHUB_SMOKE_TEST.md)** | Running `T1`–`T12` TLS 1.3 security, Phase C2, Remote AI Helper, subprocess, and live Host probes. |
| **[Observer Smoke Test Guide](docs/OBSERVER_SMOKE_TEST.md)** | Deterministic mock fault injection (`9/9`) and live Strata E2E (`E1`–`E8`) validation. |
| **[Laya Validation &amp; Benchmark Report](docs/benchmarks/laya-validation.md)** | Official SWE-bench Live A/B results, Flower &amp; OpsDesk experiments, and statistical disclosures. |
| **[v1.6.3 Flower Benchmark &amp; Hotfix Report](docs/benchmarks/flower-v1.6.3-huihui-qwen4.md)** | Live 9-phase 3D Flower run (`Huihui-Qwen4-35B-A3B` + Strata `0.2.38`/`0.1.89` + Laya `0.6.0`, `116.25 tok/s`, `96.59%` KV reuse, `65/65` tests) &amp; v1.6.3 hotfix verification. |
| **[TeamHub &amp; VS Code Architecture Decision](docs/LAPO_TEAM_VSCODE_ARCHITECTURE_DECISION.md)** | Security invariants and ADR for TLS 1.3 pinning, isolated sessions, leases, and 11-step promotion. |
| **[Security Policy](SECURITY.md)** | Threat model, credential vault isolation, and vulnerability disclosure. |

---

## Roadmap (Post-v1.6.0)

* **Remote Executor Session UI &amp; VS Code TeamHub Panel:** Direct Phase C2 isolated session creation and 11-step promotion approval workflows inside the VS Code sidebar.
* **Expanded Laya Calibration &amp; Multi-Trial Benchmarks (`N>1`):** Broader SWE-bench Live task coverage and fitted `auto` calibration bands for `task_supervision` and `powershell_pre`.
* **Automated Browser E2E Verification:** Optional Playwright-based runtime verification hooks for generated web applications.
