# LAPO v1.6.0 — Multi-Agent Review & Authority Controls Guide

> **Audience:** Operators, developers, and teams using LAPO's Multi-Agent Supervision system.  
> **Scope:** Complete guide to every setting in **LAPO Settings -> Multi-Agent Review**, every control in the **Multi-Agent Review** panel, Vault credential setup, and real-world configuration recipes.

---

## 1. How Multi-Agent Review Works (The Big Picture)

In LAPO v1.6.0, **Observers** (external MCP AI clients or internal API-backed models) can review the primary Executor's committed code changes without ever touching your files or terminal.

1. **Commit & Journal:** When the Executor writes or patches a file, LAPO records an immutable snapshot, SHA-256 hash, and diff in the out-of-workspace `ActivityJournal`.
2. **Independent-First Review (Stage A):** Each required observer inspects the exact same committed evidence independently. Until all required observers finish, no observer can see another observer's findings (preventing groupthink).
3. **Cross-Review (Stage B):** Once all required observers finish Stage A, the `ReviewRoom` unlocks cross-review so observers can confirm, refine, or challenge each other's findings.
4. **Arbitration (`FindingArbiter`):** LAPO merges duplicate findings, flags conflicts between observers, verifies that cited files have not changed since review, and applies your **Authority Mode**.
5. **Safe Delivery (`ReviewLiveRequestBridge`):** If approved by policy (or by you manually), a single structured fix request is queued for the Executor at a safe boundary. Observers **never** write files, run shell commands, or inject raw prompts directly.

> **Note:** Multi-Agent Review is completely independent from **Laya Supervision** (which is a local intent/effort routing layer).

---

## 2. Settings Reference (`LAPO Settings -> Multi-Agent Review`)

All settings in this tab are saved to:
```text
<LAPO State Dir>/review_policy.json
```
API keys and tokens are **never** stored in `review_policy.json`; they live in LAPO's encrypted out-of-workspace Vault (`<LAPO_DATA_DIR>/credentials/vault.json`, protected with DPAPI on Windows).

---

### A. Authority, Delivery & Phase Review Gate

#### 1. Authority Mode (`live_request_policy.authority_mode`)
Controls **who** is allowed to turn observer findings into an actionable Live Request for the Executor.

| Mode | Behavior | Best For |
|---|---|---|
| `user_only` *(default)* | Observers submit findings, and LAPO records proposals, but **nothing is ever auto-delivered**. You must review and manually click **Approve Selected**. | Maximum safety; initial testing. |
| `manual_approval` | Same safe human-in-the-loop workflow as `user_only`, explicitly designed for reviewing every proposal in the UI/CLI before delivery. | Daily interactive development where you want full approval control. |
| `single_owner` | Only findings from the **Primary Owner** (e.g., `observer:gpt`) can be auto-queued as Live Requests. Other observers remain advisory. | When you trust one lead reviewer model above others. |
| `primary_with_fallback` | The **Primary Owner** leads; if the primary has no findings or is unavailable, the **Fallback Owner** (e.g., `observer:gemini`) can authorize delivery. | High reliability when using two API providers. |
| `consensus` | Auto-queues a fix **only** when multiple observers agree on the same root cause (and no observer disagrees). Conflicts escalate to you (`needs_user_decision`). | Reducing false positives with 2+ models. |
| `coordinator_only` | Only a designated coordinator/admin actor can authorize automatic delivery. | Custom orchestration pipelines. |
| `disabled` | Disables observer-to-Executor Live Request arbitration completely (observers can still read and log findings in the Review Room). | Read-only auditing. |

---

#### 2. Delivery Policy (`live_request_policy.delivery_policy`)
Controls **when** an approved Live Request is handed to the Executor.

| Policy | When It Delivers |
|---|---|
| `safe_tool_boundary` *(default)* | At the next clean boundary between tool calls, without interrupting a partial edit. |
| `after_current_turn` | Right after the Executor finishes its current reasoning/response turn. |
| `before_phase_completion` | Batched and delivered right before the phase tries to close. |
| `manual` | Held in the queue until you explicitly trigger delivery. |

---

#### 3. Review Gate (`review_gate.mode`)
Controls whether Multi-Agent Review can **block a phase from completing**.

| Mode | Completion Behavior |
|---|---|
| `off` *(default)* | No review gate; phase completion works exactly like standard LAPO. |
| `advisory` | Schedules a best-effort review, shows findings, and **never blocks** phase completion. |
| `required_findings_resolved` | Blocks phase completion until all required observers finish **and** all findings at or above the configured severity are resolved or explicitly rejected by you. |
| `required_owner_review` | Blocks phase completion until the **Gate Owner** (plus required observers) completes an independent review of the latest committed files. |
| `manual` | Blocks phase completion until you click **Approve Phase Gate** in the Multi-Agent Review panel. If any file changes afterward, the approval automatically expires. |

---

#### 4. Owner Fields
Use actor IDs in the format `observer:<id>` (e.g., `observer:gpt`, `observer:gemini`, `observer:deepseek`):
* **Primary Owner:** Used by `single_owner` and `primary_with_fallback`.
* **Fallback Owner:** Used by `primary_with_fallback` if Primary Owner does not act.
* **Gate Owner:** Used by `required_owner_review` (if left blank, defaults to the first required observer).

---

### B. Observers & Internal Runner (Any N Models)

LAPO v1.6.0 supports **any number of observers** (2, 3, 4+ models) in two modes:

1. **MCP-Only (`Mode = MCP-Only`):** An external AI client (e.g., ChatGPT, Claude, Gemini, Cursor, or a custom MCP agent) connects to LAPO's MCP server using a bearer token from the `mcp_tokens` Vault bucket. No provider API key is needed in LAPO.
2. **Internal Runner (`Mode = Internal Runner`):** LAPO automatically calls the model's API in the background whenever files are committed (debounced). Uses an API key stored in the `provider_api_keys` Vault bucket.

#### Checkboxes
* **Enable automatic internal Observer Runner:** Master switch for LAPO's built-in background reviewer. When unchecked, LAPO never sends code to any external LLM API automatically.
* **Require Independent-First review before Cross-Review:** Keeps Stage A isolated until every observer marked `Required = Yes` finishes reviewing the current file revision digest.

#### Observer Table & Buttons
* **`+ Add Observer` / `Edit Selected`:** Opens the observer editor:
  * **Observer ID:** Short name like `gpt`, `gemini`, `claude`, `deepseek`, or `qwen_local` (saved as `observer:<id>`).
  * **Required for Independent-First Review Stage:** Whether this observer must finish Stage A before Cross-Review unlocks.
  * **Enable in Internal API Runner:** Check for automatic API calls; uncheck for external MCP-Only clients.
  * **Provider Type:**
    * `openai` — OpenAI Chat Completions API (JSON mode).
    * `gemini` — Google Gemini `generateContent` API (JSON mode).
    * `openai_compatible` — Any OpenAI-compatible API (DeepSeek, OpenRouter, vLLM, Ollama, LM Studio).
  * **Model Name:** Exact model identifier (e.g., `gpt-4o`, `gemini-2.5-pro`, `deepseek-reasoner`, `qwen2.5-coder:32b`).
  * **Vault Key ID:** The logical key name stored in LAPO's Vault (e.g., `observer-openai`). **Never paste a raw API key here.**
  * **Base URL (Optional):** Custom endpoint for `openai_compatible` or proxies (e.g., `https://api.deepseek.com/v1` or your local Ollama/LM Studio endpoint `<local-host>:11434/v1`). Public endpoints must use HTTPS; HTTP is allowed only for local/private networks.
* **`Toggle Required`:** Quickly flips `Required` between `Yes` and `No`.
* **`Remove`:** Deletes the selected observer from the policy.

---

## 3. Main Panel Reference (`Multi-Agent Review` Tab)

| Control | What It Does |
|---|---|
| **Refresh** | Reloads the latest status, observer completion state, and proposals from disk. |
| **Evaluate Now** | Runs `FindingArbiter` immediately on current Review Room findings to generate or update proposals. |
| **Run Review Now** | Manually triggers an immediate Internal Observer Runner cycle for the active phase (bypasses debounce). |
| **Pause Observers / Resume Observers** | Temporarily pauses or resumes observer Live Request delivery without changing your saved policy. |
| **Settings...** | Opens `LAPO Settings` directly to the **Multi-Agent Review** tab. |
| **Proposals & Conflicts Table** | Displays merged findings, conflicts (`needs_user_decision`), severity, participating observers, and status. |
| **Approve Selected / Reject Selected** | Approves a proposal (queuing it for the Executor at the configured Delivery boundary) or rejects it. |
| **Approve Phase Gate** | Grants manual approval for the current phase when `Review Gate = manual` (bound to the current file revision fingerprint). |

---

## 4. Storing Credentials in the Encrypted Vault

Never put API keys or tokens in `review_policy.json`. Store them once in LAPO's out-of-workspace Vault:

### For Internal API Runner (`provider_api_keys` bucket)
Run in PowerShell/Terminal from your LAPO directory (input is hidden):

```powershell
# OpenAI key
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-openai', getpass('OpenAI API Key: '), actor='local_admin')"

# Gemini key
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-gemini', getpass('Gemini API Key: '), actor='local_admin')"

# OpenAI-compatible key (e.g., DeepSeek or a placeholder for local Ollama/LM Studio)
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-deepseek', getpass('DeepSeek API Key: '), actor='local_admin')"
```

Then enter `observer-openai`, `observer-gemini`, or `observer-deepseek` in the **Vault Key ID** field in Settings.

---

## 5. Practical Configuration Recipes (Step-by-Step Examples)

### Recipe 1: Safe Interactive Review with GPT + Gemini (Recommended Start)
**Goal:** GPT and Gemini automatically review every committed change, discuss findings, and show proposals in the UI — but **you** approve every fix before the Executor touches the code.

1. Store `observer-openai` and `observer-gemini` in the Vault (Section 4).
2. Open **Settings... -> Multi-Agent Review**:
   * **Authority Mode:** `manual_approval`
   * **Delivery:** `safe_tool_boundary`
   * **Review Gate:** `advisory`
   * Check **Enable automatic internal Observer Runner**
   * Check **Require Independent-First review before Cross-Review**
3. Edit `observer:gpt`:
   * Required: `Yes` | Internal Runner: `Checked`
   * Provider: `openai` | Model: `gpt-4o` | Vault Key ID: `observer-openai`
4. Edit `observer:gemini`:
   * Required: `Yes` | Internal Runner: `Checked`
   * Provider: `gemini` | Model: `gemini-2.5-pro` | Vault Key ID: `observer-gemini`
5. Click **Apply & Save**.
6. During a run, inspect proposals in the **Multi-Agent Review** tab and click **Approve Selected** on the ones you want the Executor to fix.

---

### Recipe 2: External MCP Observers Only (Zero API Keys)
**Goal:** Connect external MCP clients (e.g., Claude Desktop, ChatGPT, or Gemini via MCP) to review your workspace without paying for extra API calls.

1. Leave **Enable automatic internal Observer Runner** **unchecked**.
2. Set **Authority Mode:** `user_only` (or `manual_approval`), **Review Gate:** `off` (or `manual`).
3. Keep `observer:gpt` and `observer:gemini` (or add `observer:claude`) with **Internal Runner unchecked** (`Mode = MCP-Only`).
4. Issue read-only observer bearer tokens in the `mcp_tokens` Vault bucket and connect your external MCP clients to LAPO's Streamable HTTP MCP server.
5. Click **Evaluate Now** whenever external observers submit findings.

---

### Recipe 3: 3-Model Strict Quality Gate (GPT + Gemini + DeepSeek / Local LLM)
**Goal:** Require 3 independent models to review code, auto-queue fixes only when they reach **consensus**, and block phase completion until all high/critical findings are resolved.

1. Store Vault keys: `observer-openai`, `observer-gemini`, and `observer-deepseek` (or `observer-local` with a non-empty placeholder for Ollama/LM Studio).
2. Open **Settings... -> Multi-Agent Review**:
   * **Authority Mode:** `consensus`
   * **Delivery:** `safe_tool_boundary`
   * **Review Gate:** `required_findings_resolved`
   * Check **Enable automatic internal Observer Runner** and **Require Independent-First**.
3. Configure `observer:gpt` (`openai`) and `observer:gemini` (`gemini`) as in Recipe 1.
4. Click **`+ Add Observer`**:
   * Observer ID: `deepseek` (or `qwen_local`)
   * Required: `Yes` | Internal Runner: `Checked`
   * Provider: `openai_compatible`
   * Model: `deepseek-reasoner` (or `qwen2.5-coder:32b`)
   * Vault Key ID: `observer-deepseek` (or `observer-local`)
   * Base URL: `https://api.deepseek.com/v1` (or your local Ollama/LM Studio `/v1` URL)
5. Click **Apply & Save**.

---

### Recipe 4: Lead Reviewer + Backup (`primary_with_fallback`)
**Goal:** `observer:gpt` is your lead reviewer and can auto-queue fixes; if GPT is rate-limited or offline, `observer:gemini` takes over automatically.

1. Set **Authority Mode:** `primary_with_fallback`
2. Set **Primary Owner:** `observer:gpt`
3. Set **Fallback Owner:** `observer:gemini`
4. Set **Review Gate:** `required_owner_review` and **Gate Owner:** `observer:gpt` (or leave `advisory` if you don't want outages to block phase completion).
5. Enable both providers in the Internal Runner and click **Apply & Save**.

---

## 6. CLI Equivalents

You can inspect and control everything from the terminal as well:

```powershell
# Check current policy, runner status, and proposals
lapo review status

# List pending proposals and conflicts
lapo review proposals

# Run arbitration manually
lapo review evaluate

# Approve or reject a specific proposal
lapo review approve <PROPOSAL_ID>
lapo review reject <PROPOSAL_ID> --reason "False positive"

# Pause / Resume observer delivery
lapo review pause
lapo review resume
```
