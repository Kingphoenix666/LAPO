# LAPO Multi-Agent Observer Smoke Test & Local Fault-Injection Simulator

Testing a multi-agent code review pipeline against external free-tier APIs is slow, non-deterministic, and routinely disrupted by upstream `429` rate limits, `404` deprecated model IDs, or `403` credit restrictions.

`tools/observer_smoke` provides a **zero-dependency, localhost OpenAI-compatible Mock Observer Server** and an **end-to-end smoke test suite** that exercise the **unmodified LAPO review stack** over real HTTP without spending API credits or touching `lapo/` core source files.

## Architecture

```text
LAPO Unmodified Core
  ProjectOrchestrator
    └─ PhaseReviewGate  <──>  ReviewLiveRequestBridge (FindingArbiter + LiveRequestManager)
         └─ ObserverRunner  ──>  OpenAIObserverProvider (real HTTP, retries, JSON parser)
                                        │
                                        ▼  POST /v1/chat/completions & GET /v1/models
                            tools/observer_smoke/mock_server.py
                            (Localhost Loopback OpenAI-Compatible Simulator)
```

## 1. Run the Automated End-to-End Smoke Suite (CI / Local, ~$0, ~3s)

Runs all **9 deterministic multi-agent & chaos scenarios** over real localhost HTTP:

```bash
# CLI summary table
python -m tools.observer_smoke

# GitHub-flavored Markdown report (ready to paste into PRs / release notes)
python -m tools.observer_smoke --markdown

# Pytest integration
pytest tests/test_observer_smoke_simulation.py -v
```

### Verified Scenarios

| ID | Scenario | What It Verifies |
| --- | --- | --- |
| `S1` | Catalog Discovery | `fetch_provider_models()` reads `/v1/models` and detects `context_length` (`128K`) via API. |
| `S2` | Clean Phase Auto-Approve | 3 observers complete Independent Review -> Cross-Review -> `PhaseReviewGate` auto-approval. |
| `S3` | Defect -> Live Request -> Fix Loop | Evidence-bound `HIGH` finding -> `FindingArbiter` enqueues `Live Request` -> Executor commits fix -> Delta re-review auto-approves. |
| `S4` | Transient `HTTP 429` Auto-Retry | First attempt returns `429` (`Retry-After`); `OpenAIObserverProvider` retries automatically and finishes with 0 waivers. |
| `S5` | Majority Quorum Fault Tolerance | Non-lead observer fails with `404`, `403`, malformed non-JSON prose, or `finish_reason="length"` truncation -> Quorum (`2/3 + Lead OK`) waives it and opens Cross-Review. |
| `S6` | Lead Reviewer Fail-Closed | Lead Reviewer fails (`429`) -> Independent Review is held (`independent_review_pending`); gate refuses blind approval and escalates to Owner. |
| `S7` | Active Review Deadline Extension | Slow observer runs longer than initial `approval_timeout_s` -> Gate detects active `ObserverRunner` and extends deadline instead of falsely timing out. |
| `S8` | Outage Auto-Pause -> Auto-Resume | Full `500` outage triggers timeout escalation & `Auto-pause`; once providers recover and finish review, `Orchestrator` clears escalation and **auto-resumes**. |
| `S9` | Scratch Filter + Conflict Detection | `.tmp-phase2-check.mjs` is ignored (0 HTTP calls); opposing peer `recommended_change` directives trigger `FindingArbiter` conflict escalation (`needs_user_decision`). |

## 2. Interactive Local Testing with LAPO Desktop (No Paid APIs Required)

You can pair your local Executor model (e.g., Strata / LM Studio / Ollama) with deterministic simulated observers directly inside **LAPO Desktop**:

```bash
python -m tools.observer_smoke serve --port 8787
```

Then in **LAPO Desktop**:
1. Open **Settings -> Multi-Agent Review -> Add / Fetch Models**.
2. Enter the loopback Base URL printed on startup (port `8787`, `/v1` path) and leave **API Key** blank (loopback endpoints automatically bypass external proxies and store `local-no-key`).
3. Click **Save Key & Fetch Models** and pick any combination of simulated personas:
   - **Clean team:** `sim-lead-clean`, `sim-reviewer-clean`, `sim-reviewer-clean-2`
   - **Real fix-loop test:** `sim-lead-defect-once` (raises a contract-valid finding whenever a committed file contains `SIM_DEFECT` or `TODO_FIX`, then approves once fixed)
   - **Chaos / resilience test:** `sim-flaky-429-recover`, `sim-not-found-404`, `sim-forbidden-403`, `sim-malformed-json`, `sim-truncated-length`, `sim-slow-reviewer`, `sim-conflict-disagree`
4. Start any multi-phase project and observe the complete Independent -> Cross-Review -> Gate lifecycle locally.

### Live Mid-Run Fault Injection (Admin Endpoints)

While `serve` is running, you can inject or clear faults mid-flight without restarting LAPO:

```bash
# Inspect request telemetry
curl http://localhost:8787/health

# Force sim-lead-clean into HTTP 500 outage mid-run
curl -X POST http://localhost:8787/admin/override -H "Content-Type: application/json" \
  -d '{"model":"sim-lead-clean","behavior":"always_500"}'

# Restore sim-lead-clean to healthy behavior
curl -X POST http://localhost:8787/admin/override -H "Content-Type: application/json" \
  -d '{"model":"sim-lead-clean","clear":true}'
```

## 3. Pre-Flight Health Check for Real Upstream Providers (`--mode live`)

Before starting a real multi-phase run with NVIDIA NIM, OpenRouter, or custom routers, verify in seconds which configured models are actually responding with valid JSON and whether each Laya tier has a working quorum:

```bash
python -m tools.observer_smoke --mode live --workspace "E:\LAPO_LAYA_GAME\Workspace"
```

This uses LAPO's encrypted `CredentialStore` and configured proxy routes, never prints API keys, and reports per-observer status (`OK` / `429` / `404` / `403` / `network_error`), latency, and per-tier (`SIMPLE` / `NORMAL` / `COMPLEX` / `CRITICAL`) quorum readiness.

## 4. Automated 8-Scenario Real-Strata End-to-End Suite (`--mode strata-e2e`)

Runs all 8 interactive scenarios (`E1`–`E8`) sequentially in headless terminal mode against your live local Strata LLM server + the in-process `MockObserverServer`, writing isolated workspaces, per-scenario timestamped logs, and `summary.json` / `summary.md`:

- `E1`: Clean 2-Phase Run + Transient `HTTP 429` Auto-Retry
- `E2`: Majority Quorum (`2/3`) Waives Faulty Non-Lead `HTTP 404`
- `E3`: Slow Lead Reviewer (`8s/stage`) Extends `10s` Phase Gate Deadline
- `E4`: Defect Marker (`SIM_DEFECT`) -> `Live Request` -> Strata Fix -> Delta Re-Review Auto-Approve
- `E5`: Cross-Review Opposing Recommendations -> `FindingArbiter` Conflict Escalation (`needs_user_decision`)
- `E6`: Lead Outage (`HTTP 500`) -> `Auto-Pause` -> Provider Recovery -> `Auto-Resume` -> Finish
- `E7`: Blind `Live Request` at Phase Gate -> Strata Creates `live_request.txt='true'` -> Delta Auto-Approve
- `E8`: Anti-Loop Cycle Limit (`max_review_cycles=1`) -> `REVIEW_CYCLE_LIMIT_ESCALATED_TO_OWNER` + `Auto-Pause`

```bash
# Run all 8 scenarios (auto-detects active model loaded in Strata)
python -m tools.observer_smoke --mode strata-e2e --work-root "H:\TEST_FOLDER_LAPO\SMOKE_TESTS"

# Run a subset (e.g. Blind Live Request + Anti-Loop Cycle Limit)
python -m tools.observer_smoke --mode strata-e2e --only E7 E8 --work-root "H:\TEST_FOLDER_LAPO\SMOKE_TESTS"
```

