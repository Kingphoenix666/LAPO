# Phase 6 — Internal Observer Runner, Scheduler & Review Gate

## Scope and boundaries

Phase 6 adds an internal, provider-neutral Observer Runner for GPT and Gemini. It is an optional service inside LAPO; observers do not connect to the Executor conversation and do not receive workspace-write, terminal, phase-transition, rollback, or lock-management permissions.

The data path is:

1. LAPO commits a file change and records a stable ActivityJournal revision, content hash, bounded snapshot, diff, and observer-visible event.
2. The ReviewScheduler debounces committed changes and schedules a phase review. Token deltas and private reasoning events are ignored.
3. GPT and Gemini independently receive the same policy-filtered committed evidence package. Stage A findings remain isolated until both required independent passes are completed.
4. Stage B exposes the normalized findings to both reviewers for cross-review. Findings and messages are appended to the existing ReviewRoom.
5. The existing FindingArbiter evaluates findings and the existing ReviewLiveRequestBridge may enqueue one policy-approved Live Request. The Observer Runner never injects a prompt directly into the Executor.
6. The optional Phase Review Gate evaluates configured acceptance requirements before the existing verification, locking, snapshot, and phase-transition path proceeds.

Laya remains a separate local supervision component. The Observer Runner does not import Laya or Strata telemetry and uses the existing `requests` dependency.

## Safe defaults

The example policy intentionally ships with:

- `observer_runner.enabled: false`
- both provider profiles disabled
- `review_gate.mode: "off"`
- `live_request_policy.authority_mode: "user_only"`

Adding the new code therefore does not send source code to a cloud provider or change existing phase completion behavior. The user must explicitly configure credentials and enable the Runner.

## Configuration location

The runtime policy is stored outside the project workspace:

```text
<orchestrator_dir>/review_policy.json
```

Use the state directory shown by `lapo_get_status`. Merge the `observer_runner` and `review_gate` blocks from `examples/multi_agent_review_policy.example.json` into the existing `multi_agent_review` object. Do not replace the entire file: preserve the existing `review_room`, `observers`, and `live_request_policy` configuration.

Each provider needs:

- `enabled: true`
- `provider_type: "openai"` for GPT or `"gemini"` for Gemini
- a model name selected by the operator
- a provider API-key credential ID
- an optional provider base URL, timeout, retry ceiling, and output-token ceiling

The Runner requires both `observer:gpt` and `observer:gemini` to be enabled and permitted by the ReviewPolicy when independent-first review is enabled.

## Store provider keys in the LAPO vault

Provider keys belong only in the out-of-workspace `CredentialStore` bucket `provider_api_keys`. They are separate from MCP bearer tokens in `mcp_tokens`. Never place a real key in `review_policy.json`, project settings, a phase prompt, source control, or a terminal command argument.

From the LAPO project root, run one of these commands. Python prompts for the secret without echoing it:

```powershell
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-openai', getpass('OpenAI API key: '), actor='local_admin')"
python -c "from getpass import getpass; from lapo.mcp.credentials import CredentialStore; CredentialStore().set_secret('provider_api_keys', 'observer-gemini', getpass('Gemini API key: '), actor='local_admin')"
```

Use the matching IDs in `credential_key_id`. To rotate a key, call `CredentialStore.rotate_secret("provider_api_keys", key_id, new_value)` from a local secure administrative workflow. Do not print the returned secret or store it in project files.

On Windows the existing vault uses DPAPI. The provider adapter reads an active key only when making a request; it does not persist the decrypted value.

## Provider network behavior

- OpenAI uses Chat Completions JSON mode with `max_completion_tokens`.
- Gemini uses the `generateContent` JSON response mode and sends the key through the `x-goog-api-key` header, not a query string.
- Public provider endpoints must use HTTPS. HTTP is accepted only for local/private-network endpoints.
- Timeouts and retry counts are bounded by validated settings.
- HTTP 401/403 and invalid request/schema errors are not retried. Rate limits, timeouts, and server-side errors may be retried within the configured cap.
- If `RuntimeConfig.route_api_via_proxy` is enabled, the configured primary/fallback proxy must be reachable for remote endpoints; the adapter fails closed rather than silently bypassing the required proxy.
- Provider errors are redacted and isolated. An Observer outage must not stop the Executor. A required Review Gate may reject phase completion when the chosen policy requires an observer result.

## Scheduler and evidence package

The scheduler reacts to durable ActivityJournal file-commit events (including MCP-originated writes), verification results, and phase-completion proposals. A monotonic journal cursor polls commits that do not pass through the in-process EventBus. It coalesces rapid changes, applies a per-phase minimum interval (30 seconds by default), and maintains a bounded set of pending phases. Explicit phase-completion proposals may bypass the ordinary interval. It does not review every token or partial stream delta.

Evidence is limited to the globally newest committed revision per path, and that newest revision must belong to the active phase and current journal run. The Runner never falls back to older content when the latest revision is deleted or its snapshot is unavailable. Both observers receive the same intersected path scope. Sensitive paths, deleted files, revisions without a stored snapshot, and revisions without an observer-visible event are excluded. Each finding must cite a supplied revision ID, the exact SHA-256 hash, and a valid line range. LAPO revalidates the evidence when accepting the finding and again before any Live Request delivery.

The Runner does not store raw provider responses or private reasoning. Only validated findings, short sanitized summaries, and operational status are retained. Completed Cross-Review passes are checkpointed in the out-of-workspace `observer_runner_state.json` using only the run ID, phase, evidence digest, and per-observer completion flags. If one provider fails, a retry (including after restart) re-runs only the incomplete observer for the same unchanged evidence digest.

## Review Gate modes

Configure `multi_agent_review.review_gate.mode`:

| Mode | Completion behavior |
|---|---|
| `off` | No additional review gate; preserves the existing phase gate behavior. |
| `advisory` | Schedules a best-effort review and never blocks phase completion. |
| `required_findings_resolved` | Requires all required independent reviews to finish and all current findings at or above `min_severity` to be resolved or explicitly rejected through LAPO. Stale findings block completion. |
| `required_owner_review` | Requires the configured `owner_actor_id` (default `observer:gpt`) to finish an independent review, plus all required independent reviews. |
| `manual` | Requires a user approval from the Multi-Agent Review panel. The approval is bound to the current phase revision fingerprint and becomes stale if a file changes. |

The default remains `off`. Required modes are intentionally fail-closed if the Runner, ReviewRoom, or required independent review results are unavailable.

## Live Request authority

The Runner submits findings to ReviewRoom and asks the existing bridge to evaluate them. The default `user_only` policy records proposals for user authorization; it does not automatically deliver observer-originated requests. Do not enable automatic authority modes unless the desired ownership and delivery policy have been explicitly reviewed.

Even when an automatic authority mode is configured, the existing hard limits remain in force: one observer-originated request in flight per project, evidence freshness checks, anti-flood budgets, and safe-boundary delivery. Observers cannot write files or execute terminal commands.

## Verification

Run the new Phase 6 tests in the main environment:

```powershell
pytest -v tests/test_v160_phase6_observer_runner.py
pytest -v
```

Then run the MCP regression suite in the MCP environment, using the same interpreter/activation method used for the earlier Phase 1–5 checks:

```powershell
pytest -v tests/test_v160_mcp_stdio_e2e.py tests/test_v160_mcp_http_e2e.py tests/test_v160_phase1_credentials_identities.py tests/test_v160_phase2_activity_journal.py tests/test_v160_phase3_mcp_e2e.py
```

Operator-run results must be recorded separately from tests executed by an assistant. Do not mark Phase 6 verified until the targeted tests, full suite, and MCP regression suite pass in the intended environments.
