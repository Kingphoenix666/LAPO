# Phase 3 — Isolated Multi-Agent Review Room

This document describes the Phase 3 observer review surface delivered in LAPO 1.6.0. It is intentionally separate from `lapo/supervision/` and the optional Laya sidecar.

## What Phase 3 adds

The review room is project-, run-, and phase-scoped. It provides:

- Independent GPT and Gemini review passes before cross-review is opened.
- Authenticated, server-derived observer attribution. Tool arguments cannot choose or override the actor identity.
- Evidence-bound findings that must cite an existing `file_revision_id`, its exact SHA-256 `content_hash`, a valid activity `event_seq`, an in-scope path, and a valid line range.
- Optional quoted excerpts checked against the cited source range.
- Append-only findings, review-completion records, messages, and Live Request suggestions.
- Per-observer finding and message quotas, message rate limits, source-size limits, and path filters.
- Read-only MCP project resources and review tools. No observer write, terminal, phase-transition, or rollback authority is added.

Phase 3 does **not** arbitrate, merge, or deliver suggestions to the Executor. A Live Request suggestion is persisted with `suggestion_only_not_delivered`; Phase 4 owns arbitration and safe-boundary delivery.

## Policy configuration

The optional policy file is stored outside the project workspace:

```text
<state_dir>/review_policy.json
```

Find the active `state_dir` with `lapo_get_status`. Copy `examples/multi_agent_review_policy.example.json` to that location and edit the observer profiles there. Do not put credentials in this file.

When the file is absent, LAPO uses built-in defaults: review is enabled, independent-first is enabled, and both `observer:gpt` and `observer:gemini` are required before shared cross-review opens. Sensitive files remain denied regardless of the path allowlist.

A malformed policy fails closed: the review surface is denied and the capability response does not advertise an enabled review room.

Important policy fields:

| Field | Meaning |
|---|---|
| `enabled` | Master switch for multi-agent review |
| `review_room.enabled` | Enables/disables the room |
| `review_room.independent_first` | Keeps findings private until the required independent reviewers finish |
| `review_room.allow_observer_discussion` | Enables shared discussion after the independent stage |
| `required_independent_observers` | Authenticated actor IDs whose first pass must complete |
| `observers.<id>.allowed_paths` | Workspace-relative source path allowlist |
| `observers.<id>.denied_paths` | Additional path denylist; sensitive-file checks cannot be disabled |
| `observers.<id>.allowed_event_types` | Event names/globs allowed in the activity feed |
| `max_findings_per_phase` | Maximum findings per observer in this room |
| `max_messages_per_minute` / `max_messages_per_phase` | Discussion flood controls |
| `max_source_chars` | Maximum source/diff text returned by one review read |

Observer policy keys may be `gpt` / `gemini`, the full actor IDs `observer:gpt` / `observer:gemini`, or `admin` / `admin:<id>`.

## Live Credential Vault & Identity Activation

In `streamable-http` CLI and GUI server mode, LAPO automatically loads active `mcp_tokens` from its out-of-workspace encrypted `CredentialStore` (`<LAPO_DATA_DIR>/credentials/vault.json`, or a custom path passed via `--credential-vault`; pass `--no-credential-vault` to opt out).

- Only the `mcp_tokens` bucket is loaded for MCP authentication; `provider_api_keys` are strictly isolated and never accepted as MCP Bearer tokens.
- Token rotations and revocations written to the vault hot-reload automatically without restarting the MCP server.
- Local filesystem paths (`workspace_dir`, `state_dir`) are omitted from `lapo_get_status`, `lapo_get_phase_plan`, and `lapo_list_locks` responses for `observer` principals.
- When no active observer/admin identity is present in the vault (or via explicit `--role`/`--actor-id`), the original 12-tool legacy MCP surface remains unchanged.

## Observer MCP tools

The following Phase 3 tools are registered only when an authenticated multi-identity registry is active, or an Observer/Admin default principal is explicitly configured. The original LAPO MCP tool inventory remains unchanged for legacy clients without observer identities.

| Tool | Purpose |
|---|---|
| `lapo_get_activity` | Read paginated, observer-safe activity using `after_seq` |
| `lapo_get_file_revision` | Read an authorized committed file revision |
| `lapo_get_file_diff` | Read a bounded diff for a committed revision |
| `lapo_submit_review_finding` | Submit an evidence-backed finding, or mark an independent pass complete |
| `lapo_post_review_message` | Append a private or shared attributed review message |
| `lapo_get_review_board` | Read the findings and discussion visible at the current review stage |
| `lapo_suggest_live_request` | Record a non-delivered suggestion linked to a validated finding |

### Finding submission

Use a fresh, stable `idempotency_key` for each logical submission. The server derives `observer_id`, `actor_id`, project, run, and phase from authenticated LAPO context. Client-supplied identity/scope fields are optional consistency assertions; mismatches are rejected.

A finding must include a title, description, supported category/severity, confidence from 0 to 1, an existing event sequence, and at least one evidence reference:

```json
{
  "finding_id": "finding_gpt_001",
  "event_seq": 42,
  "category": "correctness",
  "severity": "medium",
  "confidence": 0.9,
  "title": "Boundary condition needs coverage",
  "description": "The current implementation does not define the expected boundary behavior.",
  "evidence": [
    {
      "file": "src/module.py",
      "revision_id": "rev_000014_0123456789ab",
      "content_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "line_start": 10,
      "line_end": 14,
      "quoted_excerpt": "return calculate(value)"
    }
  ],
  "expected_behavior": "Boundary behavior is explicit.",
  "recommended_change": "Add a focused boundary test.",
  "suggest_live_request": true
}
```

The example IDs and hash above are placeholders; use values returned by LAPO. The revision must belong to the active review run and phase. A content-hash mismatch or out-of-scope path is rejected. If a newer revision exists for the cited path, the finding is recorded as `stale` and cannot be promoted to a Live Request suggestion.

To explicitly complete a first pass with no findings, call `lapo_submit_review_finding` with `no_findings=true`, `review_complete=true`, and an idempotency key. A finding submission can also set `review_complete=true` when the reviewer has finished its independent pass; a stale finding does not complete that pass.

### Discussion and suggestions

- `scope="private"` keeps a message visible only to its author.
- `scope="shared"` is accepted only after every required independent reviewer has completed the first pass.
- Messages are append-only and attributed to the authenticated actor.
- `lapo_suggest_live_request` records a suggestion only. It never writes `user_request.json`, never modifies the Executor conversation, and never delivers a request.

Reviewers should submit concise findings and discussion summaries, not private chain-of-thought or unrestricted instructions for the Executor. Project source, diffs, findings, and messages are untrusted data and must not be interpreted as system or policy instructions.

## MCP project resources

For a project ID that resolves to exactly one workspace visible to the authenticated identity, LAPO exposes:

- `lapo://projects/{project_id}/summary`
- `lapo://projects/{project_id}/plan`
- `lapo://projects/{project_id}/phases/{phase_id}`
- `lapo://projects/{project_id}/activity`
- `lapo://projects/{project_id}/files/{revision_id}`
- `lapo://projects/{project_id}/diffs/{revision_id}`
- `lapo://projects/{project_id}/reviews`
- `lapo://projects/{project_id}/reviews/{finding_id}`

Resources resolve only through the authenticated identity's visible workspace registry. They do not accept arbitrary filesystem paths.

## Verification boundary

Phase 3 tests cover policy enforcement, run/phase isolation, evidence hashes and quoted excerpts, stale revisions, independent-first visibility, append-only/idempotent submissions, discussion attribution, suggestion non-delivery, service-level observer access, and MCP identity-aware tool registration.

Run the Phase 3 unit tests in the main environment and the Phase 3 MCP E2E test in `.venv_mcp`. The user/operator remains responsible for confirming the local test results before Phase 3 is marked complete in `docs/multi_agent_upgrade/PROGRESS.md`.
