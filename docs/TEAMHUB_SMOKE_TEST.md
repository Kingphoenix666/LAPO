# LAPO TeamHub Local TLS 1.3 & Multi-Client Security Smoke Test

`tools/team_smoke` validates **LAPO TeamHub** (Phase C1 Auto-TLS 1.3, certificate fingerprint pinning, single-use invites, RBAC, immediate revocation, IP allowlist, LLM egress policies, and Phase C2 isolated sessions, fencing leases, 11-step promotion, and one-way read-only Pull Mirror) over **real localhost TCP + TLS 1.3 sockets** — without modifying any file in `lapo/` or touching your real workspaces or Credential Vault.

## Architecture

```text
PinnedTlsHttpClient / pair_with_team_host (Real TLS 1.3 + SHA-256 Pinning)
          │
          ▼  Real OS TCP + ECDSA P-256 TLS 1.3 Handshake
BearerTokenAuthMiddleware -> ActivitySseRouter -> TeamHubManager / SessionManager / PromotionService / PullMirrorService
(100% Unmodified LAPO Core, isolated temp CredentialStore & TeamHub state)
```

## 1. Fast Deterministic TLS 1.3 Security Suite (`--mode sim`, ~2–3s)

Runs all **10 live TLS 1.3 security & concurrency scenarios** with zero external dependencies:

```bash
# CLI summary table
python -m tools.team_smoke

# GitHub-flavored Markdown report (ready for PRs / release notes)
python -m tools.team_smoke --markdown

# Pytest integration
pytest tests/test_team_smoke_simulation.py -v
```

### Verified Scenarios (`T1`–`T10`)

| ID | Scenario | What It Verifies |
| --- | --- | --- |
| `T1` | Auto-TLS 1.3 + Pinning + Zero-Leak + Rotation | Generates ECDSA P-256 cert, verifies TLS 1.3 handshake + deterministic SHA-256 DER pin, proves `TlsPinMismatchError` leaks **0 HTTP/credential bytes**, and verifies cert rotation immediately invalidates old pins. |
| `T2` | Wrong / Malformed / Legacy Tokens + Proxy Spoof | Wrong Bearer (`401`), Basic auth (`401`), Legacy single token (`401`, `SEC-IDENT-02`), and spoofed `X-Forwarded-For` / `X-Real-IP` / `Forwarded` headers (`401`) all fail closed; direct Local Owner succeeds (`200`). |
| `T3` | Single-Use Invite Lifecycle | `lapo-invite://v1` never stores raw `pairing_token` on disk; blocks non-observer invites (`400`), wrong token (`403`), tampered pin (`TlsPinMismatchError`), replay (`invite_already_used`), revoked (`invite_revoked`), and expired (`invite_expired`). |
| `T4` | Immediate Revocation (HTTP + SSE) | Host revokes a paired device over TLS 1.3 -> scrubs encrypted Vault, immediately terminates active `/events` SSE stream with `event: revoked`, and blocks next HTTP request with `401`. |
| `T5` | IP Allowlist & Transport Security Guards | Disallowed peer IP blocked with `403`; plaintext LAN TeamHost and misconfigured `--behind-tls-proxy` fail closed (`ValueError`). |
| `T6` | RBAC & Workspace Isolation | Scoped remote Observer sees only assigned workspaces and is blocked (`403`) on all 7 admin/mutating endpoints (`members`, `invites`, `revoke`, `workspaces`, `settings`, `prompt/run`, `sessions`). |
| `T7` | LLM Data Egress Policy Matrix | Enforces `local_only`, `lan_private`, and `any` endpoint validation rules. |
| `T8` | Phase C2 Over Live TLS 1.3 | Isolated session blocks `.env` & path traversal (`403`), leaves Canonical untouched until independent hash-bound Owner approval + valid monotonic `fencing_token` commit (`COMMITTED`). |
| `T9` | Opt-In One-Way Read-Only Pull Mirror | Disabled by default (`403`); when enabled, filters `.env`, aborts on tampered blob (`MirrorIntegrityError`) before disk write, and writes `.lapo_mirror_readonly.json` (`writable=False`). |
| `T10` | Concurrent Multi-Client + Attackers | 12 concurrent TLS 1.3 workers (Owner + 3 paired observers + bad-token & bad-pin attackers) complete cleanly with 3/3 `connected` presence and 0 crashes. |
| `T11` | Remote AI Helper Assists Host + LLM Egress Block | Paired member runs `TeamClientHelper` with their own local AI model over TLS 1.3: verifies `local_only` blocks cloud endpoints, fetches Host revision, submits evidence-bound finding + suggestion, and enqueues a real `Live Request` for the Host Executor. |
| `T12` | Multi-Member AI Helpers 2/2 Consensus | Two independent remote members run `TeamClientHelper` with separate local AI models over TLS 1.3: Host holds at 1/2 and enqueues the consensus `Live Request` immediately at 2/2 with both devices `connected`. |

## 2. Real Subprocess Host Smoke (`--mode host-subprocess`)

Spawns the **actual** `lapo.mcp --team-host --auto-tls --local-owner-auto-admin --enable-pull-mirror` uvicorn server inside a completely isolated temporary `LAPO_DATA_DIR` (using `.venv_mcp`) and runs 5 live end-to-end checks (`H1`–`H5`) against the real server process:

```bash
python -m tools.team_smoke --mode host-subprocess
```

## 3. Live Probe Against Your Running LAPO Desktop Host (`--mode live`)

When you enable **TeamHub Host Mode + Auto-TLS** in LAPO Desktop and want to verify your live Host (from the same machine or a LAN peer):

```bash
# Check TLS 1.3, cert pin enforcement, /healthz, wrong-token 401, and proxy-spoof 401
python -m tools.team_smoke --mode live --host 127.0.0.1 --port 8765

# Optional: also verify a real single-use invite end-to-end (pairs into a throwaway temp vault)
python -m tools.team_smoke --mode live --invite "lapo-invite://v1?data=..."
```
