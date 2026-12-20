# LAPO for VS Code (`vscode-extension/`)

Thin TypeScript VS Code client for **LAPO — Local AI Project Orchestrator** (Python Core MCP Contract `1.0` & `1.1`).

## Architecture & Security Guarantees

* **Zero Core Duplication:** All phase orchestration, file locking, verification checks, backups, activity journaling, review arbitration, and policy enforcement execute exclusively in LAPO Python Core.
* **SecretStorage Only:** Bearer tokens are stored in OS-backed VS Code `SecretStorage` (`LAPO: Set Bearer Token`) and never written to `settings.json`, workspace files, logs, or Webview DOM.
* **Hardened Webview:** Strict nonce-based Content Security Policy (`default-src 'none'`, `connect-src 'none'`, zero external scripts/CDNs) and closed-schema inbound message validation.
* **Workspace Trust:** Untrusted workspaces operate strictly in read-only inspection mode. All checks, live requests, review approvals, and execution commands require both Workspace Trust and server-side principal permissions.
* **Native IDE Ergonomics:**
  * Native TreeViews for **Phase Plan**, **SHA-256 File Locks & Repair Queue**, and **Multi-Agent Review**.
  * Native side-by-side VS Code Diff Editor (`lapo-rev://`) for committed `ActivityJournal` revisions.
  * Live `/events` SSE Activity Feed with `Last-Event-ID` cursor reconnect, deduplication, `resync_required`, live token revocation handling, and visual separation of `session` vs `canonical` scope.

## Build, Test & Package (`.vsix`)

```powershell
cd vscode-extension
npm install
npm run typecheck
npm test
npm run build
```

To package an installable `.vsix` (requires `@vscode/vsce`):

```powershell
npx @vscode/vsce package
```

## Quick Connect

1. Start LAPO's MCP HTTP server (from LAPO Desktop GUI -> MCP tab, or `.venv_mcp` CLI).
2. In VS Code, open Command Palette -> **`LAPO: Set Bearer Token (SecretStorage)`** and paste your identity token.
3. Configure `lapo.serverHost` / `lapo.serverPort` / `lapo.serverScheme` if non-default.
4. Run **`LAPO: Connect to Server`** (or click the **LAPO** status bar indicator).
