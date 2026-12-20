/**
 * Phase B2 Unit & Local HTTP/SSE Integration Tests (IDE-01 .. IDE-04).
 * Runs natively on Node.js (`node --test`) across Windows and Linux with zero display dependency.
 */

import * as assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";

import { LapoMcpClient, LapoMcpHttpError } from "../../src/connection/mcpClient";
import { IncompatibleContractError, negotiateContract } from "../../src/connection/negotiation";
import {
  TlsPinMismatchError,
  decodeTeamInviteUri,
  normalizeCertSha256,
  pairWithTeamHubHost,
} from "../../src/connection/pinnedHttp";
import { LapoSseClient } from "../../src/connection/sseClient";
import { CapabilitiesResponse, SseConnectionState } from "../../src/models/contract";
import { formatSafeError, redactSecrets, sanitizeUrlForDisplay } from "../../src/security/redaction";
import {
  buildWebviewCsp,
  canExecuteControlAction,
  generateCspNonce,
  validateWebviewMessage,
} from "../../src/views/webviewValidation";

const LOOPBACK = "127.0.0.1";

function startMockServer(
  handler: http.RequestListener
): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, LOOPBACK, () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        server,
        port,
        close: () => new Promise<void>((res) => server.close(() => res())),
      });
    });
  });
}

describe("IDE-02: Contract Version & Capability Negotiation", () => {
  it("negotiates Contract 1.1 when supported_contracts includes 1.1", () => {
    const caps: CapabilitiesResponse = {
      ok: true,
      lapo_contract: "1.0",
      supported_contracts: ["1.0", "1.1"],
      min_compatible_contract: "1.0",
      lapo_version: "1.6.0",
      workspace_alias: "demo",
      rule_name: "workspace_full_access",
      effective_allowed_tools: ["lapo_get_status", "lapo_run_checks"],
      contract11_allowed_tools: ["lapo_get_workspace_activity", "lapo_submit_live_request"],
      checks_enabled: true,
      write_tools_enabled: true,
      event_stream_path: "/events",
      capabilities: {
        sse_event_stream: true,
        control_tools: true,
        review_room: true,
      },
    };
    const sess = negotiateContract(caps);
    assert.equal(sess.contractVersion, "1.1");
    assert.equal(sess.supportsSse, true);
    assert.equal(sess.checksEnabled, true);
    assert.equal(sess.contract11Tools.has("lapo_submit_live_request"), true);
  });

  it("falls back cleanly to Contract 1.0 for legacy v1.6.0 servers", () => {
    const caps: CapabilitiesResponse = {
      ok: true,
      lapo_contract: "1.0",
      lapo_version: "1.6.0",
      workspace_alias: "legacy",
      effective_allowed_tools: ["lapo_get_status"],
      checks_enabled: false,
      write_tools_enabled: false,
    };
    const sess = negotiateContract(caps);
    assert.equal(sess.contractVersion, "1.0");
    assert.equal(sess.supportsSse, false);
  });

  it("throws IncompatibleContractError on unsupported future major/min contract", () => {
    assert.throws(
      () =>
        negotiateContract({
          ok: true,
          lapo_contract: "2.0",
          min_compatible_contract: "2.0",
          lapo_version: "3.0.0",
        }),
      (err: unknown) => {
        assert.ok(err instanceof IncompatibleContractError);
        assert.match(err.message, /incompatible/i);
        return true;
      }
    );
  });
});

describe("IDE-03: Secret Redaction & Zero Token in Manifest", () => {
  it("redacts active secrets, Bearer headers, and query credentials", () => {
    const rawToken = "lapo_mcp_super_secret_token_987654";
    const errText = `Authorization: Bearer ${rawToken} failed on ?token=${rawToken}&api_key=sk-1234567890abcdef`;
    const safe = redactSecrets(errText, [rawToken]);
    assert.equal(safe.includes(rawToken), false);
    assert.equal(safe.includes("sk-1234567890abcdef"), false);
    assert.match(safe, /\[REDACTED\]/);

    const safeErr = formatSafeError(new Error(`Auth failed for ${rawToken}`), [rawToken]);
    assert.equal(safeErr.includes(rawToken), false);

    const safeUrl = sanitizeUrlForDisplay(`https://user:pass@${LOOPBACK}:8765/mcp?token=${rawToken}`);
    assert.equal(safeUrl.includes(rawToken), false);
    assert.equal(safeUrl.includes("pass"), false);
  });

  it("ensures package.json configuration never declares a token/secret setting", () => {
    const pkgPath = path.resolve(__dirname, "../../../package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
    const props = Object.keys(pkg.contributes?.configuration?.properties || {});
    for (const key of props) {
      assert.equal(/token|secret|password|apikey/i.test(key), false, `Forbidden config key: ${key}`);
    }
  });
});

describe("IDE-04: Webview Validation, CSP Hardening & Workspace Trust Gating", () => {
  it("builds strict nonce-based CSP blocking external scripts and connect-src", () => {
    const nonce = generateCspNonce();
    assert.ok(nonce.length >= 16);
    const csp = buildWebviewCsp("vscode-webview://abc", nonce);
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, new RegExp(`script-src 'nonce-${nonce.replace(/[+]/g, "\\+")}'`));
    assert.match(csp, /connect-src 'none'/);
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(csp.includes("unsafe-eval"), false);
  });

  it("rejects invalid/malformed/unknown Webview messages cleanly", () => {
    assert.equal(validateWebviewMessage(null).ok, false);
    assert.equal(validateWebviewMessage([]).ok, false);
    assert.equal(validateWebviewMessage({ type: "execShell", cmd: "whoami" }).ok, false);
    assert.equal(validateWebviewMessage({ type: "executionControl", command: "rm -rf" }).ok, false);
    assert.equal(validateWebviewMessage({ type: "openRevisionDiff", revisionId: "../etc/passwd" }).ok, false);
    assert.equal(validateWebviewMessage({ type: "submitLiveRequest", prompt: "   " }).ok, false);

    assert.equal(validateWebviewMessage({ type: "ready" }).ok, true);
    assert.equal(validateWebviewMessage({ type: "setToken" }).ok, true);
    assert.equal(validateWebviewMessage({ type: "openSettings" }).ok, true);
    assert.equal(validateWebviewMessage({ type: "selectWorkspace", alias: "roberoo_plus" }).ok, true);
    assert.equal(validateWebviewMessage({ type: "selectWorkspace", alias: "../bad" }).ok, false);
    assert.equal(validateWebviewMessage({ type: "runPrompt", mode: "task", prompt: "Fix bug" }).ok, true);
    assert.equal(validateWebviewMessage({ type: "runPrompt", mode: "shell", prompt: "rm -rf" }).ok, false);
    const saved = validateWebviewMessage({
      type: "saveSettings",
      settings: { model_name: "qwen3", terminal_profile: "restricted", forbidden_field: "ignored" },
    });
    assert.equal(saved.ok, true);
    if (saved.command?.type === "saveSettings") {
      assert.equal("forbidden_field" in saved.command.settings, false);
      assert.equal(saved.command.settings.terminal_profile, "restricted");
    }

    // VSC-01: Empty or non-Core terminal_profile values MUST be rejected before leaving Webview
    assert.equal(
      validateWebviewMessage({ type: "saveSettings", settings: { model_name: "qwen3", terminal_profile: "" } }).ok,
      false
    );
    assert.equal(
      validateWebviewMessage({
        type: "saveSettings",
        settings: { model_name: "qwen3", terminal_profile: "standard_guarded" },
      }).ok,
      false
    );

    // IDE-04: discoverModels forwards optional short-lived apiKey
    const disc = validateWebviewMessage({
      type: "discoverModels",
      apiBaseUrl: "https://api.example.com/v1",
      apiKey: "sk-temp-discovery-key",
    });
    assert.equal(disc.ok, true);
    if (disc.command?.type === "discoverModels") {
      assert.equal(disc.command.apiKey, "sk-temp-discovery-key");
    }

    const good = validateWebviewMessage({
      type: "reviewAction",
      action: "approve_proposal",
      targetId: "dec_123",
      reason: "looks good",
    });
    assert.equal(good.ok, true);
    assert.equal(good.command?.type, "reviewAction");

    const rejGate = validateWebviewMessage({
      type: "reviewAction",
      action: "reject_phase_gate",
      targetId: "2",
      reason: "Missing error handling",
    });
    assert.equal(rejGate.ok, true);

    assert.equal(validateWebviewMessage({ type: "loadReviewPolicy" }).ok, true);
    const savedPolicy = validateWebviewMessage({
      type: "saveReviewPolicy",
      policy: {
        review_gate_mode: "pass_plus_lead_reviewer",
        lead_reviewer_actor_id: "observer:gpt",
        runner_enabled: true,
        independent_first: true,
        block_cosmetic_findings: true,
        max_review_cycles_per_phase: 2,
        observers: [
          {
            id: "nv_llama",
            required: true,
            runner_enabled: true,
            provider_type: "openai_compatible",
            model: "meta/llama-3.3-70b-instruct",
            credential_key_id: "provider-nvidia",
            base_url: "https://integrate.api.nvidia.com/v1",
            context_window: 131072,
            reset_threshold_pct: 0.8,
            use_proxy: true,
            laya_tiers: ["COMPLEX", "CRITICAL"],
          },
        ],
        forbidden_extra: "dropped",
      },
    });
    assert.equal(savedPolicy.ok, true);
    if (savedPolicy.command?.type === "saveReviewPolicy") {
      assert.equal("forbidden_extra" in savedPolicy.command.policy, false);
      assert.equal(savedPolicy.command.policy.review_gate_mode, "pass_plus_lead_reviewer");
      assert.equal(savedPolicy.command.policy.runner_enabled, true);
      assert.ok(Array.isArray(savedPolicy.command.policy.observers));
    }

    const obsDisc = validateWebviewMessage({
      type: "discoverObserverModels",
      providerType: "openai_compatible",
      baseUrl: "https://integrate.api.nvidia.com/v1",
      credentialKeyId: "provider-nvidia",
      apiKey: "nvapi-temp-key",
      saveKey: true,
      useProxy: true,
    });
    assert.equal(obsDisc.ok, true);
    if (obsDisc.command?.type === "discoverObserverModels") {
      assert.equal(obsDisc.command.providerType, "openai_compatible");
      assert.equal(obsDisc.command.credentialKeyId, "provider-nvidia");
      assert.equal(obsDisc.command.useProxy, true);
      assert.equal(obsDisc.command.saveKey, true);
    }
  });

  it("enforces Workspace Trust AND server-side capability intersection", () => {
    const adminSession = negotiateContract({
      ok: true,
      lapo_contract: "1.0",
      supported_contracts: ["1.0", "1.1"],
      lapo_version: "1.6.0",
      checks_enabled: true,
      contract11_allowed_tools: [
        "lapo_submit_live_request",
        "lapo_execution_control",
        "lapo_review_action",
      ],
    });

    // Untrusted workspace blocks ALL control actions even for an admin session.
    assert.equal(canExecuteControlAction("runChecks", adminSession, false).allowed, false);
    assert.equal(canExecuteControlAction("submitLiveRequest", adminSession, false).allowed, false);
    assert.equal(canExecuteControlAction("executionControl", adminSession, false).allowed, false);
    assert.equal(canExecuteControlAction("reviewAction", adminSession, false).allowed, false);

    // Trusted workspace allows actions permitted by server.
    assert.equal(canExecuteControlAction("runChecks", adminSession, true).allowed, true);
    assert.equal(canExecuteControlAction("submitLiveRequest", adminSession, true).allowed, true);

    // Observer session remains blocked even in a trusted workspace.
    const obsSession = negotiateContract({
      ok: true,
      lapo_contract: "1.0",
      supported_contracts: ["1.0", "1.1"],
      lapo_version: "1.6.0",
      checks_enabled: false,
      contract11_allowed_tools: ["lapo_get_workspace_activity"],
    });
    assert.equal(canExecuteControlAction("runChecks", obsSession, true).allowed, false);
    assert.equal(canExecuteControlAction("executionControl", obsSession, true).allowed, false);

    // SEC-01 + IDE-05: Server-authoritative effective_access strictly blocks Task, Settings Write,
    // and Workspace Manage on read_only workspaces even for legacy tokens, while allowing Ask.
    const legacyReadOnly = negotiateContract({
      ok: true,
      lapo_contract: "1.0",
      supported_contracts: ["1.0", "1.1"],
      lapo_version: "1.6.0",
      rule_name: "read_only",
      actor: {
        actor_id: "external_mcp_client",
        role: "external_mcp_client",
        is_legacy_token: true,
      },
      write_tools_enabled: false,
      checks_enabled: false,
      review_room_disabled_reason: "role_not_permitted:external_mcp_client",
      effective_access: {
        file_write: { allowed: false, reason: "read_only" },
        run_checks: { allowed: false, reason: "read_only" },
        settings_read: { allowed: true, reason: "allowed" },
        settings_write: { allowed: false, reason: "strict read_only" },
        models_discover: { allowed: true, reason: "allowed" },
        prompt_ask: { allowed: true, reason: "allowed" },
        prompt_task: { allowed: false, reason: "strict read_only" },
        live_request: { allowed: false, reason: "strict read_only" },
        execution_control: { allowed: false, reason: "strict read_only" },
        review_action: { allowed: false, reason: "legacy denied" },
        workspace_manage: { allowed: false, reason: "legacy denied" },
        workspace_add: { allowed: false, reason: "legacy denied" },
      },
    });
    assert.equal(legacyReadOnly.reviewRoomDisabledReason, "role_not_permitted:external_mcp_client");
    assert.equal(canExecuteControlAction("promptAsk", legacyReadOnly, true).allowed, true);
    assert.equal(canExecuteControlAction("readSettings", legacyReadOnly, true).allowed, true);
    assert.equal(canExecuteControlAction("discoverModels", legacyReadOnly, true).allowed, true);
    assert.equal(canExecuteControlAction("promptTask", legacyReadOnly, true).allowed, false);
    assert.equal(canExecuteControlAction("manageSettings", legacyReadOnly, true).allowed, false);
    assert.equal(canExecuteControlAction("manageWorkspaces", legacyReadOnly, true).allowed, false);
    assert.equal(canExecuteControlAction("workspaceAdd", legacyReadOnly, true).allowed, false);
    assert.equal(canExecuteControlAction("submitLiveRequest", legacyReadOnly, true).allowed, false);
    assert.equal(canExecuteControlAction("executionControl", legacyReadOnly, true).allowed, false);
  });
});

describe("IDE-01: Live Mock MCP HTTP Client & SSE Reconnect / Revocation", () => {
  it("handles offline health check, authenticated MCP calls, 401 rejection, and SSE cursor reconnect/revocation", async () => {
    const expectedToken = "lapo_mcp_unit_test_secret_123";
    let sseConnectionCount = 0;
    const seenLastEventIds: string[] = [];

    const mock = await startMockServer((req, res) => {
      const url = new URL(req.url || "/", `http://${LOOPBACK}`);
      if (url.pathname === "/healthz") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok", service: "lapo-mcp-server", version: "1.6.0", auth_required: true }));
        return;
      }

      if (req.headers.authorization !== `Bearer ${expectedToken}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }

      if (url.pathname === "/mcp") {
        let body = "";
        req.on("data", (chunk) => {
          body += chunk.toString();
        });
        req.on("end", () => {
          const rpc = JSON.parse(body || "{}");
          if (rpc.method === "initialize") {
            res.writeHead(200, {
              "Content-Type": "application/json",
              "Mcp-Session-Id": "mock-sess-1",
            });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { protocolVersion: "2025-03-26" } }));
            return;
          }
          if (rpc.method === "notifications/initialized") {
            res.writeHead(202);
            res.end();
            return;
          }
          if (rpc.method === "tools/call" && rpc.params?.name === "lapo_get_capabilities") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: rpc.id,
                result: {
                  structuredContent: {
                    ok: true,
                    lapo_contract: "1.0",
                    supported_contracts: ["1.0", "1.1"],
                    lapo_version: "1.6.0",
                    workspace_alias: "demo",
                    event_stream_path: "/events",
                    capabilities: { sse_event_stream: true },
                  },
                },
              })
            );
            return;
          }
          res.writeHead(404);
          res.end();
        });
        return;
      }

      if (url.pathname === "/events") {
        sseConnectionCount += 1;
        seenLastEventIds.push(String(req.headers["last-event-id"] || ""));
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
        });
        if (sseConnectionCount === 1) {
          // Send event #1 twice (testing dedup) then drop connection to force reconnect with Last-Event-ID=1
          const ev1 = JSON.stringify({
            schema_version: "1.1",
            workspace: "demo",
            event: { event_id: "evt_000001_a", event_seq: 1, event_type: "phase.started", summary: "Phase 1" },
          });
          res.write(`id: 1\nevent: activity\ndata: ${ev1}\n\n`);
          res.write(`id: 1\nevent: activity\ndata: ${ev1}\n\n`);
          res.end();
        } else {
          // Second connection delivers event #2, then revokes token cleanly
          const ev2 = JSON.stringify({
            schema_version: "1.1",
            workspace: "demo",
            event: { event_id: "evt_000002_b", event_seq: 2, event_type: "file.write.committed", summary: "Wrote a.py" },
          });
          res.write(`id: 2\nevent: activity\ndata: ${ev2}\n\n`);
          res.write(
            `event: revoked\ndata: ${JSON.stringify({ reason: "token_revoked_by_admin" })}\n\n`
          );
          res.end();
        }
        return;
      }

      res.writeHead(404);
      res.end();
    });

    try {
      // 1. Valid client connects and negotiates Contract 1.1
      const client = new LapoMcpClient({
        endpoint: { scheme: "http", host: LOOPBACK, port: mock.port, mcpPath: "/mcp" },
        getToken: async () => expectedToken,
      });
      const health = await client.probeHealth();
      assert.equal(health.ok, true);
      const caps = await client.getCapabilities();
      const negotiated = negotiateContract(caps);
      assert.equal(negotiated.contractVersion, "1.1");

      // 2. Wrong token gets HTTP 401 without leaking secret
      const badClient = new LapoMcpClient({
        endpoint: { scheme: "http", host: LOOPBACK, port: mock.port, mcpPath: "/mcp" },
        getToken: async () => "wrong_secret_tok",
      });
      await assert.rejects(
        () => badClient.getCapabilities(),
        (err: unknown) => err instanceof LapoMcpHttpError && err.statusCode === 401
      );

      // 3. SSE client deduplicates event #1, reconnects with Last-Event-ID=1, receives #2, and stops on revoked
      const receivedSeqs: number[] = [];
      const states: SseConnectionState[] = [];
      let revokedReason = "";

      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error("SSE test timed out")), 5000);
        const sse = new LapoSseClient({
          baseUrl: `http://${LOOPBACK}:${mock.port}`,
          eventsPath: "/events",
          workspaceAlias: "demo",
          baseBackoffMs: 100,
          maxBackoffMs: 200,
          getToken: async () => expectedToken,
          callbacks: {
            onStateChange: (st) => states.push(st),
            onActivity: (ev) => receivedSeqs.push(ev.event_seq),
            onResyncRequired: () => undefined,
            onRevoked: (reason) => {
              revokedReason = reason;
              clearTimeout(timeout);
              resolve();
            },
          },
        });
        sse.start();
      });

      assert.deepEqual(receivedSeqs, [1, 2]);
      assert.equal(seenLastEventIds[0], "");
      assert.equal(seenLastEventIds[1], "1");
      assert.equal(revokedReason, "token_revoked_by_admin");
      assert.ok(states.includes("stale"));
      assert.ok(states.includes("revoked"));
    } finally {
      await mock.close();
    }

    // 4. Server offline check returns clean unreachable state (IDE-01)
    const offlineClient = new LapoMcpClient({
      endpoint: { scheme: "http", host: LOOPBACK, port: mock.port, mcpPath: "/mcp" },
      getToken: async () => expectedToken,
      timeoutMs: 2000,
    });
    const offlineHealth = await offlineClient.probeHealth();
    assert.equal(offlineHealth.ok, false);
    assert.ok(offlineHealth.error);
  });

  it("calls POST /api/v1/review-policy/discover-models with per-agent proxy and returns context metadata", async () => {
    const expectedToken = "lapo_mcp_obs_disc_token_456";
    const capturedBodies: Array<Record<string, unknown>> = [];
    const mock = await startMockServer((req, res) => {
      const url = new URL(req.url || "/", `http://${LOOPBACK}`);
      if (req.headers.authorization !== `Bearer ${expectedToken}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      if (url.pathname === "/api/v1/review-policy/discover-models" && req.method === "POST") {
        let body = "";
        req.on("data", (chunk) => {
          body += chunk.toString();
        });
        req.on("end", () => {
          capturedBodies.push(JSON.parse(body || "{}") as Record<string, unknown>);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              ok: true,
              provider_type: "openai_compatible",
              base_url: "https://openrouter.ai/api/v1",
              credential_key_id: "provider-openrouter",
              key_saved: true,
              vault_key_ids: ["provider-openrouter"],
              count: 1,
              models: [
                {
                  id: "anthropic/claude-3.7-sonnet",
                  name: "Claude 3.7 Sonnet",
                  owned_by: "anthropic",
                  context_length: 200000,
                  context_source: "api",
                  context_label: "200K",
                },
              ],
            })
          );
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const client = new LapoMcpClient({
        endpoint: { scheme: "http", host: LOOPBACK, port: mock.port, mcpPath: "/mcp" },
        getToken: async () => expectedToken,
      });
      const resp = await client.discoverObserverModels({
        provider_type: "openai_compatible",
        base_url: "https://openrouter.ai/api/v1",
        credential_key_id: "provider-openrouter",
        api_key: "sk-or-v1-test",
        save_key: true,
        use_proxy: true,
        workspace: "demo",
      });
      assert.equal(resp.ok, true);
      assert.equal(resp.key_saved, true);
      assert.equal(resp.models.length, 1);
      assert.equal(resp.models[0].context_length, 200000);
      assert.equal(resp.models[0].context_label, "200K");
      assert.equal(capturedBodies.length, 1);
      assert.equal(capturedBodies[0].use_proxy, true);
      assert.equal(capturedBodies[0].credential_key_id, "provider-openrouter");
    } finally {
      await mock.close();
    }
  });
});

function generateTestEcdsaCert(): { certPem: string; keyPem: string; sha256Pin: string } | null {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lapo-vsc-tls-"));
  try {
    const repoRoot = path.resolve(__dirname, "../../../..");
    const script = [
      "import json, sys",
      "from lapo.team.tls import ensure_auto_tls_certificate",
      "info = ensure_auto_tls_certificate(sys.argv[1], hostnames=['localhost'], ip_addresses=['127.0.0.1'])",
      "print(json.dumps({'cert': info.cert_path, 'key': info.key_path, 'pin': info.sha256_fingerprint}))",
    ].join("; ");
    const pyCandidates = process.platform === "win32" ? ["python", "py"] : ["python3", "python"];
    for (const py of pyCandidates) {
      try {
        const out = execFileSync(py, ["-c", script, tmpDir], {
          cwd: repoRoot,
          encoding: "utf-8",
          timeout: 15000,
          stdio: ["ignore", "pipe", "ignore"],
        }).trim();
        const parsed = JSON.parse(out) as { cert: string; key: string; pin: string };
        return {
          certPem: fs.readFileSync(parsed.cert, "utf-8"),
          keyPem: fs.readFileSync(parsed.key, "utf-8"),
          sha256Pin: parsed.pin,
        };
      } catch {
        continue;
      }
    }
    return null;
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

describe("TEAM-TLS: VS Code Pinned TLS 1.3 Transport & TeamHub Invite Pairing", () => {
  it("validates SHA-256 pins and decodes/rejects lapo-invite://v1 URIs", () => {
    const samplePin = "a".repeat(64);
    assert.equal(normalizeCertSha256(`  ${"A".repeat(32)}:${"a".repeat(32)}  `), samplePin);
    assert.equal(normalizeCertSha256(""), undefined);
    assert.throws(() => normalizeCertSha256("not-a-valid-pin"), /Invalid TLS certificate SHA-256 pin/i);

    const payload = {
      v: 1,
      scheme: "https",
      host: "127.0.0.1",
      port: 8765,
      mcp_path: "/mcp",
      cert_sha256: samplePin,
      invite_id: "inv_test123",
      pairing_token: "pair_tok_xyz",
      role: "observer",
      llm_egress_policy: "local_only",
      allowed_workspaces: ["demo"],
      expires_utc: "2099-01-01T00:00:00+00:00",
    };
    const encoded = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
    const decoded = decodeTeamInviteUri(`lapo-invite://v1?data=${encoded}`);
    assert.equal(decoded.host, "127.0.0.1");
    assert.equal(decoded.port, 8765);
    assert.equal(decoded.cert_sha256, samplePin);
    assert.deepEqual(decoded.allowed_workspaces, ["demo"]);

    // Plaintext HTTP invite must be rejected
    const httpEncoded = Buffer.from(JSON.stringify({ ...payload, scheme: "http" }), "utf-8").toString("base64url");
    assert.throws(() => decodeTeamInviteUri(`lapo-invite://v1?data=${httpEncoded}`), /requires HTTPS/i);
  });

  it("enforces pre-auth TLS 1.3 cert pinning on MCP, Pairing, and SSE streams", async (t) => {
    const certBundle = generateTestEcdsaCert();
    if (!certBundle) {
      t.skip("No Python cryptography available to generate ephemeral ECDSA P-256 cert.");
      return;
    }

    const issuedToken = `vsc_dev_tok_${crypto.randomBytes(12).toString("hex")}`;
    let sawCredentialOnWrongPin = false;

    const tlsServer = https.createServer(
      {
        cert: certBundle.certPem,
        key: certBundle.keyPem,
        minVersion: "TLSv1.3",
      },
      (req, res) => {
        const auth = String(req.headers.authorization || "");
        if (auth.includes("NEVER_LEAK_TOKEN")) {
          sawCredentialOnWrongPin = true;
        }
        const url = new URL(req.url || "/", `https://${LOOPBACK}`);
        if (url.pathname === "/healthz") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "ok", service: "lapo-mcp-server", version: "1.6.0", auth_required: true }));
          return;
        }
        if (url.pathname === "/api/v1/team/pair" && req.method === "POST") {
          let body = "";
          req.on("data", (c) => (body += c.toString()));
          req.on("end", () => {
            const parsed = JSON.parse(body || "{}") as Record<string, unknown>;
            if (parsed.pairing_token === "valid-pair-secret") {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(
                JSON.stringify({
                  ok: true,
                  device_id: "dev_vsc_1",
                  member_id: "mem_vsc_1",
                  actor_id: "observer:mem_vsc_1",
                  role: "observer",
                  device_token: issuedToken,
                  allowed_workspaces: ["demo"],
                  llm_egress_policy: "local_only",
                })
              );
              return;
            }
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ ok: false, status: "invalid_pairing_token" }));
          });
          return;
        }
        if (auth !== `Bearer ${issuedToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        if (url.pathname === "/events") {
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          const ev = JSON.stringify({
            schema_version: "1.1",
            event: { event_id: "evt_10_tls", event_seq: 10, event_type: "file.write.committed", summary: "TLS SSE ok" },
          });
          res.write(`id: 10\nevent: activity\ndata: ${ev}\n\n`);
          res.write(`event: revoked\ndata: ${JSON.stringify({ reason: "done" })}\n\n`);
          res.end();
          return;
        }
        res.writeHead(404);
        res.end();
      }
    );

    await new Promise<void>((resolve) => tlsServer.listen(0, LOOPBACK, () => resolve()));
    const addr = tlsServer.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;

    try {
      // 1. Mismatched pin MUST abort BEFORE transmitting ANY Authorization header!
      const badClient = new LapoMcpClient({
        endpoint: { scheme: "https", host: LOOPBACK, port, mcpPath: "/mcp", certSha256: "0".repeat(64) },
        getToken: async () => "NEVER_LEAK_TOKEN",
      });
      const badHealth = await badClient.probeHealth();
      assert.equal(badHealth.ok, false);
      assert.match(String(badHealth.error || ""), /pin mismatch/i);
      assert.equal(sawCredentialOnWrongPin, false);

      // 2. Tampered invite pin raises TlsPinMismatchError before sending pairing token
      const badInviteData = Buffer.from(
        JSON.stringify({
          v: 1,
          scheme: "https",
          host: LOOPBACK,
          port,
          mcp_path: "/mcp",
          cert_sha256: "f".repeat(64),
          invite_id: "inv_1",
          pairing_token: "NEVER_LEAK_TOKEN",
          role: "observer",
          llm_egress_policy: "local_only",
          allowed_workspaces: ["demo"],
        }),
        "utf-8"
      ).toString("base64url");
      await assert.rejects(
        () => pairWithTeamHubHost(`lapo-invite://v1?data=${badInviteData}`),
        (err: unknown) => err instanceof TlsPinMismatchError
      );
      assert.equal(sawCredentialOnWrongPin, false);

      // 3. Valid pinned invite pairs over TLS 1.3 and returns dedicated device token
      const goodInviteData = Buffer.from(
        JSON.stringify({
          v: 1,
          scheme: "https",
          host: LOOPBACK,
          port,
          mcp_path: "/mcp",
          cert_sha256: certBundle.sha256Pin,
          invite_id: "inv_1",
          pairing_token: "valid-pair-secret",
          role: "observer",
          llm_egress_policy: "local_only",
          allowed_workspaces: ["demo"],
        }),
        "utf-8"
      ).toString("base64url");
      const paired = await pairWithTeamHubHost(`lapo-invite://v1?data=${goodInviteData}`, {
        deviceName: "UnitTest-VSCode",
        displayName: "Tester",
      });
      assert.equal(paired.ok, true);
      assert.equal(paired.deviceToken, issuedToken);
      assert.equal(paired.certSha256, certBundle.sha256Pin);

      // 4. Pinned MCP client health probe succeeds over TLS 1.3
      const goodClient = new LapoMcpClient({
        endpoint: { scheme: "https", host: LOOPBACK, port, mcpPath: "/mcp", certSha256: certBundle.sha256Pin },
        getToken: async () => issuedToken,
      });
      const okHealth = await goodClient.probeHealth();
      assert.equal(okHealth.ok, true);

      // 5. Pinned SSE stream receives live activity & revocation over TLS 1.3
      const sseSeqs: number[] = [];
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Pinned TLS SSE timed out")), 5000);
        const sse = new LapoSseClient({
          baseUrl: `https://${LOOPBACK}:${port}`,
          eventsPath: "/events",
          workspaceAlias: "demo",
          certSha256: certBundle.sha256Pin,
          getToken: async () => issuedToken,
          callbacks: {
            onStateChange: () => undefined,
            onActivity: (ev) => sseSeqs.push(ev.event_seq),
            onResyncRequired: () => undefined,
            onRevoked: () => {
              clearTimeout(timer);
              sse.stop();
              resolve();
            },
          },
        });
        sse.start();
      });
      assert.deepEqual(sseSeqs, [10]);
    } finally {
      if (typeof tlsServer.closeAllConnections === "function") {
        tlsServer.closeAllConnections();
      }
      await new Promise<void>((resolve) => {
        const forceTimer = setTimeout(resolve, 1000);
        forceTimer.unref();
        tlsServer.close(() => {
          clearTimeout(forceTimer);
          resolve();
        });
      });
    }
  });
});
