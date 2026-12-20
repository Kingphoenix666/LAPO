/**
 * Streamable HTTP JSON-RPC 2.0 MCP Client for LAPO Python Core.
 * Uses Node's built-in `fetch` (zero external runtime dependencies).
 * Supports both JSON responses and SSE-framed JSON-RPC responses returned by MCP SDK v2.
 */

import * as crypto from "node:crypto";
import {
  ActivityPageResponse,
  CapabilitiesResponse,
  DiscoverModelsResponse,
  DiscoverObserverModelsResponse,
  FileRevisionResponse,
  LapoServerEndpoint,
  ListWorkspacesResponse,
  LocksResponse,
  PhasePlanResponse,
  PromptRunResponse,
  ReviewBoardResponse,
  ReviewPolicyResponse,
  RuntimeSettingsResponse,
  StatusResponse,
  WorkspaceManageResponse,
  buildMcpUrl,
  buildServerBaseUrl,
} from "../models/contract";
import { formatSafeError } from "../security/redaction";
import { lapoHttpRequest } from "./pinnedHttp";

export interface LapoMcpClientOptions {
  endpoint: LapoServerEndpoint;
  getToken: () => Promise<string | undefined>;
  timeoutMs?: number;
  clientVersion?: string;
}

export interface HealthProbeResult {
  ok: boolean;
  statusCode?: number;
  service?: string;
  version?: string;
  authRequired?: boolean;
  error?: string;
}

export class LapoMcpHttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode: number, code: string = "http_error") {
    super(message);
    this.name = "LapoMcpHttpError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function extractMcpToolPayload<T = Record<string, unknown>>(rpcResult: unknown): T {
  const res = (rpcResult || {}) as Record<string, unknown>;
  if (res.isError === true || res.is_error === true) {
    const text = extractTextFromContent(res.content);
    throw new Error(text || "MCP tool returned an error result.");
  }
  const structured = (res.structuredContent ?? res.structured_content) as Record<string, unknown> | undefined;
  if (structured && typeof structured === "object" && !Array.isArray(structured)) {
    const keys = Object.keys(structured);
    if (keys.length === 1 && keys[0] === "result" && structured.result && typeof structured.result === "object") {
      return structured.result as T;
    }
    return structured as T;
  }
  const text = extractTextFromContent(res.content);
  if (text) {
    try {
      return JSON.parse(text) as T;
    } catch {
      return { ok: true, text } as unknown as T;
    }
  }
  return res as T;
}

function extractTextFromContent(content: unknown): string {
  if (!Array.isArray(content)) {
    return "";
  }
  for (const item of content) {
    if (item && typeof item === "object" && typeof (item as Record<string, unknown>).text === "string") {
      const txt = String((item as Record<string, unknown>).text).trim();
      if (txt) {
        return txt;
      }
    }
  }
  return "";
}

function parseSseJsonRpcResponse(rawText: string, expectedId: number): Record<string, unknown> {
  const lines = rawText.split(/\r?\n/);
  let lastParsed: Record<string, unknown> | null = null;
  for (const line of lines) {
    if (!line.startsWith("data:")) {
      continue;
    }
    const payload = line.slice(5).trim();
    if (!payload || payload === "[DONE]") {
      continue;
    }
    try {
      const obj = JSON.parse(payload) as Record<string, unknown>;
      lastParsed = obj;
      if (obj.id === expectedId) {
        return obj;
      }
    } catch {
      continue;
    }
  }
  if (lastParsed) {
    return lastParsed;
  }
  throw new Error("Empty or unparseable SSE JSON-RPC response from LAPO MCP server.");
}

export class LapoMcpClient {
  private readonly endpoint: LapoServerEndpoint;
  private readonly getToken: () => Promise<string | undefined>;
  private readonly timeoutMs: number;
  private readonly clientVersion: string;
  private sessionId: string | null = null;
  private initialized = false;
  private nextId = 1;

  constructor(options: LapoMcpClientOptions) {
    this.endpoint = options.endpoint;
    this.getToken = options.getToken;
    this.timeoutMs = Math.max(2000, Math.min(120000, Number(options.timeoutMs) || 15000));
    this.clientVersion = options.clientVersion || "1.6.0";
  }

  public resetSession(): void {
    this.sessionId = null;
    this.initialized = false;
  }

  public getBaseUrl(): string {
    return buildServerBaseUrl(this.endpoint);
  }

  public getMcpUrl(): string {
    return buildMcpUrl(this.endpoint);
  }

  public async probeHealth(): Promise<HealthProbeResult> {
    const url = `${this.getBaseUrl()}/healthz`;
    const controller = new AbortController();
    const probeTimeout = Math.min(this.timeoutMs, 5000);
    const timer = setTimeout(() => controller.abort(), probeTimeout);
    try {
      const resp = await lapoHttpRequest(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
        certSha256: this.endpoint.certSha256,
        timeoutMs: probeTimeout,
      });
      if (!resp.ok) {
        return { ok: false, statusCode: resp.status, error: `HTTP ${resp.status}` };
      }
      const data = await resp.json<Record<string, unknown>>();
      return {
        ok: data.status === "ok",
        statusCode: resp.status,
        service: typeof data.service === "string" ? data.service : undefined,
        version: typeof data.version === "string" ? data.version : undefined,
        authRequired: Boolean(data.auth_required),
      };
    } catch (err) {
      return { ok: false, error: formatSafeError(err) };
    } finally {
      clearTimeout(timer);
    }
  }

  private async postRpc(
    method: string,
    params?: Record<string, unknown>,
    isNotification: boolean = false
  ): Promise<Record<string, unknown>> {
    const token = await this.getToken();
    const activeSecrets = token ? [token] : [];
    const reqId = this.nextId++;
    const body: Record<string, unknown> = isNotification
      ? { jsonrpc: "2.0", method, ...(params ? { params } : {}) }
      : { jsonrpc: "2.0", id: reqId, method, ...(params ? { params } : {}) };

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (token && token.trim()) {
      headers.Authorization = `Bearer ${token.trim()}`;
    }
    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const resp = await lapoHttpRequest(this.getMcpUrl(), {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
        certSha256: this.endpoint.certSha256,
        timeoutMs: this.timeoutMs,
      });

      const returnedSession = resp.headers.get("mcp-session-id");
      if (returnedSession && returnedSession.trim()) {
        this.sessionId = returnedSession.trim();
      }

      if (resp.status === 401) {
        this.resetSession();
        throw new LapoMcpHttpError("Authentication rejected (HTTP 401). Check your Bearer token.", 401, "unauthenticated");
      }
      if (resp.status === 403) {
        throw new LapoMcpHttpError("Access denied by LAPO server policy (HTTP 403).", 403, "forbidden");
      }
      if (!resp.ok) {
        throw new LapoMcpHttpError(`LAPO MCP server returned HTTP ${resp.status}.`, resp.status, "http_error");
      }

      if (isNotification || resp.status === 202) {
        return {};
      }

      const contentType = (resp.headers.get("content-type") || "").toLowerCase();
      const rawText = await resp.text();
      let parsed: Record<string, unknown>;
      if (contentType.includes("text/event-stream") || rawText.trimStart().startsWith("event:") || rawText.trimStart().startsWith("data:")) {
        parsed = parseSseJsonRpcResponse(rawText, reqId);
      } else {
        parsed = JSON.parse(rawText) as Record<string, unknown>;
      }

      if (parsed.error && typeof parsed.error === "object") {
        const errObj = parsed.error as Record<string, unknown>;
        const msg = formatSafeError(errObj.message || "JSON-RPC error", activeSecrets);
        throw new Error(`MCP JSON-RPC error (${errObj.code ?? "unknown"}): ${msg}`);
      }
      return parsed;
    } catch (err) {
      if (err instanceof LapoMcpHttpError) {
        throw err;
      }
      throw new Error(formatSafeError(err, activeSecrets));
    } finally {
      clearTimeout(timer);
    }
  }

  public async ensureInitialized(): Promise<void> {
    if (this.initialized) {
      return;
    }
    await this.postRpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: {
        name: "lapo-vscode",
        version: this.clientVersion,
      },
    });
    await this.postRpc("notifications/initialized", undefined, true);
    this.initialized = true;
  }

  public async callTool<T = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown> = {}
  ): Promise<T> {
    await this.ensureInitialized();
    const rpc = await this.postRpc("tools/call", { name, arguments: args });
    return extractMcpToolPayload<T>(rpc.result);
  }

  public async getCapabilities(workspace?: string): Promise<CapabilitiesResponse> {
    const args: Record<string, unknown> = workspace ? { workspace } : {};
    return this.callTool<CapabilitiesResponse>("lapo_get_capabilities", args);
  }

  public async listWorkspaces(): Promise<ListWorkspacesResponse> {
    return this.callTool<ListWorkspacesResponse>("lapo_list_workspaces", {});
  }

  public async getStatus(workspace?: string): Promise<StatusResponse> {
    return this.callTool<StatusResponse>("lapo_get_status", workspace ? { workspace } : {});
  }

  public async getPhasePlan(workspace?: string, includePrompts: boolean = false): Promise<PhasePlanResponse> {
    return this.callTool<PhasePlanResponse>("lapo_get_phase_plan", {
      include_prompts: includePrompts,
      include_verification_history: false,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async listLocks(workspace?: string, verifyIntegrity: boolean = true): Promise<LocksResponse> {
    return this.callTool<LocksResponse>("lapo_list_locks", {
      verify_integrity: verifyIntegrity,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async getReviewBoard(workspace?: string): Promise<ReviewBoardResponse> {
    return this.callTool<ReviewBoardResponse>("lapo_get_review_board", workspace ? { workspace } : {});
  }

  public async getWorkspaceActivity(
    workspace?: string,
    afterSeq: number = 0,
    limit: number = 50
  ): Promise<ActivityPageResponse> {
    return this.callTool<ActivityPageResponse>("lapo_get_workspace_activity", {
      after_seq: afterSeq,
      limit,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async getFileRevision(revisionId: string, workspace?: string): Promise<FileRevisionResponse> {
    const cleanRev = encodeURIComponent(String(revisionId || "").trim());
    const qs = workspace ? `?workspace=${encodeURIComponent(workspace)}` : "";
    const url = `${this.getBaseUrl()}/revisions/${cleanRev}${qs}`;
    const token = await this.getToken();
    const activeSecrets = token ? [token] : [];
    const headers: Record<string, string> = { Accept: "application/json" };
    if (token && token.trim()) {
      headers.Authorization = `Bearer ${token.trim()}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await lapoHttpRequest(url, {
        method: "GET",
        headers,
        signal: controller.signal,
        certSha256: this.endpoint.certSha256,
        timeoutMs: this.timeoutMs,
      });
      if (resp.status !== 404) {
        const data = await resp.json<FileRevisionResponse>();
        return data;
      }
    } catch {
      // Fall back to MCP tool call below if /revisions endpoint is unavailable on older servers
    } finally {
      clearTimeout(timer);
    }

    try {
      return await this.callTool<FileRevisionResponse>("lapo_get_file_revision", {
        file_revision_id: revisionId,
        ...(workspace ? { workspace } : {}),
      });
    } catch (err) {
      return { ok: false, error: formatSafeError(err, activeSecrets) };
    }
  }

  public async runChecks(
    workspace?: string,
    phaseId?: number,
    forceRerun: boolean = false,
    approved: boolean = true
  ): Promise<Record<string, unknown>> {
    return this.callTool<Record<string, unknown>>("lapo_run_checks", {
      ...(phaseId !== undefined ? { phase_id: phaseId } : {}),
      force_rerun: forceRerun,
      approved,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async submitLiveRequest(
    prompt: string,
    phase: string = "active",
    workspace?: string
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = `vsc-lr-${crypto.randomUUID()}`;
    return this.callTool<Record<string, unknown>>("lapo_submit_live_request", {
      prompt,
      phase,
      idempotency_key: idempotencyKey,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async reviewAction(
    action: "approve_proposal" | "reject_proposal" | "approve_phase_gate" | "reject_phase_gate",
    targetId: string,
    options: { reason?: string; expectedDigest?: string; workspace?: string } = {}
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = `vsc-rev-${crypto.randomUUID()}`;
    return this.requestIdeApi<Record<string, unknown>>("POST", "/review/action", {
      action,
      target_id: targetId,
      reason: options.reason || "",
      ...(options.expectedDigest ? { expected_digest: options.expectedDigest } : {}),
      approved: true,
      idempotency_key: idempotencyKey,
      ...(options.workspace ? { workspace: options.workspace } : {}),
    });
  }

  public async executionControl(
    command: "status" | "start" | "pause" | "resume" | "stop",
    options: { reason?: string; workspace?: string } = {}
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = command === "status" ? undefined : `vsc-exec-${crypto.randomUUID()}`;
    return this.requestIdeApi<Record<string, unknown>>("POST", "/execution/control", {
      command,
      reason: options.reason || "",
      ...(idempotencyKey ? { idempotency_key: idempotencyKey } : {}),
      ...(options.workspace ? { workspace: options.workspace } : {}),
    });
  }

  // ------------------------------------------------------------------
  // Contract 1.1 Authenticated IDE HTTP API (`/api/v1/*`)
  // ------------------------------------------------------------------
  private async requestIdeApi<T = Record<string, unknown>>(
    method: "GET" | "POST",
    subpath: string,
    body?: Record<string, unknown>,
    query?: Record<string, string | number | undefined>
  ): Promise<T> {
    const token = await this.getToken();
    const activeSecrets = token ? [token] : [];
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(query || {})) {
      if (v !== undefined && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    }
    const cleanPath = "/" + String(subpath || "").replace(/^\/+/, "");
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const url = `${this.getBaseUrl()}/api/v1${cleanPath}${suffix}`;

    const headers: Record<string, string> = { Accept: "application/json" };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
    }
    if (token && token.trim()) {
      headers.Authorization = `Bearer ${token.trim()}`;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await lapoHttpRequest(url, {
        method,
        headers,
        ...(method === "POST" ? { body: JSON.stringify(body || {}) } : {}),
        signal: controller.signal,
        certSha256: this.endpoint.certSha256,
        timeoutMs: this.timeoutMs,
      });
      if (resp.status === 401) {
        throw new LapoMcpHttpError("Authentication rejected (HTTP 401).", 401, "unauthenticated");
      }
      const rawText = await resp.text();
      try {
        return JSON.parse(rawText) as T;
      } catch {
        throw new LapoMcpHttpError(`LAPO IDE API returned HTTP ${resp.status}.`, resp.status, "http_error");
      }
    } catch (err) {
      if (err instanceof LapoMcpHttpError) {
        throw err;
      }
      throw new Error(formatSafeError(err, activeSecrets));
    } finally {
      clearTimeout(timer);
    }
  }

  public async manageWorkspace(payload: {
    action: "add" | "update" | "remove";
    workspace_dir?: string;
    alias?: string;
    rule_name?: string;
    enabled?: boolean;
    set_default?: boolean;
    description?: string;
    expected_revision?: string;
  }): Promise<WorkspaceManageResponse> {
    return this.requestIdeApi<WorkspaceManageResponse>("POST", "/workspaces", payload as Record<string, unknown>);
  }

  public async getRuntimeSettings(workspace?: string): Promise<RuntimeSettingsResponse> {
    return this.requestIdeApi<RuntimeSettingsResponse>("GET", "/settings", undefined, { workspace });
  }

  public async updateRuntimeSettings(
    settings: Record<string, unknown>,
    workspace?: string
  ): Promise<RuntimeSettingsResponse> {
    return this.requestIdeApi<RuntimeSettingsResponse>("POST", "/settings", {
      settings,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async getReviewPolicy(workspace?: string): Promise<ReviewPolicyResponse> {
    return this.requestIdeApi<ReviewPolicyResponse>("GET", "/review-policy", undefined, { workspace });
  }

  public async updateReviewPolicy(
    policy: Record<string, unknown>,
    workspace?: string
  ): Promise<ReviewPolicyResponse> {
    return this.requestIdeApi<ReviewPolicyResponse>("POST", "/review-policy", {
      policy,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async discoverObserverModels(options: {
    provider_type: "openai_compatible" | "openai" | "gemini";
    base_url: string;
    credential_key_id: string;
    api_key?: string;
    save_key?: boolean;
    use_proxy?: boolean;
    workspace?: string;
  }): Promise<DiscoverObserverModelsResponse> {
    return this.requestIdeApi<DiscoverObserverModelsResponse>("POST", "/review-policy/discover-models", {
      provider_type: options.provider_type,
      base_url: options.base_url,
      credential_key_id: options.credential_key_id,
      ...(options.api_key ? { api_key: options.api_key } : {}),
      save_key: options.save_key !== false,
      ...(typeof options.use_proxy === "boolean" ? { use_proxy: options.use_proxy } : {}),
      ...(options.workspace ? { workspace: options.workspace } : {}),
    });
  }

  public async discoverModels(options: {
    api_base_url?: string;
    api_key?: string;
    workspace?: string;
  } = {}): Promise<DiscoverModelsResponse> {
    return this.requestIdeApi<DiscoverModelsResponse>("POST", "/models/discover", {
      ...(options.api_base_url ? { api_base_url: options.api_base_url } : {}),
      ...(options.api_key ? { api_key: options.api_key } : {}),
      ...(options.workspace ? { workspace: options.workspace } : {}),
    });
  }

  public async runPrompt(options: {
    prompt: string;
    mode: "task" | "ask";
    model_name?: string;
    api_base_url?: string;
    verification_commands?: string[];
    resume?: boolean;
    workspace?: string;
  }): Promise<PromptRunResponse> {
    const idempotencyKey = `vsc-prompt-${crypto.randomUUID()}`;
    return this.requestIdeApi<PromptRunResponse>("POST", "/prompt/run", {
      prompt: options.prompt,
      mode: options.mode,
      ...(options.model_name ? { model_name: options.model_name } : {}),
      ...(options.api_base_url ? { api_base_url: options.api_base_url } : {}),
      ...(options.verification_commands ? { verification_commands: options.verification_commands } : {}),
      resume: Boolean(options.resume),
      idempotency_key: idempotencyKey,
      ...(options.workspace ? { workspace: options.workspace } : {}),
    });
  }

  public async getPromptStatus(workspace?: string): Promise<PromptRunResponse> {
    return this.requestIdeApi<PromptRunResponse>("GET", "/prompt/status", undefined, { workspace });
  }

  public async submitLiveRequestApi(
    prompt: string,
    phase: string = "active",
    workspace?: string
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = `vsc-lr-${crypto.randomUUID()}`;
    return this.requestIdeApi<Record<string, unknown>>("POST", "/live-request", {
      prompt,
      phase,
      idempotency_key: idempotencyKey,
      ...(workspace ? { workspace } : {}),
    });
  }

  public async getWorkspaceActivityApi(
    workspace?: string,
    afterSeq: number = 0,
    limit: number = 50
  ): Promise<ActivityPageResponse> {
    return this.requestIdeApi<ActivityPageResponse>("GET", "/activity", undefined, {
      workspace,
      after_seq: afterSeq,
      limit,
    });
  }
}
