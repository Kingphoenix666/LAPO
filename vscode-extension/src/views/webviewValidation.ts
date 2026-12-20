/**
 * Strict validation for Webview -> Extension Host messages, CSP generation,
 * and Workspace Trust + Server Permission gating (IDE-04).
 * Zero dependency on `vscode` so every rule is unit-tested in Node.
 */

import * as crypto from "node:crypto";
import { NegotiatedSession } from "../connection/negotiation";

export type ValidatedWebviewCommand =
  | { type: "ready" }
  | { type: "refresh" }
  | { type: "connect" }
  | { type: "disconnect" }
  | { type: "setToken" }
  | { type: "openSettings" }
  | { type: "selectWorkspace"; alias: string }
  | { type: "addOpenFolderWorkspace" }
  | {
      type: "manageWorkspace";
      action: "add" | "update" | "remove";
      workspaceDir?: string;
      alias?: string;
      ruleName?: string;
      enabled?: boolean;
      setDefault?: boolean;
    }
  | { type: "loadSettings" }
  | { type: "saveSettings"; settings: Record<string, unknown> }
  | { type: "loadReviewPolicy" }
  | { type: "saveReviewPolicy"; policy: Record<string, unknown> }
  | {
      type: "discoverObserverModels";
      providerType: "openai_compatible" | "openai" | "gemini";
      baseUrl: string;
      credentialKeyId: string;
      apiKey?: string;
      saveKey?: boolean;
      useProxy?: boolean;
    }
  | { type: "discoverModels"; apiBaseUrl?: string; apiKey?: string }
  | {
      type: "runPrompt";
      prompt: string;
      mode: "task" | "ask" | "live_request";
      modelName?: string;
      apiBaseUrl?: string;
      resume?: boolean;
    }
  | { type: "runChecks"; phaseId?: number; forceRerun?: boolean }
  | { type: "submitLiveRequest"; prompt: string; phase: string }
  | { type: "executionControl"; command: "start" | "pause" | "resume" | "stop"; reason: string }
  | {
      type: "reviewAction";
      action: "approve_proposal" | "reject_proposal" | "approve_phase_gate" | "reject_phase_gate";
      targetId: string;
      reason: string;
      expectedDigest?: string;
    }
  | { type: "openRevisionDiff"; revisionId: string };

export interface MessageValidationResult {
  ok: boolean;
  command?: ValidatedWebviewCommand;
  error?: string;
}

const REVISION_ID_RE = /^rev_[A-Za-z0-9_-]{1,120}$/;
const ALIAS_RE = /^[A-Za-z0-9._-]{1,64}$/;
const EXECUTION_COMMANDS = new Set(["start", "pause", "resume", "stop"]);
const REVIEW_ACTIONS = new Set(["approve_proposal", "reject_proposal", "approve_phase_gate", "reject_phase_gate"]);
const WORKSPACE_ACTIONS = new Set(["add", "update", "remove"]);
const ALLOWED_REVIEW_POLICY_KEYS = new Set([
  "review_gate_mode",
  "lead_reviewer_actor_id",
  "authority_mode",
  "delivery_policy",
  "primary_owner",
  "fallback_owner",
  "independent_first",
  "runner_enabled",
  "block_cosmetic_findings",
  "max_review_cycles_per_phase",
  "keep_alive_interval_s",
  "approval_timeout_s",
  "observers",
]);
const PROMPT_MODES = new Set(["task", "ask", "live_request"]);
export const VALID_TERMINAL_PROFILES = ["restricted", "approved_full_access", "trusted_full_access"] as const;
const VALID_TERMINAL_PROFILES_SET = new Set<string>(VALID_TERMINAL_PROFILES);
const ALLOWED_SETTINGS_KEYS = new Set([
  "api_base_url",
  "model_name",
  "api_key",
  "clear_api_key",
  "context_setting",
  "reasoning_effort",
  "temperature",
  "max_gen_tokens",
  "tool_protocol",
  "unattended_auto_verify",
  "auto_install_deps",
  "terminal_profile",
  "backup_enabled",
  "primary_proxy",
  "fallback_proxy",
  "route_api_via_proxy",
]);

export function generateCspNonce(): string {
  return crypto.randomBytes(16).toString("base64");
}

export function buildWebviewCsp(cspSource: string, nonce: string): string {
  const safeSource = String(cspSource || "").trim() || "'none'";
  return [
    "default-src 'none'",
    `img-src ${safeSource} data:`,
    `style-src ${safeSource} 'nonce-${nonce}'`,
    `script-src 'nonce-${nonce}'`,
    "connect-src 'none'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
}

export function validateWebviewMessage(raw: unknown): MessageValidationResult {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, error: "Webview message must be a plain JSON object." };
  }
  const msg = raw as Record<string, unknown>;
  const type = typeof msg.type === "string" ? msg.type.trim() : "";

  switch (type) {
    case "ready":
    case "refresh":
    case "connect":
    case "disconnect":
    case "setToken":
    case "openSettings":
    case "addOpenFolderWorkspace":
    case "loadSettings":
    case "loadReviewPolicy":
      return { ok: true, command: { type } };

    case "selectWorkspace": {
      const alias = typeof msg.alias === "string" ? msg.alias.trim() : "";
      if (!ALIAS_RE.test(alias)) {
        return { ok: false, error: "Invalid workspace alias." };
      }
      return { ok: true, command: { type: "selectWorkspace", alias } };
    }

    case "manageWorkspace": {
      const action = typeof msg.action === "string" ? msg.action.trim().toLowerCase() : "";
      if (!WORKSPACE_ACTIONS.has(action)) {
        return { ok: false, error: `Unsupported workspace action '${action}'.` };
      }
      const alias = typeof msg.alias === "string" && msg.alias.trim() ? msg.alias.trim().slice(0, 64) : undefined;
      const workspaceDir =
        typeof msg.workspaceDir === "string" && msg.workspaceDir.trim()
          ? msg.workspaceDir.trim().slice(0, 1024)
          : undefined;
      const ruleName =
        typeof msg.ruleName === "string" && msg.ruleName.trim() ? msg.ruleName.trim().slice(0, 64) : undefined;
      if (action === "add" && !workspaceDir) {
        return { ok: false, error: "manageWorkspace(add) requires workspaceDir." };
      }
      if ((action === "update" || action === "remove") && !alias) {
        return { ok: false, error: `manageWorkspace(${action}) requires alias.` };
      }
      return {
        ok: true,
        command: {
          type: "manageWorkspace",
          action: action as "add" | "update" | "remove",
          workspaceDir,
          alias,
          ruleName,
          enabled: typeof msg.enabled === "boolean" ? msg.enabled : undefined,
          setDefault: typeof msg.setDefault === "boolean" ? msg.setDefault : undefined,
        },
      };
    }

    case "saveSettings": {
      const rawSettings = msg.settings;
      if (!rawSettings || typeof rawSettings !== "object" || Array.isArray(rawSettings)) {
        return { ok: false, error: "saveSettings requires a settings object." };
      }
      const cleaned: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rawSettings as Record<string, unknown>)) {
        if (ALLOWED_SETTINGS_KEYS.has(k)) {
          cleaned[k] = v;
        }
      }
      if ("terminal_profile" in cleaned) {
        const tp = typeof cleaned.terminal_profile === "string" ? cleaned.terminal_profile.trim().toLowerCase() : "";
        if (!tp || !VALID_TERMINAL_PROFILES_SET.has(tp)) {
          return {
            ok: false,
            error: `Invalid terminal_profile '${tp}'. Allowed values: ${VALID_TERMINAL_PROFILES.join(", ")}.`,
          };
        }
        cleaned.terminal_profile = tp;
      }
      return { ok: true, command: { type: "saveSettings", settings: cleaned } };
    }

    case "saveReviewPolicy": {
      const rawPolicy = msg.policy;
      if (!rawPolicy || typeof rawPolicy !== "object" || Array.isArray(rawPolicy)) {
        return { ok: false, error: "saveReviewPolicy requires a policy object." };
      }
      const cleaned: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rawPolicy as Record<string, unknown>)) {
        if (ALLOWED_REVIEW_POLICY_KEYS.has(k)) {
          cleaned[k] = v;
        }
      }
      return { ok: true, command: { type: "saveReviewPolicy", policy: cleaned } };
    }

    case "discoverModels": {
      const apiBaseUrl =
        typeof msg.apiBaseUrl === "string" && msg.apiBaseUrl.trim()
          ? msg.apiBaseUrl.trim().slice(0, 512)
          : undefined;
      const apiKey =
        typeof msg.apiKey === "string" && msg.apiKey.trim()
          ? msg.apiKey.trim().slice(0, 512)
          : undefined;
      return { ok: true, command: { type: "discoverModels", apiBaseUrl, apiKey } };
    }

    case "discoverObserverModels": {
      const rawType = typeof msg.providerType === "string" ? msg.providerType.trim().toLowerCase() : "openai_compatible";
      const providerType: "openai_compatible" | "openai" | "gemini" =
        rawType === "openai" || rawType === "gemini" ? rawType : "openai_compatible";
      const baseUrl = typeof msg.baseUrl === "string" ? msg.baseUrl.trim().slice(0, 512) : "";
      const credentialKeyId = typeof msg.credentialKeyId === "string" ? msg.credentialKeyId.trim().slice(0, 96) : "";
      const apiKey =
        typeof msg.apiKey === "string" && msg.apiKey.trim()
          ? msg.apiKey.trim().slice(0, 512)
          : undefined;
      const saveKey = typeof msg.saveKey === "boolean" ? msg.saveKey : true;
      const useProxy = typeof msg.useProxy === "boolean" ? msg.useProxy : undefined;
      return {
        ok: true,
        command: {
          type: "discoverObserverModels",
          providerType,
          baseUrl,
          credentialKeyId,
          apiKey,
          saveKey,
          useProxy,
        },
      };
    }

    case "runPrompt": {
      const mode = typeof msg.mode === "string" ? msg.mode.trim().toLowerCase() : "task";
      if (!PROMPT_MODES.has(mode)) {
        return { ok: false, error: `Unsupported prompt mode '${mode}'.` };
      }
      const prompt = typeof msg.prompt === "string" ? msg.prompt.trim() : "";
      const resume = Boolean(msg.resume);
      if (!prompt && !resume) {
        return { ok: false, error: "Prompt must not be empty." };
      }
      if (prompt.length > 16000) {
        return { ok: false, error: "Prompt exceeds 16000 character limit." };
      }
      const modelName =
        typeof msg.modelName === "string" && msg.modelName.trim() ? msg.modelName.trim().slice(0, 240) : undefined;
      const apiBaseUrl =
        typeof msg.apiBaseUrl === "string" && msg.apiBaseUrl.trim()
          ? msg.apiBaseUrl.trim().slice(0, 512)
          : undefined;
      return {
        ok: true,
        command: {
          type: "runPrompt",
          prompt,
          mode: mode as "task" | "ask" | "live_request",
          modelName,
          apiBaseUrl,
          resume,
        },
      };
    }

    case "runChecks": {
      const phaseId =
        typeof msg.phaseId === "number" && Number.isInteger(msg.phaseId) && msg.phaseId >= 1
          ? msg.phaseId
          : undefined;
      const forceRerun = Boolean(msg.forceRerun);
      return { ok: true, command: { type: "runChecks", phaseId, forceRerun } };
    }

    case "submitLiveRequest": {
      const prompt = typeof msg.prompt === "string" ? msg.prompt.trim() : "";
      if (!prompt || prompt.length > 8000) {
        return { ok: false, error: "Live Request prompt must be 1..8000 characters." };
      }
      const phase = typeof msg.phase === "string" && msg.phase.trim() ? msg.phase.trim().slice(0, 32) : "active";
      return { ok: true, command: { type: "submitLiveRequest", prompt, phase } };
    }

    case "executionControl": {
      const cmd = typeof msg.command === "string" ? msg.command.trim().toLowerCase() : "";
      if (!EXECUTION_COMMANDS.has(cmd)) {
        return { ok: false, error: `Unsupported executionControl command '${cmd}'.` };
      }
      const reason = typeof msg.reason === "string" ? msg.reason.trim().slice(0, 240) : "";
      return {
        ok: true,
        command: {
          type: "executionControl",
          command: cmd as "start" | "pause" | "resume" | "stop",
          reason,
        },
      };
    }

    case "reviewAction": {
      const action = typeof msg.action === "string" ? msg.action.trim().toLowerCase() : "";
      if (!REVIEW_ACTIONS.has(action)) {
        return { ok: false, error: `Unsupported reviewAction '${action}'.` };
      }
      const targetId = typeof msg.targetId === "string" ? msg.targetId.trim() : "";
      if (!targetId || targetId.length > 160) {
        return { ok: false, error: "reviewAction requires a valid targetId." };
      }
      const reason = typeof msg.reason === "string" ? msg.reason.trim().slice(0, 240) : "";
      const expectedDigest =
        typeof msg.expectedDigest === "string" && msg.expectedDigest.trim()
          ? msg.expectedDigest.trim().slice(0, 128)
          : undefined;
      return {
        ok: true,
        command: {
          type: "reviewAction",
          action: action as "approve_proposal" | "reject_proposal" | "approve_phase_gate" | "reject_phase_gate",
          targetId,
          reason,
          expectedDigest,
        },
      };
    }

    case "openRevisionDiff": {
      const revisionId = typeof msg.revisionId === "string" ? msg.revisionId.trim() : "";
      if (!REVISION_ID_RE.test(revisionId)) {
        return { ok: false, error: "Invalid file revision ID format." };
      }
      return { ok: true, command: { type: "openRevisionDiff", revisionId } };
    }

    default:
      return { ok: false, error: `Unknown or forbidden Webview message type '${type}'.` };
  }
}

export type ControlActionKind =
  | "runChecks"
  | "submitLiveRequest"
  | "executionControl"
  | "reviewAction"
  | "runPrompt"
  | "promptTask"
  | "promptAsk"
  | "manageWorkspaces"
  | "workspaceAdd"
  | "readSettings"
  | "discoverModels"
  | "manageSettings";

export function canExecuteControlAction(
  action: ControlActionKind,
  session: NegotiatedSession | null,
  workspaceTrusted: boolean
): { allowed: boolean; reason?: string } {
  if (!session) {
    return { allowed: false, reason: "Not connected to a LAPO server." };
  }
  if (!workspaceTrusted) {
    return {
      allowed: false,
      reason: "Blocked in Untrusted Workspace: trust this workspace in VS Code to invoke LAPO control actions.",
    };
  }
  if (session.actor?.role === "observer") {
    return {
      allowed: false,
      reason: "Observer identities are read-only and cannot execute control or settings actions.",
    };
  }

  // Prefer server-authoritative `effective_access` map whenever provided (Contract 1.1+)
  const ea = session.effectiveAccess;
  if (ea) {
    const keyMap: Record<ControlActionKind, keyof typeof ea> = {
      runChecks: "run_checks",
      submitLiveRequest: "live_request",
      executionControl: "execution_control",
      reviewAction: "review_action",
      runPrompt: "prompt_task",
      promptTask: "prompt_task",
      promptAsk: "prompt_ask",
      manageWorkspaces: "workspace_manage",
      workspaceAdd: "workspace_add",
      readSettings: "settings_read",
      discoverModels: "models_discover",
      manageSettings: "settings_write",
    };
    const dec = ea[keyMap[action]];
    if (dec && typeof dec.allowed === "boolean") {
      return dec.allowed ? { allowed: true } : { allowed: false, reason: dec.reason || `Denied by server (${action}).` };
    }
  }

  // Fallback for older servers without `effective_access` — honor server contract11Tools and strict read_only rule
  const isLegacy = Boolean(session.actor?.is_legacy_token);
  const isNonWritableRule =
    session.ruleName === "read_only" || session.ruleName === "read_only_plus_checks";
  switch (action) {
    case "runChecks":
      return session.checksEnabled
        ? { allowed: true }
        : { allowed: false, reason: "Server policy or identity does not permit lapo_run_checks." };
    case "submitLiveRequest":
      return session.contract11Tools.has("lapo_submit_live_request") && !isNonWritableRule
        ? { allowed: true }
        : { allowed: false, reason: "Live requests require a writable workspace rule and 'issue_live_request' permission." };
    case "executionControl":
      return session.contract11Tools.has("lapo_execution_control") && !isNonWritableRule
        ? { allowed: true }
        : { allowed: false, reason: "Execution control requires a writable workspace rule and 'control_execution' permission." };
    case "runPrompt":
    case "promptTask":
      return session.contract11Tools.has("lapo_run_prompt") && !isNonWritableRule
        ? { allowed: true }
        : { allowed: false, reason: "Autonomous Task prompts are denied on read-only workspaces or without 'control_execution'." };
    case "promptAsk":
      return session.contract11Tools.has("lapo_ask_prompt") || (isLegacy && session.supportsIdeRuntimeApi)
        ? { allowed: true }
        : { allowed: false, reason: "Read-only Ask requires 'observe_project' and 'read_source' permissions." };
    case "reviewAction":
      return session.contract11Tools.has("lapo_review_action") && !isLegacy
        ? { allowed: true }
        : { allowed: false, reason: "Review actions require a non-legacy identity with 'manage_review_decisions' permission." };
    case "manageWorkspaces":
    case "workspaceAdd":
      return session.contract11Tools.has("lapo_manage_workspace") && !isLegacy
        ? { allowed: true }
        : { allowed: false, reason: "Workspace management requires a non-legacy Vault 'admin' token with 'manage_workspaces'." };
    case "readSettings":
      return session.contract11Tools.has("lapo_get_runtime_settings") || (isLegacy && session.supportsIdeRuntimeApi)
        ? { allowed: true }
        : { allowed: false, reason: "Reading settings requires 'manage_runtime_settings' permission." };
    case "discoverModels":
      return session.contract11Tools.has("lapo_discover_models") || (isLegacy && session.supportsIdeRuntimeApi)
        ? { allowed: true }
        : { allowed: false, reason: "Model discovery requires 'manage_runtime_settings' permission." };
    case "manageSettings":
      return session.contract11Tools.has("lapo_update_runtime_settings") && !isNonWritableRule
        ? { allowed: true }
        : { allowed: false, reason: "Updating settings is denied on read-only workspaces or without 'manage_runtime_settings'." };
  }
}
