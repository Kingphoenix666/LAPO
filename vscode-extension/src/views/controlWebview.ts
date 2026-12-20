/**
 * Hardened VS Code WebviewViewProvider for LAPO Orchestrator:
 * - Tab 1: AI Prompt (Task / Ask / Live Request), Run Controls & Live SSE Activity Feed
 * - Tab 2: Models & Core Runtime Settings (API URL, Fetch Models, Encrypted API Key, Profiles)
 * - Tab 3: Multi-Workspace Manager (Dropdown Switch + Add Open VS Code Folder + Rules)
 *
 * Security & UX invariants:
 * - Nonce-based strict Content Security Policy (zero external scripts/CDNs/connect-src).
 * - Zero Bearer tokens or upstream API keys ever sent to Webview DOM or state.
 * - Server-authoritative `effectiveAccess` & `runtimeSettingsOptions` drive all UI controls.
 * - Dirty-form protection prevents external SSE `settings.updated` events from clobbering edits.
 */

import * as vscode from "vscode";
import { NegotiatedSession } from "../connection/negotiation";
import {
  ActivityEventRecord,
  DiscoveredModelItem,
  DiscoveredObserverModelItem,
  EffectiveAccessMap,
  PendingPhaseApprovalItem,
  PromptRunState,
  ReviewPolicyData,
  ReviewPolicyOptions,
  RuntimeSettingsData,
  RuntimeSettingsOptions,
  SseConnectionState,
  WorkspaceSummaryItem,
} from "../models/contract";
import {
  VALID_TERMINAL_PROFILES,
  ValidatedWebviewCommand,
  buildWebviewCsp,
  canExecuteControlAction,
  generateCspNonce,
  validateWebviewMessage,
} from "./webviewValidation";

export interface ControlPanelSnapshot {
  connected: boolean;
  sseState: SseConnectionState;
  sseDetail?: string;
  serverLabel: string;
  workspaceTrusted: boolean;
  session: NegotiatedSession | null;
  activeWorkspaceAlias?: string;
  workspaces: WorkspaceSummaryItem[];
  openFolderPath?: string;
  activePhaseLabel: string;
  events: ActivityEventRecord[];
  runtimeSettings: RuntimeSettingsData | null;
  runtimeSettingsOptions: RuntimeSettingsOptions | null;
  settingsRevision: number;
  reviewPolicy: ReviewPolicyData | null;
  reviewPolicyOptions?: ReviewPolicyOptions | null;
  pendingApprovals: PendingPhaseApprovalItem[];
  reviewPolicyRevision: number;
  observerDiscoveredModels?: DiscoveredObserverModelItem[];
  observerModelsNotice?: string;
  observerModelsMeta?: { providerType: string; baseUrl: string; credentialKeyId: string } | null;
  discoveredModels: DiscoveredModelItem[];
  modelsNotice?: string;
  promptRun: PromptRunState | null;
  lastError?: string;
  lastNotice?: string;
}

export class LapoControlWebviewProvider implements vscode.WebviewViewProvider {
  public static readonly viewId = "lapo.controlView";

  private view: vscode.WebviewView | null = null;
  private snapshot: ControlPanelSnapshot = {
    connected: false,
    sseState: "disconnected",
    serverLabel: "Not connected",
    workspaceTrusted: false,
    session: null,
    workspaces: [],
    activePhaseLabel: "-",
    events: [],
    runtimeSettings: null,
    runtimeSettingsOptions: null,
    settingsRevision: 0,
    reviewPolicy: null,
    reviewPolicyOptions: null,
    pendingApprovals: [],
    reviewPolicyRevision: 0,
    observerDiscoveredModels: [],
    observerModelsNotice: "",
    observerModelsMeta: null,
    discoveredModels: [],
    promptRun: null,
  };

  constructor(
    private readonly extensionUri: vscode.Uri,
    private readonly onValidatedCommand: (cmd: ValidatedWebviewCommand) => Promise<void>,
    private readonly onInvalidMessage: (reason: string) => void
  ) {}

  public resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;
    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [vscode.Uri.joinPath(this.extensionUri, "media")],
    };
    webviewView.webview.html = this.buildHtml(webviewView.webview);

    webviewView.webview.onDidReceiveMessage((raw) => {
      const checked = validateWebviewMessage(raw);
      if (!checked.ok || !checked.command) {
        this.onInvalidMessage(checked.error || "Invalid webview message.");
        return;
      }
      if (checked.command.type === "ready") {
        this.postSnapshot();
        return;
      }
      void this.onValidatedCommand(checked.command);
    });

    webviewView.onDidChangeVisibility(() => {
      if (webviewView.visible) {
        this.postSnapshot();
      }
    });

    webviewView.onDidDispose(() => {
      this.view = null;
    });

    this.postSnapshot();
  }

  public updateSnapshot(next: ControlPanelSnapshot): void {
    this.snapshot = next;
    this.postSnapshot();
  }

  private buildAccessSummary(s: ControlPanelSnapshot): Array<{ key: string; label: string; allowed: boolean; reason: string }> {
    const ea: EffectiveAccessMap | null = s.session?.effectiveAccess ?? null;
    const mk = (
      key: string,
      label: string,
      action: Parameters<typeof canExecuteControlAction>[0],
      override?: { allowed: boolean; reason: string }
    ) => {
      if (override) {
        return { key, label, allowed: override.allowed, reason: override.reason };
      }
      const gate = canExecuteControlAction(action, s.session, s.workspaceTrusted);
      return { key, label, allowed: gate.allowed, reason: gate.reason || "Allowed" };
    };
    return [
      mk("file_write", "Files", "runChecks", {
        allowed: Boolean(ea?.file_write?.allowed ?? s.session?.writeToolsEnabled),
        reason: ea?.file_write?.reason || (s.session?.writeToolsEnabled ? "Allowed" : "Read-only rule"),
      }),
      mk("run_checks", "Checks", "runChecks"),
      mk("settings_write", "Settings", "manageSettings"),
      mk("prompt_ask", "Ask", "promptAsk"),
      mk("prompt_task", "Task", "promptTask"),
      mk("workspace_manage", "Workspaces", "manageWorkspaces"),
      mk("review_room", "Review", "reviewAction", {
        allowed: Boolean(s.session?.supportsReviewRoom),
        reason: s.session?.supportsReviewRoom
          ? "Review Room enabled"
          : s.session?.reviewRoomDisabledReason || "Review Room unavailable",
      }),
    ];
  }

  private postSnapshot(): void {
    if (!this.view) {
      return;
    }
    const s = this.snapshot;
    const actor = s.session?.actor;
    const actorLabel = actor
      ? `${actor.actor_id} (${actor.role}${actor.is_legacy_token ? ", legacy" : ""})`
      : "anonymous";

    const safePayload = {
      type: "state",
      connected: s.connected,
      sseState: s.sseState,
      sseDetail: s.sseDetail || "",
      serverLabel: s.serverLabel,
      workspaceTrusted: s.workspaceTrusted,
      contractVersion: s.session?.contractVersion || "-",
      serverVersion: s.session?.serverVersion || "-",
      workspaceAlias: s.activeWorkspaceAlias || s.session?.workspaceAlias || "-",
      ruleName: s.session?.ruleName || "-",
      actorLabel,
      activePhaseLabel: s.activePhaseLabel,
      openFolderPath: s.openFolderPath || "",
      lastError: s.lastError || "",
      lastNotice: s.lastNotice || "",
      canRunChecks: canExecuteControlAction("runChecks", s.session, s.workspaceTrusted).allowed,
      canSubmitLiveRequest: canExecuteControlAction("submitLiveRequest", s.session, s.workspaceTrusted).allowed,
      canControlExecution: canExecuteControlAction("executionControl", s.session, s.workspaceTrusted).allowed,
      canPromptTask: canExecuteControlAction("promptTask", s.session, s.workspaceTrusted).allowed,
      canPromptAsk: canExecuteControlAction("promptAsk", s.session, s.workspaceTrusted).allowed,
      canManageWorkspaces: canExecuteControlAction("manageWorkspaces", s.session, s.workspaceTrusted).allowed,
      canAddWorkspace: canExecuteControlAction("workspaceAdd", s.session, s.workspaceTrusted).allowed,
      canReadSettings: canExecuteControlAction("readSettings", s.session, s.workspaceTrusted).allowed,
      canDiscoverModels: canExecuteControlAction("discoverModels", s.session, s.workspaceTrusted).allowed,
      canManageSettings: canExecuteControlAction("manageSettings", s.session, s.workspaceTrusted).allowed,
      canReviewAction: canExecuteControlAction("reviewAction", s.session, s.workspaceTrusted).allowed,
      accessSummary: s.connected ? this.buildAccessSummary(s) : [],
      workspaces: (s.workspaces || []).map((w) => ({
        alias: w.alias,
        workspaceDir: w.workspace_dir || "",
        ruleName: w.rule_name || "read_only",
        ruleSummary: w.rule_summary || w.rule_name || "",
        enabled: w.enabled !== false,
        isDefault: Boolean(w.is_default),
      })),
      runtimeSettings: s.runtimeSettings,
      runtimeSettingsOptions: s.runtimeSettingsOptions || {
        terminal_profiles: [...VALID_TERMINAL_PROFILES],
        reasoning_efforts: ["", "none", "low", "medium", "high"],
      },
      settingsRevision: s.settingsRevision,
      reviewPolicy: s.reviewPolicy,
      reviewPolicyOptions: s.reviewPolicyOptions || null,
      pendingApprovals: s.pendingApprovals || [],
      reviewPolicyRevision: s.reviewPolicyRevision,
      observerDiscoveredModels: s.observerDiscoveredModels || [],
      observerModelsNotice: s.observerModelsNotice || "",
      observerModelsMeta: s.observerModelsMeta || null,
      discoveredModels: s.discoveredModels || [],
      modelsNotice: s.modelsNotice || "",
      promptRun: s.promptRun,
      events: (s.events || []).slice(-60).map((ev) => {
        const meta = (ev.metadata || {}) as Record<string, unknown>;
        const changeScope = String(meta.change_scope || "canonical").toLowerCase();
        const revId =
          Array.isArray(ev.file_revision_ids) && ev.file_revision_ids.length > 0
            ? String(ev.file_revision_ids[0])
            : "";
        return {
          seq: ev.event_seq,
          eventType: ev.event_type,
          summary: ev.summary,
          actor: ev.actor_id || "system",
          scope: changeScope === "session" ? "session" : "canonical",
          revisionId: revId,
          timestamp: ev.timestamp_utc || "",
        };
      }),
    };
    void this.view.webview.postMessage(safePayload);
  }

  private buildHtml(webview: vscode.Webview): string {
    const nonce = generateCspNonce();
    const csp = buildWebviewCsp(webview.cspSource, nonce);

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LAPO Orchestrator</title>
  <style nonce="${nonce}">
    body {
      font-family: var(--vscode-font-family);
      font-size: var(--vscode-font-size);
      color: var(--vscode-foreground);
      padding: 8px;
      margin: 0;
    }
    .card {
      border: 1px solid var(--vscode-panel-border);
      border-radius: 4px;
      padding: 8px;
      margin-bottom: 8px;
      background: var(--vscode-editor-background);
    }
    .row { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-top: 6px; }
    .tabs { display: flex; gap: 4px; margin-bottom: 8px; }
    .tab-btn {
      flex: 1;
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
      border: 1px solid var(--vscode-panel-border);
      border-radius: 3px;
      padding: 5px 4px;
      font-size: 11px;
      cursor: pointer;
    }
    .tab-btn.active {
      background: var(--vscode-button-background);
      color: var(--vscode-button-foreground);
      font-weight: 600;
    }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }
    .kv { font-size: 11px; opacity: 0.9; margin: 2px 0; }
    .label { display: block; font-size: 11px; margin: 6px 0 2px 0; opacity: 0.9; }
    .badge {
      display: inline-block;
      padding: 1px 6px;
      border-radius: 10px;
      font-size: 10px;
      font-weight: 600;
      border: 1px solid var(--vscode-panel-border);
    }
    .badge-ok { color: #22c55e; border-color: #22c55e; }
    .badge-warn { color: #f59e0b; border-color: #f59e0b; }
    .badge-err { color: #ef4444; border-color: #ef4444; }
    .badge-session { color: #38bdf8; border-color: #38bdf8; }
    .badge-canonical { color: #a855f7; border-color: #a855f7; }
    .access-grid { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 5px; }
    .access-pill {
      font-size: 10px;
      padding: 1px 5px;
      border-radius: 3px;
      border: 1px solid var(--vscode-panel-border);
      cursor: help;
    }
    .pill-allow { color: #22c55e; border-color: rgba(34,197,94,0.45); }
    .pill-deny { color: #ef4444; border-color: rgba(239,68,68,0.45); opacity: 0.85; }
    button {
      background: var(--vscode-button-background);
      color: var(--vscode-button-foreground);
      border: none;
      border-radius: 3px;
      padding: 4px 8px;
      cursor: pointer;
      font-size: 11px;
    }
    button.sec {
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
    }
    button.btn-conn-toggle {
      min-width: 96px;
      width: 96px;
      text-align: center;
      font-weight: 600;
      color: #ffffff;
      border: 1px solid transparent;
    }
    button.btn-conn-green {
      background: #16a34a;
      border-color: #15803d;
    }
    button.btn-conn-red {
      background: #dc2626;
      border-color: #b91c1c;
    }
    .role-item, .approval-item {
      border-bottom: 1px solid var(--vscode-panel-border);
      padding: 6px 0;
      font-size: 11px;
    }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
    button:hover { opacity: 0.92; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    input, select, textarea {
      width: 100%;
      box-sizing: border-box;
      background: var(--vscode-input-background);
      color: var(--vscode-input-foreground);
      border: 1px solid var(--vscode-input-border);
      border-radius: 3px;
      padding: 4px 6px;
      font-family: inherit;
      font-size: 11px;
    }
    textarea { min-height: 62px; resize: vertical; }
    .chk-row { display: flex; align-items: center; gap: 6px; margin-top: 5px; font-size: 11px; }
    .chk-row input { width: auto; }
    .errbox { color: var(--vscode-errorForeground); font-size: 11px; margin-top: 6px; word-break: break-word; }
    .warnbox { color: #f59e0b; font-size: 11px; margin-top: 6px; word-break: break-word; }
    .okbox { color: #22c55e; font-size: 11px; margin-top: 6px; word-break: break-word; }
    .feed { max-height: 240px; overflow-y: auto; font-size: 11px; }
    .evt { border-bottom: 1px solid var(--vscode-panel-border); padding: 5px 0; }
    .evt-head { display: flex; justify-content: space-between; gap: 4px; align-items: center; }
    .evt-sum { margin-top: 2px; word-break: break-word; }
    .link-btn { background: transparent; color: var(--vscode-textLink-foreground); padding: 0 4px; text-decoration: underline; }
    .ans-box {
      max-height: 160px;
      overflow-y: auto;
      white-space: pre-wrap;
      font-size: 11px;
      padding: 6px;
      margin-top: 6px;
      border-radius: 3px;
      background: var(--vscode-textCodeBlock-background);
      border: 1px solid var(--vscode-panel-border);
    }
    .ws-item { border-bottom: 1px solid var(--vscode-panel-border); padding: 6px 0; font-size: 11px; }
    .ws-path { opacity: 0.75; word-break: break-all; font-size: 10px; margin-top: 2px; }
    .tier-row { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
    .tier-btn {
      font-size: 10px;
      padding: 1px 6px;
      border-radius: 10px;
      border: 1px solid var(--vscode-panel-border);
      background: transparent;
      color: var(--vscode-foreground);
      opacity: 0.55;
      cursor: pointer;
    }
    .tier-btn.active {
      background: rgba(56, 189, 248, 0.18);
      border-color: #38bdf8;
      color: #38bdf8;
      opacity: 1;
      font-weight: 600;
    }
    .obs-catalog {
      max-height: 170px;
      overflow-y: auto;
      border: 1px solid var(--vscode-panel-border);
      border-radius: 3px;
      padding: 4px;
      margin-top: 6px;
      font-size: 11px;
    }
    .obs-cat-row {
      display: flex;
      flex-direction: column;
      gap: 2px;
      padding: 4px 5px;
      border-bottom: 1px solid rgba(128,128,128,0.15);
      border-radius: 3px;
      cursor: pointer;
    }
    .obs-cat-row.active-edit {
      background: rgba(56, 189, 248, 0.14);
      border-left: 2px solid #38bdf8;
    }
    .obs-cat-main {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }
    .obs-cat-left {
      display: flex;
      align-items: center;
      gap: 5px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex: 1;
    }
    .obs-cat-left input[type="checkbox"] { width: auto; flex: none; }
    .obs-cat-sub {
      font-size: 10px;
      opacity: 0.78;
      padding-left: 20px;
      word-break: break-word;
    }
    .inline-edit-box {
      margin-top: 6px;
      padding: 6px;
      border: 1px solid var(--vscode-panel-border);
      border-radius: 3px;
      background: rgba(128,128,128,0.06);
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="row" style="margin-top:0; justify-content:space-between;">
      <strong>LAPO Core</strong>
      <span id="connBadge" class="badge badge-warn">Disconnected</span>
    </div>
    <div class="kv">Server: <span id="serverLabel">-</span> (<span id="contractLabel">-</span>) • SSE: <span id="sseLabel">disconnected</span></div>
    <div class="kv">Actor: <span id="actorLabel">-</span> • Rule: <strong id="ruleLabel">-</strong> • Phase: <span id="phaseLabel">-</span></div>
    <div id="accessGrid" class="access-grid"></div>
    <label class="label" for="wsSelect">Active Workspace:</label>
    <div class="row" style="margin-top:2px; flex-wrap:nowrap;">
      <select id="wsSelect"></select>
      <button id="btnAddOpenQuick" class="sec" title="Add currently open VS Code folder to LAPO (requires Vault admin token)" disabled>+Folder</button>
    </div>
    <label class="label" for="wsRuleSelect">Active Workspace Access Rule (Live Sync):</label>
    <div class="row" style="margin-top:2px; flex-wrap:nowrap;">
      <select id="wsRuleSelect" disabled>
        <option value="read_only">Read-Only (Safe Default)</option>
        <option value="read_only_plus_checks">Read-Only + Checks</option>
        <option value="approval_first">Approval First</option>
        <option value="workspace_full_access">Workspace Full Access</option>
      </select>
    </div>
    <div id="trustWarn" class="errbox" style="display:none;">Untrusted Workspace: Read-only mode active.</div>
    <div id="errBox" class="errbox" style="display:none;"></div>
    <div id="okBox" class="okbox" style="display:none;"></div>
    <div class="row">
      <button id="btnToggleConn" class="btn-conn-toggle btn-conn-green" title="Connect or disconnect from LAPO MCP Server">Connect</button>
      <button id="btnRefresh" class="sec">Refresh</button>
      <button id="btnSetToken" class="sec" title="Optional for remote servers (local PC auto-authenticates as Owner Admin)">Set Token</button>
      <button id="btnOpenExtSettings" class="sec" title="Open LAPO Extension Settings in VS Code (Server Host, Port, Scheme)">⚙ Settings</button>
    </div>
  </div>

  <div class="tabs">
    <button id="tabBtnPrompt" class="tab-btn active">AI Prompt</button>
    <button id="tabBtnSettings" class="tab-btn">Models & Settings</button>
    <button id="tabBtnRoles" class="tab-btn">Roles & Gate</button>
    <button id="tabBtnWorkspaces" class="tab-btn">Workspaces</button>
  </div>

  <!-- TAB 1: AI PROMPT & LIVE ACTIVITY -->
  <div id="panePrompt" class="tab-pane active">
    <div class="card">
      <strong>Send Prompt to LAPO Model</strong>
      <label class="label" for="promptMode">Execution Mode:</label>
      <select id="promptMode">
        <option value="task">Autonomous Task (Full LAPO Orchestrator — Writable Rule Only)</option>
        <option value="ask">Ask Model (Fast Read-Only Q&A)</option>
        <option value="live_request">Live Request (Inject into Running Phase)</option>
      </select>
      <div id="promptModeHint" class="kv"></div>
      <label class="label" for="promptInput">Instruction:</label>
      <textarea id="promptInput" placeholder="Describe what LAPO should build, fix, or explain..."></textarea>
      <div class="row">
        <button id="btnRunPrompt" disabled>Run Prompt</button>
        <button id="btnChecks" class="sec" disabled>Run Checks</button>
        <button id="btnPause" class="sec" disabled>Pause</button>
        <button id="btnResume" class="sec" disabled>Resume</button>
        <button id="btnStop" class="sec" disabled>Stop</button>
      </div>
      <div id="runBox" style="display:none; margin-top:8px;">
        <div class="kv">Run: <strong id="runStatus">-</strong> • Model: <span id="runModel">-</span></div>
        <div id="runAnswer" class="ans-box"></div>
      </div>
    </div>

    <div class="card">
      <strong>Live Activity Feed</strong>
      <div id="feed" class="feed"><div class="kv">No activity events yet.</div></div>
    </div>
  </div>

  <!-- TAB 2: MODELS & CORE SETTINGS -->
  <div id="paneSettings" class="tab-pane">
    <div class="card">
      <strong>Model & Provider (Per Workspace)</strong>
      <div id="settingsDirtyWarn" class="warnbox" style="display:none;">
        External settings updated on server — click Reload to sync (your unsaved edits are preserved).
      </div>
      <div id="settingsRoWarn" class="warnbox" style="display:none;">
        Read-only workspace rule: Settings can be inspected and models discovered, but saving changes is blocked by server policy.
      </div>
      <div id="settingsValidationErr" class="errbox" style="display:none;"></div>
      <label class="label" for="setApiUrl">API Base URL (Local or Cloud OpenAI-Compatible):</label>
      <input id="setApiUrl" type="text" placeholder="e.g., localhost:47831/v1 or OpenAI/Gemini endpoint" />
      <div class="row">
        <button id="btnFetchModels" class="sec" disabled>Fetch Models</button>
        <span id="modelsNotice" class="kv"></span>
      </div>
      <label class="label" for="setModelSelect">Discovered Models:</label>
      <select id="setModelSelect"><option value="">-- Click Fetch Models or type below --</option></select>
      <label class="label" for="setModelName">Active Model ID:</label>
      <input id="setModelName" type="text" placeholder="e.g., qwen3-coder-30b / gemini-2.5-pro" />
      <label class="label" for="setApiKey">API Key (Encrypted in LAPO Vault — also used for Fetch Models):</label>
      <input id="setApiKey" type="password" placeholder="Leave blank to keep existing key" />
      <div class="kv" id="apiKeyStatus">Key status: -</div>
      <label class="chk-row"><input id="chkClearKey" type="checkbox" /> Clear stored API key on save</label>

      <label class="label" for="setContext">Context Size:</label>
      <input id="setContext" type="text" placeholder="auto / 32k / 64k / 128k" />
      <label class="label" for="setEffort">Reasoning Effort:</label>
      <select id="setEffort">
        <option value="">default</option>
        <option value="none">none</option>
        <option value="low">low</option>
        <option value="medium">medium</option>
        <option value="high">high</option>
      </select>
      <label class="label" for="setTemp">Temperature (0.0 – 2.0):</label>
      <input id="setTemp" type="number" step="0.05" min="0" max="2" value="0.15" />
      <label class="label" for="setTerminal">Terminal Security Profile (Core Authoritative):</label>
      <select id="setTerminal"></select>
      <label class="chk-row"><input id="chkAutoVerify" type="checkbox" /> Unattended Auto-Verify</label>
      <label class="chk-row"><input id="chkAutoDeps" type="checkbox" /> Auto-Install Dependencies</label>
      <label class="chk-row"><input id="chkBackup" type="checkbox" /> Backup Snapshots Enabled</label>

      <div class="row" style="margin-top:8px;">
        <button id="btnSaveSettings" disabled>Save Settings</button>
        <button id="btnReloadSettings" class="sec" disabled>Reload</button>
      </div>
    </div>
  </div>

  <!-- TAB 3: MODEL ROLES & PHASE COMPLETION GATE -->
  <div id="paneRoles" class="tab-pane">
    <div class="card">
      <strong>Main Model & Phase Completion Rule</strong>
      <div class="kv">Main Model (Executor): <strong id="roleMainModelLabel">-</strong></div>
      <div class="kv" id="roleMainUrlLabel" style="opacity:0.75;">-</div>
      <div class="row" style="margin-top:4px;">
        <button id="btnJumpModels" class="sec">Change Main Model (Local / Cloud API)</button>
      </div>
      <label class="label" for="roleGateMode">Phase Completion Approval Rule:</label>
      <select id="roleGateMode">
        <option value="off">Pass Only (Close phase automatically when checks pass)</option>
        <option value="pass_plus_lead_reviewer">Pass + Lead Reviewer Approval (Keep-Alive + Anti-Loop)</option>
        <option value="advisory">Advisory (Non-blocking review)</option>
        <option value="required_findings_resolved">Required Findings Resolved</option>
        <option value="required_owner_review">Required Owner Review</option>
        <option value="manual">Manual Owner Approval</option>
      </select>
      <label class="label" for="roleLeadSelect">Lead Reviewer (ادمین ناظرها — Reviews & sends approved Live Requests):</label>
      <select id="roleLeadSelect"></select>
      <label class="chk-row"><input id="chkBlockCosmetic" type="checkbox" checked /> Anti-Loop: Ignore cosmetic / style nitpicks (e.g. (2+2)=4 vs 2+2=4)</label>
      <div class="grid-2">
        <div>
          <label class="label" for="inpMaxCycles">Max Review Cycles:</label>
          <input id="inpMaxCycles" type="number" min="1" max="10" value="2" />
        </div>
        <div>
          <label class="label" for="inpKeepAlive">Local Keep-Alive (s):</label>
          <input id="inpKeepAlive" type="number" min="10" max="300" value="45" />
        </div>
      </div>
      <label class="label" for="inpApprovalTimeout">Approval Wait Timeout (s, escalates to Owner on timeout):</label>
      <input id="inpApprovalTimeout" type="number" min="30" max="3600" value="300" />
      <label class="chk-row"><input id="chkRunnerEnabled" type="checkbox" /> Enable automatic Internal API Observer Runner</label>
      <label class="chk-row"><input id="chkIndependentFirst" type="checkbox" checked /> Require Independent-First review before Cross-Review</label>
    </div>

    <div class="card">
      <strong>Add / Import Observer Models from API (Per-Model Settings)</strong>
      <div class="kv">Paste one Base URL + API Key (NVIDIA, OpenRouter, 9Router, Gemini, Custom), fetch models with Context Windows, and configure EACH model independently before adding.</div>
      <label class="label" for="obsPresetSelect">Provider Preset:</label>
      <select id="obsPresetSelect"></select>
      <div class="grid-2">
        <div>
          <label class="label" for="obsProviderType">API Type:</label>
          <select id="obsProviderType">
            <option value="openai_compatible">openai_compatible</option>
            <option value="openai">openai</option>
            <option value="gemini">gemini</option>
          </select>
        </div>
        <div>
          <label class="label" for="obsVaultKeyId">Vault Key ID:</label>
          <input id="obsVaultKeyId" type="text" list="obsVaultKeysList" placeholder="e.g. provider-nvidia" />
          <datalist id="obsVaultKeysList"></datalist>
        </div>
      </div>
      <label class="label" for="obsBaseUrl">API Base URL:</label>
      <input id="obsBaseUrl" type="text" placeholder="e.g. https://integrate.api.nvidia.com/v1" />
      <label class="label" for="obsApiKey">API Key (saved encrypted in LAPO Vault; optional if already saved):</label>
      <input id="obsApiKey" type="password" placeholder="Paste key once — never written to workspace" />
      <div class="grid-2" style="margin-top:4px;">
        <div>
          <label class="label" for="inpObsPrefix">Default ID Prefix (opt):</label>
          <input id="inpObsPrefix" type="text" placeholder="e.g. nv, or, 9r" />
        </div>
        <div style="display:flex; align-items:flex-end;">
          <label class="chk-row" style="margin-top:0;"><input id="chkObsFetchProxy" type="checkbox" checked /> Default Proxy (Fetch &amp; new models)</label>
        </div>
      </div>
      <div class="row">
        <button id="btnFetchObsModels" class="sec" disabled>Save Key &amp; Fetch Models</button>
      </div>
      <div id="obsModelsNotice" class="kv" style="margin-top:4px;"></div>

      <div class="row" style="margin-top:6px; flex-wrap:nowrap;">
        <input id="inpObsManualModel" type="text" placeholder="Manual Model ID (if endpoint has no /models)..." />
        <button id="btnAddManualObsModel" class="sec">+Add to List</button>
      </div>

      <div id="obsCatalogSection" style="display:none; margin-top:6px;">
        <input id="inpObsModelFilter" type="text" placeholder="Filter models (e.g. llama, qwen, claude, gemini)..." />
        <div class="row" style="margin-top:4px;">
          <button id="btnObsCheckVisible" class="sec">Check Visible</button>
          <button id="btnObsUncheckAll" class="sec">Uncheck All</button>
        </div>
        <div id="obsCatalogList" class="obs-catalog"></div>

        <div id="obsSelEditorBox" class="inline-edit-box" style="display:none;">
          <div id="obsSelModelTitle" class="kv" style="font-weight:600; color:#38bdf8;">Select a model row above to edit its individual settings.</div>
          <div class="grid-2">
            <div>
              <label class="label" for="inpSelObsId">Observer ID:</label>
              <input id="inpSelObsId" type="text" placeholder="observer id" />
            </div>
            <div>
              <label class="label" for="inpSelObsCtx">Context (e.g. 128K, 1M):</label>
              <input id="inpSelObsCtx" type="text" placeholder="Blank = Auto" />
            </div>
          </div>
          <div class="grid-2">
            <div>
              <label class="label" for="inpSelObsReset">Fresh-Chat Reset @ (40–95%):</label>
              <input id="inpSelObsReset" type="number" min="40" max="95" value="80" />
            </div>
            <div style="display:flex; flex-direction:column; justify-content:flex-end;">
              <label class="chk-row" style="margin-top:0;"><input id="chkSelObsProxy" type="checkbox" checked /> Use LAPO Proxy</label>
              <label class="chk-row" style="margin-top:2px;"><input id="chkSelObsReq" type="checkbox" checked /> Required Observer</label>
            </div>
          </div>
          <div class="label">Laya Complexity Tiers for THIS model:</div>
          <div class="row" style="margin-top:2px;">
            <label class="chk-row" style="margin-top:0;"><input id="chkSelTierSimple" type="checkbox" checked /> Simple</label>
            <label class="chk-row" style="margin-top:0;"><input id="chkSelTierNormal" type="checkbox" checked /> Normal</label>
            <label class="chk-row" style="margin-top:0;"><input id="chkSelTierComplex" type="checkbox" checked /> Complex</label>
            <label class="chk-row" style="margin-top:0;"><input id="chkSelTierCritical" type="checkbox" checked /> Critical</label>
          </div>
          <div class="row" style="margin-top:6px;">
            <button id="btnCopySelObsToChecked" class="sec">Copy Settings to All Checked</button>
          </div>
        </div>

        <div class="row" style="margin-top:6px;">
          <button id="btnImportCheckedObs" disabled>Add Checked Models (0)</button>
        </div>
      </div>
    </div>

    <div class="card">
      <strong>Reviewers &amp; Lead Reviewer Roles</strong>
      <div class="kv">Configure Lead Reviewer, per-agent Proxy, Context / 80% Reset, and 4-tier Laya routing. Click Save Roles &amp; Gate to apply.</div>
      <div id="roleObserverList" style="margin-top:6px;"><div class="kv">Connect to manage model roles.</div></div>
      <div class="row" style="margin-top:8px; flex-wrap:nowrap;">
        <input id="inpNewObserverId" type="text" placeholder="Add MCP-only ID (e.g. gpt, gemini, claude)" />
        <button id="btnAddObserver" class="sec">+Add</button>
      </div>
      <div class="row" style="margin-top:8px;">
        <button id="btnSaveRoles" disabled>Save Roles &amp; Gate</button>
        <button id="btnReloadRoles" class="sec" disabled>Reload</button>
      </div>
    </div>

    <div class="card">
      <strong>Pending Phase Approvals (Lead Reviewer Inbox)</strong>
      <div id="pendingApprovalsList" style="margin-top:6px;"><div class="kv">No pending phase approvals.</div></div>
    </div>
  </div>

  <!-- TAB 4: MULTI-WORKSPACE MANAGER -->
  <div id="paneWorkspaces" class="tab-pane">
    <div class="card">
      <strong>Registered Workspaces (Live Hot-Reload)</strong>
      <div class="kv">Open VS Code folder: <span id="openFolderLabel">(none)</span></div>
      <div id="wsAdminHint" class="warnbox" style="display:none;">
        <div>Local connections (127.0.0.1) auto-authenticate as Owner Admin. For remote connections, set your Vault 'admin' token.</div>
        <div class="row"><button id="btnSetAdminToken" class="sec">Set Admin Token</button></div>
      </div>
      <div class="row">
        <button id="btnAddOpenFolder" disabled>+ Add Open VS Code Folder</button>
      </div>
      <div id="wsList" style="margin-top:8px;"><div class="kv">No workspaces loaded.</div></div>
    </div>
  </div>

  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    const el = (id) => document.getElementById(id);

    let lastHydratedWs = "";
    let lastHydratedSettingsRev = -1;
    let isSettingsDirty = false;
    let lastHydratedRolesWs = "";
    let lastHydratedRolesRev = -1;
    let isRolesDirty = false;
    let workingObservers = [];
    let lastStateData = null;
    let obsPresets = [];
    let obsPresetsHydrated = false;
    let obsCatalogModels = [];
    let lastObsCatalogSig = "";
    let obsCheckedModelIds = new Set();
    let obsDraftConfigs = new Map();
    let obsActiveModelId = "";
    let loadingObsEditor = false;
    let obsExpandedEditIds = new Set();

    const ALL_LAYA_TIERS = ["SIMPLE", "NORMAL", "COMPLEX", "CRITICAL"];
    const TIER_SHORT = { SIMPLE: "Simple", NORMAL: "Normal", COMPLEX: "Complex", CRITICAL: "Critical" };

    const TERMINAL_LABELS = {
      restricted: "Restricted (Safe Default)",
      approved_full_access: "Approved Full Access (Per-Command Prompt)",
      trusted_full_access: "Trusted Full Access (Autonomous)",
    };

    const SETTINGS_INPUT_IDS = [
      "setApiUrl", "setModelSelect", "setModelName", "setApiKey", "chkClearKey",
      "setContext", "setEffort", "setTemp", "setTerminal",
      "chkAutoVerify", "chkAutoDeps", "chkBackup",
    ];
    for (const id of SETTINGS_INPUT_IDS) {
      el(id).addEventListener("input", () => { isSettingsDirty = true; });
      el(id).addEventListener("change", () => { isSettingsDirty = true; });
    }

    const ROLES_INPUT_IDS = [
      "roleGateMode", "roleLeadSelect", "chkBlockCosmetic",
      "inpMaxCycles", "inpKeepAlive", "inpApprovalTimeout",
      "chkRunnerEnabled", "chkIndependentFirst",
    ];
    for (const id of ROLES_INPUT_IDS) {
      el(id).addEventListener("input", () => { isRolesDirty = true; });
      el(id).addEventListener("change", () => { isRolesDirty = true; });
    }

    function selectTab(tab) {
      for (const [k, btnId, paneId] of [
        ["prompt", "tabBtnPrompt", "panePrompt"],
        ["settings", "tabBtnSettings", "paneSettings"],
        ["roles", "tabBtnRoles", "paneRoles"],
        ["workspaces", "tabBtnWorkspaces", "paneWorkspaces"],
      ]) {
        el(btnId).classList.toggle("active", k === tab);
        el(paneId).classList.toggle("active", k === tab);
      }
    }
    el("tabBtnPrompt").addEventListener("click", () => selectTab("prompt"));
    el("tabBtnSettings").addEventListener("click", () => {
      selectTab("settings");
      vscode.postMessage({ type: "loadSettings" });
    });
    el("tabBtnRoles").addEventListener("click", () => {
      selectTab("roles");
      vscode.postMessage({ type: "loadReviewPolicy" });
    });
    el("tabBtnWorkspaces").addEventListener("click", () => selectTab("workspaces"));
    el("btnJumpModels").addEventListener("click", () => {
      selectTab("settings");
      vscode.postMessage({ type: "loadSettings" });
    });

    function updatePromptButtonState() {
      const d = lastStateData;
      if (!d || !d.connected) {
        el("btnRunPrompt").disabled = true;
        el("promptModeHint").textContent = "";
        return;
      }
      const mode = el("promptMode").value;
      if (mode === "task") {
        el("btnRunPrompt").disabled = !d.canPromptTask;
        el("promptModeHint").textContent = d.canPromptTask
          ? "Allowed on writable workspace rule."
          : "Blocked: Autonomous Task is denied under current workspace rule/identity (use Ask mode).";
      } else if (mode === "ask") {
        el("btnRunPrompt").disabled = !d.canPromptAsk;
        el("promptModeHint").textContent = d.canPromptAsk
          ? "Read-only Q&A against configured model."
          : "Blocked by identity permission.";
      } else {
        el("btnRunPrompt").disabled = !d.canSubmitLiveRequest;
        el("promptModeHint").textContent = d.canSubmitLiveRequest
          ? "Injects instruction into active running phase."
          : "Blocked under current workspace rule/identity.";
      }
    }
    el("promptMode").addEventListener("change", updatePromptButtonState);

    el("btnToggleConn").addEventListener("click", () => {
      if (lastStateData && lastStateData.connected) {
        vscode.postMessage({ type: "disconnect" });
      } else {
        vscode.postMessage({ type: "connect" });
      }
    });
    el("btnRefresh").addEventListener("click", () => vscode.postMessage({ type: "refresh" }));
    el("btnSetToken").addEventListener("click", () => vscode.postMessage({ type: "setToken" }));
    el("btnOpenExtSettings").addEventListener("click", () => vscode.postMessage({ type: "openSettings" }));
    el("btnSetAdminToken").addEventListener("click", () => vscode.postMessage({ type: "setToken" }));
    el("btnChecks").addEventListener("click", () => vscode.postMessage({ type: "runChecks" }));
    el("btnPause").addEventListener("click", () => vscode.postMessage({ type: "executionControl", command: "pause", reason: "VS Code operator pause" }));
    el("btnResume").addEventListener("click", () => vscode.postMessage({ type: "executionControl", command: "resume", reason: "VS Code operator resume" }));
    el("btnStop").addEventListener("click", () => vscode.postMessage({ type: "executionControl", command: "stop", reason: "VS Code operator stop" }));
    el("btnAddOpenQuick").addEventListener("click", () => vscode.postMessage({ type: "addOpenFolderWorkspace" }));
    el("btnAddOpenFolder").addEventListener("click", () => vscode.postMessage({ type: "addOpenFolderWorkspace" }));

    el("wsSelect").addEventListener("change", () => {
      const alias = el("wsSelect").value;
      if (alias) {
        isSettingsDirty = false;
        lastHydratedWs = "";
        lastHydratedSettingsRev = -1;
        isRolesDirty = false;
        lastHydratedRolesWs = "";
        lastHydratedRolesRev = -1;
        vscode.postMessage({ type: "selectWorkspace", alias });
      }
    });

    function renderLeadSelect(selectedLead) {
      const sel = el("roleLeadSelect");
      const current = selectedLead !== undefined ? selectedLead : sel.value;
      sel.textContent = "";
      const opts = [
        { value: "", label: "(None / Local Owner decides)" },
        { value: "local:owner", label: "local:owner (Machine Owner Admin)" },
      ];
      for (const obs of workingObservers) {
        opts.push({ value: "observer:" + obs.id, label: "observer:" + obs.id + (obs.model ? " (" + obs.model + ")" : "") });
      }
      if (current && !opts.some((o) => o.value === current)) {
        opts.push({ value: current, label: current });
      }
      for (const o of opts) {
        const opt = document.createElement("option");
        opt.value = o.value;
        opt.textContent = o.label;
        if (o.value === current) { opt.selected = true; }
        sel.appendChild(opt);
      }
    }

    function formatCtxTokens(tokens) {
      const n = Number(tokens || 0);
      if (!n || n <= 0) { return "Auto"; }
      if (n >= 1000000) {
        const v = n / 1000000;
        return Math.abs(v - Math.round(v)) > 0.05 ? (v.toFixed(1) + "M") : (Math.round(v) + "M");
      }
      if (n >= 1000) {
        return (n % 1024 === 0) ? (Math.round(n / 1024) + "K") : (Math.round(n / 1000) + "K");
      }
      return String(Math.round(n));
    }

    function parseCtxInput(raw) {
      const text = String(raw || "").trim().toLowerCase().replace(/^~/, "").replace(/[,_]/g, "");
      if (!text || text === "auto" || text === "0" || text === "none" || text === "-") {
        return null;
      }
      const m = text.match(/^(\\d+(?:\\.\\d+)?)\\s*([km])?$/);
      if (!m) { return null; }
      const num = parseFloat(m[1]);
      const unit = m[2] || "";
      let val = Math.round(num);
      if (unit === "k") { val = Math.round(num * 1024); }
      else if (unit === "m") { val = Math.round(num * 1000000); }
      if (val < 4096 || val > 4000000) { return null; }
      return val;
    }

    function normalizeTiersArray(raw) {
      if (!Array.isArray(raw) || raw.length === 0) { return [...ALL_LAYA_TIERS]; }
      const set = new Set(raw.map((x) => String(x || "").trim().toUpperCase()));
      const out = ALL_LAYA_TIERS.filter((t) => set.has(t));
      return out.length > 0 ? out : [...ALL_LAYA_TIERS];
    }

    function makeUniqueObsId(modelId, prefix, existingIds) {
      const used = new Set((existingIds || []).map((x) => String(x || "").trim().toLowerCase()));
      let rawModel = String(modelId || "").trim().toLowerCase();
      if (rawModel.startsWith("models/")) { rawModel = rawModel.slice(7); }
      const cleanPrefix = String(prefix || "").trim().toLowerCase().replace(/[^a-z0-9_.-]+/g, "_").replace(/^[_.-]+|[_.-]+$/g, "");
      let slug = rawModel.replace(/[^a-z0-9_.-]+/g, "_").replace(/_+/g, "_").replace(/^[_.-]+|[_.-]+$/g, "");
      if (!slug) { slug = "model"; }
      let base = (cleanPrefix && !slug.startsWith(cleanPrefix + "_") && !slug.startsWith(cleanPrefix + "-"))
        ? (cleanPrefix + "_" + slug)
        : slug;
      base = base.slice(0, 44).replace(/[_.-]+$/g, "") || "observer";
      if (!used.has(base)) { return base; }
      let idx = 2;
      while (true) {
        const suffix = "_" + idx;
        const cand = base.slice(0, 48 - suffix.length).replace(/[_.-]+$/g, "") + suffix;
        if (!used.has(cand)) { return cand; }
        idx += 1;
      }
    }

    function renderObsPresets(presets) {
      if (!Array.isArray(presets) || presets.length === 0) { return; }
      obsPresets = presets;
      const sel = el("obsPresetSelect");
      const prev = sel.value;
      sel.textContent = "";
      for (const p of presets) {
        const opt = document.createElement("option");
        opt.value = p.label;
        opt.textContent = p.label;
        sel.appendChild(opt);
      }
      if (prev && presets.some((p) => p.label === prev)) {
        sel.value = prev;
      } else if (!obsPresetsHydrated && presets.length > 1) {
        sel.value = presets[1].label;
        applyObsPreset(presets[1]);
      }
      obsPresetsHydrated = true;
    }

    function applyObsPreset(preset) {
      if (!preset) { return; }
      el("obsProviderType").value = preset.provider_type || "openai_compatible";
      if (preset.base_url) { el("obsBaseUrl").value = preset.base_url; }
      if (preset.default_vault_key_id) { el("obsVaultKeyId").value = preset.default_vault_key_id; }
      el("inpObsPrefix").value = preset.default_id_prefix || "";
      el("chkObsFetchProxy").checked = Boolean(preset.requires_api_key);
    }

    el("obsPresetSelect").addEventListener("change", () => {
      const chosen = obsPresets.find((p) => p.label === el("obsPresetSelect").value);
      applyObsPreset(chosen);
    });

    function updateObsImportButton() {
      const editable = Boolean(lastStateData && lastStateData.canManageSettings);
      const count = obsCheckedModelIds.size;
      const btn = el("btnImportCheckedObs");
      btn.textContent = "Add Checked Models (" + count + ")";
      btn.disabled = !editable || count === 0;
    }

    function getFilteredObsCatalog() {
      const q = String(el("inpObsModelFilter").value || "").trim().toLowerCase();
      if (!q) { return obsCatalogModels; }
      const terms = q.split(/\\s+/).filter(Boolean);
      return obsCatalogModels.filter((m) => {
        const hay = (String(m.id || "") + " " + String(m.name || "") + " " + String(m.owned_by || "")).toLowerCase();
        return terms.every((t) => hay.includes(t));
      });
    }

    function formatTiersShort(tiers) {
      const norm = normalizeTiersArray(tiers);
      if (norm.length === ALL_LAYA_TIERS.length) { return "All (4)"; }
      return norm.map((t) => TIER_SHORT[t] || t).join(", ");
    }

    function ensureObsDraft(modelInfo) {
      const mid = String(modelInfo.id || "");
      if (obsDraftConfigs.has(mid)) {
        return obsDraftConfigs.get(mid);
      }
      const prefix = String(el("inpObsPrefix").value || "").trim();
      const taken = workingObservers.map((o) => o.id);
      for (const d of obsDraftConfigs.values()) {
        if (d.observer_id) { taken.push(d.observer_id); }
      }
      const detCtx = Number(modelInfo.context_length || 0) || 0;
      const draft = {
        model_id: mid,
        observer_id: makeUniqueObsId(mid, prefix, taken),
        detected_context: detCtx,
        context_source: String(modelInfo.context_source || "unknown"),
        context_label: String(modelInfo.context_label || formatCtxTokens(detCtx)),
        context_text: detCtx > 0 ? String(detCtx) : "",
        reset_pct: 80,
        use_proxy: el("chkObsFetchProxy").checked,
        required: true,
        laya_tiers: [...ALL_LAYA_TIERS],
      };
      obsDraftConfigs.set(mid, draft);
      return draft;
    }

    function loadObsDraftEditor(mid) {
      obsActiveModelId = mid || "";
      const box = el("obsSelEditorBox");
      loadingObsEditor = true;
      try {
        if (!obsActiveModelId || !obsDraftConfigs.has(obsActiveModelId)) {
          box.style.display = "none";
          return;
        }
        const d = obsDraftConfigs.get(obsActiveModelId);
        box.style.display = "block";
        const srcTag = d.context_source === "api" ? "API" : (d.context_source === "inferred" ? "Est" : "Auto");
        const detLabel = d.detected_context > 0 ? (formatCtxTokens(d.detected_context) + " (" + srcTag + ")") : "Auto";
        el("obsSelModelTitle").textContent = "Editing: " + d.model_id + " • Detected Ctx: " + detLabel;
        el("inpSelObsId").value = d.observer_id || "";
        el("inpSelObsCtx").value = d.context_text || "";
        el("inpSelObsReset").value = String(d.reset_pct || 80);
        el("chkSelObsProxy").checked = Boolean(d.use_proxy);
        el("chkSelObsReq").checked = d.required !== false;
        const tiers = new Set(d.laya_tiers || ALL_LAYA_TIERS);
        el("chkSelTierSimple").checked = tiers.has("SIMPLE");
        el("chkSelTierNormal").checked = tiers.has("NORMAL");
        el("chkSelTierComplex").checked = tiers.has("COMPLEX");
        el("chkSelTierCritical").checked = tiers.has("CRITICAL");
      } finally {
        loadingObsEditor = false;
      }
    }

    function syncObsDraftFromEditor() {
      if (loadingObsEditor || !obsActiveModelId || !obsDraftConfigs.has(obsActiveModelId)) {
        return;
      }
      const d = obsDraftConfigs.get(obsActiveModelId);
      d.observer_id = String(el("inpSelObsId").value || "").trim();
      d.context_text = String(el("inpSelObsCtx").value || "").trim();
      const rawPct = Number(el("inpSelObsReset").value);
      d.reset_pct = Number.isFinite(rawPct) ? Math.max(40, Math.min(95, Math.round(rawPct))) : 80;
      d.use_proxy = el("chkSelObsProxy").checked;
      d.required = el("chkSelObsReq").checked;
      const chosen = [];
      if (el("chkSelTierSimple").checked) { chosen.push("SIMPLE"); }
      if (el("chkSelTierNormal").checked) { chosen.push("NORMAL"); }
      if (el("chkSelTierComplex").checked) { chosen.push("COMPLEX"); }
      if (el("chkSelTierCritical").checked) { chosen.push("CRITICAL"); }
      d.laya_tiers = chosen;
      // Customizing a model auto-checks it so edits are never silently lost
      if (!obsCheckedModelIds.has(obsActiveModelId)) {
        obsCheckedModelIds.add(obsActiveModelId);
      }
      renderObsCatalog();
    }

    for (const eid of [
      "inpSelObsId", "inpSelObsCtx", "inpSelObsReset",
      "chkSelObsProxy", "chkSelObsReq",
      "chkSelTierSimple", "chkSelTierNormal", "chkSelTierComplex", "chkSelTierCritical",
    ]) {
      el(eid).addEventListener("change", syncObsDraftFromEditor);
      if (eid.startsWith("inp")) {
        el(eid).addEventListener("input", syncObsDraftFromEditor);
      }
    }

    el("btnCopySelObsToChecked").addEventListener("click", () => {
      if (!obsActiveModelId || !obsDraftConfigs.has(obsActiveModelId) || obsCheckedModelIds.size === 0) {
        return;
      }
      const src = obsDraftConfigs.get(obsActiveModelId);
      for (const mid of obsCheckedModelIds) {
        const dst = obsDraftConfigs.get(mid);
        if (!dst) { continue; }
        dst.reset_pct = src.reset_pct;
        dst.use_proxy = src.use_proxy;
        dst.required = src.required;
        dst.laya_tiers = [...(src.laya_tiers || ALL_LAYA_TIERS)];
      }
      renderObsCatalog();
      el("obsModelsNotice").textContent = "Copied Reset %, Proxy, Required & Laya Tiers to " + obsCheckedModelIds.size + " checked model(s).";
    });

    el("btnAddManualObsModel").addEventListener("click", () => {
      const mid = String(el("inpObsManualModel").value || "").trim();
      if (!mid) { return; }
      el("inpObsManualModel").value = "";
      if (!obsCatalogModels.some((m) => String(m.id || "") === mid)) {
        obsCatalogModels.unshift({
          id: mid,
          name: mid,
          owned_by: "manual",
          context_length: 0,
          context_source: "unknown",
          context_label: "Auto",
        });
      }
      const info = obsCatalogModels.find((m) => String(m.id || "") === mid);
      ensureObsDraft(info);
      obsCheckedModelIds.add(mid);
      obsActiveModelId = mid;
      renderObsCatalog();
      loadObsDraftEditor(mid);
    });

    function renderObsCatalog() {
      const sec = el("obsCatalogSection");
      const list = el("obsCatalogList");
      list.textContent = "";
      if (!obsCatalogModels || obsCatalogModels.length === 0) {
        sec.style.display = "none";
        el("obsSelEditorBox").style.display = "none";
        updateObsImportButton();
        return;
      }
      sec.style.display = "block";
      const filtered = getFilteredObsCatalog();
      if (filtered.length === 0) {
        const empty = document.createElement("div");
        empty.className = "kv";
        empty.textContent = "No models match the current filter.";
        list.appendChild(empty);
        updateObsImportButton();
        return;
      }
      if (!obsActiveModelId || !filtered.some((m) => String(m.id || "") === obsActiveModelId)) {
        obsActiveModelId = String(filtered[0].id || "");
        ensureObsDraft(filtered[0]);
        loadObsDraftEditor(obsActiveModelId);
      }
      for (const m of filtered) {
        const mid = String(m.id || "");
        const draft = ensureObsDraft(m);
        const row = document.createElement("div");
        row.className = "obs-cat-row" + (mid === obsActiveModelId ? " active-edit" : "");
        row.addEventListener("click", (ev) => {
          if (ev.target && ev.target.tagName === "INPUT") { return; }
          obsActiveModelId = mid;
          loadObsDraftEditor(mid);
          renderObsCatalog();
        });

        const main = document.createElement("div");
        main.className = "obs-cat-main";
        const left = document.createElement("div");
        left.className = "obs-cat-left";
        left.title = mid + (m.owned_by ? (" (" + m.owned_by + ")") : "");
        const chk = document.createElement("input");
        chk.type = "checkbox";
        chk.checked = obsCheckedModelIds.has(mid);
        chk.addEventListener("change", () => {
          if (chk.checked) { obsCheckedModelIds.add(mid); }
          else { obsCheckedModelIds.delete(mid); }
          obsActiveModelId = mid;
          loadObsDraftEditor(mid);
          renderObsCatalog();
        });
        left.appendChild(chk);
        const nameSpan = document.createElement("span");
        nameSpan.textContent = mid;
        left.appendChild(nameSpan);
        main.appendChild(left);

        const parsedCtx = parseCtxInput(draft.context_text);
        const ctxBadge = document.createElement("span");
        ctxBadge.className = "badge badge-session";
        ctxBadge.textContent = parsedCtx ? formatCtxTokens(parsedCtx) : (m.context_label || "Auto");
        ctxBadge.title = "Context Window (" + (m.context_source || "auto") + ")";
        main.appendChild(ctxBadge);
        row.appendChild(main);

        const sub = document.createElement("div");
        sub.className = "obs-cat-sub";
        const tiersTxt = (draft.laya_tiers && draft.laya_tiers.length > 0) ? formatTiersShort(draft.laya_tiers) : "No Tier (!)";
        sub.textContent =
          "ID: " + (draft.observer_id || "-") +
          " • Reset@" + (draft.reset_pct || 80) + "%" +
          " • " + (draft.use_proxy ? "Proxy" : "Direct") +
          " • Laya: " + tiersTxt;
        row.appendChild(sub);

        list.appendChild(row);
      }
      updateObsImportButton();
    }

    el("inpObsModelFilter").addEventListener("input", () => renderObsCatalog());

    el("btnObsCheckVisible").addEventListener("click", () => {
      for (const m of getFilteredObsCatalog()) {
        ensureObsDraft(m);
        obsCheckedModelIds.add(String(m.id || ""));
      }
      renderObsCatalog();
    });

    el("btnObsUncheckAll").addEventListener("click", () => {
      obsCheckedModelIds.clear();
      renderObsCatalog();
    });

    el("btnFetchObsModels").addEventListener("click", () => {
      const providerType = String(el("obsProviderType").value || "openai_compatible").trim();
      const baseUrl = String(el("obsBaseUrl").value || "").trim();
      const credentialKeyId = String(el("obsVaultKeyId").value || "").trim();
      const apiKey = String(el("obsApiKey").value || "").trim();
      const useProxy = el("chkObsFetchProxy").checked;
      if (!credentialKeyId) {
        el("obsModelsNotice").textContent = "Enter a Vault Key ID first (e.g. provider-nvidia or provider-openrouter).";
        return;
      }
      el("obsApiKey").value = "";
      vscode.postMessage({
        type: "discoverObserverModels",
        providerType,
        baseUrl,
        credentialKeyId,
        ...(apiKey ? { apiKey } : {}),
        saveKey: true,
        useProxy,
      });
    });

    el("btnImportCheckedObs").addEventListener("click", () => {
      if (obsCheckedModelIds.size === 0) { return; }
      const meta = (lastStateData && lastStateData.observerModelsMeta) || {};
      const providerType = String(meta.providerType || el("obsProviderType").value || "openai_compatible").trim();
      const baseUrl = String(meta.baseUrl || el("obsBaseUrl").value || "").trim();
      const credentialKeyId = String(meta.credentialKeyId || el("obsVaultKeyId").value || "").trim();
      const prefix = String(el("inpObsPrefix").value || "").trim();

      const byId = new Map(obsCatalogModels.map((m) => [String(m.id || ""), m]));
      const existingIds = workingObservers.map((o) => o.id);
      const sortedIds = Array.from(obsCheckedModelIds).sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()));
      let addedCount = 0;
      for (const mid of sortedIds) {
        const info = byId.get(mid) || { id: mid };
        const draft = ensureObsDraft(info);
        if (!draft.laya_tiers || draft.laya_tiers.length === 0) {
          el("obsModelsNotice").textContent = "Model '" + mid + "' must have at least one Laya Complexity Tier selected.";
          obsActiveModelId = mid;
          loadObsDraftEditor(mid);
          renderObsCatalog();
          return;
        }
        const rawClean = String(draft.observer_id || "").trim().toLowerCase().replace(/^observer:/, "").replace(/[^a-z0-9_.-]/g, "").slice(0, 48);
        let obsId = rawClean || makeUniqueObsId(mid, prefix, existingIds);
        if (existingIds.includes(obsId)) {
          obsId = makeUniqueObsId(obsId, "", existingIds);
        }
        existingIds.push(obsId);
        const effCtx = parseCtxInput(draft.context_text);
        const resetThreshold = Math.max(0.40, Math.min(0.95, Math.round(Number(draft.reset_pct) || 80) / 100));
        workingObservers.push({
          id: obsId,
          actor_id: "observer:" + obsId,
          role: "reviewer",
          required: draft.required !== false,
          runner_enabled: true,
          provider_type: providerType,
          model: mid,
          credential_key_id: credentialKeyId,
          base_url: baseUrl,
          context_window: effCtx,
          reset_threshold_pct: resetThreshold,
          use_proxy: Boolean(draft.use_proxy),
          laya_tiers: normalizeTiersArray(draft.laya_tiers),
        });
        addedCount += 1;
      }
      if (addedCount > 0) {
        el("chkRunnerEnabled").checked = true;
        obsCheckedModelIds.clear();
        isRolesDirty = true;
        renderObsCatalog();
        renderLeadSelect();
        renderObserversList();
        el("obsModelsNotice").textContent = "Added " + addedCount + " observer(s) with individual settings. Click 'Save Roles & Gate' below to persist.";
      }
    });

    function renderObserversList() {
      const box = el("roleObserverList");
      box.textContent = "";
      const leadActor = String(el("roleLeadSelect").value || "").trim().toLowerCase();
      if (!workingObservers || workingObservers.length === 0) {
        const d = document.createElement("div");
        d.className = "kv";
        d.textContent = "No reviewer models configured. Import from API above or add an MCP ID below.";
        box.appendChild(d);
        return;
      }
      const editable = Boolean(lastStateData && lastStateData.canManageSettings);
      for (let i = 0; i < workingObservers.length; i++) {
        const obs = workingObservers[i];
        const actorRef = "observer:" + obs.id;
        const isLead = leadActor === actorRef;
        obs.role = isLead ? "lead_reviewer" : "reviewer";
        obs.laya_tiers = normalizeTiersArray(obs.laya_tiers);
        const rstRaw = Number(obs.reset_threshold_pct ?? 0.80);
        const rstPct = Math.round(rstRaw <= 1 ? rstRaw * 100 : rstRaw);

        const row = document.createElement("div");
        row.className = "role-item";
        const head = document.createElement("div");
        head.className = "evt-head";
        const title = document.createElement("strong");
        title.textContent = actorRef;
        head.appendChild(title);
        const badgeWrap = document.createElement("span");
        badgeWrap.style.display = "inline-flex";
        badgeWrap.style.gap = "4px";
        const badge = document.createElement("span");
        badge.className = "badge " + (isLead ? "badge-ok" : "badge-session");
        badge.textContent = isLead ? "Lead Reviewer" : "Reviewer";
        badgeWrap.appendChild(badge);
        if (obs.runner_enabled) {
          const pBadge = document.createElement("span");
          pBadge.className = "badge " + (obs.use_proxy ? "badge-warn" : "badge-canonical");
          pBadge.textContent = obs.use_proxy ? "Proxy: ON" : "Direct";
          badgeWrap.appendChild(pBadge);
        }
        head.appendChild(badgeWrap);
        row.appendChild(head);

        const meta = document.createElement("div");
        meta.className = "kv";
        if (obs.runner_enabled) {
          meta.textContent =
            (obs.required ? "Required" : "Optional") +
            " • " + (obs.model || obs.provider_type || "API") +
            " • Ctx: " + formatCtxTokens(obs.context_window) +
            " • Reset@" + rstPct + "%";
        } else {
          meta.textContent = (obs.required ? "Required" : "Optional") + " • External MCP";
        }
        row.appendChild(meta);

        if (obs.runner_enabled && (obs.credential_key_id || obs.base_url)) {
          const epMeta = document.createElement("div");
          epMeta.className = "ws-path";
          epMeta.textContent = "Vault: " + (obs.credential_key_id || "-") + " • " + (obs.base_url || "(default)");
          row.appendChild(epMeta);
        }

        // Interactive 4-tier Laya complexity routing pills for Runner observers
        if (obs.runner_enabled) {
          const tierRow = document.createElement("div");
          tierRow.className = "tier-row";
          const tLbl = document.createElement("span");
          tLbl.className = "kv";
          tLbl.style.marginRight = "2px";
          tLbl.textContent = "Laya:";
          tierRow.appendChild(tLbl);
          for (const tier of ALL_LAYA_TIERS) {
            const active = obs.laya_tiers.includes(tier);
            const tBtn = document.createElement("button");
            tBtn.type = "button";
            tBtn.className = "tier-btn" + (active ? " active" : "");
            tBtn.textContent = TIER_SHORT[tier];
            tBtn.disabled = !editable;
            tBtn.title = "Toggle observer participation when Laya classifies phase as " + tier;
            tBtn.addEventListener("click", () => {
              const cur = normalizeTiersArray(obs.laya_tiers);
              if (cur.includes(tier)) {
                if (cur.length <= 1) { return; }
                obs.laya_tiers = cur.filter((x) => x !== tier);
              } else {
                obs.laya_tiers = ALL_LAYA_TIERS.filter((x) => cur.includes(x) || x === tier);
              }
              isRolesDirty = true;
              renderObserversList();
            });
            tierRow.appendChild(tBtn);
          }
          row.appendChild(tierRow);
        }

        const acts = document.createElement("div");
        acts.className = "row";
        const bLead = document.createElement("button");
        bLead.className = "sec";
        bLead.textContent = isLead ? "Demote" : "Set Lead";
        bLead.disabled = !editable;
        bLead.addEventListener("click", () => {
          el("roleLeadSelect").value = isLead ? "" : actorRef;
          isRolesDirty = true;
          renderObserversList();
        });
        acts.appendChild(bLead);

        const bReq = document.createElement("button");
        bReq.className = "sec";
        bReq.textContent = obs.required ? "Optional" : "Required";
        bReq.disabled = !editable;
        bReq.addEventListener("click", () => {
          obs.required = !obs.required;
          isRolesDirty = true;
          renderObserversList();
        });
        acts.appendChild(bReq);

        if (obs.runner_enabled) {
          const bProxy = document.createElement("button");
          bProxy.className = "sec";
          bProxy.textContent = obs.use_proxy ? "Proxy: ON" : "Proxy: OFF";
          bProxy.disabled = !editable;
          bProxy.title = "Toggle independent LAPO Proxy routing for this observer agent";
          bProxy.addEventListener("click", () => {
            obs.use_proxy = !obs.use_proxy;
            isRolesDirty = true;
            renderObserversList();
          });
          acts.appendChild(bProxy);

          const isEditOpen = obsExpandedEditIds.has(obs.id);
          const bEdit = document.createElement("button");
          bEdit.className = "sec";
          bEdit.textContent = isEditOpen ? "Hide Ctx" : "Ctx/Reset";
          bEdit.disabled = !editable;
          bEdit.addEventListener("click", () => {
            if (obsExpandedEditIds.has(obs.id)) { obsExpandedEditIds.delete(obs.id); }
            else { obsExpandedEditIds.add(obs.id); }
            renderObserversList();
          });
          acts.appendChild(bEdit);
        }

        const bDel = document.createElement("button");
        bDel.className = "sec";
        bDel.textContent = "Remove";
        bDel.disabled = !editable;
        bDel.addEventListener("click", () => {
          workingObservers.splice(i, 1);
          obsExpandedEditIds.delete(obs.id);
          if (el("roleLeadSelect").value === actorRef) {
            el("roleLeadSelect").value = "";
          }
          isRolesDirty = true;
          renderLeadSelect();
          renderObserversList();
        });
        acts.appendChild(bDel);
        row.appendChild(acts);

        // Inline Context Window & Reset % editor for Runner observers
        if (obs.runner_enabled && obsExpandedEditIds.has(obs.id)) {
          const editBox = document.createElement("div");
          editBox.className = "inline-edit-box";
          const grid = document.createElement("div");
          grid.className = "grid-2";

          const dCtx = document.createElement("div");
          const lCtx = document.createElement("label");
          lCtx.className = "label";
          lCtx.textContent = "Context (e.g. 128K, 1M, blank=Auto):";
          const iCtx = document.createElement("input");
          iCtx.type = "text";
          iCtx.value = obs.context_window ? String(obs.context_window) : "";
          iCtx.disabled = !editable;
          iCtx.addEventListener("change", () => {
            obs.context_window = parseCtxInput(iCtx.value);
            isRolesDirty = true;
            renderObserversList();
          });
          dCtx.appendChild(lCtx);
          dCtx.appendChild(iCtx);
          grid.appendChild(dCtx);

          const dRst = document.createElement("div");
          const lRst = document.createElement("label");
          lRst.className = "label";
          lRst.textContent = "Fresh-Chat Reset @ (40–95%):";
          const iRst = document.createElement("input");
          iRst.type = "number";
          iRst.min = "40";
          iRst.max = "95";
          iRst.value = String(rstPct);
          iRst.disabled = !editable;
          iRst.addEventListener("change", () => {
            const v = Math.max(40, Math.min(95, Number(iRst.value) || 80));
            obs.reset_threshold_pct = Math.round(v) / 100;
            isRolesDirty = true;
            renderObserversList();
          });
          dRst.appendChild(lRst);
          dRst.appendChild(iRst);
          grid.appendChild(dRst);

          editBox.appendChild(grid);
          row.appendChild(editBox);
        }

        box.appendChild(row);
      }
    }

    el("roleLeadSelect").addEventListener("change", () => {
      isRolesDirty = true;
      renderObserversList();
    });

    el("btnAddObserver").addEventListener("click", () => {
      const raw = String(el("inpNewObserverId").value || "").trim().toLowerCase().replace(/^observer:/, "");
      const clean = raw.replace(/[^a-z0-9_.-]/g, "").slice(0, 48);
      if (!clean || clean === "admin") { return; }
      if (!workingObservers.some((o) => o.id === clean)) {
        workingObservers.push({
          id: clean,
          actor_id: "observer:" + clean,
          role: "reviewer",
          required: true,
          runner_enabled: false,
          provider_type: clean === "gemini" ? "gemini" : "openai",
          model: "",
          credential_key_id: "",
          base_url: "",
          context_window: null,
          reset_threshold_pct: 0.80,
          use_proxy: false,
          laya_tiers: [...ALL_LAYA_TIERS],
        });
        isRolesDirty = true;
        renderLeadSelect();
        renderObserversList();
      }
      el("inpNewObserverId").value = "";
    });

    el("btnReloadRoles").addEventListener("click", () => {
      isRolesDirty = false;
      lastHydratedRolesRev = -1;
      vscode.postMessage({ type: "loadReviewPolicy" });
    });

    el("btnSaveRoles").addEventListener("click", () => {
      const leadActor = String(el("roleLeadSelect").value || "").trim();
      const gateMode = String(el("roleGateMode").value || "off").trim();
      const payload = {
        review_gate_mode: gateMode,
        lead_reviewer_actor_id: leadActor,
        primary_owner: leadActor || "",
        runner_enabled: el("chkRunnerEnabled").checked,
        independent_first: el("chkIndependentFirst").checked,
        block_cosmetic_findings: el("chkBlockCosmetic").checked,
        max_review_cycles_per_phase: Math.max(1, Math.min(10, Number(el("inpMaxCycles").value) || 2)),
        keep_alive_interval_s: Math.max(10, Math.min(300, Number(el("inpKeepAlive").value) || 45)),
        approval_timeout_s: Math.max(30, Math.min(3600, Number(el("inpApprovalTimeout").value) || 300)),
        observers: workingObservers.map((o) => {
          const rstRaw = Number(o.reset_threshold_pct ?? 0.80);
          const rstNorm = rstRaw > 1 ? (rstRaw / 100) : rstRaw;
          return {
            id: o.id,
            actor_id: "observer:" + o.id,
            role: ("observer:" + o.id) === leadActor ? "lead_reviewer" : "reviewer",
            required: Boolean(o.required),
            runner_enabled: Boolean(o.runner_enabled),
            provider_type: o.provider_type || "openai",
            model: o.model || "",
            credential_key_id: o.credential_key_id || "",
            base_url: o.base_url || "",
            context_window: o.context_window || null,
            reset_threshold_pct: Math.max(0.40, Math.min(0.95, rstNorm || 0.80)),
            use_proxy: Boolean(o.use_proxy),
            laya_tiers: normalizeTiersArray(o.laya_tiers),
          };
        }),
      };
      isRolesDirty = false;
      lastHydratedRolesRev = -1;
      vscode.postMessage({ type: "saveReviewPolicy", policy: payload });
    });

    el("wsRuleSelect").addEventListener("change", () => {
      const ruleName = el("wsRuleSelect").value;
      const alias = el("wsSelect").value || (lastStateData && lastStateData.workspaceAlias);
      if (alias && ruleName) {
        vscode.postMessage({ type: "manageWorkspace", action: "update", alias, ruleName });
      }
    });

    el("btnRunPrompt").addEventListener("click", () => {
      const prompt = el("promptInput").value.trim();
      const mode = el("promptMode").value;
      if (!prompt) { return; }
      vscode.postMessage({
        type: "runPrompt",
        prompt,
        mode,
        modelName: el("setModelName").value.trim() || undefined,
        apiBaseUrl: el("setApiUrl").value.trim() || undefined,
      });
      if (mode === "live_request") {
        el("promptInput").value = "";
      }
    });

    el("btnFetchModels").addEventListener("click", () => {
      const typedKey = el("setApiKey").value.trim();
      vscode.postMessage({
        type: "discoverModels",
        apiBaseUrl: el("setApiUrl").value.trim() || undefined,
        ...(typedKey ? { apiKey: typedKey } : {}),
      });
    });

    el("setModelSelect").addEventListener("change", () => {
      if (el("setModelSelect").value) {
        el("setModelName").value = el("setModelSelect").value;
        isSettingsDirty = true;
      }
    });

    el("btnReloadSettings").addEventListener("click", () => {
      isSettingsDirty = false;
      lastHydratedSettingsRev = -1;
      el("settingsDirtyWarn").style.display = "none";
      el("settingsValidationErr").style.display = "none";
      vscode.postMessage({ type: "loadSettings" });
    });

    el("btnSaveSettings").addEventListener("click", () => {
      const valErr = el("settingsValidationErr");
      valErr.style.display = "none";
      const termVal = String(el("setTerminal").value || "").trim();
      if (!termVal) {
        valErr.textContent = "Cannot save: Terminal Security Profile is empty. Click Reload and select a valid profile.";
        valErr.style.display = "block";
        return;
      }
      const payload = {
        api_base_url: el("setApiUrl").value.trim(),
        model_name: el("setModelName").value.trim(),
        context_setting: el("setContext").value.trim() || "auto",
        reasoning_effort: el("setEffort").value,
        temperature: Number(el("setTemp").value),
        terminal_profile: termVal,
        unattended_auto_verify: el("chkAutoVerify").checked,
        auto_install_deps: el("chkAutoDeps").checked,
        backup_enabled: el("chkBackup").checked,
      };
      const rawKey = el("setApiKey").value.trim();
      if (el("chkClearKey").checked) {
        payload.clear_api_key = true;
      } else if (rawKey) {
        payload.api_key = rawKey;
      }
      el("setApiKey").value = "";
      el("chkClearKey").checked = false;
      isSettingsDirty = false;
      lastHydratedSettingsRev = -1;
      vscode.postMessage({ type: "saveSettings", settings: payload });
    });

    function populateSelectOptions(selectEl, values, labelMap) {
      const currentVal = selectEl.value;
      selectEl.textContent = "";
      for (const val of values) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = (labelMap && labelMap[val]) ? labelMap[val] : (val || "default");
        selectEl.appendChild(opt);
      }
      if (currentVal && values.includes(currentVal)) {
        selectEl.value = currentVal;
      }
    }

    const RULE_CYCLE = ["read_only", "read_only_plus_checks", "approval_first", "workspace_full_access"];

    window.addEventListener("message", (event) => {
      const data = event.data;
      if (!data || data.type !== "state") { return; }
      lastStateData = data;

      const badge = el("connBadge");
      badge.textContent = data.connected ? "Connected" : "Disconnected";
      badge.className = "badge " + (data.connected ? "badge-ok" : (data.sseState === "revoked" ? "badge-err" : "badge-warn"));

      const btnConn = el("btnToggleConn");
      btnConn.textContent = data.connected ? "Disconnect" : "Connect";
      btnConn.className = "btn-conn-toggle " + (data.connected ? "btn-conn-red" : "btn-conn-green");

      el("serverLabel").textContent = data.serverLabel;
      el("contractLabel").textContent = "v" + data.contractVersion;
      el("actorLabel").textContent = data.actorLabel;
      el("ruleLabel").textContent = data.ruleName || "-";
      el("sseLabel").textContent = data.sseDetail ? (data.sseState + " (" + data.sseDetail + ")") : data.sseState;
      el("phaseLabel").textContent = data.activePhaseLabel;
      el("openFolderLabel").textContent = data.openFolderPath || "(no folder open in VS Code)";

      // Effective Access Summary pills (IDE-05)
      const accessGrid = el("accessGrid");
      accessGrid.textContent = "";
      for (const item of (data.accessSummary || [])) {
        const pill = document.createElement("span");
        pill.className = "access-pill " + (item.allowed ? "pill-allow" : "pill-deny");
        pill.textContent = (item.allowed ? "✓ " : "✕ ") + item.label;
        pill.title = item.reason || "";
        accessGrid.appendChild(pill);
      }

      el("trustWarn").style.display = data.workspaceTrusted ? "none" : "block";
      const errBox = el("errBox");
      errBox.textContent = data.lastError || "";
      errBox.style.display = data.lastError ? "block" : "none";
      const okBox = el("okBox");
      okBox.textContent = data.lastNotice || "";
      okBox.style.display = (!data.lastError && data.lastNotice) ? "block" : "none";

      // Workspace dropdown + live Rule selector
      const wsSel = el("wsSelect");
      wsSel.textContent = "";
      const wsArr = Array.isArray(data.workspaces) ? data.workspaces : [];
      if (wsArr.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = data.workspaceAlias || "(disconnected)";
        wsSel.appendChild(opt);
      } else {
        for (const w of wsArr) {
          const opt = document.createElement("option");
          opt.value = w.alias;
          opt.textContent = w.alias + " [" + w.ruleSummary + "]" + (w.isDefault ? " ★" : "");
          if (w.alias === data.workspaceAlias) { opt.selected = true; }
          wsSel.appendChild(opt);
        }
      }
      const wsRuleSel = el("wsRuleSelect");
      if (data.ruleName && RULE_CYCLE.includes(data.ruleName)) {
        wsRuleSel.value = data.ruleName;
      }
      wsRuleSel.disabled = !(data.connected && data.canManageWorkspaces);

      // Auto-select Ask mode if Task is blocked on read-only workspace and Ask is allowed
      if (data.connected && !data.canPromptTask && data.canPromptAsk && el("promptMode").value === "task") {
        el("promptMode").value = "ask";
      }
      updatePromptButtonState();

      // Buttons
      el("btnChecks").disabled = !data.canRunChecks;
      el("btnPause").disabled = !data.canControlExecution;
      el("btnResume").disabled = !data.canControlExecution;
      el("btnStop").disabled = !data.canControlExecution;
      el("btnAddOpenQuick").disabled = !(data.canAddWorkspace && data.openFolderPath);
      el("btnAddOpenFolder").disabled = !(data.canAddWorkspace && data.openFolderPath);
      el("wsAdminHint").style.display = (data.connected && !data.canManageWorkspaces) ? "block" : "none";
      el("btnFetchModels").disabled = !data.canDiscoverModels;
      el("btnSaveSettings").disabled = !data.canManageSettings;
      el("btnReloadSettings").disabled = !data.canReadSettings;
      el("btnSaveRoles").disabled = !data.canManageSettings;
      el("btnReloadRoles").disabled = !data.canReadSettings;
      el("btnAddObserver").disabled = !data.canManageSettings;
      el("btnFetchObsModels").disabled = !data.canDiscoverModels;
      el("btnAddManualObsModel").disabled = !data.canManageSettings;
      el("btnCopySelObsToChecked").disabled = !data.canManageSettings;
      el("chkRunnerEnabled").disabled = !data.canManageSettings;
      el("chkIndependentFirst").disabled = !data.canManageSettings;
      el("settingsRoWarn").style.display = (data.connected && data.canReadSettings && !data.canManageSettings) ? "block" : "none";

      // Prompt Run box
      const runBox = el("runBox");
      const pr = data.promptRun;
      if (pr && pr.status && pr.status !== "idle") {
        runBox.style.display = "block";
        el("runStatus").textContent = pr.status.toUpperCase() + " (" + pr.mode + ")";
        el("runModel").textContent = pr.model_name || "-";
        const lines = [];
        if (pr.error) { lines.push("ERROR: " + pr.error); }
        if (pr.last_answer) { lines.push(pr.last_answer); }
        if (Array.isArray(pr.recent_logs) && pr.recent_logs.length > 0) {
          lines.push("--- Logs ---");
          for (const lg of pr.recent_logs.slice(-10)) {
            lines.push("[" + lg.level + "] " + lg.message);
          }
        }
        el("runAnswer").textContent = lines.join("\\n") || "Running...";
      } else {
        runBox.style.display = "none";
      }

      // Populate dynamic Core enum options (VSC-01)
      const opts = data.runtimeSettingsOptions || {};
      const termProfiles = (Array.isArray(opts.terminal_profiles) && opts.terminal_profiles.length > 0)
        ? opts.terminal_profiles
        : ["restricted", "approved_full_access", "trusted_full_access"];
      const effortOpts = (Array.isArray(opts.reasoning_efforts) && opts.reasoning_efforts.length > 0)
        ? opts.reasoning_efforts
        : ["", "none", "low", "medium", "high"];
      populateSelectOptions(el("setTerminal"), termProfiles, TERMINAL_LABELS);
      populateSelectOptions(el("setEffort"), effortOpts, { "": "default" });

      // Hydrate settings whenever workspace changes or settingsRevision advances (IDE-02)
      const wsChanged = lastHydratedWs !== data.workspaceAlias;
      const revChanged = data.settingsRevision !== lastHydratedSettingsRev;
      if (data.runtimeSettings && (wsChanged || revChanged)) {
        if (!isSettingsDirty || wsChanged) {
          const rs = data.runtimeSettings;
          el("setApiUrl").value = rs.api_base_url || "";
          el("setModelName").value = rs.model_name || "";
          el("setContext").value = rs.context_setting || "auto";
          el("setEffort").value = effortOpts.includes(rs.reasoning_effort || "") ? (rs.reasoning_effort || "") : "";
          el("setTemp").value = String(rs.temperature ?? 0.15);
          const resolvedTerm = termProfiles.includes(rs.terminal_profile) ? rs.terminal_profile : termProfiles[0];
          el("setTerminal").value = resolvedTerm;
          el("chkAutoVerify").checked = Boolean(rs.unattended_auto_verify);
          el("chkAutoDeps").checked = Boolean(rs.auto_install_deps);
          el("chkBackup").checked = Boolean(rs.backup_enabled);
          el("apiKeyStatus").textContent = rs.has_api_key
            ? "Key status: Stored encrypted (" + (rs.api_key_fingerprint || "vault") + ")"
            : "Key status: Not set (using local/default)";
          lastHydratedWs = data.workspaceAlias;
          lastHydratedSettingsRev = data.settingsRevision;
          isSettingsDirty = false;
          el("settingsDirtyWarn").style.display = "none";
        } else {
          // User has unsaved edits: warn instead of clobbering
          el("settingsDirtyWarn").style.display = "block";
        }
      }

      // Discovered models dropdown
      el("modelsNotice").textContent = data.modelsNotice || "";
      const modSel = el("setModelSelect");
      modSel.textContent = "";
      const defOpt = document.createElement("option");
      defOpt.value = "";
      defOpt.textContent = (data.discoveredModels && data.discoveredModels.length > 0)
        ? ("-- Select from " + data.discoveredModels.length + " model(s) --")
        : "-- Click Fetch Models --";
      modSel.appendChild(defOpt);
      for (const m of (data.discoveredModels || [])) {
        const o = document.createElement("option");
        o.value = m.id;
        let lbl = m.display_label || m.id;
        if (m.context_length && Number(m.context_length) > 0 && !/\\(\\s*~?\\d+[KM]\\s*\\)/i.test(lbl)) {
          lbl = lbl + " (" + formatCtxTokens(m.context_length) + ")";
        }
        o.textContent = lbl;
        if (m.id === el("setModelName").value) { o.selected = true; }
        modSel.appendChild(o);
      }

      // Hydrate Model Roles & Phase Gate (Tab 3)
      const rpOpts = data.reviewPolicyOptions || {};
      if (Array.isArray(rpOpts.provider_presets) && rpOpts.provider_presets.length > 0) {
        renderObsPresets(rpOpts.provider_presets);
      }
      const vaultDl = el("obsVaultKeysList");
      vaultDl.textContent = "";
      for (const kid of (rpOpts.vault_key_ids || [])) {
        const opt = document.createElement("option");
        opt.value = String(kid);
        vaultDl.appendChild(opt);
      }

      // Observer API fetched model catalog
      el("obsModelsNotice").textContent = data.observerModelsNotice || "";
      const nextObsModels = Array.isArray(data.observerDiscoveredModels) ? data.observerDiscoveredModels : [];
      const nextSig = nextObsModels.length + ":" + (nextObsModels[0] ? nextObsModels[0].id : "") + ":" + (nextObsModels[nextObsModels.length - 1] ? nextObsModels[nextObsModels.length - 1].id : "");
      if (nextSig !== lastObsCatalogSig) {
        obsCatalogModels = nextObsModels.map((m) => ({ ...m }));
        lastObsCatalogSig = nextSig;
        obsCheckedModelIds.clear();
        obsDraftConfigs.clear();
        obsActiveModelId = "";
        for (const m of obsCatalogModels) { ensureObsDraft(m); }
        renderObsCatalog();
        if (obsActiveModelId) { loadObsDraftEditor(obsActiveModelId); }
      } else {
        updateObsImportButton();
      }

      const mainModelName =
        (data.runtimeSettings && data.runtimeSettings.model_name) ||
        (data.reviewPolicy && data.reviewPolicy.main_model && data.reviewPolicy.main_model.model_name) ||
        "(not configured)";
      const mainModelUrl =
        (data.runtimeSettings && data.runtimeSettings.api_base_url) ||
        (data.reviewPolicy && data.reviewPolicy.main_model && data.reviewPolicy.main_model.api_base_url) ||
        "-";
      el("roleMainModelLabel").textContent = mainModelName;
      el("roleMainUrlLabel").textContent = "Endpoint: " + mainModelUrl;

      const rolesWsChanged = lastHydratedRolesWs !== data.workspaceAlias;
      const rolesRevChanged = data.reviewPolicyRevision !== lastHydratedRolesRev;
      if (data.reviewPolicy && (rolesWsChanged || rolesRevChanged)) {
        if (!isRolesDirty || rolesWsChanged) {
          const rp = data.reviewPolicy;
          el("roleGateMode").value = rp.review_gate_mode || "off";
          el("chkBlockCosmetic").checked = rp.block_cosmetic_findings !== false;
          el("chkRunnerEnabled").checked = Boolean(rp.runner_enabled);
          el("chkIndependentFirst").checked = rp.independent_first !== false;
          el("inpMaxCycles").value = String(rp.max_review_cycles_per_phase ?? 2);
          el("inpKeepAlive").value = String(rp.keep_alive_interval_s ?? 45);
          el("inpApprovalTimeout").value = String(rp.approval_timeout_s ?? 300);
          workingObservers = Array.isArray(rp.observers)
            ? rp.observers.map((o) => ({
                ...o,
                context_window: o.context_window ?? null,
                reset_threshold_pct: o.reset_threshold_pct ?? 0.80,
                use_proxy: Boolean(o.use_proxy),
                laya_tiers: normalizeTiersArray(o.laya_tiers),
              }))
            : [];
          obsExpandedEditIds.clear();
          renderLeadSelect(rp.lead_reviewer_actor_id || "");
          renderObserversList();
          lastHydratedRolesWs = data.workspaceAlias;
          lastHydratedRolesRev = data.reviewPolicyRevision;
          isRolesDirty = false;
        }
      } else if (!data.connected) {
        workingObservers = [];
        obsCatalogModels = [];
        lastObsCatalogSig = "";
        obsCheckedModelIds.clear();
        obsDraftConfigs.clear();
        obsActiveModelId = "";
        obsExpandedEditIds.clear();
        renderObsCatalog();
        renderLeadSelect("");
        renderObserversList();
      }

      // Pending Phase Approvals Inbox (Tab 3)
      const appList = el("pendingApprovalsList");
      appList.textContent = "";
      const pendingArr = Array.isArray(data.pendingApprovals) ? data.pendingApprovals : [];
      if (pendingArr.length === 0) {
        const d = document.createElement("div");
        d.className = "kv";
        d.textContent = "No phase approval requests recorded for this workspace.";
        appList.appendChild(d);
      } else {
        for (const req of pendingArr) {
          const item = document.createElement("div");
          item.className = "approval-item";
          const head = document.createElement("div");
          head.className = "evt-head";
          const title = document.createElement("strong");
          title.textContent = "Phase " + req.phase_id + " (Cycle " + (req.cycle || 1) + "/" + (req.max_review_cycles || 2) + (req.delta_only ? ", Delta-Only" : "") + ")";
          head.appendChild(title);
          const stBadge = document.createElement("span");
          const isPending = req.status === "pending_review" || req.status === "escalated_to_owner";
          stBadge.className = "badge " + (req.status === "approved" ? "badge-ok" : (req.status === "escalated_to_owner" ? "badge-err" : "badge-warn"));
          stBadge.textContent = req.status || "pending";
          head.appendChild(stBadge);
          item.appendChild(head);

          const meta = document.createElement("div");
          meta.className = "kv";
          meta.textContent = "Lead: " + (req.lead_reviewer || "admin") + (req.summary ? (" — " + req.summary) : "");
          item.appendChild(meta);

          if (isPending && data.canReviewAction) {
            const acts = document.createElement("div");
            acts.className = "row";
            const bApp = document.createElement("button");
            bApp.textContent = "Approve Phase " + req.phase_id;
            bApp.addEventListener("click", () => {
              vscode.postMessage({
                type: "reviewAction",
                action: "approve_phase_gate",
                targetId: String(req.phase_id),
                reason: "Approved via VS Code Roles & Gate",
              });
            });
            acts.appendChild(bApp);

            const bRej = document.createElement("button");
            bRej.className = "sec";
            bRej.textContent = "Reject";
            bRej.addEventListener("click", () => {
              vscode.postMessage({
                type: "reviewAction",
                action: "reject_phase_gate",
                targetId: String(req.phase_id),
                reason: "Rejected via VS Code Roles & Gate",
              });
            });
            acts.appendChild(bRej);
            item.appendChild(acts);
          }
          appList.appendChild(item);
        }
      }

      // Workspaces list (Tab 4)
      const wsList = el("wsList");
      wsList.textContent = "";
      if (wsArr.length === 0) {
        const d = document.createElement("div");
        d.className = "kv";
        d.textContent = "Connect to view registered workspaces.";
        wsList.appendChild(d);
      } else {
        for (const w of wsArr) {
          const item = document.createElement("div");
          item.className = "ws-item";
          const head = document.createElement("div");
          head.className = "evt-head";
          const title = document.createElement("strong");
          title.textContent = w.alias + (w.isDefault ? " (default)" : "");
          head.appendChild(title);
          const rb = document.createElement("span");
          rb.className = "badge " + (w.alias === data.workspaceAlias ? "badge-ok" : "badge-canonical");
          rb.textContent = w.ruleName;
          head.appendChild(rb);
          item.appendChild(head);

          const p = document.createElement("div");
          p.className = "ws-path";
          p.textContent = w.workspaceDir;
          item.appendChild(p);

          const actions = document.createElement("div");
          actions.className = "row";
          const bSwitch = document.createElement("button");
          bSwitch.className = "sec";
          bSwitch.textContent = "Switch";
          bSwitch.disabled = w.alias === data.workspaceAlias;
          bSwitch.addEventListener("click", () => vscode.postMessage({ type: "selectWorkspace", alias: w.alias }));
          actions.appendChild(bSwitch);

          if (data.canManageWorkspaces) {
            const bRule = document.createElement("button");
            bRule.className = "sec";
            bRule.textContent = "Cycle Rule";
            bRule.addEventListener("click", () => {
              const idx = RULE_CYCLE.indexOf(w.ruleName);
              const nextRule = RULE_CYCLE[(idx + 1) % RULE_CYCLE.length];
              vscode.postMessage({ type: "manageWorkspace", action: "update", alias: w.alias, ruleName: nextRule });
            });
            actions.appendChild(bRule);

            const bDef = document.createElement("button");
            bDef.className = "sec";
            bDef.textContent = "Set Default";
            bDef.disabled = w.isDefault;
            bDef.addEventListener("click", () => {
              vscode.postMessage({ type: "manageWorkspace", action: "update", alias: w.alias, setDefault: true });
            });
            actions.appendChild(bDef);

            if (wsArr.length > 1) {
              const bRem = document.createElement("button");
              bRem.className = "sec";
              bRem.textContent = "Remove";
              bRem.addEventListener("click", () => {
                vscode.postMessage({ type: "manageWorkspace", action: "remove", alias: w.alias });
              });
              actions.appendChild(bRem);
            }
          }
          item.appendChild(actions);
          wsList.appendChild(item);
        }
      }

      // Live Activity Feed
      const feed = el("feed");
      feed.textContent = "";
      if (!Array.isArray(data.events) || data.events.length === 0) {
        const empty = document.createElement("div");
        empty.className = "kv";
        empty.textContent = "No activity events yet.";
        feed.appendChild(empty);
        return;
      }
      for (const ev of data.events.slice().reverse()) {
        const row = document.createElement("div");
        row.className = "evt";
        const head = document.createElement("div");
        head.className = "evt-head";
        const left = document.createElement("span");
        left.textContent = "#" + ev.seq + " " + ev.eventType + " • " + ev.actor;
        head.appendChild(left);
        const scopeBadge = document.createElement("span");
        scopeBadge.className = "badge " + (ev.scope === "session" ? "badge-session" : "badge-canonical");
        scopeBadge.textContent = ev.scope;
        head.appendChild(scopeBadge);
        row.appendChild(head);

        const sum = document.createElement("div");
        sum.className = "evt-sum";
        sum.textContent = ev.summary;
        row.appendChild(sum);

        if (ev.revisionId) {
          const btn = document.createElement("button");
          btn.className = "link-btn";
          btn.textContent = "Diff " + ev.revisionId;
          btn.addEventListener("click", () => {
            vscode.postMessage({ type: "openRevisionDiff", revisionId: ev.revisionId });
          });
          row.appendChild(btn);
        }
        feed.appendChild(row);
      }
    });

    vscode.postMessage({ type: "ready" });
  </script>
</body>
</html>`;
  }
}
