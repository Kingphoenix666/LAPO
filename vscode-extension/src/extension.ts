/**
 * LAPO for VS Code — Thin Client Entrypoint.
 *
 * All orchestration, policy enforcement, locking, verification, review arbitration,
 * credential encryption, and audit persistence remain strictly in LAPO Python Core.
 */

import * as os from "node:os";
import * as vscode from "vscode";
import { LapoMcpClient, LapoMcpHttpError } from "./connection/mcpClient";
import { IncompatibleContractError, NegotiatedSession, negotiateContract } from "./connection/negotiation";
import { normalizeCertSha256, pairWithTeamHubHost } from "./connection/pinnedHttp";
import { LapoSseClient } from "./connection/sseClient";
import {
  ActivityEventRecord,
  DiscoveredModelItem,
  DiscoveredObserverModelItem,
  LapoServerEndpoint,
  PendingPhaseApprovalItem,
  PromptRunState,
  ReviewPolicyData,
  ReviewPolicyOptions,
  RuntimeSettingsData,
  RuntimeSettingsOptions,
  SseConnectionState,
  WorkspaceSummaryItem,
  buildServerBaseUrl,
} from "./models/contract";
import { LAPO_REV_SCHEME, LapoRevisionContentProvider } from "./providers/diffContentProvider";
import { LockTreeProvider } from "./providers/lockTreeProvider";
import { PhaseTreeProvider } from "./providers/phaseTreeProvider";
import { ReviewTreeProvider } from "./providers/reviewTreeProvider";
import { formatSafeError, redactSecrets, sanitizeUrlForDisplay } from "./security/redaction";
import { LapoSecretStore } from "./security/secretStorage";
import { LapoControlWebviewProvider } from "./views/controlWebview";
import { ValidatedWebviewCommand, canExecuteControlAction } from "./views/webviewValidation";

function formatReviewDisabledReason(reason: string | null | undefined): string {
  if (!reason) {
    return "Review Room not enabled for this identity/workspace";
  }
  if (reason === "policy_disabled") {
    return "Review Room disabled: Multi-Agent Review policy is off for this workspace";
  }
  if (reason.startsWith("role_not_permitted:")) {
    const role = reason.split(":")[1] || "unknown";
    return `Review Room unavailable for role '${role}' (requires Vault observer or admin token)`;
  }
  if (reason.startsWith("missing_permission:")) {
    return `Review Room denied: missing '${reason.split(":")[1] || "observe_project"}' permission`;
  }
  if (reason.startsWith("observer_profile_disabled:")) {
    return `Review Room disabled for actor '${reason.split(":")[1] || ""}' in workspace policy`;
  }
  return `Review Room unavailable (${reason})`;
}

class LapoExtensionController implements vscode.Disposable {
  private readonly output: vscode.OutputChannel;
  private readonly statusBar: vscode.StatusBarItem;
  private readonly secrets: LapoSecretStore;
  private readonly phaseProvider = new PhaseTreeProvider();
  private readonly lockProvider = new LockTreeProvider();
  private readonly reviewProvider = new ReviewTreeProvider();
  private readonly diffProvider = new LapoRevisionContentProvider();
  private readonly controlProvider: LapoControlWebviewProvider;

  private client: LapoMcpClient | null = null;
  private sseClient: LapoSseClient | null = null;
  private session: NegotiatedSession | null = null;
  private connected = false;
  private sseState: SseConnectionState = "disconnected";
  private sseDetail = "";
  private activePhaseLabel = "-";
  private lastError = "";
  private lastNotice = "";
  private activeWorkspaceAlias: string | undefined;
  private registryRevision: string | undefined;
  private workspaces: WorkspaceSummaryItem[] = [];
  private runtimeSettings: RuntimeSettingsData | null = null;
  private runtimeSettingsOptions: RuntimeSettingsOptions | null = null;
  private settingsRevision = 0;
  private reviewPolicy: ReviewPolicyData | null = null;
  private reviewPolicyOptions: ReviewPolicyOptions | null = null;
  private pendingApprovals: PendingPhaseApprovalItem[] = [];
  private reviewPolicyRevision = 0;
  private observerDiscoveredModels: DiscoveredObserverModelItem[] = [];
  private observerModelsNotice = "";
  private observerModelsMeta: { providerType: string; baseUrl: string; credentialKeyId: string } | null = null;
  private discoveredModels: DiscoveredModelItem[] = [];
  private modelsNotice = "";
  private readonly discoveredModelsByWs = new Map<
    string,
    { items: DiscoveredModelItem[]; notice: string; apiBaseUrl: string }
  >();
  private readonly modelsCacheByApiUrl = new Map<string, DiscoveredModelItem[]>();
  private promptRun: PromptRunState | null = null;
  private promptPollTimer: ReturnType<typeof setInterval> | null = null;
  private readonly activityBuffer: ActivityEventRecord[] = [];
  private readonly disposables: vscode.Disposable[] = [];

  constructor(private readonly context: vscode.ExtensionContext) {
    this.output = vscode.window.createOutputChannel("LAPO Orchestrator");
    this.statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    this.statusBar.command = "lapo.connect";
    this.secrets = new LapoSecretStore(context.secrets);

    this.controlProvider = new LapoControlWebviewProvider(
      context.extensionUri,
      async (cmd) => this.handleWebviewCommand(cmd),
      (reason) => {
        this.setError(`Blocked Webview request: ${reason}`);
        void this.log(`Blocked invalid Webview message: ${reason}`);
        this.pushWebviewSnapshot();
      }
    );

    this.disposables.push(
      this.output,
      this.statusBar,
      vscode.window.registerTreeDataProvider("lapo.phasesView", this.phaseProvider),
      vscode.window.registerTreeDataProvider("lapo.locksView", this.lockProvider),
      vscode.window.registerTreeDataProvider("lapo.reviewView", this.reviewProvider),
      vscode.workspace.registerTextDocumentContentProvider(LAPO_REV_SCHEME, this.diffProvider),
      vscode.window.registerWebviewViewProvider(LapoControlWebviewProvider.viewId, this.controlProvider, {
        webviewOptions: { retainContextWhenHidden: true },
      }),
      vscode.workspace.onDidGrantWorkspaceTrust(() => {
        void this.log("Workspace Trust granted — updating authorized control availability.");
        this.pushWebviewSnapshot();
      }),
      vscode.workspace.onDidChangeWorkspaceFolders(() => {
        this.pushWebviewSnapshot();
      })
    );

    this.registerCommands();
    this.updateStatusBar();
    this.statusBar.show();
    this.pushWebviewSnapshot();
  }

  private setError(msg: string): void {
    this.lastError = msg;
    this.lastNotice = "";
  }

  private setNotice(msg: string): void {
    this.lastNotice = msg;
    this.lastError = "";
  }

  private clearBanners(): void {
    this.lastError = "";
    this.lastNotice = "";
  }

  private registerCommands(): void {
    const reg = (id: string, fn: (...args: unknown[]) => unknown) => {
      this.disposables.push(vscode.commands.registerCommand(id, fn));
    };

    reg("lapo.connect", () => void this.connect());
    reg("lapo.disconnect", () => void this.confirmAndDisconnect());
    reg("lapo.refresh", () => void this.refreshAll(true));
    reg("lapo.setToken", () => void this.promptSetToken());
    reg("lapo.clearToken", () => void this.clearToken());
    reg("lapo.selectWorkspace", () => void this.promptSelectWorkspace());
    reg("lapo.runChecks", () => void this.confirmAndRunChecks());
    reg("lapo.submitLiveRequest", () => void this.promptAndSubmitLiveRequest());
    reg("lapo.openRevisionDiff", (revId: unknown) => {
      if (typeof revId === "string" && revId.trim()) {
        void this.openRevisionDiff(revId.trim());
      } else {
        void this.promptOpenRevisionDiff();
      }
    });
    reg("lapo.approvePhaseGate", () => void this.promptApprovePhaseGate());
    reg("lapo.openSettings", () => void this.openExtensionSettings());
    reg("lapo.pairTeamHost", () => void this.promptPairTeamHost());
  }

  private async openExtensionSettings(): Promise<void> {
    await vscode.commands.executeCommand("workbench.action.openSettings", "@ext:lapo-local.lapo-vscode");
  }

  private getOpenFolderPath(): string | undefined {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      return undefined;
    }
    return folders[0].uri.fsPath;
  }

  private readEndpointConfig(): {
    endpoint: LapoServerEndpoint;
    workspaceAlias: string | undefined;
    enableSse: boolean;
    timeoutMs: number;
  } {
    const cfg = vscode.workspace.getConfiguration("lapo");
    const scheme = cfg.get<string>("serverScheme", "http") === "https" ? "https" : "http";
    const host = cfg.get<string>("serverHost", "127.0.0.1").trim() || "127.0.0.1";
    const port = Number(cfg.get<number>("serverPort", 8765)) || 8765;
    const mcpPath = cfg.get<string>("mcpPath", "/mcp").trim() || "/mcp";
    let certSha256: string | undefined;
    try {
      certSha256 = normalizeCertSha256(cfg.get<string>("tlsCertSha256", ""));
    } catch {
      certSha256 = undefined;
    }
    const ws = (this.activeWorkspaceAlias ?? cfg.get<string>("workspaceAlias", "")).trim() || undefined;
    const enableSse = Boolean(cfg.get<boolean>("enableSseStream", true));
    const timeoutMs = Number(cfg.get<number>("requestTimeoutMs", 15000)) || 15000;
    return {
      endpoint: { scheme, host, port, mcpPath, ...(certSha256 ? { certSha256 } : {}) },
      workspaceAlias: ws,
      enableSse,
      timeoutMs,
    };
  }

  private async promptPairTeamHost(): Promise<void> {
    const inviteUri = await vscode.window.showInputBox({
      title: "LAPO TeamHub: Pair with Remote Host (TLS 1.3 Pinned)",
      prompt: "Paste the single-use lapo-invite://v1?data=... code generated by your TeamHub Host",
      placeHolder: "lapo-invite://v1?data=...",
      ignoreFocusOut: true,
      validateInput: (val) => {
        const s = String(val || "").trim();
        if (!s.toLowerCase().startsWith("lapo-invite://")) {
          return "Invite code must start with lapo-invite://";
        }
        return null;
      },
    });
    if (!inviteUri) {
      return;
    }
    const displayName = await vscode.window.showInputBox({
      title: "LAPO TeamHub: Your Display Name (Optional)",
      prompt: "Display name shown in Host TeamHub Presence",
      placeHolder: os.userInfo().username || "VS Code Member",
      ignoreFocusOut: true,
    });
    if (displayName === undefined) {
      return;
    }

    const { timeoutMs } = this.readEndpointConfig();
    try {
      const res = await pairWithTeamHubHost(inviteUri.trim(), {
        deviceName: `${os.hostname()}-VSCode`,
        displayName: displayName.trim(),
        timeoutMs,
      });
      if (!res.ok || !res.deviceToken || !res.host || !res.port || !res.certSha256) {
        const errText = res.error || "TeamHub pairing failed.";
        this.setError(errText);
        await this.log(`TeamHub pairing failed: ${errText}`);
        void vscode.window.showErrorMessage(`LAPO TeamHub Pairing Failed: ${errText}`);
        this.pushWebviewSnapshot();
        return;
      }

      // Store dedicated device token strictly in VS Code SecretStorage (never settings.json!)
      await this.secrets.setBearerToken(res.deviceToken);
      const cfg = vscode.workspace.getConfiguration("lapo");
      const target = vscode.ConfigurationTarget.Global;
      await cfg.update("serverScheme", "https", target);
      await cfg.update("serverHost", res.host, target);
      await cfg.update("serverPort", res.port, target);
      await cfg.update("mcpPath", res.mcpPath || "/mcp", target);
      await cfg.update("tlsCertSha256", res.certSha256, target);
      if (res.allowedWorkspaces && res.allowedWorkspaces.length > 0) {
        this.activeWorkspaceAlias = res.allowedWorkspaces[0];
        await cfg.update("workspaceAlias", res.allowedWorkspaces[0], target);
      }

      const notice = `Paired securely with TeamHub Host ${res.host}:${res.port} as ${res.actorId || "observer"} (TLS 1.3 pinned).`;
      this.setNotice(notice);
      await this.log(notice);
      void vscode.window.showInformationMessage(notice);
      await this.connect();
    } catch (err) {
      const safe = formatSafeError(err, [inviteUri]);
      this.setError(`TeamHub pairing failed: ${safe}`);
      await this.log(this.lastError);
      void vscode.window.showErrorMessage(this.lastError);
      this.pushWebviewSnapshot();
    }
  }

  private async log(message: string): Promise<void> {
    const token = await this.secrets.getBearerToken();
    const safe = redactSecrets(message, token ? [token] : []);
    this.output.appendLine(`[${new Date().toISOString()}] ${safe}`);
  }

  private updateStatusBar(): void {
    if (this.connected && this.session) {
      const ws = this.activeWorkspaceAlias || this.session.workspaceAlias || "default";
      const sseTag = this.sseState === "connected" ? " • SSE" : this.sseState === "stale" ? " • STALE" : "";
      const runTag = this.promptRun?.running ? " • RUN" : "";
      this.statusBar.text = `$(plug) LAPO: ${ws} [${this.session.ruleName || "rule"}] (v${this.session.contractVersion}${sseTag}${runTag})`;
      this.statusBar.tooltip = `Connected to LAPO ${this.session.serverVersion} (${this.session.ruleName || "rule"})`;
    } else {
      this.statusBar.text = "$(debug-disconnect) LAPO: Disconnected";
      this.statusBar.tooltip = "Click to connect to LAPO MCP Server";
    }
  }

  private pushWebviewSnapshot(): void {
    const { endpoint } = this.readEndpointConfig();
    this.controlProvider.updateSnapshot({
      connected: this.connected,
      sseState: this.sseState,
      sseDetail: this.sseDetail,
      serverLabel: sanitizeUrlForDisplay(buildServerBaseUrl(endpoint)),
      workspaceTrusted: vscode.workspace.isTrusted,
      session: this.session,
      activeWorkspaceAlias: this.activeWorkspaceAlias || this.session?.workspaceAlias || undefined,
      workspaces: this.workspaces,
      openFolderPath: this.getOpenFolderPath(),
      activePhaseLabel: this.activePhaseLabel,
      events: this.activityBuffer,
      runtimeSettings: this.runtimeSettings,
      runtimeSettingsOptions: this.runtimeSettingsOptions,
      settingsRevision: this.settingsRevision,
      reviewPolicy: this.reviewPolicy,
      reviewPolicyOptions: this.reviewPolicyOptions,
      pendingApprovals: this.pendingApprovals,
      reviewPolicyRevision: this.reviewPolicyRevision,
      observerDiscoveredModels: this.observerDiscoveredModels,
      observerModelsNotice: this.observerModelsNotice,
      observerModelsMeta: this.observerModelsMeta,
      discoveredModels: this.discoveredModels,
      modelsNotice: this.modelsNotice,
      promptRun: this.promptRun,
      lastError: this.lastError,
      lastNotice: this.lastNotice,
    });
  }

  /**
   * Re-negotiate capabilities for the active workspace without tearing down SSE (IDE-01).
   */
  private async refreshCapabilities(): Promise<void> {
    if (!this.client || !this.connected) {
      return;
    }
    try {
      const caps = await this.client.getCapabilities(this.activeWorkspaceAlias);
      this.session = negotiateContract(caps);
      this.activeWorkspaceAlias = this.session.workspaceAlias || this.activeWorkspaceAlias;
      this.diffProvider.bindClient(this.client, this.activeWorkspaceAlias);
    } catch (err) {
      await this.log(`Capability refresh failed: ${formatSafeError(err)}`);
    }
  }

  public async connect(): Promise<void> {
    this.stopSse();
    this.stopPromptPolling();
    this.clearBanners();
    const { endpoint, workspaceAlias, enableSse, timeoutMs } = this.readEndpointConfig();
    const client = new LapoMcpClient({
      endpoint,
      getToken: () => this.secrets.getBearerToken(),
      timeoutMs,
      clientVersion: "1.6.0",
    });

    await this.log(`Connecting to ${sanitizeUrlForDisplay(client.getMcpUrl())}...`);
    const health = await client.probeHealth();
    if (!health.ok) {
      this.connected = false;
      this.session = null;
      this.setError(`LAPO server unavailable (${health.error || "unreachable"}).`);
      this.phaseProvider.update(null, this.lastError);
      this.lockProvider.update(null, this.lastError);
      this.reviewProvider.update(null, this.lastError);
      this.updateStatusBar();
      this.pushWebviewSnapshot();
      void vscode.window.showErrorMessage(this.lastError);
      return;
    }

    try {
      const caps = await client.getCapabilities(workspaceAlias);
      const negotiated = negotiateContract(caps);
      this.client = client;
      this.session = negotiated;
      this.connected = true;
      this.activeWorkspaceAlias = negotiated.workspaceAlias || workspaceAlias;
      this.diffProvider.bindClient(client, this.activeWorkspaceAlias);

      await this.log(
        `Connected: LAPO Core ${negotiated.serverVersion}, contract ${negotiated.contractVersion}, workspace=${this.activeWorkspaceAlias || "default"}, rule=${negotiated.ruleName || "-"}, actor=${negotiated.actor?.actor_id || "anonymous"}(${negotiated.actor?.role || "none"}, legacy=${Boolean(negotiated.actor?.is_legacy_token)}).`
      );
      await this.refreshAll(false);
      await this.loadRuntimeSettings(true);
      await this.loadReviewPolicy(true);
      await this.refreshPromptStatus();

      if (enableSse && negotiated.supportsSse && negotiated.eventStreamPath) {
        this.startSse(client.getBaseUrl(), negotiated.eventStreamPath, this.activeWorkspaceAlias, endpoint.certSha256);
      } else {
        this.sseState = "disconnected";
        this.sseDetail = "disabled or unsupported";
      }
    } catch (err) {
      const token = await this.secrets.getBearerToken();
      const safe = formatSafeError(err, token ? [token] : []);
      this.connected = false;
      this.session = null;
      this.setError(safe);
      await this.log(`Connection failed: ${safe}`);
      if (err instanceof IncompatibleContractError) {
        void vscode.window.showErrorMessage(`LAPO Contract Incompatibility: ${safe}`);
      } else if (err instanceof LapoMcpHttpError && err.statusCode === 401) {
        const pick = await vscode.window.showErrorMessage(safe, "Set Bearer Token");
        if (pick === "Set Bearer Token") {
          await this.promptSetToken();
        }
      } else {
        void vscode.window.showErrorMessage(`LAPO Connection Error: ${safe}`);
      }
    }

    this.updateStatusBar();
    this.pushWebviewSnapshot();
  }

  public async confirmAndDisconnect(): Promise<void> {
    if (!this.connected) {
      return;
    }
    const pick = await vscode.window.showWarningMessage(
      "Are you sure you want to disconnect from the LAPO MCP Server?",
      { modal: true },
      "Yes",
      "No"
    );
    if (pick !== "Yes") {
      return;
    }
    this.disconnect();
  }

  public disconnect(): void {
    this.stopSse();
    this.stopPromptPolling();
    this.client?.resetSession();
    this.client = null;
    this.session = null;
    this.connected = false;
    this.activePhaseLabel = "-";
    this.runtimeSettings = null;
    this.runtimeSettingsOptions = null;
    this.reviewPolicy = null;
    this.reviewPolicyOptions = null;
    this.pendingApprovals = [];
    this.observerDiscoveredModels = [];
    this.observerModelsNotice = "";
    this.observerModelsMeta = null;
    this.promptRun = null;
    this.registryRevision = undefined;
    this.diffProvider.bindClient(null);
    this.phaseProvider.update(null, "Disconnected");
    this.lockProvider.update(null, "Disconnected");
    this.reviewProvider.update(null, "Disconnected");
    this.updateStatusBar();
    this.pushWebviewSnapshot();
    void this.log("Disconnected from LAPO server.");
  }

  private startSse(baseUrl: string, eventsPath: string, workspaceAlias?: string, certSha256?: string): void {
    this.stopSse();
    const initialCursor =
      this.activityBuffer.length > 0 ? this.activityBuffer[this.activityBuffer.length - 1].event_seq : 0;

    this.sseClient = new LapoSseClient({
      baseUrl,
      eventsPath,
      workspaceAlias,
      certSha256,
      initialCursor,
      getToken: () => this.secrets.getBearerToken(),
      callbacks: {
        onStateChange: (state, detail) => {
          this.sseState = state;
          this.sseDetail = detail || "";
          this.updateStatusBar();
          this.pushWebviewSnapshot();
        },
        onActivity: (ev) => {
          this.activityBuffer.push(ev);
          if (this.activityBuffer.length > 200) {
            this.activityBuffer.splice(0, this.activityBuffer.length - 200);
          }
          this.pushWebviewSnapshot();
          if (ev.event_type.startsWith("workspace.")) {
            // IDE-01 + IDE-03: Registry changed externally — refresh capabilities + workspace list!
            void this.refreshAll(true);
            return;
          }
          if (ev.event_type === "settings.updated") {
            // IDE-02: Settings changed externally — reload runtime settings (dirty-safe in Webview)
            void this.loadRuntimeSettings(true);
            return;
          }
          if (ev.event_type === "review.policy.updated" || ev.event_type.startsWith("phase.approval.")) {
            void this.loadReviewPolicy(true);
            void this.refreshAll(false);
            return;
          }
          if (
            ev.event_type.startsWith("phase.") ||
            ev.event_type.startsWith("file.") ||
            ev.event_type.startsWith("review.") ||
            ev.event_type.startsWith("verification.") ||
            ev.event_type.startsWith("prompt.")
          ) {
            void this.refreshAll(false);
            void this.refreshPromptStatus();
          }
        },
        onRegistryChanged: (regEv) => {
          // Real-time sync when Desktop GUI or another client modifies mcp_registry.json
          if (regEv.registryRevision) {
            this.registryRevision = regEv.registryRevision;
          }
          if (Array.isArray(regEv.workspaces) && regEv.workspaces.length > 0) {
            this.workspaces = regEv.workspaces;
          }
          void (async () => {
            await this.refreshCapabilities();
            this.updateStatusBar();
            this.pushWebviewSnapshot();
          })();
        },
        onResyncRequired: (info) => {
          void this.log(`SSE resync_required (${info.reason}); reloading workspace snapshot.`);
          this.activityBuffer.length = 0;
          void this.refreshAll(true);
        },
        onRevoked: (reason) => {
          this.setError(`Session revoked: ${reason}`);
          void this.log(this.lastError);
          void vscode.window.showWarningMessage(`LAPO session token revoked/expired: ${reason}`);
          this.pushWebviewSnapshot();
        },
        onError: (safeMsg) => {
          void this.log(`SSE stream error: ${safeMsg}`);
        },
      },
    });
    this.sseClient.start();
  }

  private stopSse(): void {
    if (this.sseClient) {
      this.sseClient.stop();
      this.sseClient = null;
    }
    this.sseState = "disconnected";
    this.sseDetail = "";
  }

  private startPromptPolling(): void {
    this.stopPromptPolling();
    this.promptPollTimer = setInterval(() => {
      void this.refreshPromptStatus();
    }, 1500);
  }

  private stopPromptPolling(): void {
    if (this.promptPollTimer) {
      clearInterval(this.promptPollTimer);
      this.promptPollTimer = null;
    }
  }

  private async refreshPromptStatus(): Promise<void> {
    if (!this.client || !this.connected || !this.session?.supportsIdeRuntimeApi) {
      return;
    }
    try {
      const resp = await this.client.getPromptStatus(this.activeWorkspaceAlias);
      if (resp.ok && resp.run) {
        this.promptRun = resp.run;
        if (!resp.run.running) {
          this.stopPromptPolling();
        }
        this.updateStatusBar();
        this.pushWebviewSnapshot();
      }
    } catch {
      // Non-fatal
    }
  }

  public async refreshAll(renegotiateCapabilities: boolean = true): Promise<void> {
    if (!this.client || !this.connected) {
      return;
    }
    if (renegotiateCapabilities) {
      await this.refreshCapabilities();
    }
    const ws = this.activeWorkspaceAlias;
    try {
      const [wsListed, status, plan, locks] = await Promise.all([
        this.client.listWorkspaces(),
        this.client.getStatus(ws),
        this.client.getPhasePlan(ws, false),
        this.client.listLocks(ws, true),
      ]);

      this.workspaces = Array.isArray(wsListed.workspaces) ? wsListed.workspaces : [];
      if (wsListed.registry_revision) {
        this.registryRevision = wsListed.registry_revision;
      }
      this.activePhaseLabel = status.session?.active_phase_id
        ? `Phase ${status.session.active_phase_id}: ${status.session.active_phase_name || ""}`
        : "None";

      this.phaseProvider.update(plan);
      this.lockProvider.update(locks);

      if (this.session?.supportsReviewRoom) {
        try {
          const board = await this.client.getReviewBoard(ws);
          this.reviewProvider.update(board);
        } catch (revErr) {
          this.reviewProvider.update(null, formatSafeError(revErr));
        }
      } else {
        this.reviewProvider.update(null, formatReviewDisabledReason(this.session?.reviewRoomDisabledReason));
      }

      if (this.activityBuffer.length === 0 && this.session?.supportsIdeRuntimeApi) {
        try {
          const page = await this.client.getWorkspaceActivityApi(ws, 0, 40);
          if (page.ok && Array.isArray(page.events)) {
            this.activityBuffer.push(...page.events);
            if (page.latest_seq && this.sseClient) {
              this.sseClient.setCursor(page.latest_seq);
            }
          }
        } catch {
          // Non-fatal
        }
      }
    } catch (err) {
      const token = await this.secrets.getBearerToken();
      this.setError(formatSafeError(err, token ? [token] : []));
      await this.log(`Refresh failed: ${this.lastError}`);
    }
    this.updateStatusBar();
    this.pushWebviewSnapshot();
  }

  private restoreCachedModelsForWorkspace(alias: string, apiBaseUrl?: string): boolean {
    const key = (alias || "default").toLowerCase();
    const urlKey = (apiBaseUrl || "").trim().toLowerCase();
    const byWs = this.discoveredModelsByWs.get(key);
    if (byWs && byWs.items.length > 0 && (!urlKey || !byWs.apiBaseUrl || byWs.apiBaseUrl === urlKey)) {
      this.discoveredModels = [...byWs.items];
      this.modelsNotice = byWs.notice;
      return true;
    }
    if (urlKey) {
      const byUrl = this.modelsCacheByApiUrl.get(urlKey);
      if (byUrl && byUrl.length > 0) {
        this.discoveredModels = [...byUrl];
        this.modelsNotice = `Loaded ${byUrl.length} cached model(s)`;
        this.discoveredModelsByWs.set(key, {
          items: [...byUrl],
          notice: this.modelsNotice,
          apiBaseUrl: urlKey,
        });
        return true;
      }
    }
    this.discoveredModels = [];
    this.modelsNotice = "";
    return false;
  }

  private async loadRuntimeSettings(silent: boolean = false, autoDiscover: boolean = true): Promise<void> {
    if (!this.client || !this.connected || !this.session?.supportsIdeRuntimeApi) {
      return;
    }
    const wsAlias = this.activeWorkspaceAlias || this.session.workspaceAlias || "default";
    try {
      const resp = await this.client.getRuntimeSettings(this.activeWorkspaceAlias);
      if (resp.ok && resp.settings) {
        this.runtimeSettings = resp.settings;
        if (resp.options) {
          this.runtimeSettingsOptions = resp.options;
        }
        this.settingsRevision += 1;
        const hadCached = this.restoreCachedModelsForWorkspace(wsAlias, resp.settings.api_base_url);
        this.pushWebviewSnapshot();

        // Automatically fetch models in the background once per workspace/endpoint so switching
        // workspaces immediately displays both the saved model AND the full model list.
        if (
          autoDiscover &&
          !hadCached &&
          resp.settings.api_base_url &&
          canExecuteControlAction("discoverModels", this.session, vscode.workspace.isTrusted).allowed
        ) {
          void this.discoverModels(resp.settings.api_base_url, undefined, true);
        }
      } else if (!silent && resp.error) {
        this.setError(`Load Settings failed: ${resp.error}`);
        this.pushWebviewSnapshot();
      }
    } catch (err) {
      if (!silent) {
        this.setError(`Load Settings failed: ${formatSafeError(err)}`);
        this.pushWebviewSnapshot();
      }
    }
  }

  private async saveRuntimeSettings(settings: Record<string, unknown>): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("manageSettings", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Save Settings denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const rawKey = typeof settings.api_key === "string" ? settings.api_key : "";
    const token = await this.secrets.getBearerToken();
    const activeSecrets = [token, rawKey].filter((x): x is string => Boolean(x));
    try {
      const resp = await this.client.updateRuntimeSettings(settings, this.activeWorkspaceAlias);
      if (resp.ok && resp.settings) {
        // Re-fetch persisted state via GET to confirm round-trip durability (VSC-01)
        const verify = await this.client.getRuntimeSettings(this.activeWorkspaceAlias);
        this.runtimeSettings = verify.ok && verify.settings ? verify.settings : resp.settings;
        if (verify.options || resp.options) {
          this.runtimeSettingsOptions = verify.options || resp.options || this.runtimeSettingsOptions;
        }
        this.settingsRevision += 1;
        const fields = (resp.updated_fields || []).join(", ") || "no changes";
        this.setNotice(`Settings saved & verified (${fields}).`);
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`Save Settings failed: ${resp.error || resp.status || "rejected by server"}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
    } catch (err) {
      this.setError(`Save Settings error: ${formatSafeError(err, activeSecrets)}`);
      void vscode.window.showErrorMessage(this.lastError);
    }
    this.pushWebviewSnapshot();
  }

  private async loadReviewPolicy(silent: boolean = false): Promise<void> {
    if (!this.client || !this.connected || !this.session?.supportsIdeRuntimeApi) {
      return;
    }
    try {
      const resp = await this.client.getReviewPolicy(this.activeWorkspaceAlias);
      if (resp.ok && resp.policy) {
        this.reviewPolicy = resp.policy;
        if (resp.options) {
          this.reviewPolicyOptions = resp.options;
        }
        this.pendingApprovals = Array.isArray(resp.pending_approval_requests)
          ? resp.pending_approval_requests
          : [];
        this.reviewPolicyRevision += 1;
        this.pushWebviewSnapshot();
      } else if (!silent && resp.error) {
        this.setError(`Load Roles & Gate policy failed: ${resp.error}`);
        this.pushWebviewSnapshot();
      }
    } catch (err) {
      if (!silent) {
        this.setError(`Load Roles & Gate policy failed: ${formatSafeError(err)}`);
        this.pushWebviewSnapshot();
      }
    }
  }

  private async saveReviewPolicy(policy: Record<string, unknown>): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("manageSettings", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Save Roles & Gate policy denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    try {
      const resp = await this.client.updateReviewPolicy(policy, this.activeWorkspaceAlias);
      if (resp.ok && resp.policy) {
        this.reviewPolicy = resp.policy;
        if (resp.options) {
          this.reviewPolicyOptions = resp.options;
        }
        this.pendingApprovals = Array.isArray(resp.pending_approval_requests)
          ? resp.pending_approval_requests
          : [];
        this.reviewPolicyRevision += 1;
        const fields = (resp.updated_fields || []).join(", ") || "no changes";
        this.setNotice(`Model Roles & Phase Gate saved (${fields}).`);
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`Save Roles & Gate policy failed: ${resp.error || resp.status || "rejected"}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
    } catch (err) {
      this.setError(`Save Roles & Gate policy error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
    }
    this.pushWebviewSnapshot();
  }

  private async discoverObserverModels(
    cmd: Extract<ValidatedWebviewCommand, { type: "discoverObserverModels" }>
  ): Promise<void> {
    const gate = canExecuteControlAction("discoverModels", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Fetch Observer Models denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const targetWs = this.activeWorkspaceAlias || this.session?.workspaceAlias || "default";
    this.observerModelsNotice = `Fetching models from ${cmd.baseUrl || cmd.providerType}...`;
    this.pushWebviewSnapshot();
    const token = await this.secrets.getBearerToken();
    const activeSecrets = [token, cmd.apiKey].filter((x): x is string => Boolean(x));
    try {
      const resp = await this.client.discoverObserverModels({
        provider_type: cmd.providerType,
        base_url: cmd.baseUrl,
        credential_key_id: cmd.credentialKeyId,
        api_key: cmd.apiKey,
        save_key: cmd.saveKey !== false,
        use_proxy: cmd.useProxy,
        workspace: this.activeWorkspaceAlias,
      });
      if ((this.activeWorkspaceAlias || this.session?.workspaceAlias || "default") !== targetWs) {
        return;
      }
      if (Array.isArray(resp.vault_key_ids)) {
        this.reviewPolicyOptions = {
          ...(this.reviewPolicyOptions || {}),
          vault_key_ids: resp.vault_key_ids,
        };
      }
      const items = Array.isArray(resp.models) ? resp.models : [];
      this.observerDiscoveredModels = items;
      this.observerModelsMeta = resp.ok
        ? {
            providerType: resp.provider_type || cmd.providerType,
            baseUrl: resp.base_url || cmd.baseUrl,
            credentialKeyId: resp.credential_key_id || cmd.credentialKeyId,
          }
        : null;
      if (resp.ok) {
        const keyNote = resp.key_saved ? ` • Vault key '${resp.credential_key_id || cmd.credentialKeyId}' saved` : "";
        this.observerModelsNotice = `Fetched ${items.length} model(s)${keyNote}. Check models below and click Add Checked.`;
      } else {
        this.observerModelsNotice = `Error: ${redactSecrets(String(resp.error || "discovery failed"), activeSecrets)}`;
      }
    } catch (err) {
      if ((this.activeWorkspaceAlias || this.session?.workspaceAlias || "default") !== targetWs) {
        return;
      }
      this.observerDiscoveredModels = [];
      this.observerModelsMeta = null;
      this.observerModelsNotice = `Error: ${formatSafeError(err, activeSecrets)}`;
    }
    this.pushWebviewSnapshot();
  }

  private async discoverModels(apiBaseUrl?: string, apiKey?: string, silent: boolean = false): Promise<void> {
    const gate = canExecuteControlAction("discoverModels", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      if (!silent) {
        this.setError(`Fetch Models denied: ${gate.reason || "Not permitted."}`);
        void vscode.window.showWarningMessage(this.lastError);
        this.pushWebviewSnapshot();
      }
      return;
    }
    const targetWs = this.activeWorkspaceAlias || this.session?.workspaceAlias || "default";
    const targetUrl = (apiBaseUrl || this.runtimeSettings?.api_base_url || "").trim();
    this.modelsNotice = silent ? "Auto-fetching models..." : "Querying server...";
    this.pushWebviewSnapshot();
    const token = await this.secrets.getBearerToken();
    const activeSecrets = [token, apiKey].filter((x): x is string => Boolean(x));
    try {
      const resp = await this.client.discoverModels({
        api_base_url: targetUrl || undefined,
        api_key: apiKey,
        workspace: this.activeWorkspaceAlias,
      });
      // Guard against stale async completion after user switched to a different workspace
      if ((this.activeWorkspaceAlias || this.session?.workspaceAlias || "default") !== targetWs) {
        return;
      }
      const items = Array.isArray(resp.models) ? resp.models : [];
      this.discoveredModels = items;
      this.modelsNotice = resp.ok
        ? `Found ${items.length} model(s)`
        : `Error: ${redactSecrets(String(resp.error || "unreachable"), activeSecrets)}`;
      if (resp.ok && items.length > 0) {
        const effectiveUrl = (resp.api_base_url || targetUrl).trim().toLowerCase();
        this.discoveredModelsByWs.set(targetWs.toLowerCase(), {
          items: [...items],
          notice: this.modelsNotice,
          apiBaseUrl: effectiveUrl,
        });
        if (effectiveUrl) {
          this.modelsCacheByApiUrl.set(effectiveUrl, [...items]);
        }
      }
    } catch (err) {
      if ((this.activeWorkspaceAlias || this.session?.workspaceAlias || "default") !== targetWs) {
        return;
      }
      this.discoveredModels = [];
      this.modelsNotice = silent ? "" : `Error: ${formatSafeError(err, activeSecrets)}`;
    }
    this.pushWebviewSnapshot();
  }

  private async switchWorkspace(alias: string): Promise<void> {
    if (!alias || alias === this.activeWorkspaceAlias) {
      return;
    }
    // Preserve current workspace's discovered models before switching
    if (this.activeWorkspaceAlias && this.discoveredModels.length > 0) {
      const curUrl = (this.runtimeSettings?.api_base_url || "").trim().toLowerCase();
      this.discoveredModelsByWs.set(this.activeWorkspaceAlias.toLowerCase(), {
        items: [...this.discoveredModels],
        notice: this.modelsNotice,
        apiBaseUrl: curUrl,
      });
    }
    this.activeWorkspaceAlias = alias;
    this.activityBuffer.length = 0;
    this.runtimeSettings = null;
    this.runtimeSettingsOptions = null;
    this.reviewPolicy = null;
    this.reviewPolicyOptions = null;
    this.pendingApprovals = [];
    this.observerDiscoveredModels = [];
    this.observerModelsNotice = "";
    this.observerModelsMeta = null;
    this.promptRun = null;
    this.restoreCachedModelsForWorkspace(alias);
    await this.connect();
  }

  private async addOpenFolderWorkspace(): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("workspaceAdd", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Add Workspace denied: ${gate.reason || "Requires non-legacy Vault admin token."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const folder = this.getOpenFolderPath();
    if (!folder) {
      void vscode.window.showWarningMessage("Open a project folder in VS Code first.");
      return;
    }
    const aliasInput = await vscode.window.showInputBox({
      prompt: `Alias for '${folder}' (leave empty to auto-generate)`,
      value: "",
    });
    if (aliasInput === undefined) {
      return;
    }
    const rulePick = await vscode.window.showQuickPick(
      [
        { label: "read_only", description: "Read-only inspection (safe default)" },
        { label: "read_only_plus_checks", description: "Read-only + verification checks" },
        { label: "approval_first", description: "Guarded write & checks" },
        { label: "workspace_full_access", description: "Full confined read/write + checks" },
      ],
      { placeHolder: "Select MCP access rule for this folder" }
    );
    if (!rulePick) {
      return;
    }
    try {
      const res = await this.client.manageWorkspace({
        action: "add",
        workspace_dir: folder,
        alias: aliasInput.trim() || undefined,
        rule_name: rulePick.label,
        enabled: true,
        description: "Registered from VS Code",
        expected_revision: this.registryRevision,
      });
      if (res.ok && res.workspace) {
        if (res.registry_revision) {
          this.registryRevision = res.registry_revision;
        }
        const newAlias = String((res.workspace as Record<string, unknown>).alias || "");
        this.setNotice(`Workspace '${newAlias}' registered live (${rulePick.label}).`);
        void vscode.window.showInformationMessage(this.lastNotice);
        if (newAlias) {
          await this.switchWorkspace(newAlias);
        } else {
          await this.refreshAll(true);
        }
      } else {
        this.setError(`Add Workspace failed: ${res.error || res.status || "rejected"}`);
        void vscode.window.showErrorMessage(this.lastError);
        if (res.status === "registry_conflict") {
          await this.refreshAll(true);
        }
      }
    } catch (err) {
      this.setError(`Add Workspace error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
    }
    this.pushWebviewSnapshot();
  }

  private async runPromptFromWebview(cmd: Extract<ValidatedWebviewCommand, { type: "runPrompt" }>): Promise<void> {
    this.clearBanners();
    if (cmd.mode === "live_request") {
      await this.promptAndSubmitLiveRequest(cmd.prompt, "active");
      return;
    }
    const actionKind = cmd.mode === "ask" ? "promptAsk" : "promptTask";
    const gate = canExecuteControlAction(actionKind, this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Prompt (${cmd.mode}) denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    if (cmd.mode === "task") {
      const confirm = await vscode.window.showWarningMessage(
        `Run Autonomous LAPO Task on workspace '${this.activeWorkspaceAlias || "default"}'?`,
        { modal: true },
        "Run Task"
      );
      if (confirm !== "Run Task") {
        return;
      }
    }
    try {
      const resp = await this.client.runPrompt({
        prompt: cmd.prompt,
        mode: cmd.mode,
        model_name: cmd.modelName,
        api_base_url: cmd.apiBaseUrl,
        resume: cmd.resume,
        workspace: this.activeWorkspaceAlias,
      });
      if (resp.ok && resp.run) {
        this.promptRun = resp.run;
        this.setNotice(`Started ${cmd.mode} run (${resp.run.run_id}).`);
        this.startPromptPolling();
      } else {
        this.setError(`Prompt (${cmd.mode}) failed: ${resp.error || resp.status || "error"}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
    } catch (err) {
      this.setError(`Prompt (${cmd.mode}) error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
    }
    this.updateStatusBar();
    this.pushWebviewSnapshot();
  }

  private async promptSetToken(): Promise<void> {
    const token = await vscode.window.showInputBox({
      prompt: "Enter LAPO MCP Bearer token (stored securely in VS Code SecretStorage)",
      password: true,
      ignoreFocusOut: true,
    });
    if (!token) {
      return;
    }
    try {
      await this.secrets.setBearerToken(token);
      void vscode.window.showInformationMessage("LAPO Bearer token saved in SecretStorage.");
      if (this.connected) {
        await this.connect();
      }
    } catch (err) {
      void vscode.window.showErrorMessage(formatSafeError(err, [token]));
    }
  }

  private async clearToken(): Promise<void> {
    await this.secrets.clearBearerToken();
    this.disconnect();
    void vscode.window.showInformationMessage("Stored LAPO Bearer token cleared.");
  }

  private async promptSelectWorkspace(): Promise<void> {
    if (!this.client || !this.connected) {
      void vscode.window.showWarningMessage("Connect to a LAPO server first.");
      return;
    }
    const listed = await this.client.listWorkspaces();
    const items = (listed.workspaces || []).map((w) => ({
      label: w.alias,
      description: `${w.rule_summary || w.rule_name || ""} ${w.is_default ? "(default)" : ""}`.trim(),
      detail: w.workspace_dir,
    }));
    if (items.length === 0) {
      void vscode.window.showInformationMessage("No registered workspaces visible to this identity.");
      return;
    }
    const picked = await vscode.window.showQuickPick(items, { placeHolder: "Select LAPO workspace alias" });
    if (!picked) {
      return;
    }
    await this.switchWorkspace(picked.label);
  }

  private async confirmAndRunChecks(phaseId?: number, forceRerun: boolean = false): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("runChecks", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Run Checks denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const confirm = await vscode.window.showWarningMessage(
      `Execute phase-configured verification checks on LAPO workspace '${this.activeWorkspaceAlias || "default"}'?`,
      { modal: true },
      "Run Checks"
    );
    if (confirm !== "Run Checks") {
      return;
    }
    try {
      const res = await this.client.runChecks(this.activeWorkspaceAlias, phaseId, forceRerun, true);
      if (res.ok) {
        this.setNotice(`LAPO verification passed (phase ${res.phase_id ?? "active"}).`);
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`LAPO verification failed/denied: ${String(res.error || res.status || "failed")}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
      await this.refreshAll(false);
    } catch (err) {
      this.setError(`Run Checks error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
      this.pushWebviewSnapshot();
    }
  }

  private async promptAndSubmitLiveRequest(presetPrompt?: string, phase: string = "active"): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("submitLiveRequest", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Live Request denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const prompt =
      presetPrompt ||
      (await vscode.window.showInputBox({
        prompt: "Enter operator Live Request instruction for the active LAPO phase",
        ignoreFocusOut: true,
      }));
    if (!prompt || !prompt.trim()) {
      return;
    }
    const confirm = await vscode.window.showWarningMessage(
      `Queue Live Request for LAPO workspace '${this.activeWorkspaceAlias || "default"}'?`,
      { modal: true },
      "Send Request"
    );
    if (confirm !== "Send Request") {
      return;
    }
    try {
      const res = await this.client.submitLiveRequestApi(prompt.trim(), phase, this.activeWorkspaceAlias);
      if (res.ok) {
        this.setNotice("LAPO Live Request queued.");
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`Live Request denied: ${String(res.error || res.status)}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
      await this.refreshAll(false);
    } catch (err) {
      this.setError(`Live Request error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
      this.pushWebviewSnapshot();
    }
  }

  private async confirmAndControlExecution(
    command: "start" | "pause" | "resume" | "stop",
    reason: string
  ): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("executionControl", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Execution Control denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const confirm = await vscode.window.showWarningMessage(
      `Issue '${command.toUpperCase()}' execution control command to LAPO workspace '${this.activeWorkspaceAlias || "default"}'?`,
      { modal: true },
      `Confirm ${command.toUpperCase()}`
    );
    if (confirm !== `Confirm ${command.toUpperCase()}`) {
      return;
    }
    try {
      const res = await this.client.executionControl(command, {
        reason,
        workspace: this.activeWorkspaceAlias,
      });
      if (res.ok) {
        this.setNotice(`Execution command '${command}' applied (${String(res.status || "ok")}).`);
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`Execution control denied: ${String(res.error || res.status)}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
      await this.refreshPromptStatus();
      await this.refreshAll(false);
    } catch (err) {
      this.setError(`Execution control error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
      this.pushWebviewSnapshot();
    }
  }

  private async promptApprovePhaseGate(): Promise<void> {
    this.clearBanners();
    const gate = canExecuteControlAction("reviewAction", this.session, vscode.workspace.isTrusted);
    if (!gate.allowed || !this.client) {
      this.setError(`Phase Gate approval denied: ${gate.reason || "Not permitted."}`);
      void vscode.window.showWarningMessage(this.lastError);
      this.pushWebviewSnapshot();
      return;
    }
    const rawPhase = await vscode.window.showInputBox({
      prompt: "Enter Phase ID (integer) to manually approve its Review Gate",
      value: "1",
    });
    if (!rawPhase || !/^\d+$/.test(rawPhase.trim())) {
      return;
    }
    const confirm = await vscode.window.showWarningMessage(
      `Manually approve Review Gate for Phase ${rawPhase.trim()}?`,
      { modal: true },
      "Approve Gate"
    );
    if (confirm !== "Approve Gate") {
      return;
    }
    try {
      const res = await this.client.reviewAction("approve_phase_gate", rawPhase.trim(), {
        reason: "Approved via VS Code",
        workspace: this.activeWorkspaceAlias,
      });
      if (res.ok) {
        this.setNotice(`Phase ${rawPhase.trim()} Review Gate approved.`);
        void vscode.window.showInformationMessage(this.lastNotice);
      } else {
        this.setError(`Review Gate approval failed: ${String(res.error || res.status)}`);
        void vscode.window.showErrorMessage(this.lastError);
      }
      await this.refreshAll(false);
    } catch (err) {
      this.setError(`Approval error: ${formatSafeError(err)}`);
      void vscode.window.showErrorMessage(this.lastError);
      this.pushWebviewSnapshot();
    }
  }

  private async promptOpenRevisionDiff(): Promise<void> {
    const revId = await vscode.window.showInputBox({
      prompt: "Enter LAPO committed file revision ID (e.g., rev_000001_abcdef123456)",
    });
    if (revId && revId.trim()) {
      await this.openRevisionDiff(revId.trim());
    }
  }

  private async openRevisionDiff(revisionId: string): Promise<void> {
    try {
      await this.diffProvider.openDiffForRevision(revisionId);
    } catch (err) {
      void vscode.window.showErrorMessage(`Unable to open diff: ${formatSafeError(err)}`);
    }
  }

  private async handleWebviewCommand(cmd: ValidatedWebviewCommand): Promise<void> {
    switch (cmd.type) {
      case "ready":
        this.pushWebviewSnapshot();
        return;
      case "connect":
        await this.connect();
        return;
      case "disconnect":
        await this.confirmAndDisconnect();
        return;
      case "setToken":
        await this.promptSetToken();
        return;
      case "openSettings":
        await this.openExtensionSettings();
        return;
      case "refresh":
        await this.refreshAll(true);
        await this.refreshPromptStatus();
        return;
      case "selectWorkspace":
        await this.switchWorkspace(cmd.alias);
        return;
      case "addOpenFolderWorkspace":
        await this.addOpenFolderWorkspace();
        return;
      case "manageWorkspace": {
        this.clearBanners();
        const gate = canExecuteControlAction("manageWorkspaces", this.session, vscode.workspace.isTrusted);
        if (!gate.allowed || !this.client) {
          this.setError(`Workspace update denied: ${gate.reason || "Not permitted."}`);
          void vscode.window.showWarningMessage(this.lastError);
          this.pushWebviewSnapshot();
          return;
        }
        try {
          const res = await this.client.manageWorkspace({
            action: cmd.action,
            workspace_dir: cmd.workspaceDir,
            alias: cmd.alias,
            rule_name: cmd.ruleName,
            enabled: cmd.enabled,
            set_default: cmd.setDefault,
            expected_revision: this.registryRevision,
          });
          if (!res.ok) {
            this.setError(`Workspace ${cmd.action} failed: ${res.error || res.status || "rejected"}`);
            void vscode.window.showErrorMessage(this.lastError);
            await this.refreshAll(true);
            return;
          }
          if (res.registry_revision) {
            this.registryRevision = res.registry_revision;
          }
          const detail = cmd.ruleName
            ? `Workspace '${cmd.alias}' rule changed to '${cmd.ruleName}'.`
            : `Workspace '${cmd.alias || ""}' ${cmd.action} succeeded.`;
          this.setNotice(detail);
          if (cmd.action === "remove" && cmd.alias === this.activeWorkspaceAlias && res.default_workspace) {
            await this.switchWorkspace(res.default_workspace);
            return;
          }
          // IDE-01: Immediately re-negotiate capabilities for active workspace!
          await this.refreshAll(true);
        } catch (err) {
          this.setError(`Workspace ${cmd.action} error: ${formatSafeError(err)}`);
          void vscode.window.showErrorMessage(this.lastError);
          this.pushWebviewSnapshot();
        }
        return;
      }
      case "loadSettings":
        await this.loadRuntimeSettings(false);
        return;
      case "saveSettings":
        await this.saveRuntimeSettings(cmd.settings);
        return;
      case "loadReviewPolicy":
        await this.loadReviewPolicy(false);
        return;
      case "saveReviewPolicy":
        await this.saveReviewPolicy(cmd.policy);
        return;
      case "discoverObserverModels":
        await this.discoverObserverModels(cmd);
        return;
      case "discoverModels":
        await this.discoverModels(cmd.apiBaseUrl, cmd.apiKey);
        return;
      case "runPrompt":
        await this.runPromptFromWebview(cmd);
        return;
      case "runChecks":
        await this.confirmAndRunChecks(cmd.phaseId, cmd.forceRerun);
        return;
      case "submitLiveRequest":
        await this.promptAndSubmitLiveRequest(cmd.prompt, cmd.phase);
        return;
      case "executionControl":
        await this.confirmAndControlExecution(cmd.command, cmd.reason);
        return;
      case "openRevisionDiff":
        await this.openRevisionDiff(cmd.revisionId);
        return;
      case "reviewAction": {
        this.clearBanners();
        const gate = canExecuteControlAction("reviewAction", this.session, vscode.workspace.isTrusted);
        if (!gate.allowed || !this.client) {
          this.setError(`Review action denied: ${gate.reason || "Not permitted."}`);
          void vscode.window.showWarningMessage(this.lastError);
          this.pushWebviewSnapshot();
          return;
        }
        const confirm = await vscode.window.showWarningMessage(
          `Confirm '${cmd.action}' on target '${cmd.targetId}'?`,
          { modal: true },
          "Confirm"
        );
        if (confirm !== "Confirm") {
          return;
        }
        const res = await this.client.reviewAction(cmd.action, cmd.targetId, {
          reason: cmd.reason,
          expectedDigest: cmd.expectedDigest,
          workspace: this.activeWorkspaceAlias,
        });
        if (!res.ok) {
          this.setError(`Review action rejected: ${String(res.error || res.status)}`);
          void vscode.window.showErrorMessage(this.lastError);
        } else {
          this.setNotice(`Review action '${cmd.action}' applied.`);
        }
        await this.refreshAll(false);
        await this.loadReviewPolicy(true);
      }
    }
  }

  public dispose(): void {
    this.stopSse();
    this.stopPromptPolling();
    for (const d of this.disposables) {
      d.dispose();
    }
  }
}

let controller: LapoExtensionController | null = null;

export function activate(context: vscode.ExtensionContext): void {
  controller = new LapoExtensionController(context);
  context.subscriptions.push(controller);
}

export function deactivate(): void {
  controller?.dispose();
  controller = null;
}
