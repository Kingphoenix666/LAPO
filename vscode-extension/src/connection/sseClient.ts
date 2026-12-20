/**
 * Streaming SSE Activity Client for LAPO Contract 1.1 (`GET /events`).
 *
 * Uses Node `fetch()` streaming instead of browser `EventSource` so custom
 * `Authorization: Bearer` headers and `Last-Event-ID` are supported identically
 * on Windows, Linux, and macOS.
 */

import { ActivityEventRecord, SseConnectionState, WorkspaceSummaryItem } from "../models/contract";
import { formatSafeError } from "../security/redaction";
import { normalizeCertSha256, openPinnedSseStream } from "./pinnedHttp";

export interface RegistryChangedEvent {
  registryRevision: string;
  defaultWorkspace: string | null;
  workspaces: WorkspaceSummaryItem[];
}

export interface SseClientCallbacks {
  onStateChange: (state: SseConnectionState, detail?: string) => void;
  onActivity: (event: ActivityEventRecord) => void;
  onRegistryChanged?: (event: RegistryChangedEvent) => void;
  onResyncRequired: (info: { requestedCursor: number; latestSeq: number; reason: string }) => void;
  onRevoked: (reason: string) => void;
  onError?: (safeMessage: string) => void;
}

export interface LapoSseClientOptions {
  baseUrl: string;
  eventsPath: string;
  workspaceAlias?: string;
  certSha256?: string;
  getToken: () => Promise<string | undefined>;
  callbacks: SseClientCallbacks;
  initialCursor?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
}

export class LapoSseClient {
  private readonly baseUrl: string;
  private readonly eventsPath: string;
  private readonly workspaceAlias?: string;
  private readonly certSha256?: string;
  private readonly getToken: () => Promise<string | undefined>;
  private readonly callbacks: SseClientCallbacks;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;

  private cursor: number;
  private stopped = true;
  private abortController: AbortController | null = null;
  private activePinnedAbort: (() => void) | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private attempt = 0;
  private readonly seenKeys = new Set<string>();

  constructor(options: LapoSseClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.eventsPath = "/" + String(options.eventsPath || "/events").replace(/^\/+/, "");
    this.workspaceAlias = options.workspaceAlias;
    this.certSha256 = normalizeCertSha256(options.certSha256);
    this.getToken = options.getToken;
    this.callbacks = options.callbacks;
    this.cursor = Math.max(0, Number(options.initialCursor) || 0);
    this.baseBackoffMs = Math.max(100, Number(options.baseBackoffMs) || 1000);
    this.maxBackoffMs = Math.max(this.baseBackoffMs, Number(options.maxBackoffMs) || 20000);
  }

  public getCursor(): number {
    return this.cursor;
  }

  public setCursor(nextCursor: number): void {
    this.cursor = Math.max(0, Math.floor(Number(nextCursor) || 0));
  }

  public start(): void {
    if (!this.stopped) {
      return;
    }
    this.stopped = false;
    this.attempt = 0;
    void this.connectLoop();
  }

  public stop(): void {
    this.stopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.activePinnedAbort) {
      this.activePinnedAbort();
      this.activePinnedAbort = null;
    }
    if (this.abortController) {
      this.abortController.abort();
      this.abortController = null;
    }
    this.callbacks.onStateChange("disconnected");
  }

  private buildStreamUrl(): string {
    const qs = new URLSearchParams();
    if (this.workspaceAlias) {
      qs.set("workspace", this.workspaceAlias);
    }
    qs.set("after_seq", String(this.cursor));
    return `${this.baseUrl}${this.eventsPath}?${qs.toString()}`;
  }

  private async connectLoop(): Promise<void> {
    if (this.stopped) {
      return;
    }
    this.callbacks.onStateChange(this.attempt === 0 ? "connecting" : "reconnecting");
    const token = await this.getToken();
    const activeSecrets = token ? [token] : [];

    const headers: Record<string, string> = {
      Accept: "text/event-stream",
      "Cache-Control": "no-cache",
    };
    if (token && token.trim()) {
      headers.Authorization = `Bearer ${token.trim()}`;
    }
    if (this.cursor > 0) {
      headers["Last-Event-ID"] = String(this.cursor);
    }

    this.abortController = new AbortController();
    let shouldReconnect = true;

    try {
      const streamUrl = this.buildStreamUrl();
      if (this.certSha256 && streamUrl.toLowerCase().startsWith("https://")) {
        const pinned = await openPinnedSseStream(streamUrl, {
          headers,
          signal: this.abortController.signal,
          certSha256: this.certSha256,
        });
        this.activePinnedAbort = pinned.abort;

        if (pinned.status === 401 || pinned.status === 403) {
          shouldReconnect = false;
          this.stopped = true;
          pinned.abort();
          this.callbacks.onStateChange("revoked", `HTTP ${pinned.status}`);
          this.callbacks.onRevoked(`SSE stream authentication denied (HTTP ${pinned.status}).`);
          return;
        }
        if (!pinned.ok) {
          pinned.abort();
          throw new Error(`SSE endpoint returned HTTP ${pinned.status}.`);
        }

        this.attempt = 0;
        this.callbacks.onStateChange("connected");

        const decoder = new TextDecoder("utf-8");
        let buffer = "";
        for await (const rawChunk of pinned.stream) {
          if (this.stopped) {
            break;
          }
          const chunkBuf = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
          buffer += decoder.decode(chunkBuf, { stream: true });
          buffer = this.processBuffer(buffer, () => {
            shouldReconnect = false;
            pinned.abort();
          });
        }
      } else {
        const resp = await fetch(streamUrl, {
          method: "GET",
          headers,
          signal: this.abortController.signal,
        });

        if (resp.status === 401 || resp.status === 403) {
          shouldReconnect = false;
          this.stopped = true;
          this.callbacks.onStateChange("revoked", `HTTP ${resp.status}`);
          this.callbacks.onRevoked(`SSE stream authentication denied (HTTP ${resp.status}).`);
          return;
        }

        if (!resp.ok || !resp.body) {
          throw new Error(`SSE endpoint returned HTTP ${resp.status}.`);
        }

        this.attempt = 0;
        this.callbacks.onStateChange("connected");

        const reader = resp.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buffer = "";

        while (!this.stopped) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          buffer = this.processBuffer(buffer, () => {
            shouldReconnect = false;
          });
        }
      }
    } catch (err) {
      if (!this.stopped) {
        const safe = formatSafeError(err, activeSecrets);
        this.callbacks.onError?.(safe);
      }
    } finally {
      this.activePinnedAbort = null;
      this.abortController = null;
    }

    if (!this.stopped && shouldReconnect) {
      this.attempt += 1;
      const delay = Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, Math.min(this.attempt - 1, 5)));
      this.callbacks.onStateChange("stale", `Reconnecting in ${Math.round(delay / 1000)}s`);
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        void this.connectLoop();
      }, delay);
    }
  }

  private processBuffer(buffer: string, haltReconnect: () => void): string {
    const normalized = buffer.replace(/\r\n/g, "\n");
    const blocks = normalized.split("\n\n");
    const remainder = blocks.pop() ?? "";

    for (const block of blocks) {
      if (!block.trim()) {
        continue;
      }
      let eventName = "message";
      let eventId = "";
      const dataLines: string[] = [];

      for (const line of block.split("\n")) {
        if (line.startsWith(":")) {
          // Heartbeat or SSE comment — never persisted, confirms liveness.
          continue;
        }
        if (line.startsWith("event:")) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith("id:")) {
          eventId = line.slice(3).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trim());
        }
      }

      if (dataLines.length === 0) {
        continue;
      }
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(dataLines.join("\n")) as Record<string, unknown>;
      } catch {
        continue;
      }

      if (eventName === "activity" && parsed.event && typeof parsed.event === "object") {
        const ev = parsed.event as ActivityEventRecord;
        const seq = Number(ev.event_seq) || Number(eventId) || 0;
        const evId = String(ev.event_id || `seq-${seq}`);
        const dedupeKey = `${evId}:${seq}`;
        if (this.seenKeys.has(dedupeKey)) {
          continue;
        }
        this.seenKeys.add(dedupeKey);
        if (this.seenKeys.size > 4096) {
          this.seenKeys.clear();
        }
        if (seq > this.cursor) {
          this.cursor = seq;
        }
        this.callbacks.onActivity(ev);
      } else if (eventName === "registry_changed") {
        const rev = String(parsed.registry_revision || "").trim();
        const defWs =
          typeof parsed.default_workspace === "string" && parsed.default_workspace.trim()
            ? parsed.default_workspace.trim()
            : null;
        const workspaces = Array.isArray(parsed.workspaces) ? (parsed.workspaces as WorkspaceSummaryItem[]) : [];
        this.callbacks.onRegistryChanged?.({
          registryRevision: rev,
          defaultWorkspace: defWs,
          workspaces,
        });
      } else if (eventName === "resync_required") {
        const latestSeq = Math.max(0, Number(parsed.latest_seq) || 0);
        const requestedCursor = Math.max(0, Number(parsed.requested_cursor) || this.cursor);
        const reason = String(parsed.reason || "resync_required");
        this.cursor = latestSeq;
        this.callbacks.onStateChange("stale", reason);
        this.callbacks.onResyncRequired({ requestedCursor, latestSeq, reason });
      } else if (eventName === "revoked") {
        haltReconnect();
        this.stopped = true;
        const reason = String(parsed.reason || "credential_revoked");
        this.callbacks.onStateChange("revoked", reason);
        this.callbacks.onRevoked(reason);
      } else if (eventName === "error") {
        const msg = String(parsed.error || "SSE stream error");
        this.callbacks.onError?.(msg);
      }
    }

    return remainder;
  }
}
