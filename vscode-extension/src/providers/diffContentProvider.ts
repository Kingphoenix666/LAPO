/**
 * Virtual document provider (`lapo-rev://`) enabling native VS Code side-by-side
 * Diff Editors for committed LAPO ActivityJournal file revisions.
 */

import * as vscode from "vscode";
import { LapoMcpClient } from "../connection/mcpClient";

export const LAPO_REV_SCHEME = "lapo-rev";

function stripLineNumbers(rawContent: string): string {
  return rawContent
    .split(/\r?\n/)
    .map((line) => line.replace(/^\d+\s*\|\s?/, ""))
    .join("\n");
}

export class LapoRevisionContentProvider implements vscode.TextDocumentContentProvider {
  private readonly cache = new Map<string, string>();
  private client: LapoMcpClient | null = null;
  private workspaceAlias?: string;

  public bindClient(client: LapoMcpClient | null, workspaceAlias?: string): void {
    this.client = client;
    this.workspaceAlias = workspaceAlias;
    this.cache.clear();
  }

  public setCachedContent(uri: vscode.Uri, content: string): void {
    this.cache.set(uri.toString(), content);
  }

  public async provideTextDocumentContent(uri: vscode.Uri): Promise<string> {
    const key = uri.toString();
    if (this.cache.has(key)) {
      return this.cache.get(key) || "";
    }
    const revId = uri.authority || uri.path.replace(/^\/+/, "");
    if (!revId || revId === "empty") {
      return "";
    }
    if (!this.client) {
      return "// Not connected to LAPO server.";
    }
    const resp = await this.client.getFileRevision(revId, this.workspaceAlias);
    if (!resp.ok || typeof resp.content !== "string") {
      return `// Unable to load revision '${revId}': ${resp.error || resp.status || "unavailable"}`;
    }
    const clean = stripLineNumbers(resp.content);
    this.cache.set(key, clean);
    return clean;
  }

  public async openDiffForRevision(revisionId: string): Promise<void> {
    if (!this.client) {
      throw new Error("Connect to a LAPO server before opening revision diffs.");
    }
    const targetResp = await this.client.getFileRevision(revisionId, this.workspaceAlias);
    if (!targetResp.ok || !targetResp.revision) {
      throw new Error(targetResp.error || `Revision '${revisionId}' not found or not permitted.`);
    }
    const relPath = targetResp.revision.path || "file";
    const prevRevId = targetResp.revision.previous_revision_id || "empty";

    const leftUri = vscode.Uri.parse(`${LAPO_REV_SCHEME}://${prevRevId}/${encodeURIComponent(relPath)}`);
    const rightUri = vscode.Uri.parse(`${LAPO_REV_SCHEME}://${revisionId}/${encodeURIComponent(relPath)}`);

    if (typeof targetResp.content === "string") {
      this.setCachedContent(rightUri, stripLineNumbers(targetResp.content));
    }
    if (prevRevId === "empty") {
      this.setCachedContent(leftUri, "");
    }

    const title = `LAPO Diff: ${relPath} (${prevRevId === "empty" ? "initial" : prevRevId} ↔ ${revisionId})`;
    await vscode.commands.executeCommand("vscode.diff", leftUri, rightUri, title);
  }
}
