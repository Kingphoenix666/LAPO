/**
 * VS Code SecretStorage wrapper for LAPO Bearer tokens (IDE-03).
 * Tokens are stored exclusively in OS-backed VS Code SecretStorage and never
 * serialized to settings.json, workspace files, logs, or Webview DOM.
 */

import * as vscode from "vscode";

const BEARER_TOKEN_SECRET_KEY = "lapo.mcp.bearerToken";

export class LapoSecretStore {
  constructor(private readonly secrets: vscode.SecretStorage) {}

  public async getBearerToken(): Promise<string | undefined> {
    const raw = await this.secrets.get(BEARER_TOKEN_SECRET_KEY);
    const cleaned = (raw || "").trim();
    return cleaned.length > 0 ? cleaned : undefined;
  }

  public async setBearerToken(token: string): Promise<void> {
    const cleaned = String(token || "").trim();
    if (!cleaned) {
      throw new Error("Bearer token cannot be empty.");
    }
    if (/\s/.test(cleaned)) {
      throw new Error("Bearer token must not contain whitespace.");
    }
    await this.secrets.store(BEARER_TOKEN_SECRET_KEY, cleaned);
  }

  public async clearBearerToken(): Promise<void> {
    await this.secrets.delete(BEARER_TOKEN_SECRET_KEY);
  }
}
