/**
 * Secret redaction utilities for LAPO VS Code Extension (IDE-03).
 * Guarantees Bearer tokens and credential patterns never appear in OutputChannels,
 * error dialogs, telemetry, or Webview payloads.
 */

const SECRET_PATTERNS: RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/=-]{6,}/gi,
  /\blapo_mcp_[A-Za-z0-9._-]{6,}\b/g,
  /\bsk-[A-Za-z0-9._-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{16,}\b/g,
  /([?&](?:token|api_key|apikey|access_token|secret)=)[^&\s]+/gi,
  /((?:authorization|x-laya-token|bearer|token|secret|password)\s*[:=]\s*["']?)([^\s"',;}{]{6,})/gi,
];

export function redactSecrets(input: string, activeSecrets: ReadonlyArray<string> = []): string {
  let out = String(input ?? "");
  for (const secret of activeSecrets) {
    const clean = String(secret || "").trim();
    if (clean.length >= 4) {
      out = out.split(clean).join("[REDACTED]");
    }
  }
  out = out.replace(SECRET_PATTERNS[0], "Bearer [REDACTED]");
  out = out.replace(SECRET_PATTERNS[1], "[REDACTED]");
  out = out.replace(SECRET_PATTERNS[2], "[REDACTED]");
  out = out.replace(SECRET_PATTERNS[3], "[REDACTED]");
  out = out.replace(SECRET_PATTERNS[4], "$1[REDACTED]");
  out = out.replace(SECRET_PATTERNS[5], "$1[REDACTED]");
  return out;
}

export function sanitizeUrlForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      const lower = key.toLowerCase();
      if (
        lower.includes("token") ||
        lower.includes("secret") ||
        lower.includes("key") ||
        lower.includes("auth")
      ) {
        parsed.searchParams.set(key, "REDACTED");
      }
    }
    return parsed.toString();
  } catch {
    return redactSecrets(rawUrl);
  }
}

export function formatSafeError(err: unknown, activeSecrets: ReadonlyArray<string> = []): string {
  const raw = err instanceof Error ? err.message : String(err ?? "Unknown error");
  return redactSecrets(raw, activeSecrets);
}
