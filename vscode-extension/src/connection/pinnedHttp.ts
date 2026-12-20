/**
 * Strict Certificate-Pinned TLS 1.3 HTTP & SSE Transport for LAPO TeamHub (Node stdlib only).
 *
 * Security invariant (ADR-001-TEAM-VSCODE §2.5):
 * - When `certSha256` is provided for an `https://` endpoint, the TLS 1.3 handshake completes
 *   and `SHA-256(peerCert.raw)` is verified with `crypto.timingSafeEqual` STRICTLY BEFORE
 *   constructing the HTTP request or transmitting ANY headers, pairing tokens, or Bearer tokens.
 * - Mismatched pins destroy the TLS socket immediately and throw `TlsPinMismatchError`.
 */

import * as crypto from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as tls from "node:tls";

export class TlsPinMismatchError extends Error {
  public readonly expectedSha256: string;
  public readonly observedSha256: string;

  constructor(expectedSha256: string, observedSha256: string) {
    super(
      `TLS certificate fingerprint pin mismatch! Aborted connection before sending any credentials ` +
        `(expected=${expectedSha256.slice(0, 16)}..., observed=${observedSha256.slice(0, 16)}...).`
    );
    this.name = "TlsPinMismatchError";
    this.expectedSha256 = expectedSha256;
    this.observedSha256 = observedSha256;
  }
}

export function normalizeCertSha256(raw?: string | null): string | undefined {
  const cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/:/g, "");
  if (!cleaned) {
    return undefined;
  }
  if (!/^[0-9a-f]{64}$/.test(cleaned)) {
    throw new Error("Invalid TLS certificate SHA-256 pin (expected 64 hexadecimal characters).");
  }
  return cleaned;
}

export interface SimpleHttpResponse {
  status: number;
  ok: boolean;
  headers: {
    get(name: string): string | null;
  };
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
}

export interface PinnedRequestOptions {
  method: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: AbortSignal;
  certSha256?: string;
  timeoutMs?: number;
}

export interface PinnedSseStreamHandle {
  status: number;
  ok: boolean;
  stream: http.IncomingMessage;
  abort: () => void;
}

function openPinnedTlsSocket(
  host: string,
  port: number,
  expectedPin: string,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<{ socket: tls.TLSSocket; tlsVersion: string }> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("Connection aborted."));
      return;
    }

    let settled = false;
    const isIp = net.isIP(host) !== 0;
    const sock = tls.connect({
      host,
      port,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
      ...(isIp ? {} : { servername: host }),
    });

    const cleanup = () => {
      sock.removeListener("secureConnect", onSecureConnect);
      sock.removeListener("error", onError);
      sock.removeListener("timeout", onTimeout);
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
    };

    const fail = (err: Error) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      try {
        sock.destroy();
      } catch {
        // ignore
      }
      reject(err);
    };

    const onError = (err: Error) => fail(err);
    const onTimeout = () => fail(new Error(`TLS handshake timed out after ${timeoutMs}ms.`));
    const onAbort = () => fail(new Error("TLS connection aborted."));

    const onSecureConnect = () => {
      if (settled) {
        return;
      }
      try {
        const peer = sock.getPeerCertificate(false);
        const rawDer = peer && Buffer.isBuffer(peer.raw) ? peer.raw : null;
        if (!rawDer || rawDer.length === 0) {
          fail(new Error("Server presented no TLS certificate during handshake."));
          return;
        }
        const observed = crypto.createHash("sha256").update(rawDer).digest("hex").toLowerCase();
        const a = Buffer.from(observed, "hex");
        const b = Buffer.from(expectedPin, "hex");
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          fail(new TlsPinMismatchError(expectedPin, observed));
          return;
        }
        const tlsVersion = String(sock.getProtocol() || "TLSv1.3");
        settled = true;
        cleanup();
        sock.setTimeout(0);
        resolve({ socket: sock, tlsVersion });
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    };

    sock.setTimeout(Math.max(1000, timeoutMs));
    sock.once("secureConnect", onSecureConnect);
    sock.once("error", onError);
    sock.once("timeout", onTimeout);
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

function makeHeadersFacade(rawHeaders: http.IncomingHttpHeaders): { get(name: string): string | null } {
  return {
    get(name: string): string | null {
      const val = rawHeaders[name.toLowerCase()];
      if (Array.isArray(val)) {
        return val.join(", ");
      }
      return typeof val === "string" ? val : null;
    },
  };
}

/**
 * Perform an HTTP/HTTPS request. Uses strict pre-auth TLS 1.3 pinning whenever
 * `urlStr` is `https://` and `options.certSha256` is configured; otherwise delegates
 * cleanly to Node's built-in `fetch()`.
 */
export async function lapoHttpRequest(
  urlStr: string,
  options: PinnedRequestOptions
): Promise<SimpleHttpResponse> {
  const parsed = new URL(urlStr);
  const pin = normalizeCertSha256(options.certSha256);

  if (parsed.protocol !== "https:" || !pin) {
    const resp = await fetch(urlStr, {
      method: options.method,
      headers: options.headers,
      ...(options.body !== undefined ? { body: options.body } : {}),
      signal: options.signal,
    });
    return {
      status: resp.status,
      ok: resp.ok,
      headers: resp.headers,
      text: () => resp.text(),
      json: <T = unknown>() => resp.json() as Promise<T>,
    };
  }

  const host = parsed.hostname;
  const port = Number(parsed.port) || 443;
  const pathAndQuery = `${parsed.pathname || "/"}${parsed.search || ""}`;
  const timeoutMs = Math.max(2000, Number(options.timeoutMs) || 15000);

  // Verify TLS 1.3 cert pin STRICTLY BEFORE constructing the HTTP request or sending credentials!
  const { socket } = await openPinnedTlsSocket(host, port, pin, timeoutMs, options.signal);

  return new Promise<SimpleHttpResponse>((resolve, reject) => {
    const reqHeaders: Record<string, string> = { ...(options.headers || {}) };
    let bodyBuf: Buffer | undefined;
    if (options.body !== undefined) {
      bodyBuf = Buffer.from(options.body, "utf-8");
      reqHeaders["Content-Length"] = String(bodyBuf.byteLength);
    }
    reqHeaders.Connection = "close";

    let done = false;
    // IMPORTANT: Do NOT pass `agent: false` here — in Node's http/https ClientRequest,
    // `agent: false` constructs a fresh default Agent whose createConnection ignores
    // `options.createConnection`! Leaving `agent` undefined ensures ClientRequest calls
    // our custom `createConnection` directly using the pre-verified pinned TLS 1.3 socket.
    const req = https.request(
      {
        host,
        port,
        path: pathAndQuery,
        method: options.method,
        headers: reqHeaders,
        createConnection: () => socket,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on("end", () => {
          if (done) {
            return;
          }
          done = true;
          try {
            socket.destroy();
          } catch {
            // ignore
          }
          const rawText = Buffer.concat(chunks).toString("utf-8");
          const status = Number(res.statusCode) || 0;
          resolve({
            status,
            ok: status >= 200 && status < 300,
            headers: makeHeadersFacade(res.headers),
            text: async () => rawText,
            json: async <T = unknown>() => JSON.parse(rawText) as T,
          });
        });
        res.on("error", (err) => {
          if (!done) {
            done = true;
            try {
              socket.destroy();
            } catch {
              // ignore
            }
            reject(err);
          }
        });
      }
    );

    const onAbort = () => {
      if (!done) {
        done = true;
        req.destroy(new Error("Request aborted."));
        reject(new Error("Request aborted."));
      }
    };
    if (options.signal) {
      options.signal.addEventListener("abort", onAbort, { once: true });
    }

    req.setTimeout(timeoutMs, () => {
      if (!done) {
        done = true;
        req.destroy(new Error(`HTTP request timed out after ${timeoutMs}ms.`));
        reject(new Error(`HTTP request timed out after ${timeoutMs}ms.`));
      }
    });
    req.on("error", (err) => {
      if (!done) {
        done = true;
        try {
          socket.destroy();
        } catch {
          // ignore
        }
        reject(err);
      }
    });
    req.on("close", () => {
      if (options.signal) {
        options.signal.removeEventListener("abort", onAbort);
      }
    });

    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

/**
 * Open a streaming SSE response over strict pinned TLS 1.3.
 */
export async function openPinnedSseStream(
  urlStr: string,
  options: {
    headers?: Record<string, string>;
    signal?: AbortSignal;
    certSha256: string;
    timeoutMs?: number;
  }
): Promise<PinnedSseStreamHandle> {
  const parsed = new URL(urlStr);
  const pin = normalizeCertSha256(options.certSha256);
  if (!pin) {
    throw new Error("Pinned SSE stream requires a valid 64-hex certSha256.");
  }
  const host = parsed.hostname;
  const port = Number(parsed.port) || 443;
  const pathAndQuery = `${parsed.pathname || "/"}${parsed.search || ""}`;
  const handshakeTimeout = Math.max(2000, Number(options.timeoutMs) || 15000);

  const { socket } = await openPinnedTlsSocket(host, port, pin, handshakeTimeout, options.signal);

  return new Promise<PinnedSseStreamHandle>((resolve, reject) => {
    let settled = false;
    // Leave `agent` undefined so Node's ClientRequest invokes `createConnection` directly.
    const req = https.request(
      {
        host,
        port,
        path: pathAndQuery,
        method: "GET",
        headers: { ...(options.headers || {}) },
        createConnection: () => socket,
      },
      (res) => {
        if (settled) {
          return;
        }
        settled = true;
        const status = Number(res.statusCode) || 0;
        resolve({
          status,
          ok: status >= 200 && status < 300,
          stream: res,
          abort: () => {
            try {
              res.destroy();
              req.destroy();
              socket.destroy();
            } catch {
              // ignore
            }
          },
        });
      }
    );

    const onAbort = () => {
      try {
        req.destroy();
        socket.destroy();
      } catch {
        // ignore
      }
      if (!settled) {
        settled = true;
        reject(new Error("SSE connection aborted."));
      }
    };
    if (options.signal) {
      options.signal.addEventListener("abort", onAbort, { once: true });
    }
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    req.end();
  });
}

// ------------------------------------------------------------------
// TeamHub Invite URI Decoding & Pinned Pairing Flow
// ------------------------------------------------------------------
export interface TeamInvitePayload {
  v: number;
  scheme: string;
  host: string;
  port: number;
  mcp_path: string;
  cert_sha256: string;
  invite_id: string;
  pairing_token: string;
  role: string;
  llm_egress_policy: string;
  allowed_workspaces: string[];
  expires_utc: string;
}

export interface TeamPairResult {
  ok: boolean;
  status?: string;
  error?: string;
  host?: string;
  port?: number;
  mcpPath?: string;
  certSha256?: string;
  deviceToken?: string;
  deviceId?: string;
  memberId?: string;
  actorId?: string;
  role?: string;
  allowedWorkspaces?: string[];
  llmEgressPolicy?: string;
}

export function decodeTeamInviteUri(inviteUri: string): TeamInvitePayload {
  const raw = String(inviteUri || "").trim();
  if (!raw.toLowerCase().startsWith("lapo-invite://")) {
    throw new Error("Invite code must start with 'lapo-invite://'.");
  }
  const parsedUrl = new URL(raw);
  const encoded = (parsedUrl.searchParams.get("data") || "").trim();
  if (!encoded) {
    throw new Error("Invite URI is missing the 'data' payload parameter.");
  }
  const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(Buffer.from(b64 + pad, "base64").toString("utf-8")) as Record<string, unknown>;
  } catch (err) {
    throw new Error(`Malformed TeamHub invite payload: ${err instanceof Error ? err.message : String(err)}`);
  }
  const scheme = String(obj.scheme || "https").trim().toLowerCase();
  const host = String(obj.host || "").trim();
  const port = Math.floor(Number(obj.port) || 0);
  const certSha = normalizeCertSha256(String(obj.cert_sha256 || ""));
  const inviteId = String(obj.invite_id || "").trim();
  const pairingToken = String(obj.pairing_token || "").trim();
  if (!host || port < 1 || port > 65535 || !inviteId || !pairingToken) {
    throw new Error("Invite payload is missing required host, port, invite_id, or pairing_token fields.");
  }
  if (scheme !== "https" || !certSha) {
    throw new Error("Direct TeamHub pairing requires HTTPS with a valid 64-hex SHA-256 certificate pin.");
  }
  const allowedWs = Array.isArray(obj.allowed_workspaces)
    ? obj.allowed_workspaces.map((w) => String(w || "").trim()).filter(Boolean)
    : [];
  return {
    v: Number(obj.v) || 1,
    scheme,
    host,
    port,
    mcp_path: "/" + String(obj.mcp_path || "/mcp").trim().replace(/^\/+/, ""),
    cert_sha256: certSha,
    invite_id: inviteId,
    pairing_token: pairingToken,
    role: String(obj.role || "observer").trim().toLowerCase(),
    llm_egress_policy: String(obj.llm_egress_policy || "local_only").trim().toLowerCase(),
    allowed_workspaces: allowedWs,
    expires_utc: String(obj.expires_utc || ""),
  };
}

export async function pairWithTeamHubHost(
  inviteUri: string,
  options: {
    deviceName?: string;
    displayName?: string;
    timeoutMs?: number;
  } = {}
): Promise<TeamPairResult> {
  const inv = decodeTeamInviteUri(inviteUri);
  const url = `https://${inv.host}:${inv.port}/api/v1/team/pair`;
  const resp = await lapoHttpRequest(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      invite_id: inv.invite_id,
      pairing_token: inv.pairing_token,
      device_name: String(options.deviceName || "VS Code LAPO Client").trim().slice(0, 80),
      display_name: String(options.displayName || "").trim().slice(0, 80),
    }),
    certSha256: inv.cert_sha256,
    timeoutMs: options.timeoutMs || 15000,
  });

  let data: Record<string, unknown> = {};
  try {
    data = await resp.json<Record<string, unknown>>();
  } catch {
    return { ok: false, status: "invalid_response", error: `Host returned HTTP ${resp.status}.` };
  }
  if (!resp.ok || data.ok !== true) {
    return {
      ok: false,
      status: String(data.status || "pairing_failed"),
      error: String(data.error || `Host rejected pairing (HTTP ${resp.status}).`),
    };
  }
  const deviceToken = String(data.device_token || "").trim();
  if (!deviceToken) {
    return { ok: false, status: "invalid_host_response", error: "Host did not return a device_token." };
  }
  return {
    ok: true,
    status: "paired",
    host: inv.host,
    port: inv.port,
    mcpPath: inv.mcp_path,
    certSha256: inv.cert_sha256,
    deviceToken,
    deviceId: String(data.device_id || ""),
    memberId: String(data.member_id || ""),
    actorId: String(data.actor_id || ""),
    role: String(data.role || inv.role || "observer"),
    allowedWorkspaces: Array.isArray(data.allowed_workspaces)
      ? data.allowed_workspaces.map((w) => String(w || "").trim()).filter(Boolean)
      : inv.allowed_workspaces,
    llmEgressPolicy: String(data.llm_egress_policy || inv.llm_egress_policy),
  };
}
