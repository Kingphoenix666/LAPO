/**
 * Contract version & capability negotiation (IDE-02).
 * Validates compatibility between Python Core and the VS Code Thin Client.
 */

import { CapabilitiesResponse, EffectiveAccessMap, LapoActorInfo } from "../models/contract";

export const EXTENSION_SUPPORTED_CONTRACTS = ["1.0", "1.1"] as const;

export interface NegotiatedSession {
  contractVersion: "1.0" | "1.1";
  serverVersion: string;
  workspaceAlias: string | null;
  ruleName: string | null;
  actor: LapoActorInfo | null;
  allowedTools: Set<string>;
  contract11Tools: Set<string>;
  effectiveAccess: EffectiveAccessMap | null;
  reviewRoomDisabledReason: string | null;
  eventStreamPath: string | null;
  supportsSse: boolean;
  supportsIdeRuntimeApi: boolean;
  supportsPromptRunner: boolean;
  supportsReviewRoom: boolean;
  supportsControlTools: boolean;
  checksEnabled: boolean;
  writeToolsEnabled: boolean;
  casRequiredForWrites: boolean;
}

export class IncompatibleContractError extends Error {
  public readonly serverContract: string;
  public readonly serverMinCompatible: string | null;
  public readonly supportedByClient: readonly string[];

  constructor(
    message: string,
    serverContract: string,
    serverMinCompatible: string | null,
    supportedByClient: readonly string[] = EXTENSION_SUPPORTED_CONTRACTS
  ) {
    super(message);
    this.name = "IncompatibleContractError";
    this.serverContract = serverContract;
    this.serverMinCompatible = serverMinCompatible;
    this.supportedByClient = supportedByClient;
  }
}

function parseMajorMinor(ver: string): [number, number] | null {
  const m = String(ver || "").trim().match(/^(\d+)\.(\d+)$/);
  if (!m) {
    return null;
  }
  return [Number(m[1]), Number(m[2])];
}

export function negotiateContract(caps: CapabilitiesResponse): NegotiatedSession {
  if (!caps || typeof caps !== "object" || caps.ok !== true) {
    const reason = (caps && typeof caps.error === "string" && caps.error) || "Malformed capabilities response.";
    throw new IncompatibleContractError(
      `LAPO server rejected capability handshake: ${reason}`,
      String(caps?.lapo_contract || "unknown"),
      caps?.min_compatible_contract ?? null
    );
  }

  const baseContract = String(caps.lapo_contract || "").trim();
  const minCompat = caps.min_compatible_contract ? String(caps.min_compatible_contract).trim() : null;
  const parsedBase = parseMajorMinor(baseContract);
  if (!parsedBase) {
    throw new IncompatibleContractError(
      `Unrecognized LAPO contract version '${baseContract}'. Expected one of: ${EXTENSION_SUPPORTED_CONTRACTS.join(", ")}.`,
      baseContract,
      minCompat
    );
  }

  const advertised = new Set<string>([baseContract]);
  for (const item of caps.supported_contracts || []) {
    advertised.add(String(item).trim());
  }
  for (const item of caps.contract_extensions || []) {
    advertised.add(String(item).trim());
  }

  // Reject if server requires a minimum version newer than what this extension supports (major > 1 or 1.x > 1.1).
  if (minCompat) {
    const parsedMin = parseMajorMinor(minCompat);
    if (!parsedMin || parsedMin[0] > 1 || (parsedMin[0] === 1 && parsedMin[1] > 1)) {
      throw new IncompatibleContractError(
        `LAPO Core requires minimum contract '${minCompat}', which is incompatible with this VS Code extension (supports ${EXTENSION_SUPPORTED_CONTRACTS.join(", ")}). Please update the LAPO VS Code Extension.`,
        baseContract,
        minCompat
      );
    }
  }

  let selected: "1.0" | "1.1" | null = null;
  if (advertised.has("1.1")) {
    selected = "1.1";
  } else if (advertised.has("1.0")) {
    selected = "1.0";
  }

  if (!selected) {
    throw new IncompatibleContractError(
      `Incompatible LAPO Core contract '${baseContract}' (advertised: ${Array.from(advertised).join(", ")}). This VS Code extension supports contracts ${EXTENSION_SUPPORTED_CONTRACTS.join(", ")}.`,
      baseContract,
      minCompat
    );
  }

  const allowedTools = new Set<string>(caps.effective_allowed_tools || []);
  const contract11Tools = new Set<string>(caps.contract11_allowed_tools || []);
  const flags = caps.capabilities || {};

  return {
    contractVersion: selected,
    serverVersion: String(caps.lapo_version || "unknown"),
    workspaceAlias: caps.workspace_alias ?? null,
    ruleName: caps.rule_name ?? null,
    actor: caps.actor ?? null,
    allowedTools,
    contract11Tools,
    effectiveAccess: caps.effective_access ?? null,
    reviewRoomDisabledReason: caps.review_room_disabled_reason ?? null,
    eventStreamPath: caps.event_stream_path ?? null,
    supportsSse: selected === "1.1" && Boolean(flags.sse_event_stream && caps.event_stream_path),
    supportsIdeRuntimeApi: selected === "1.1" && Boolean(flags.ide_runtime_api || flags.sse_event_stream),
    supportsPromptRunner:
      selected === "1.1" &&
      Boolean(flags.prompt_runner || contract11Tools.has("lapo_run_prompt") || contract11Tools.has("lapo_ask_prompt")),
    supportsReviewRoom: Boolean(flags.review_room),
    supportsControlTools: Boolean(flags.control_tools),
    checksEnabled: Boolean(caps.checks_enabled),
    writeToolsEnabled: Boolean(caps.write_tools_enabled),
    casRequiredForWrites: Boolean(caps.cas_required_for_writes),
  };
}
