/**
 * Typed interfaces matching LAPO MCP Contract 1.0 and 1.1.
 * Zero dependency on `vscode` so models can be tested directly in Node.
 */

export interface LapoActorInfo {
  actor_id: string;
  role: string;
  session_id?: string;
  display_name?: string;
  provider_hint?: string;
  allowed_workspaces?: string[];
  permissions?: string[];
  enabled?: boolean;
  revoked?: boolean;
  is_legacy_token?: boolean;
}

export interface LapoCapabilityFlags {
  multi_workspace?: boolean;
  multi_identity_auth?: boolean;
  observer_hard_guardrails?: boolean;
  encrypted_credential_vault?: boolean;
  activity_journal?: boolean;
  review_room?: boolean;
  observer_review_tools?: boolean;
  mcp_resources?: boolean;
  live_request_bridge?: boolean;
  cas_preconditions?: boolean;
  idempotency_store?: boolean;
  sse_event_stream?: boolean;
  ide_runtime_api?: boolean;
  prompt_runner?: boolean;
  execution_bridge?: boolean;
  control_tools?: boolean;
}

export interface EffectiveAccessDecision {
  allowed: boolean;
  reason: string;
}

export interface EffectiveAccessMap {
  file_write?: EffectiveAccessDecision;
  run_checks?: EffectiveAccessDecision;
  settings_read?: EffectiveAccessDecision;
  settings_write?: EffectiveAccessDecision;
  models_discover?: EffectiveAccessDecision;
  prompt_ask?: EffectiveAccessDecision;
  prompt_task?: EffectiveAccessDecision;
  live_request?: EffectiveAccessDecision;
  execution_control?: EffectiveAccessDecision;
  review_action?: EffectiveAccessDecision;
  workspace_manage?: EffectiveAccessDecision;
  workspace_add?: EffectiveAccessDecision;
}

export interface CapabilitiesResponse {
  ok: boolean;
  status?: string;
  error?: string;
  lapo_contract: string;
  supported_contracts?: string[];
  contract_extensions?: string[];
  min_compatible_contract?: string;
  lapo_version: string;
  server_name?: string;
  workspace_alias?: string | null;
  transport?: string;
  auth_enabled?: boolean;
  rule_name?: string | null;
  actor?: LapoActorInfo | null;
  effective_allowed_tools?: string[];
  contract11_allowed_tools?: string[];
  effective_access?: EffectiveAccessMap;
  review_room_disabled_reason?: string | null;
  write_tools_enabled?: boolean;
  checks_enabled?: boolean;
  settings_write_enabled?: boolean;
  workspace_admin_enabled?: boolean;
  prompt_ask_enabled?: boolean;
  prompt_task_enabled?: boolean;
  execution_control_enabled?: boolean;
  cas_required_for_writes?: boolean;
  event_stream_path?: string | null;
  capabilities?: LapoCapabilityFlags;
}

export interface WorkspaceSummaryItem {
  alias: string;
  workspace_dir?: string;
  exists?: boolean;
  enabled?: boolean;
  is_default?: boolean;
  rule_name?: string;
  rule_label?: string;
  rule_summary?: string;
  write_tools_enabled?: boolean;
  checks_enabled?: boolean;
}

export interface ListWorkspacesResponse {
  ok: boolean;
  registry_revision?: string;
  default_workspace: string | null;
  total_workspaces: number;
  workspaces: WorkspaceSummaryItem[];
}

export interface StatusResponse {
  ok?: boolean;
  status?: string;
  error?: string;
  lapo_contract?: string;
  lapo_version?: string;
  workspace_alias?: string;
  orchestrator_initialized?: boolean;
  mcp_policy?: {
    rule_name?: string;
    rule_label?: string;
    allow_checks?: boolean;
    write_tools_enabled?: boolean;
    allowed_tools?: string[];
    actor?: LapoActorInfo | null;
  };
  session?: {
    has_existing_session?: boolean;
    can_resume?: boolean;
    active_phase_id?: number | null;
    active_phase_name?: string | null;
    completed_phases?: number;
    total_phases?: number;
  };
  locks?: {
    locked_files_count?: number;
    repair_queue_count?: number;
    integrity_issues?: string[];
  };
  backup?: {
    policy?: string;
    snapshots_count?: number;
  };
}

export interface PhaseItem {
  id: number;
  name: string;
  status: string;
  verification_commands?: string[];
  created_or_modified_files?: string[];
  last_verification_status?: string | null;
}

export interface PhasePlanResponse {
  exists: boolean;
  workspace_alias?: string;
  plan_id?: string | null;
  active_phase_id?: number | null;
  total_phases?: number;
  phases: PhaseItem[];
}

export interface LockedFileItem {
  path: string;
  sha256: string;
  owner_phase_id?: number;
  verification_status?: string;
  dependents?: string[];
}

export interface RepairQueueItem {
  path: string;
  reason?: string;
  modified?: boolean;
  reverified?: boolean;
  reread_in_session?: boolean;
}

export interface LocksResponse {
  workspace_alias?: string;
  locked_count: number;
  locks: LockedFileItem[];
  repair_queue_count: number;
  repair_queue: RepairQueueItem[];
  integrity_checked?: boolean;
  integrity_ok?: boolean;
  integrity_issues?: string[];
}

export interface ReviewFindingItem {
  finding_id?: string;
  actor_id?: string;
  severity?: string;
  category?: string;
  title?: string;
  description?: string;
  status?: string;
  evidence?: Array<{
    file?: string;
    revision_id?: string;
    content_hash?: string;
    line_start?: number;
    line_end?: number;
  }>;
}

export interface ReviewBoardResponse {
  ok: boolean;
  status?: string;
  error?: string;
  review_stage?: string;
  run_id?: string;
  phase_id?: number | null;
  findings?: ReviewFindingItem[];
  proposals?: Array<{
    decision_id?: string;
    status?: string;
    priority?: string;
    prompt?: string;
    finding_ids?: string[];
    evidence_revision_ids?: string[];
  }>;
  independent_review?: {
    required_observers?: string[];
    completed_observers?: string[];
  };
}

export interface ActivityEventRecord {
  event_id: string;
  event_seq: number;
  timestamp_utc?: string;
  project_id?: string;
  run_id?: string;
  phase_id?: number | null;
  actor_id?: string;
  actor_role?: string;
  event_type: string;
  summary: string;
  file_revision_ids?: string[];
  metadata?: Record<string, unknown>;
}

export interface ActivityPageResponse {
  ok: boolean;
  status?: string;
  error?: string;
  workspace?: string;
  after_seq?: number;
  next_cursor?: number;
  latest_seq?: number;
  has_more?: boolean;
  count?: number;
  events: ActivityEventRecord[];
}

export interface FileRevisionResponse {
  ok: boolean;
  status?: string;
  error?: string;
  content?: string;
  revision?: {
    file_revision_id?: string;
    path?: string;
    previous_revision_id?: string | null;
    content_hash?: string;
  };
}

export interface RuntimeSettingsData {
  api_base_url: string;
  model_name: string;
  has_api_key: boolean;
  api_key_fingerprint: string;
  context_setting: string;
  reasoning_effort: string;
  temperature: number;
  max_gen_tokens: number;
  tool_protocol: string;
  unattended_auto_verify: boolean;
  auto_install_deps: boolean;
  terminal_profile: string;
  backup_enabled: boolean;
  primary_proxy: string;
  fallback_proxy: string;
  route_api_via_proxy: boolean;
}

export interface RuntimeSettingsOptions {
  tool_protocols?: string[];
  reasoning_efforts?: string[];
  terminal_profiles?: string[];
}

export interface RuntimeSettingsResponse {
  ok: boolean;
  status?: string;
  error?: string;
  workspace?: string;
  settings?: RuntimeSettingsData;
  updated_fields?: string[];
  options?: RuntimeSettingsOptions;
}

export interface DiscoveredModelItem {
  id: string;
  display_label: string;
  availability?: string;
  context_length?: number | null;
}

export interface DiscoverModelsResponse {
  ok: boolean;
  status?: string;
  error?: string | null;
  workspace?: string;
  api_base_url?: string;
  route_summary?: string;
  count?: number;
  models: DiscoveredModelItem[];
}

export interface PromptRunLogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export interface PromptRunState {
  workspace: string;
  run_id: string;
  mode: "task" | "ask";
  status: string;
  running: boolean;
  paused: boolean;
  model_name: string;
  api_base_url: string;
  prompt_preview: string;
  actor_id: string;
  started_at: string;
  finished_at: string;
  last_answer: string;
  error: string;
  recent_logs: PromptRunLogEntry[];
}

export interface PromptRunResponse {
  ok: boolean;
  status?: string;
  error?: string;
  workspace?: string;
  run?: PromptRunState;
}

export type LayaComplexityTier = "SIMPLE" | "NORMAL" | "COMPLEX" | "CRITICAL";

export interface ObserverProviderPresetItem {
  label: string;
  provider_type: string;
  base_url: string;
  default_vault_key_id: string;
  default_id_prefix: string;
  requires_api_key: boolean;
}

export interface DiscoveredObserverModelItem {
  id: string;
  name: string;
  owned_by?: string;
  context_length?: number;
  context_source?: string;
  context_label?: string;
}

export interface DiscoverObserverModelsResponse {
  ok: boolean;
  status?: string;
  error?: string | null;
  workspace?: string;
  provider_type?: string;
  base_url?: string;
  credential_key_id?: string;
  key_saved?: boolean;
  vault_key_ids?: string[];
  count?: number;
  models: DiscoveredObserverModelItem[];
}

export interface ReviewPolicyObserverItem {
  id: string;
  actor_id: string;
  role: "lead_reviewer" | "reviewer";
  required: boolean;
  runner_enabled: boolean;
  provider_type: string;
  model: string;
  credential_key_id: string;
  base_url: string;
  context_window?: number | null;
  reset_threshold_pct?: number;
  use_proxy?: boolean;
  laya_tiers?: LayaComplexityTier[];
}

export interface ReviewPolicyData {
  main_model: {
    model_name: string;
    api_base_url: string;
  };
  review_gate_mode: string;
  lead_reviewer_actor_id: string;
  authority_mode: string;
  delivery_policy: string;
  primary_owner: string;
  fallback_owner: string;
  independent_first: boolean;
  runner_enabled: boolean;
  block_cosmetic_findings: boolean;
  max_review_cycles_per_phase: number;
  keep_alive_interval_s: number;
  approval_timeout_s: number;
  observers: ReviewPolicyObserverItem[];
}

export interface PendingPhaseApprovalItem {
  phase_id: number;
  fingerprint: string;
  cycle: number;
  max_review_cycles: number;
  delta_only: boolean;
  lead_reviewer: string;
  summary: string;
  touched_files?: string[];
  status: string;
  requested_utc?: string;
  resolved_by?: string;
  resolved_utc?: string;
  note?: string;
}

export interface ReviewPolicyOptions {
  review_gate_modes?: string[];
  authority_modes?: string[];
  delivery_policies?: string[];
  laya_tiers?: LayaComplexityTier[];
  provider_presets?: ObserverProviderPresetItem[];
  vault_key_ids?: string[];
}

export interface ReviewPolicyResponse {
  ok: boolean;
  status?: string;
  error?: string;
  workspace?: string;
  policy?: ReviewPolicyData;
  pending_approval_requests?: PendingPhaseApprovalItem[];
  updated_fields?: string[];
  options?: ReviewPolicyOptions;
}

export interface WorkspaceManageResponse {
  ok: boolean;
  status?: string;
  error?: string;
  workspace?: Record<string, unknown>;
  removed_alias?: string;
  default_workspace?: string | null;
  total_workspaces?: number;
  registry_revision?: string;
  expected_revision?: string;
  current_revision?: string;
}

export type SseConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "stale"
  | "revoked";

export interface LapoServerEndpoint {
  scheme: "http" | "https";
  host: string;
  port: number;
  mcpPath: string;
  certSha256?: string;
}

export function buildServerBaseUrl(ep: LapoServerEndpoint): string {
  const scheme = ep.scheme === "https" ? "https" : "http";
  const host = String(ep.host || "127.0.0.1").trim() || "127.0.0.1";
  const port = Math.max(1, Math.min(65535, Math.floor(Number(ep.port) || 8765)));
  return `${scheme}://${host}:${port}`;
}

export function buildMcpUrl(ep: LapoServerEndpoint): string {
  const base = buildServerBaseUrl(ep);
  const path = "/" + String(ep.mcpPath || "/mcp").trim().replace(/^\/+/, "");
  return `${base}${path}`;
}
