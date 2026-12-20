"""
Workspace runtime settings & model discovery bridge for LAPO Contract 1.1 IDE clients.

Security invariants:
- Upstream model API keys are persisted ONLY in LAPO's encrypted `CredentialStore`
  under category `provider_api_keys` (never in `project_settings.json`, workspace
  files, logs, or API responses).
- Read responses expose only boolean `has_api_key` and non-secret `api_key_fingerprint`.
- All scalar/network/terminal/backup parameters are validated through `RuntimeConfig`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from lapo.adapters.strata_adapter import StrataAdapter
from lapo.config import (
    DEFAULT_API_BASE_URL,
    DEFAULT_API_KEY,
    SUPPORTED_REASONING_EFFORTS,
    SUPPORTED_TERMINAL_PROFILES,
    SUPPORTED_TOOL_PROTOCOLS,
    RuntimeConfig,
    atomic_write_json,
    load_user_settings,
    normalize_api_base_url,
    normalize_proxy_url,
    normalize_reasoning_effort,
    parse_context_size,
    read_json_safe,
)
from lapo.mcp.credentials import CredentialStore, get_default_credential_vault_path
from lapo.mcp.policies import normalize_identifier
from lapo.review.arbiter import VALID_AUTHORITY_MODES, VALID_DELIVERY_POLICIES, ArbiterPolicy
from lapo.review.gate import SUPPORTED_REVIEW_GATE_MODES
from lapo.review.providers.base import (
    VALID_LAYA_TIERS,
    ObserverProviderConfig,
    normalize_laya_tiers,
)
from lapo.review.providers.discovery import (
    PROVIDER_PRESETS,
    fetch_provider_models,
    format_context_window,
    normalize_provider_base_url,
    parse_context_window_input,
)


def _api_key_vault_id(workspace_alias: str) -> str:
    slug = normalize_identifier(workspace_alias, fallback="default", max_len=48).lower()
    return f"ws_executor_{slug}"


def _open_vault(
    workspace_dir: Path,
    credential_vault_path: Optional[Path] = None,
) -> CredentialStore:
    target = Path(credential_vault_path).expanduser().resolve() if credential_vault_path else get_default_credential_vault_path()
    return CredentialStore(target, forbidden_workspace_dirs=[workspace_dir])


def resolve_workspace_api_key(
    workspace_dir: Path,
    workspace_alias: str,
    *,
    credential_vault_path: Optional[Path] = None,
) -> Tuple[str, bool, str]:
    """Return `(effective_api_key, has_stored_key, fingerprint)` without logging secrets."""
    key_id = _api_key_vault_id(workspace_alias)
    try:
        store = _open_vault(workspace_dir, credential_vault_path)
        secret = store.get_secret("provider_api_keys", key_id)
        if secret:
            recs = store.list_records("provider_api_keys", include_revoked=False)
            fp = next((str(r.get("fingerprint") or "") for r in recs if r.get("key_id") == key_id), "")
            return secret, True, fp
        # Fallback to global default_executor key if set
        fallback = store.get_secret("provider_api_keys", "default_executor")
        if fallback:
            recs = store.list_records("provider_api_keys", include_revoked=False)
            fp = next((str(r.get("fingerprint") or "") for r in recs if r.get("key_id") == "default_executor"), "")
            return fallback, True, fp
    except Exception:
        pass
    return DEFAULT_API_KEY, False, ""


def get_workspace_runtime_settings(
    cfg: RuntimeConfig,
    workspace_alias: str,
    *,
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Return safe, IDE-editable runtime settings for a workspace (zero plaintext secrets)."""
    _, has_key, key_fp = resolve_workspace_api_key(
        cfg.workspace_dir,
        workspace_alias,
        credential_vault_path=credential_vault_path,
    )
    user_prefs = load_user_settings()
    effective_url = cfg.api_base_url or user_prefs.last_api_url or DEFAULT_API_BASE_URL
    return {
        "ok": True,
        "workspace": workspace_alias,
        "settings": {
            "api_base_url": effective_url,
            "model_name": cfg.model_name or "",
            "has_api_key": has_key,
            "api_key_fingerprint": key_fp,
            "context_setting": str(cfg.context_setting),
            "reasoning_effort": cfg.reasoning_effort or "",
            "temperature": float(cfg.temperature),
            "max_gen_tokens": int(cfg.max_gen_tokens),
            "tool_protocol": cfg.tool_protocol,
            "unattended_auto_verify": bool(cfg.unattended_auto_verify),
            "auto_install_deps": bool(cfg.auto_install_deps),
            "terminal_profile": cfg.terminal.profile,
            "backup_enabled": bool(cfg.backup.enabled),
            "primary_proxy": cfg.primary_proxy or "",
            "fallback_proxy": cfg.fallback_proxy or "",
            "route_api_via_proxy": bool(cfg.route_api_via_proxy),
        },
        "options": {
            "tool_protocols": list(SUPPORTED_TOOL_PROTOCOLS),
            "reasoning_efforts": ["", *list(SUPPORTED_REASONING_EFFORTS)],
            "terminal_profiles": list(SUPPORTED_TERMINAL_PROFILES),
        },
    }


def update_workspace_runtime_settings(
    cfg: RuntimeConfig,
    workspace_alias: str,
    updates: Dict[str, Any],
    *,
    actor_id: str = "admin",
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate and atomically persist updated workspace settings and optional encrypted API key."""
    if not isinstance(updates, dict):
        return {"ok": False, "status": "invalid_request", "error": "updates must be a JSON object."}

    updated_fields: List[str] = []
    try:
        if "api_base_url" in updates and updates["api_base_url"] is not None:
            raw_url = str(updates["api_base_url"]).strip()
            if raw_url:
                cfg.api_base_url = normalize_api_base_url(raw_url)
                updated_fields.append("api_base_url")

        if "model_name" in updates and updates["model_name"] is not None:
            cfg.model_name = str(updates["model_name"]).strip()[:240]
            updated_fields.append("model_name")

        if "context_setting" in updates and updates["context_setting"] is not None:
            raw_ctx = updates["context_setting"]
            cfg.context_setting = parse_context_size(raw_ctx)
            updated_fields.append("context_setting")

        if "reasoning_effort" in updates:
            raw_eff = updates["reasoning_effort"]
            cfg.reasoning_effort = normalize_reasoning_effort(raw_eff if str(raw_eff or "").strip() else None)
            updated_fields.append("reasoning_effort")

        if "temperature" in updates and updates["temperature"] is not None:
            temp = float(updates["temperature"])
            if not (0.0 <= temp <= 2.0):
                raise ValueError("temperature must be between 0.0 and 2.0.")
            cfg.temperature = temp
            updated_fields.append("temperature")

        if "max_gen_tokens" in updates and updates["max_gen_tokens"] is not None:
            mgt = int(updates["max_gen_tokens"])
            if mgt < 512 or mgt > 262144:
                raise ValueError("max_gen_tokens must be between 512 and 262144.")
            cfg.max_gen_tokens = mgt
            updated_fields.append("max_gen_tokens")

        if "tool_protocol" in updates and updates["tool_protocol"] is not None:
            tp = str(updates["tool_protocol"]).strip().lower()
            if tp not in SUPPORTED_TOOL_PROTOCOLS:
                raise ValueError(f"Unsupported tool_protocol '{tp}'. Allowed: {SUPPORTED_TOOL_PROTOCOLS}.")
            cfg.tool_protocol = tp
            updated_fields.append("tool_protocol")

        if "unattended_auto_verify" in updates and updates["unattended_auto_verify"] is not None:
            cfg.unattended_auto_verify = bool(updates["unattended_auto_verify"])
            updated_fields.append("unattended_auto_verify")

        if "auto_install_deps" in updates and updates["auto_install_deps"] is not None:
            cfg.auto_install_deps = bool(updates["auto_install_deps"])
            updated_fields.append("auto_install_deps")

        if "terminal_profile" in updates and updates["terminal_profile"] is not None:
            tprof = str(updates["terminal_profile"]).strip().lower()
            if tprof not in SUPPORTED_TERMINAL_PROFILES:
                raise ValueError(f"Unsupported terminal_profile '{tprof}'. Allowed: {SUPPORTED_TERMINAL_PROFILES}.")
            cfg.terminal.profile = tprof
            if tprof == "trusted_full_access":
                cfg.terminal.trusted_full_access_acknowledged = True
            updated_fields.append("terminal_profile")

        if "backup_enabled" in updates and updates["backup_enabled"] is not None:
            cfg.backup.enabled = bool(updates["backup_enabled"])
            updated_fields.append("backup_enabled")

        if "primary_proxy" in updates:
            cfg.primary_proxy = normalize_proxy_url(updates["primary_proxy"])
            updated_fields.append("primary_proxy")

        if "fallback_proxy" in updates:
            cfg.fallback_proxy = normalize_proxy_url(updates["fallback_proxy"])
            updated_fields.append("fallback_proxy")

        if "route_api_via_proxy" in updates and updates["route_api_via_proxy"] is not None:
            cfg.route_api_via_proxy = bool(updates["route_api_via_proxy"])
            updated_fields.append("route_api_via_proxy")

        # Validate full config invariants and persist project_settings.json (secret-free)
        cfg.__post_init__()
        cfg.ensure_orchestrator_dirs()
        cfg.save_project_settings()

        # Optional encrypted API key update in CredentialStore
        key_id = _api_key_vault_id(workspace_alias)
        if updates.get("clear_api_key") is True:
            store = _open_vault(cfg.workspace_dir, credential_vault_path)
            store.delete_secret("provider_api_keys", key_id, actor=actor_id)
            updated_fields.append("api_key(cleared)")
        elif isinstance(updates.get("api_key"), str) and updates["api_key"].strip():
            store = _open_vault(cfg.workspace_dir, credential_vault_path)
            store.set_secret(
                "provider_api_keys",
                key_id,
                updates["api_key"].strip(),
                metadata={"workspace": workspace_alias, "scope": "workspace_executor"},
                actor=actor_id,
            )
            updated_fields.append("api_key(stored_encrypted)")
    except Exception as err:
        return {
            "ok": False,
            "status": "invalid_request",
            "workspace": workspace_alias,
            "error": str(err),
        }

    result = get_workspace_runtime_settings(
        cfg,
        workspace_alias,
        credential_vault_path=credential_vault_path,
    )
    result["updated_fields"] = updated_fields
    return result


def discover_workspace_models(
    cfg: RuntimeConfig,
    workspace_alias: str,
    *,
    api_base_url: Optional[str] = None,
    api_key: Optional[str] = None,
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Discover available local/cloud models for a workspace via StrataAdapter."""
    resolved_key = (api_key or "").strip()
    if not resolved_key:
        resolved_key, _, _ = resolve_workspace_api_key(
            cfg.workspace_dir,
            workspace_alias,
            credential_vault_path=credential_vault_path,
        )
    try:
        target_url = normalize_api_base_url(api_base_url) if (api_base_url and str(api_base_url).strip()) else cfg.api_base_url
    except ValueError as err:
        return {"ok": False, "status": "invalid_request", "workspace": workspace_alias, "models": [], "error": str(err)}

    probe_cfg = RuntimeConfig(
        workspace_dir=cfg.workspace_dir,
        api_base_url=target_url,
        api_key=resolved_key or DEFAULT_API_KEY,
        primary_proxy=cfg.primary_proxy,
        fallback_proxy=cfg.fallback_proxy,
        route_api_via_proxy=cfg.route_api_via_proxy,
        connect_timeout_s=min(10, int(cfg.connect_timeout_s)),
    )
    adapter = StrataAdapter(probe_cfg)
    models, err = adapter.discover_models()
    items = [
        {
            "id": m.id,
            "display_label": m.display_label,
            "availability": getattr(m.availability, "value", str(m.availability)),
            "context_length": getattr(m, "context_length", None),
        }
        for m in (models or [])
    ]
    return {
        "ok": len(items) > 0 or err is None,
        "workspace": workspace_alias,
        "api_base_url": target_url,
        "route_summary": getattr(adapter, "api_route_summary", ""),
        "count": len(items),
        "models": items,
        "error": err,
    }


def _normalize_obs_key(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("observer:"):
        text = text[9:].strip()
    cleaned = "".join(ch for ch in text if ch.isalnum() or ch in ("_", "-", "."))
    return cleaned[:48]


def _normalize_lead_actor(raw: str) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    if text in ("admin", "local:owner", "user"):
        return text
    if ":" in text:
        return text
    key = _normalize_obs_key(text)
    return f"observer:{key}" if key else ""


def _list_safe_provider_vault_key_ids(
    workspace_dir: Path,
    credential_vault_path: Optional[Path] = None,
) -> List[str]:
    try:
        store = _open_vault(workspace_dir, credential_vault_path)
        recs = store.list_records("provider_api_keys", include_revoked=False)
        return [str(r["key_id"]) for r in recs if isinstance(r, dict) and r.get("key_id")]
    except Exception:
        return []


def _serialize_provider_presets() -> List[Dict[str, Any]]:
    return [
        {
            "label": p.label,
            "provider_type": p.provider_type,
            "base_url": p.base_url,
            "default_vault_key_id": p.default_vault_key_id,
            "default_id_prefix": p.default_id_prefix,
            "requires_api_key": bool(p.requires_api_key),
        }
        for p in PROVIDER_PRESETS
    ]


def get_workspace_review_policy(
    cfg: RuntimeConfig,
    workspace_alias: str,
    *,
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Read Multi-Agent Model Roles, Phase Completion Gate, Anti-Loop & pending approvals."""
    policy_path = cfg.orchestrator_dir / "review_policy.json"
    raw = read_json_safe(policy_path, default={}) if policy_path.is_file() else {}
    if not isinstance(raw, dict):
        raw = {}

    mar = raw.get("multi_agent_review") if isinstance(raw.get("multi_agent_review"), dict) else {}
    live_pol = mar.get("live_request_policy") if isinstance(mar.get("live_request_policy"), dict) else {}
    room_cfg = mar.get("review_room") if isinstance(mar.get("review_room"), dict) else {}
    gate_cfg = mar.get("review_gate") if isinstance(mar.get("review_gate"), dict) else {}
    runner_cfg = mar.get("observer_runner") if isinstance(mar.get("observer_runner"), dict) else {}
    providers_cfg = runner_cfg.get("providers") if isinstance(runner_cfg.get("providers"), dict) else {}
    observers_cfg = mar.get("observers") if isinstance(mar.get("observers"), dict) else {}

    try:
        arb = ArbiterPolicy.from_dict(live_pol)
    except Exception:
        arb = ArbiterPolicy()

    gate_mode = str(gate_cfg.get("mode") or "off").strip().lower()
    if gate_mode not in SUPPORTED_REVIEW_GATE_MODES:
        gate_mode = "off"

    lead_actor = _normalize_lead_actor(
        str(gate_cfg.get("lead_reviewer_actor_id") or gate_cfg.get("owner_actor_id") or arb.primary_owner or "")
    )
    req_raw = mar.get("required_independent_observers")
    if isinstance(req_raw, list):
        req_set = {_normalize_obs_key(str(x)) for x in req_raw if _normalize_obs_key(str(x))}
    else:
        req_set = {"gpt", "gemini"}

    ordered_ids: List[str] = []
    for src_id in list(req_set) + list(providers_cfg.keys()) + list(observers_cfg.keys()):
        norm = _normalize_obs_key(str(src_id))
        if norm and norm != "admin" and norm not in ordered_ids:
            ordered_ids.append(norm)
    if not ordered_ids:
        ordered_ids = ["gpt", "gemini"]

    observers_out: List[Dict[str, Any]] = []
    for obs_id in ordered_ids:
        p = providers_cfg.get(obs_id) or providers_cfg.get(f"observer:{obs_id}") or {}
        if not isinstance(p, dict):
            p = {}
        actor_id = f"observer:{obs_id}"
        default_type = "gemini" if obs_id == "gemini" else "openai"
        raw_ctx = p.get("context_window")
        ctx_val = int(raw_ctx) if isinstance(raw_ctx, int) and raw_ctx > 0 else None
        raw_rst = p.get("reset_threshold_pct", 0.80)
        try:
            rst_val = float(raw_rst if raw_rst is not None else 0.80)
            if rst_val > 1.0:
                rst_val = rst_val / 100.0
        except (TypeError, ValueError):
            rst_val = 0.80
        try:
            tiers_val = list(normalize_laya_tiers(p.get("laya_tiers")))
        except Exception:
            tiers_val = list(VALID_LAYA_TIERS)
        observers_out.append(
            {
                "id": obs_id,
                "actor_id": actor_id,
                "role": "lead_reviewer" if actor_id == lead_actor else "reviewer",
                "required": obs_id in req_set,
                "runner_enabled": bool(p.get("enabled", False)),
                "provider_type": str(p.get("provider_type") or default_type),
                "model": str(p.get("model") or ""),
                "credential_key_id": str(p.get("credential_key_id") or ""),
                "base_url": str(p.get("base_url") or ""),
                "context_window": ctx_val,
                "reset_threshold_pct": round(rst_val, 4),
                "use_proxy": bool(p.get("use_proxy", False)),
                "laya_tiers": tiers_val,
            }
        )

    req_path = cfg.orchestrator_dir / "phase_approval_requests.json"
    raw_reqs = read_json_safe(req_path, default={}) if req_path.is_file() else {}
    pending_approvals: List[Dict[str, Any]] = []
    if isinstance(raw_reqs, dict):
        for _, item in sorted(raw_reqs.items(), key=lambda kv: str(kv[0])):
            if isinstance(item, dict):
                pending_approvals.append(dict(item))

    max_cycles = max(
        1,
        min(
            int(gate_cfg.get("max_review_cycles_per_phase") or arb.max_review_cycles_per_phase or 2),
            10,
        ),
    )
    keep_alive_s = max(10.0, min(float(gate_cfg.get("keep_alive_interval_s") or 45.0), 300.0))
    timeout_s = max(30.0, min(float(gate_cfg.get("approval_timeout_s") or 300.0), 3600.0))

    return {
        "ok": True,
        "workspace": workspace_alias,
        "policy": {
            "main_model": {
                "model_name": cfg.model_name or "",
                "api_base_url": cfg.api_base_url or "",
            },
            "review_gate_mode": gate_mode,
            "lead_reviewer_actor_id": lead_actor,
            "authority_mode": arb.authority_mode,
            "delivery_policy": arb.delivery_policy,
            "primary_owner": arb.primary_owner or "",
            "fallback_owner": arb.fallback_owner or "",
            "independent_first": bool(room_cfg.get("independent_first", True)),
            "runner_enabled": bool(runner_cfg.get("enabled", False)),
            "block_cosmetic_findings": bool(arb.block_cosmetic_findings),
            "max_review_cycles_per_phase": max_cycles,
            "keep_alive_interval_s": keep_alive_s,
            "approval_timeout_s": timeout_s,
            "observers": observers_out,
        },
        "pending_approval_requests": pending_approvals,
        "options": {
            "review_gate_modes": list(SUPPORTED_REVIEW_GATE_MODES),
            "authority_modes": sorted(VALID_AUTHORITY_MODES),
            "delivery_policies": sorted(VALID_DELIVERY_POLICIES),
            "laya_tiers": list(VALID_LAYA_TIERS),
            "provider_presets": _serialize_provider_presets(),
            "vault_key_ids": _list_safe_provider_vault_key_ids(cfg.workspace_dir, credential_vault_path),
        },
    }


def update_workspace_review_policy(
    cfg: RuntimeConfig,
    workspace_alias: str,
    updates: Dict[str, Any],
    *,
    actor_id: str = "admin",
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate and atomically persist Model Roles, Phase Gate, and Anti-Loop settings."""
    if not isinstance(updates, dict):
        return {"ok": False, "status": "invalid_request", "error": "updates must be a JSON object."}

    cfg.ensure_orchestrator_dirs()
    policy_path = cfg.orchestrator_dir / "review_policy.json"
    raw: Dict[str, Any] = {}
    if policy_path.is_file():
        loaded = read_json_safe(policy_path, default={})
        if isinstance(loaded, dict):
            raw = loaded

    mar = dict(raw.get("multi_agent_review") or {}) if isinstance(raw.get("multi_agent_review"), dict) else {}
    live_pol = dict(mar.get("live_request_policy") or {}) if isinstance(mar.get("live_request_policy"), dict) else {}
    room_cfg = dict(mar.get("review_room") or {}) if isinstance(mar.get("review_room"), dict) else {}
    gate_cfg = dict(mar.get("review_gate") or {}) if isinstance(mar.get("review_gate"), dict) else {}
    runner_cfg = dict(mar.get("observer_runner") or {}) if isinstance(mar.get("observer_runner"), dict) else {}
    observers_cfg = dict(mar.get("observers") or {}) if isinstance(mar.get("observers"), dict) else {}

    updated_fields: List[str] = []
    try:
        if "review_gate_mode" in updates and updates["review_gate_mode"] is not None:
            mode = str(updates["review_gate_mode"]).strip().lower()
            if mode not in SUPPORTED_REVIEW_GATE_MODES:
                raise ValueError(f"Unsupported review_gate_mode '{mode}'. Allowed: {SUPPORTED_REVIEW_GATE_MODES}.")
            gate_cfg["mode"] = mode
            updated_fields.append("review_gate_mode")

        if "lead_reviewer_actor_id" in updates:
            lead = _normalize_lead_actor(str(updates.get("lead_reviewer_actor_id") or ""))
            if lead:
                gate_cfg["lead_reviewer_actor_id"] = lead
                gate_cfg["owner_actor_id"] = lead
            else:
                gate_cfg.pop("lead_reviewer_actor_id", None)
                gate_cfg.pop("owner_actor_id", None)
            updated_fields.append("lead_reviewer_actor_id")

        if "max_review_cycles_per_phase" in updates and updates["max_review_cycles_per_phase"] is not None:
            cycles = max(1, min(int(updates["max_review_cycles_per_phase"]), 10))
            gate_cfg["max_review_cycles_per_phase"] = cycles
            live_pol["max_review_cycles_per_phase"] = cycles
            updated_fields.append("max_review_cycles_per_phase")

        if "keep_alive_interval_s" in updates and updates["keep_alive_interval_s"] is not None:
            ka = max(10.0, min(float(updates["keep_alive_interval_s"]), 300.0))
            gate_cfg["keep_alive_interval_s"] = ka
            updated_fields.append("keep_alive_interval_s")

        if "approval_timeout_s" in updates and updates["approval_timeout_s"] is not None:
            to = max(30.0, min(float(updates["approval_timeout_s"]), 3600.0))
            gate_cfg["approval_timeout_s"] = to
            updated_fields.append("approval_timeout_s")

        if "block_cosmetic_findings" in updates and updates["block_cosmetic_findings"] is not None:
            live_pol["block_cosmetic_findings"] = bool(updates["block_cosmetic_findings"])
            updated_fields.append("block_cosmetic_findings")

        if "authority_mode" in updates and updates["authority_mode"] is not None:
            am = str(updates["authority_mode"]).strip().lower()
            if am not in VALID_AUTHORITY_MODES:
                raise ValueError(f"Unsupported authority_mode '{am}'.")
            live_pol["authority_mode"] = am
            live_pol["policy_id"] = am
            updated_fields.append("authority_mode")

        if "delivery_policy" in updates and updates["delivery_policy"] is not None:
            dp = str(updates["delivery_policy"]).strip().lower()
            if dp not in VALID_DELIVERY_POLICIES:
                raise ValueError(f"Unsupported delivery_policy '{dp}'.")
            live_pol["delivery_policy"] = dp
            updated_fields.append("delivery_policy")

        if "primary_owner" in updates:
            po = _normalize_lead_actor(str(updates.get("primary_owner") or ""))
            live_pol["primary_owner"] = po or None
            updated_fields.append("primary_owner")

        if "fallback_owner" in updates:
            fo = _normalize_lead_actor(str(updates.get("fallback_owner") or ""))
            live_pol["fallback_owner"] = fo or None
            updated_fields.append("fallback_owner")

        eff_am = str(live_pol.get("authority_mode") or "user_only").strip().lower()
        if eff_am in ("single_owner", "primary_with_fallback") and not live_pol.get("primary_owner"):
            lead_fallback = gate_cfg.get("lead_reviewer_actor_id") or gate_cfg.get("owner_actor_id")
            if lead_fallback:
                live_pol["primary_owner"] = str(lead_fallback)

        if "independent_first" in updates and updates["independent_first"] is not None:
            room_cfg["independent_first"] = bool(updates["independent_first"])
            updated_fields.append("independent_first")

        if "runner_enabled" in updates and updates["runner_enabled"] is not None:
            runner_cfg["enabled"] = bool(updates["runner_enabled"])
            updated_fields.append("runner_enabled")

        if isinstance(updates.get("observers"), list):
            req_actors: List[str] = []
            new_providers: Dict[str, Dict[str, Any]] = {}
            new_observers_cfg: Dict[str, Dict[str, Any]] = {}
            lead_from_list: Optional[str] = None
            for raw_item in updates["observers"]:
                if not isinstance(raw_item, dict):
                    continue
                obs_id = _normalize_obs_key(str(raw_item.get("id") or raw_item.get("actor_id") or ""))
                if not obs_id or obs_id == "admin":
                    continue
                actor_ref = f"observer:{obs_id}"
                role = str(raw_item.get("role") or "reviewer").strip().lower()
                if role == "lead_reviewer":
                    lead_from_list = actor_ref
                is_req = bool(raw_item.get("required", True))
                if is_req and actor_ref not in req_actors:
                    req_actors.append(actor_ref)
                new_observers_cfg[actor_ref] = {
                    "enabled": True,
                    "role": "lead_reviewer" if role == "lead_reviewer" else "reviewer",
                }
                r_en = bool(raw_item.get("runner_enabled", False))
                p_type = str(raw_item.get("provider_type") or ("gemini" if obs_id == "gemini" else "openai")).strip()
                model = str(raw_item.get("model") or "").strip()
                vault_id = str(raw_item.get("credential_key_id") or "").strip()
                base_url = str(raw_item.get("base_url") or "").strip()
                raw_api_key = str(raw_item.get("api_key") or "").strip()
                raw_ctx = raw_item.get("context_window")
                ctx_val = parse_context_window_input(raw_ctx) if raw_ctx not in (None, "", 0) else None
                raw_rst = raw_item.get("reset_threshold_pct", 0.80)
                rst_val = float(raw_rst if raw_rst is not None else 0.80)
                if rst_val > 1.0:
                    rst_val = rst_val / 100.0
                if not (0.40 <= rst_val <= 0.95):
                    raise ValueError(
                        f"Observer '{obs_id}' reset_threshold_pct must be between 40% (0.40) and 95% (0.95)."
                    )
                use_proxy = bool(raw_item.get("use_proxy", False))
                laya_tiers = list(normalize_laya_tiers(raw_item.get("laya_tiers")))

                if r_en:
                    if not model:
                        raise ValueError(f"Observer '{obs_id}' is enabled in Internal Runner and requires a model name.")
                    if base_url:
                        base_url = normalize_provider_base_url(base_url, p_type)
                    if not vault_id:
                        vault_id = f"provider-{obs_id}"
                    if raw_api_key:
                        store = _open_vault(cfg.workspace_dir, credential_vault_path)
                        store.set_secret(
                            "provider_api_keys",
                            vault_id,
                            raw_api_key,
                            metadata={"base_url": base_url, "provider_type": p_type},
                            actor=actor_id,
                        )
                    elif base_url:
                        from lapo.config import is_private_network_url

                        if is_private_network_url(base_url):
                            store = _open_vault(cfg.workspace_dir, credential_vault_path)
                            if not store.get_secret("provider_api_keys", vault_id):
                                store.set_secret(
                                    "provider_api_keys",
                                    vault_id,
                                    "local-no-key",
                                    metadata={"base_url": base_url, "provider_type": p_type},
                                    actor=actor_id,
                                )
                    ObserverProviderConfig.from_dict(
                        obs_id,
                        {
                            "enabled": True,
                            "provider_type": p_type,
                            "model": model,
                            "credential_key_id": vault_id,
                            "base_url": base_url,
                            "context_window": ctx_val,
                            "reset_threshold_pct": round(rst_val, 4),
                            "use_proxy": use_proxy,
                            "laya_tiers": laya_tiers,
                        },
                    )
                if r_en or model or vault_id or base_url:
                    p_entry: Dict[str, Any] = {
                        "enabled": r_en,
                        "provider_type": p_type,
                        "model": model,
                        "credential_key_id": vault_id,
                        "reset_threshold_pct": round(rst_val, 4),
                        "use_proxy": use_proxy,
                        "laya_tiers": laya_tiers,
                    }
                    if ctx_val:
                        p_entry["context_window"] = int(ctx_val)
                    if base_url:
                        p_entry["base_url"] = base_url
                    new_providers[obs_id] = p_entry

            if lead_from_list and "lead_reviewer_actor_id" not in updates:
                gate_cfg["lead_reviewer_actor_id"] = lead_from_list
                gate_cfg["owner_actor_id"] = lead_from_list
            mar["required_independent_observers"] = req_actors
            mar["observers"] = new_observers_cfg
            runner_cfg["providers"] = new_providers
            updated_fields.append("observers")

        validated_arb = ArbiterPolicy.from_dict(live_pol)
        room_cfg.setdefault("enabled", True)
        room_cfg.setdefault("independent_first", True)
        room_cfg.setdefault("allow_observer_discussion", True)
        room_cfg["workspace_isolation"] = True
        runner_cfg.setdefault("enabled", False)
        runner_cfg.setdefault("providers", {})

        mar["enabled"] = True
        mar["review_room"] = room_cfg
        mar["observer_runner"] = runner_cfg
        mar["review_gate"] = gate_cfg
        mar["live_request_policy"] = validated_arb.to_dict()
        if observers_cfg and "observers" not in mar:
            mar["observers"] = observers_cfg
        raw["multi_agent_review"] = mar
        atomic_write_json(policy_path, raw)
    except Exception as err:
        return {
            "ok": False,
            "status": "invalid_request",
            "workspace": workspace_alias,
            "error": str(err),
        }

    out = get_workspace_review_policy(cfg, workspace_alias, credential_vault_path=credential_vault_path)
    out["updated_fields"] = updated_fields
    out["updated_by"] = actor_id
    return out


def discover_observer_provider_models(
    cfg: RuntimeConfig,
    workspace_alias: str,
    *,
    provider_type: str = "openai_compatible",
    base_url: str = "",
    credential_key_id: str = "",
    api_key: Optional[str] = None,
    save_key: bool = True,
    use_proxy: Optional[bool] = None,
    actor_id: str = "admin",
    credential_vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Fetch available observer models (with detected context windows) from any OpenAI-compatible
    or Gemini endpoint, optionally saving the provided API key encrypted in `CredentialStore`.
    """
    from lapo.config import is_private_network_url

    p_type = str(provider_type or "openai_compatible").strip().lower()
    if p_type not in ("openai_compatible", "openai", "gemini"):
        return {
            "ok": False,
            "status": "invalid_request",
            "workspace": workspace_alias,
            "models": [],
            "error": f"Unsupported provider_type '{p_type}'. Use openai_compatible, openai, or gemini.",
        }

    try:
        norm_url = normalize_provider_base_url(base_url, p_type)
    except ValueError as err:
        return {
            "ok": False,
            "status": "invalid_request",
            "workspace": workspace_alias,
            "models": [],
            "error": str(err),
        }

    clean_kid = "".join(
        ch for ch in str(credential_key_id or "").strip() if ch.isalnum() or ch in ("_", "-", ".", ":")
    )[:96]
    pasted = str(api_key or "").strip()
    key_saved = False
    store = _open_vault(cfg.workspace_dir, credential_vault_path)

    resolved_key = pasted
    if pasted and clean_kid and save_key:
        try:
            store.set_secret(
                "provider_api_keys",
                clean_kid,
                pasted,
                metadata={"base_url": norm_url, "provider_type": p_type},
                actor=actor_id,
            )
            key_saved = True
        except Exception as err:
            return {
                "ok": False,
                "status": "vault_error",
                "workspace": workspace_alias,
                "models": [],
                "error": f"Could not save provider API key to Vault: {err}",
            }
    elif not resolved_key and clean_kid:
        resolved_key = store.get_secret("provider_api_keys", clean_kid) or ""

    if not resolved_key and is_private_network_url(norm_url):
        resolved_key = "local-no-key"
        if clean_kid and save_key and not store.get_secret("provider_api_keys", clean_kid):
            try:
                store.set_secret(
                    "provider_api_keys",
                    clean_kid,
                    "local-no-key",
                    metadata={"base_url": norm_url, "provider_type": p_type},
                    actor=actor_id,
                )
                key_saved = True
            except Exception:
                pass

    try:
        models = fetch_provider_models(
            provider_type=p_type,
            base_url=norm_url,
            api_key=resolved_key,
            runtime_config=cfg,
            use_proxy=use_proxy,
        )
    except Exception as err:
        return {
            "ok": False,
            "status": "discovery_failed",
            "workspace": workspace_alias,
            "provider_type": p_type,
            "base_url": norm_url,
            "credential_key_id": clean_kid,
            "key_saved": key_saved,
            "vault_key_ids": _list_safe_provider_vault_key_ids(cfg.workspace_dir, credential_vault_path),
            "models": [],
            "error": str(err),
        }

    formatted = [
        {
            "id": str(m["id"]),
            "name": str(m.get("name") or m["id"]),
            "owned_by": str(m.get("owned_by") or ""),
            "context_length": int(m.get("context_length") or 0),
            "context_source": str(m.get("context_source") or "unknown"),
            "context_label": format_context_window(
                int(m.get("context_length") or 0),
                source=str(m.get("context_source") or ""),
            ),
        }
        for m in models
    ]
    return {
        "ok": True,
        "workspace": workspace_alias,
        "provider_type": p_type,
        "base_url": norm_url,
        "credential_key_id": clean_kid,
        "key_saved": key_saved,
        "vault_key_ids": _list_safe_provider_vault_key_ids(cfg.workspace_dir, credential_vault_path),
        "count": len(formatted),
        "models": formatted,
    }
