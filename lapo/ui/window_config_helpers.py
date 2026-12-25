"""
Configuration, SettingsDialog, RollbackDialog, and project-config import/export
helpers for `LapoMainWindow`.
"""
from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Dict, Optional

from lapo.config import (
    BackupConfig,
    McpConfig,
    RuntimeConfig,
    StateStorageConfig,
    TerminalConfig,
    UserSettings,
    sanitize_review_policy_dict,
)
from lapo.core.backup_manager import RestoreOutcome
from lapo.models import ModelAvailability, atomic_write_json, read_json_safe
from lapo.supervision.models import LayaConfig
from lapo.ui.rollback_dialog import RollbackDialog
from lapo.ui.settings_dialog import SettingsDialog


def default_project_settings_state(user_settings: UserSettings) -> Dict[str, Any]:
    return {
        "profile": "custom",
        "context_setting": "auto",
        "compaction_threshold_pct": 0.75,
        "max_gen_tokens": 32768,
        "temperature": 0.15,
        "seed": None,
        "reasoning_effort": None,
        "reasoning_budget_tokens": None,
        "qwen4_sampling_profile": False,
        "sampling_overrides": None,
        "strata_qwen4_effort_opt_in": False,
        "read_timeout_s": 5400,
        "tool_protocol": "auto",
        "thought_watchdog_enabled": True,
        "thought_watchdog_max_chars": 32000,
        "max_compaction_summary_chars": 4000,
        "strip_history_reasoning": True,
        "compact_history_file_writes": True,
        "write_compaction_min_chars": 4000,
        "inject_ast_map_on_compaction": True,
        "strata_telemetry_enabled": True,
        "unattended_auto_verify": True,
        "auto_install_deps": True,
        "max_turns": 5000,
        "max_elapsed_seconds": None,
        "max_errors": None,
        "max_same_file_edits": 4,
        "max_read_probe_streak": 6,
        "auto_restore_locked_on_terminal": (
            user_settings.default_terminal.locked_file_policy == "auto_restore"
        ),
        "vision_max_image_dim": 1280,
        "vision_jpeg_quality": 85,
        "executor_request_policy": "manual_approval",
        "primary_proxy": user_settings.last_primary_proxy,
        "fallback_proxy": user_settings.last_fallback_proxy,
        "route_api_via_proxy": user_settings.last_route_api_via_proxy,
        "allowed_commands": [],
        "terminal": TerminalConfig.from_dict(user_settings.default_terminal.to_dict()),
        "backup": BackupConfig.from_dict(user_settings.default_backup.to_dict()),
        "laya": LayaConfig.from_dict(user_settings.default_laya.to_safe_dict()),
        "state_storage": StateStorageConfig.from_dict(user_settings.default_state_storage.to_dict()),
        "mcp": McpConfig.from_dict(user_settings.default_mcp.to_safe_dict()),
    }


def apply_config_dict_to_state(win: Any, data: Dict[str, Any]) -> None:
    if data.get("api_base_url"):
        win.var_api_url.set(str(data["api_base_url"]))
    if data.get("workspace_dir"):
        win.var_workspace.set(str(data["workspace_dir"]))
    if "skills_dir" in data:
        win.var_skills.set(str(data.get("skills_dir") or ""))
    try:
        probe_data = dict(data)
        if not probe_data.get("workspace_dir"):
            probe_data["workspace_dir"] = str(win._get_workspace_path_safe() or Path.cwd())
        cfg = RuntimeConfig.from_dict(probe_data)
    except Exception as err:
        raise ValueError(f"Invalid configuration values: {err}") from err
    win._settings_state.update(
        {
            "profile": "custom",
            "context_setting": cfg.context_setting,
            "compaction_threshold_pct": cfg.compaction_threshold_pct,
            "max_gen_tokens": cfg.max_gen_tokens,
            "temperature": cfg.temperature,
            "seed": cfg.seed,
            "reasoning_effort": cfg.reasoning_effort,
            "reasoning_budget_tokens": cfg.reasoning_budget_tokens,
            "qwen4_sampling_profile": cfg.qwen4_sampling_profile,
            "sampling_overrides": dict(cfg.sampling_overrides) if cfg.sampling_overrides else None,
            "strata_qwen4_effort_opt_in": cfg.strata_qwen4_effort_opt_in,
            "read_timeout_s": cfg.read_timeout_s,
            "tool_protocol": cfg.tool_protocol,
            "thought_watchdog_enabled": cfg.thought_watchdog_enabled,
            "thought_watchdog_max_chars": cfg.thought_watchdog_max_chars,
            "max_compaction_summary_chars": cfg.max_compaction_summary_chars,
            "strip_history_reasoning": cfg.strip_history_reasoning,
            "compact_history_file_writes": cfg.compact_history_file_writes,
            "write_compaction_min_chars": cfg.write_compaction_min_chars,
            "inject_ast_map_on_compaction": cfg.inject_ast_map_on_compaction,
            "strata_telemetry_enabled": cfg.strata_telemetry_enabled,
            "unattended_auto_verify": cfg.unattended_auto_verify,
            "auto_install_deps": cfg.auto_install_deps,
            "max_turns": cfg.max_turns,
            "max_elapsed_seconds": cfg.max_elapsed_seconds,
            "max_errors": cfg.max_errors,
            "max_same_file_edits": cfg.max_same_file_edits,
            "max_read_probe_streak": cfg.max_read_probe_streak,
            "auto_restore_locked_on_terminal": cfg.auto_restore_locked_on_terminal,
            "vision_max_image_dim": cfg.vision_max_image_dim,
            "vision_jpeg_quality": cfg.vision_jpeg_quality,
            "executor_request_policy": cfg.executor_request_policy,
            "primary_proxy": cfg.primary_proxy,
            "fallback_proxy": cfg.fallback_proxy,
            "route_api_via_proxy": cfg.route_api_via_proxy,
            "allowed_commands": list(cfg.allowed_commands),
            "terminal": cfg.terminal,
            "backup": cfg.backup,
            "laya": cfg.laya,
            "state_storage": cfg.state_storage,
            "mcp": cfg.mcp,
        }
    )


def load_workspace_project_settings(win: Any, workspace_dir: Path, silent: bool = False) -> bool:
    st_cur = win._settings_state.get("state_storage")
    state_cfg = st_cur if isinstance(st_cur, StateStorageConfig) else None
    saved = RuntimeConfig.load_project_settings(workspace_dir, state_storage=state_cfg)
    if not isinstance(saved, dict):
        return False
    try:
        saved_copy = dict(saved)
        saved_copy["workspace_dir"] = str(workspace_dir)
        apply_config_dict_to_state(win, saved_copy)
        if not silent and hasattr(win, "monitor"):
            win._refresh_policy_indicators()
            resolved_cfg = win._build_runtime_config(require_model=False)
            win.monitor.append_activity(
                f"[SETTINGS] Loaded workspace project settings from {resolved_cfg.project_settings_file}",
                "info",
            )
        return True
    except Exception as err:
        if not silent and hasattr(win, "monitor"):
            win.monitor.append_activity(f"[SETTINGS] Ignored invalid project_settings.json: {err}", "warning")
        return False


def build_runtime_config(win: Any, require_model: bool = True) -> RuntimeConfig:
    ws = win.var_workspace.get().strip()
    if not ws:
        raise ValueError("Please select a Workspace directory.")
    selected_label = win.var_model_display.get().strip()
    selected_info = win._discovered_models.get(selected_label)
    model_id = selected_info.id if selected_info else selected_label
    if require_model:
        if not model_id:
            raise ValueError("Please click 'Fetch Models' and select a model first.")
        if selected_info and selected_info.availability == ModelAvailability.INSTALLED_NOT_LOADED:
            proceed = messagebox.askyesno(
                "Model Not Currently Loaded",
                f"Model '{model_id}' is installed in Strata but NOT currently served by {win.var_api_url.get()}.\n\n"
                "Start anyway? (Recommended: load the model in Strata first and click Fetch Models.)",
                parent=win.root,
            )
            if not proceed:
                raise ValueError("Canceled: selected model is not currently loaded.")
    s = win._settings_state
    st_raw = s.get("state_storage")
    mcp_raw = s.get("mcp")
    return RuntimeConfig(
        workspace_dir=Path(ws),
        skills_dir=Path(win.var_skills.get().strip()) if win.var_skills.get().strip() else None,
        api_base_url=win.var_api_url.get().strip(),
        api_key=win.var_api_key.get().strip(),
        model_name=model_id,
        context_setting=s["context_setting"],
        compaction_threshold_pct=float(s["compaction_threshold_pct"]),
        max_gen_tokens=int(s["max_gen_tokens"]),
        temperature=float(s["temperature"]),
        seed=s.get("seed"),
        reasoning_effort=s.get("reasoning_effort"),
        reasoning_budget_tokens=s.get("reasoning_budget_tokens"),
        qwen4_sampling_profile=bool(s.get("qwen4_sampling_profile", False)),
        sampling_overrides=s.get("sampling_overrides"),
        strata_qwen4_effort_opt_in=bool(s.get("strata_qwen4_effort_opt_in", False)),
        strip_history_reasoning=bool(s["strip_history_reasoning"]),
        compact_history_file_writes=bool(s["compact_history_file_writes"]),
        write_compaction_min_chars=int(s.get("write_compaction_min_chars", 4000)),
        thought_watchdog_enabled=bool(s["thought_watchdog_enabled"]),
        thought_watchdog_max_chars=int(s["thought_watchdog_max_chars"]),
        max_compaction_summary_chars=int(s["max_compaction_summary_chars"]),
        inject_ast_map_on_compaction=bool(s["inject_ast_map_on_compaction"]),
        strata_telemetry_enabled=bool(s["strata_telemetry_enabled"]),
        unattended_auto_verify=bool(s["unattended_auto_verify"]),
        auto_install_deps=bool(s["auto_install_deps"]),
        max_turns=int(s["max_turns"]),
        max_elapsed_seconds=s["max_elapsed_seconds"],
        max_errors=s["max_errors"],
        max_same_file_edits=s["max_same_file_edits"],
        max_read_probe_streak=s["max_read_probe_streak"],
        auto_restore_locked_on_terminal=bool(s["auto_restore_locked_on_terminal"]),
        vision_max_image_dim=int(s.get("vision_max_image_dim", 1280)),
        vision_jpeg_quality=int(s.get("vision_jpeg_quality", 85)),
        executor_request_policy=str(s.get("executor_request_policy", "manual_approval")),
        read_timeout_s=int(s["read_timeout_s"]),
        tool_protocol=str(s["tool_protocol"]),
        primary_proxy=s["primary_proxy"],
        fallback_proxy=s["fallback_proxy"],
        route_api_via_proxy=bool(s["route_api_via_proxy"]),
        allowed_commands=list(s["allowed_commands"]),
        terminal=TerminalConfig.from_dict(s["terminal"].to_dict()),
        backup=BackupConfig.from_dict(s["backup"].to_dict()),
        laya=(s["laya"].clone() if isinstance(s.get("laya"), LayaConfig) else LayaConfig.from_dict(s.get("laya"))),
        state_storage=(
            StateStorageConfig.from_dict(st_raw.to_dict())
            if isinstance(st_raw, StateStorageConfig)
            else StateStorageConfig.from_dict(st_raw if isinstance(st_raw, dict) else None)
        ),
        mcp=(
            McpConfig.from_dict(mcp_raw.to_safe_dict())
            if isinstance(mcp_raw, McpConfig)
            else McpConfig.from_dict(mcp_raw if isinstance(mcp_raw, dict) else None)
        ),
    )


def read_workspace_review_policy_dict(
    win: Any,
    cfg: Optional[RuntimeConfig] = None,
) -> Optional[Dict[str, Any]]:
    """
    Read the active workspace's `multi_agent_review` policy dict (secret-scrubbed),
    falling back to `win.user_settings.default_review_policy` if no workspace policy file exists yet.
    """
    orch_dir: Optional[Path] = None
    if cfg is not None:
        orch_dir = cfg.orchestrator_dir
    elif hasattr(win, "_get_orchestrator_dir_safe"):
        try:
            orch_dir = win._get_orchestrator_dir_safe()
        except Exception:
            orch_dir = None
    if orch_dir is not None:
        policy_path = Path(orch_dir) / "review_policy.json"
        if policy_path.is_file():
            raw = read_json_safe(policy_path, default={})
            cleaned = sanitize_review_policy_dict(raw)
            if cleaned:
                return cleaned
    user_settings = getattr(win, "user_settings", None)
    return sanitize_review_policy_dict(getattr(user_settings, "default_review_policy", None))


def write_workspace_review_policy_dict(
    win: Any,
    policy_raw: Any,
    cfg: Optional[RuntimeConfig] = None,
) -> Optional[Path]:
    """
    Atomically persist a secret-scrubbed `multi_agent_review` dict into the active workspace's
    `review_policy.json`, preserving any unrelated top-level keys.
    """
    cleaned = sanitize_review_policy_dict(policy_raw)
    if not cleaned:
        return None
    orch_dir: Optional[Path] = None
    if cfg is not None:
        orch_dir = cfg.orchestrator_dir
    elif hasattr(win, "_get_orchestrator_dir_safe"):
        try:
            orch_dir = win._get_orchestrator_dir_safe()
        except Exception:
            orch_dir = None
    if orch_dir is None:
        return None
    orch_dir = Path(orch_dir)
    orch_dir.mkdir(parents=True, exist_ok=True)
    policy_path = orch_dir / "review_policy.json"
    existing: Dict[str, Any] = {}
    if policy_path.is_file():
        loaded = read_json_safe(policy_path, default={})
        if isinstance(loaded, dict):
            existing = dict(loaded)
    existing["multi_agent_review"] = cleaned
    atomic_write_json(policy_path, existing)
    return policy_path


def open_settings_dialog(win: Any, initial_tab: int = 0) -> None:
    is_running = win._is_execution_active()
    ws = win._get_workspace_path_safe()
    orch_dir = win._get_orchestrator_dir_safe() if hasattr(win, "_get_orchestrator_dir_safe") else None
    dlg = SettingsDialog(
        win.root,
        theme_manager=win.theme,
        initial_state=win._settings_state,
        workspace_dir=ws,
        initial_tab=initial_tab,
        running_mode=is_running,
        mcp_manager=getattr(win, "mcp_manager", None),
        orchestrator_dir=orch_dir,
        default_review_policy=getattr(getattr(win, "user_settings", None), "default_review_policy", None),
        team_helper_host=win,
    )
    win.root.wait_window(dlg)
    win._refresh_policy_indicators()
    if hasattr(win, "review_panel"):
        try:
            win.review_panel.refresh_from_disk()
        except Exception:
            pass
    if not dlg.result:
        return
    res = dlg.result
    save_proj = bool(res.pop("save_project_file", False))
    save_defaults = bool(res.pop("save_user_defaults", False))
    saved_review_policy = sanitize_review_policy_dict(res.pop("multi_agent_review", None))
    win._settings_state.update(res)
    win._refresh_policy_indicators()
    win.user_settings.last_primary_proxy = win._settings_state.get("primary_proxy")
    win.user_settings.last_fallback_proxy = win._settings_state.get("fallback_proxy")
    win.user_settings.last_route_api_via_proxy = bool(win._settings_state.get("route_api_via_proxy", False))
    if save_defaults:
        win.user_settings.default_terminal = TerminalConfig.from_dict(win._settings_state["terminal"].to_dict())
        win.user_settings.default_backup = BackupConfig.from_dict(win._settings_state["backup"].to_dict())
        laya_cur = win._settings_state.get("laya")
        if isinstance(laya_cur, LayaConfig):
            win.user_settings.default_laya = LayaConfig.from_dict(laya_cur.to_safe_dict())
        st_cur = win._settings_state.get("state_storage")
        if isinstance(st_cur, StateStorageConfig):
            win.user_settings.default_state_storage = StateStorageConfig.from_dict(st_cur.to_dict())
        mcp_cur = win._settings_state.get("mcp")
        if isinstance(mcp_cur, McpConfig):
            win.user_settings.default_mcp = McpConfig.from_dict(mcp_cur.to_safe_dict())
        if saved_review_policy:
            win.user_settings.default_review_policy = saved_review_policy
    win._persist_user_settings()
    mcp_mgr = getattr(win, "mcp_manager", None)
    mcp_cur = win._settings_state.get("mcp")
    st_cur = win._settings_state.get("state_storage")
    if ws is not None and mcp_mgr is not None and isinstance(mcp_cur, McpConfig):
        try:
            mcp_mgr.sync_registry(
                ws,
                mcp_cur,
                state_storage=st_cur if isinstance(st_cur, StateStorageConfig) else None,
            )
        except Exception as err:
            if hasattr(win, "monitor"):
                win.monitor.append_activity(f"[MCP] Registry hot-reload sync warning: {err}", "warning")
    if win._is_execution_active() and win._orchestrator is not None:
        try:
            live_cfg = win._build_runtime_config(require_model=False)
            changes = win._orchestrator.apply_live_settings(live_cfg)
            if not changes:
                win.monitor.append_activity("[LIVE SETTINGS] No runtime policy changes detected.", "info")
        except Exception as err:
            messagebox.showerror("Live Settings Error", str(err), parent=win.root)
        if hasattr(win, "review_panel"):
            try:
                win.review_panel.refresh_from_disk()
            except Exception:
                pass
    if save_proj and ws is not None:
        try:
            cfg = win._build_runtime_config(require_model=False)
            saved_path = cfg.save_project_settings()
            win.monitor.append_activity(f"[SETTINGS] Saved project settings -> {saved_path}", "success")
        except Exception as err:
            messagebox.showerror("Save Project Settings Error", str(err), parent=win.root)
    elif not win._is_execution_active():
        win.monitor.append_activity(
            f"[SETTINGS] Updated \u2014 Terminal: {win._settings_state['terminal'].display_badge()} | "
            f"Backup: {win._settings_state['backup'].display_badge()} | "
            f"Laya: {(win._settings_state.get('laya') or LayaConfig()).display_badge()}",
            "info",
        )


def open_rollback_dialog(win: Any, parent_override: Optional[tk.Misc] = None) -> None:
    parent_win = parent_override or win.root
    is_running = win._is_execution_active()
    ws = win._get_workspace_path_safe()
    if ws is None or not ws.is_dir():
        messagebox.showerror("Workspace Required", "Select a valid Workspace directory first.", parent=parent_win)
        return
    try:
        cfg = win._build_runtime_config(require_model=False)
    except Exception as err:
        messagebox.showerror("Configuration Error", str(err), parent=parent_win)
        return
    dlg = RollbackDialog(
        parent_win,
        theme_manager=win.theme,
        config=cfg,
        on_restored=win._on_rollback_completed,
        read_only=is_running,
    )
    parent_win.wait_window(dlg)
    if not is_running and getattr(dlg, "resume_requested", False):
        from lapo.ui import session_controller as sc

        sc.resume_saved_session(win, skip_source_picker=True)


def on_rollback_completed(win: Any, outcome: RestoreOutcome) -> None:
    """
    Strict In-Memory Reload after Rollback/Roll-Forward:
    Discards any stale Orchestrator instance and reloads project settings, phase plan,
    progress label, and SHA-256 locks directly from disk.
    """
    win._orchestrator = None
    ws = win._get_workspace_path_safe()
    if ws is not None and ws.is_dir():
        win._load_workspace_project_settings(ws, silent=True)
        try:
            plan_path = win._build_runtime_config(require_model=False).plan_file
        except Exception:
            plan_path = ws / ".orchestrator" / "phase_execution_plan.json"
        plan_data = read_json_safe(plan_path)
        if isinstance(plan_data, dict) and isinstance(plan_data.get("phases"), list):
            phases = plan_data["phases"]
            win.phase_editor.set_phases(phases, locked=True)
            active_id = plan_data.get("active_phase_id")
            completed = plan_data.get("completed_phase_ids") or []
            total = len(phases)
            if len(completed) >= total and total > 0:
                win.var_phase_progress.set(f"Phase: {total}/{total} (Done)")
            elif active_id:
                win.var_phase_progress.set(f"Phase: {active_id}/{total}")
        else:
            win.var_phase_progress.set("Phase: -/-")
    win._refresh_policy_indicators()
    win.lock_panel.refresh_from_disk()
    action_lbl = "Rolled forward" if outcome.direction == "rollforward" else "Rolled back"
    win._set_status_text(f"Status: {action_lbl} to {outcome.snapshot_id}")
    win.monitor.append_activity(
        f"[RESTORE/{outcome.direction.upper()}] Restored '{outcome.snapshot_id}' "
        f"(overwritten={outcome.overwritten_count}, restored={outcome.restored_count}, "
        f"deleted={outcome.deleted_count}, pre_rollback={outcome.pre_rollback_id}). "
        "Reloaded phase plan and locks from disk.",
        "warning",
    )


def export_project_config(win: Any) -> None:
    try:
        cfg = win._build_runtime_config(require_model=False)
        data = cfg.to_safe_dict()
        data["phases"] = win.phase_editor.get_phases()
        review_pol = read_workspace_review_policy_dict(win, cfg=cfg)
        if review_pol:
            data["multi_agent_review"] = review_pol
        path = filedialog.asksaveasfilename(
            title="Save LAPO Project Config",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            parent=win.root,
        )
        if path:
            atomic_write_json(Path(path), data)
            win.monitor.append_activity(f"Saved project config to {path}", "success")
    except Exception as err:
        messagebox.showerror("Save Config Error", str(err), parent=win.root)


def import_project_config(win: Any) -> None:
    path = filedialog.askopenfilename(
        title="Load LAPO Project Config",
        filetypes=[("JSON files", "*.json")],
        parent=win.root,
    )
    if not path:
        return
    data = read_json_safe(Path(path))
    if not isinstance(data, dict):
        messagebox.showerror("Load Error", "Selected file is not valid JSON.", parent=win.root)
        return
    try:
        apply_config_dict_to_state(win, data)
    except Exception as err:
        messagebox.showerror("Invalid Project Config", str(err), parent=win.root)
        return
    if isinstance(data.get("phases"), list) and data["phases"]:
        win.phase_editor.set_phases(data["phases"], locked=False)
    imported_review = sanitize_review_policy_dict(data.get("multi_agent_review"))
    review_note = ""
    if imported_review:
        written_path: Optional[Path] = None
        try:
            cfg = win._build_runtime_config(require_model=False)
            written_path = write_workspace_review_policy_dict(win, imported_review, cfg=cfg)
        except Exception:
            written_path = None
        if written_path is not None:
            providers = (imported_review.get("observer_runner") or {}).get("providers") or {}
            review_note = f" + restored Multi-Agent Review ({len(providers)} observer(s)) -> {written_path}"
        elif hasattr(win, "user_settings") and win.user_settings is not None:
            win.user_settings.default_review_policy = imported_review
            review_note = " + staged Multi-Agent Review in User Defaults"
    win._refresh_policy_indicators()
    win._persist_user_settings()
    win.lock_panel.refresh_from_disk()
    if hasattr(win, "review_panel"):
        try:
            win.review_panel.refresh_from_disk()
        except Exception:
            pass
    win.fetch_models_async(preferred_model_id=data.get("model_name"))
    win.monitor.append_activity(f"Loaded project config from {path}{review_note}", "success")