"""
Main Desktop GUI window for Local AI Project Orchestrator (LAPO).
Delegates settings/config/rollback flows to `window_config_helpers.py` and async
execution/model-discovery/event-polling flows to `session_controller.py`.
"""
from __future__ import annotations
from lapo.supervision.models import LayaConfig
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional, Tuple
from lapo import __app_name__, __version__
from lapo.config import (
    DEFAULT_API_BASE_URL,
    DEFAULT_API_KEY,
    BackupConfig,
    RuntimeConfig,
    TerminalConfig,
    UserSettings,
    format_token_count,
    load_user_settings,
    save_user_settings,
)
from lapo.core.backup_manager import RestoreOutcome
from lapo.core.orchestrator import ProjectOrchestrator
from lapo.core.terminal_runner import TerminalApprovalRequest
from lapo.events import EventBus
from lapo.models import ModelInfo, PhaseDefinition, VerificationSuiteResult
from lapo.ui import session_controller as sc
from lapo.ui import window_config_helpers as wch
from lapo.ui.activity_monitor import ActivityMonitor
from lapo.ui.lock_panel import LockPanel
from lapo.ui.phase_editor import PhaseEditor
from lapo.ui.theme_manager import ThemeManager
class LapoMainWindow:
    """Responsive, cross-platform Desktop GUI for LAPO."""
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.user_settings: UserSettings = load_user_settings()
        self.root.title(f"{__app_name__} v{__version__}")
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        win_w = min(1280, max(940, screen_w - 60))
        win_h = min(820, max(620, screen_h - 100))
        pos_x = max(10, (screen_w - win_w) // 2)
        pos_y = max(10, (screen_h - win_h) // 2 - 15)
        self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.root.minsize(920, 600)
        self.theme = ThemeManager(root, initial_theme=self.user_settings.theme)
        self.theme.apply(self.user_settings.theme)
        self._event_bus = EventBus()
        self._orchestrator: Optional[ProjectOrchestrator] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._discovered_models: Dict[str, ModelInfo] = {}
        self._closing: bool = False
        self.var_api_url = tk.StringVar(value=self.user_settings.last_api_url or DEFAULT_API_BASE_URL)
        self.var_api_key = tk.StringVar(value=DEFAULT_API_KEY)
        self.var_model_display = tk.StringVar(value="")
        self.var_conn_status = tk.StringVar(value="Not checked")
        self.var_workspace = tk.StringVar(value=self.user_settings.last_workspace)
        self.var_skills = tk.StringVar(value=self.user_settings.last_skills)
        self._settings_state: Dict[str, Any] = self._default_project_settings_state()
        self.var_live_phase = tk.StringVar(value="active")
        self.var_status = tk.StringVar(value="Status: Ready")
        self.var_phase_progress = tk.StringVar(value="Phase: -/-")
        self.var_policy_summary = tk.StringVar(value="")
        self.var_term_badge = tk.StringVar(value="")
        self.var_bkp_badge = tk.StringVar(value="")
        self.var_laya_badge = tk.StringVar(value="")
        ws_initial = self._get_workspace_path_safe()
        if ws_initial and ws_initial.is_dir():
            self._load_workspace_project_settings(ws_initial, silent=True)
        self._build_layout()
        self._refresh_policy_indicators()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(50, self._poll_events)
        self.root.after(250, self.fetch_models_async)
    def _default_project_settings_state(self) -> Dict[str, Any]:
        return wch.default_project_settings_state(self.user_settings)
    def _build_layout(self) -> None:
        # 1. Top Title & Action Bar
        top_bar = ttk.Frame(self.root, padding=(12, 8, 12, 4))
        top_bar.pack(fill="x", side="top")
        ttk.Label(
            top_bar,
            text=f"LAPO \u2014 Local AI Project Orchestrator v{__version__}",
            style="Title.TLabel",
        ).pack(side="left")
        ttk.Button(top_bar, text="\U0001f313 Theme", command=self.toggle_theme).pack(side="right", padx=(6, 0))
        ttk.Button(top_bar, text="\U0001f4be Save Config", command=self.export_project_config).pack(
            side="right", padx=(6, 0)
        )
        self.btn_load_config = ttk.Button(
            top_bar, text="\U0001f4c2 Load Config", command=self.import_project_config
        )
        self.btn_load_config.pack(side="right", padx=(6, 0))
        self.btn_settings = ttk.Button(
            top_bar,
            text="\u2699 Settings",
            style="Accent.TButton",
            command=lambda: self.open_settings_dialog(initial_tab=0),
        )
        self.btn_settings.pack(side="right")
        # 2. Clean & Compact Session Strip
        cfg_strip = ttk.Frame(self.root, padding=(12, 2, 12, 6))
        cfg_strip.pack(fill="x", side="top")
        f_srv = ttk.LabelFrame(cfg_strip, text=" 1. API Endpoint & Model (Local / Cloud) ", padding=8)
        f_srv.pack(side="left", fill="both", expand=True, padx=(0, 6))
        r0 = ttk.Frame(f_srv, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 5))
        ttk.Label(r0, text="API URL:", width=8).pack(side="left")
        self.entry_api_url = ttk.Entry(r0, textvariable=self.var_api_url, width=26)
        self.entry_api_url.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Label(r0, text="Key:").pack(side="left")
        self.entry_api_key = ttk.Entry(r0, textvariable=self.var_api_key, width=11, show="*")
        self.entry_api_key.pack(side="left", padx=(4, 0))
        r1 = ttk.Frame(f_srv, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 5))
        self.btn_fetch = ttk.Button(
            r1, text="\U0001f504 Fetch Models", style="Accent.TButton", command=self.fetch_models_async
        )
        self.btn_fetch.pack(side="left", padx=(0, 6))
        self.combo_models = ttk.Combobox(r1, textvariable=self.var_model_display, state="readonly", width=30)
        self.combo_models.pack(side="left", fill="x", expand=True)
        r2 = ttk.Frame(f_srv, style="Panel.TFrame")
        r2.pack(fill="x")
        self.lbl_conn = ttk.Label(r2, textvariable=self.var_conn_status, style="Muted.TLabel")
        self.lbl_conn.pack(side="left", fill="x", expand=True)
        f_paths = ttk.LabelFrame(cfg_strip, text=" 2. Project Workspace & Active Policies ", padding=8)
        f_paths.pack(side="left", fill="both", expand=True)
        p0 = ttk.Frame(f_paths, style="Panel.TFrame")
        p0.pack(fill="x", pady=(0, 5))
        ttk.Label(p0, text="Workspace:", width=10).pack(side="left")
        self.entry_workspace = ttk.Entry(p0, textvariable=self.var_workspace)
        self.entry_workspace.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.btn_browse_ws = ttk.Button(p0, text="Browse", command=self._browse_workspace)
        self.btn_browse_ws.pack(side="left")
        p1 = ttk.Frame(f_paths, style="Panel.TFrame")
        p1.pack(fill="x", pady=(0, 5))
        ttk.Label(p1, text="Skills (opt):", width=10).pack(side="left")
        self.entry_skills = ttk.Entry(p1, textvariable=self.var_skills)
        self.entry_skills.pack(side="left", fill="x", expand=True, padx=(0, 4))
        self.btn_browse_skills = ttk.Button(p1, text="Browse", command=self._browse_skills)
        self.btn_browse_skills.pack(side="left")
        p2 = ttk.Frame(f_paths, style="Panel.TFrame")
        p2.pack(fill="x")
        ttk.Label(p2, textvariable=self.var_policy_summary, style="Muted.TLabel").pack(side="left", fill="x", expand=True)
        self.btn_rollback = ttk.Button(
            p2,
            text="\u21ba Backups / Rollback",
            style="Accent.TButton",
            command=self.open_rollback_dialog,
        )
        self.btn_rollback.pack(side="right")
        # 3. Persistent Footer Execution Controls
        footer = ttk.Frame(self.root, padding=(12, 8, 12, 10))
        footer.pack(fill="x", side="bottom")
        ttk.Separator(self.root, orient="horizontal").pack(fill="x", side="bottom")
        self.btn_start = ttk.Button(footer, text="\U0001f680 Start", style="Success.TButton", command=self.start_execution)
        self.btn_start.pack(side="left", padx=(0, 6))
        self.btn_resume_session = ttk.Button(
            footer, text="\u21ba Recover / Resume", style="Accent.TButton", command=self.resume_saved_session
        )
        self.btn_resume_session.pack(side="left", padx=(0, 6))
        self.btn_pause = ttk.Button(footer, text="\u23f8 Pause", command=self.pause_execution, state="disabled")
        self.btn_pause.pack(side="left", padx=(0, 6))
        self.btn_resume_run = ttk.Button(footer, text="\u25b6 Resume", command=self.resume_execution, state="disabled")
        self.btn_resume_run.pack(side="left", padx=(0, 6))
        self.btn_stop = ttk.Button(
            footer, text="\u23f9 Stop & Save", style="Danger.TButton", command=self.stop_execution, state="disabled"
        )
        self.btn_stop.pack(side="left", padx=(0, 10))
        ttk.Label(footer, textvariable=self.var_phase_progress, style="Bg.TLabel", font=("Segoe UI", 9, "bold")).pack(
            side="left", padx=(4, 10)
        )
        self.lbl_term_badge = ttk.Label(footer, textvariable=self.var_term_badge, style="Badge.TLabel")
        self.lbl_term_badge.pack(side="left", padx=(0, 6))
        self.lbl_bkp_badge = ttk.Label(footer, textvariable=self.var_bkp_badge, style="Badge.TLabel")
        self.lbl_bkp_badge.pack(side="left", padx=(0, 6))
        self.lbl_laya_badge = ttk.Label(footer, textvariable=self.var_laya_badge, style="Badge.TLabel")
        self.lbl_laya_badge.pack(side="left", padx=(0, 10))
        ttk.Label(footer, textvariable=self.var_status, style="Bg.TLabel").pack(side="right")
        # 4. Main Split Workspace
        paned = ttk.PanedWindow(self.root, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=12, pady=4)
        left_pane = ttk.Frame(paned)
        paned.add(left_pane, weight=45)
        self.left_notebook = ttk.Notebook(left_pane)
        self.left_notebook.pack(fill="both", expand=True)
        self.phase_editor = PhaseEditor(
            self.left_notebook,
            theme_manager=self.theme,
            on_phases_changed=self._on_phases_updated,
        )
        self.lock_panel = LockPanel(
            self.left_notebook,
            get_workspace_dir=self._get_workspace_path_safe,
            get_active_lock_manager=lambda: self._orchestrator.lock_manager if self._orchestrator else None,
            on_log=lambda msg, lvl: self.monitor.append_activity(msg, lvl),
            theme_manager=self.theme,
        )
        self.left_notebook.add(self.phase_editor, text=" Phase Builder ")
        self.left_notebook.add(self.lock_panel, text=" Final / Locked Files ")
        right_pane = ttk.Frame(paned)
        paned.add(right_pane, weight=55)
        f_live = ttk.LabelFrame(
            right_pane, text=" Live Mid-Flight User Request (user_request.json -> readed_) ", padding=6
        )
        f_live.pack(side="bottom", fill="x", pady=(6, 0))
        live_top = ttk.Frame(f_live, style="Panel.TFrame")
        live_top.pack(fill="x", pady=(0, 4))
        ttk.Label(live_top, text="Target Phase:").pack(side="left")
        self.combo_live_phase = ttk.Combobox(
            live_top, textvariable=self.var_live_phase, values=("active", "1"), state="readonly", width=12
        )
        self.combo_live_phase.pack(side="left", padx=(4, 8))
        ttk.Button(
            live_top, text="\u26a1 Send Live Request", style="Warning.TButton", command=self.send_live_request
        ).pack(side="right")
        self.live_prompt_text = tk.Text(f_live, height=2, wrap="word", font=("Consolas", 9))
        self.theme.style_text_widget(self.live_prompt_text)
        self.live_prompt_text.pack(fill="x")
        self.monitor = ActivityMonitor(
            right_pane,
            theme_manager=self.theme,
            initial_font_size=self.user_settings.font_size,
            on_font_size_changed=self._on_font_size_changed,
        )
        self.monitor.pack(fill="both", expand=True)
        self._on_phases_updated(self.phase_editor.get_phases(), self.phase_editor.is_plan_locked)
    def _is_execution_active(self) -> bool:
        return bool(
            (self._orchestrator and self._orchestrator.is_running)
            or (self._worker_thread and self._worker_thread.is_alive())
        )
    def _refresh_policy_indicators(self) -> None:
        term: TerminalConfig = self._settings_state["terminal"]
        bkp: BackupConfig = self._settings_state["backup"]
        ctx = self._settings_state.get("context_setting", "auto")
        ctx_str = format_token_count(ctx) if isinstance(ctx, int) else str(ctx)
        pct = int(round(float(self._settings_state.get("compaction_threshold_pct", 0.75)) * 100))
        proxy_tag = (
            "Proxy"
            if (self._settings_state.get("primary_proxy") or self._settings_state.get("fallback_proxy"))
            else "Direct"
        )
        self.var_policy_summary.set(
            f"Ctx: {ctx_str} ({pct}%) \u00b7 {proxy_tag} \u00b7 Tools: {self._settings_state.get('tool_protocol', 'auto')}"
        )
        self.var_term_badge.set(f"Terminal: {term.display_badge()}")
        self.var_bkp_badge.set(f"Backup: {bkp.display_badge()}")
        if term.profile == "trusted_full_access":
            self.lbl_term_badge.configure(style="DangerBadge.TLabel")
        elif term.profile == "approved_full_access":
            self.lbl_term_badge.configure(style="WarnBadge.TLabel")
        else:
            self.lbl_term_badge.configure(style="Badge.TLabel")
        self.lbl_bkp_badge.configure(style="Badge.TLabel" if bkp.enabled else "WarnBadge.TLabel")
        laya_raw = self._settings_state.get("laya")
        laya = laya_raw if isinstance(laya_raw, LayaConfig) else LayaConfig.from_dict(laya_raw if isinstance(laya_raw, dict) else None)
        self.var_laya_badge.set(f"Laya: {laya.display_badge()}")
        if laya.mode == "shadow":
            self.lbl_laya_badge.configure(style="WarnBadge.TLabel")
        else:
            self.lbl_laya_badge.configure(style="Badge.TLabel")
    def toggle_theme(self) -> None:
        next_name = "light" if self.theme.current["name"] == "dark" else "dark"
        self.theme.apply(next_name)
        self.phase_editor.apply_theme()
        self.monitor.apply_theme()
        self.theme.style_text_widget(self.live_prompt_text)
        self.user_settings.theme = next_name
        self._persist_user_settings()
        self._refresh_policy_indicators()
    def _on_font_size_changed(self, size: int) -> None:
        self.user_settings.font_size = size
        self._persist_user_settings()
    def _persist_user_settings(self) -> None:
        self.user_settings.last_api_url = self.var_api_url.get().strip() or DEFAULT_API_BASE_URL
        self.user_settings.last_workspace = self.var_workspace.get().strip()
        self.user_settings.last_skills = self.var_skills.get().strip()
        self.user_settings.last_primary_proxy = self._settings_state.get("primary_proxy")
        self.user_settings.last_fallback_proxy = self._settings_state.get("fallback_proxy")
        self.user_settings.last_route_api_via_proxy = bool(self._settings_state.get("route_api_via_proxy", False))
        save_user_settings(self.user_settings)
    def _browse_workspace(self) -> None:
        path = filedialog.askdirectory(title="Select Project Workspace", parent=self.root)
        if path:
            self.var_workspace.set(path)
            ws_path = Path(path).expanduser().resolve()
            if not self._load_workspace_project_settings(ws_path, silent=False):
                self._refresh_policy_indicators()
            self._persist_user_settings()
            self.lock_panel.refresh_from_disk()
    def _browse_skills(self) -> None:
        path = filedialog.askdirectory(title="Select Read-Only Skills Directory", parent=self.root)
        if path:
            self.var_skills.set(path)
            self._persist_user_settings()
    def _get_workspace_path_safe(self) -> Optional[Path]:
        raw = self.var_workspace.get().strip()
        return Path(raw).expanduser().resolve() if raw else None
    def _on_phases_updated(self, phases: List[Dict[str, Any]], _locked: bool) -> None:
        values = ["active"] + [str(i + 1) for i in range(len(phases))]
        self.combo_live_phase.configure(values=values)
        if self.var_live_phase.get() not in values:
            self.var_live_phase.set("active")
    def open_settings_dialog(self, initial_tab: int = 0) -> None:
        wch.open_settings_dialog(self, initial_tab=initial_tab)
    def open_rollback_dialog(self, parent_override: Optional[tk.Misc] = None) -> None:
        wch.open_rollback_dialog(self, parent_override=parent_override)
    def _on_rollback_completed(self, outcome: RestoreOutcome) -> None:
        wch.on_rollback_completed(self, outcome)
    def _apply_config_dict_to_state(self, data: Dict[str, Any]) -> None:
        wch.apply_config_dict_to_state(self, data)
    def _load_workspace_project_settings(self, workspace_dir: Path, silent: bool = False) -> bool:
        return wch.load_workspace_project_settings(self, workspace_dir, silent=silent)
    def _build_runtime_config(self, require_model: bool = True) -> RuntimeConfig:
        return wch.build_runtime_config(self, require_model=require_model)
    def export_project_config(self) -> None:
        wch.export_project_config(self)
    def import_project_config(self) -> None:
        wch.import_project_config(self)
    def fetch_models_async(self, preferred_model_id: Optional[str] = None) -> None:
        sc.fetch_models_async(self, preferred_model_id=preferred_model_id)
    def _apply_discovered_models(
        self,
        models: List[ModelInfo],
        error: Optional[str],
        preferred_model_id: Optional[str],
        route_note: str = "",
    ) -> None:
        sc.apply_discovered_models(self, models, error, preferred_model_id, route_note=route_note)
    def send_live_request(self) -> None:
        sc.send_live_request(self)
    def _bridge_manual_approval(self, phase: PhaseDefinition, suite: VerificationSuiteResult) -> Tuple[bool, str]:
        return sc.bridge_manual_approval(self, phase, suite)
    def _bridge_final_review(self, report_dict: Dict[str, Any], report_md: str) -> Tuple[bool, bool]:
        return sc.bridge_final_review(self, report_dict, report_md)
    def _bridge_terminal_approval(self, request: TerminalApprovalRequest) -> Tuple[bool, str]:
        return sc.bridge_terminal_approval(self, request)
    def start_execution(self) -> None:
        sc.start_execution(self)
    def resume_saved_session(self) -> None:
        sc.resume_saved_session(self)
    def _poll_events(self) -> None:
        sc.poll_events(self)
    def pause_execution(self) -> None:
        if self._orchestrator and self._orchestrator.is_running:
            self._orchestrator.pause()
            self.btn_pause.configure(state="disabled")
            self.btn_resume_run.configure(state="normal")
    def resume_execution(self) -> None:
        if self._orchestrator and self._orchestrator.is_running:
            self._orchestrator.resume()
            self.btn_pause.configure(state="normal")
            self.btn_resume_run.configure(state="disabled")
    def stop_execution(self) -> None:
        if self._orchestrator and self._orchestrator.is_running:
            self._orchestrator.stop()
            self.btn_stop.configure(state="disabled")
    def _set_status_text(self, text: str, max_len: int = 58) -> None:
        clean = " ".join(str(text or "").split())
        if len(clean) > max_len:
            clean = clean[: max_len - 1].rstrip() + "\u2026"
        self.var_status.set(clean)
    def _set_running_ui_state(self, running: bool) -> None:
        self.btn_start.configure(state="disabled" if running else "normal")
        self.btn_resume_session.configure(state="disabled" if running else "normal")
        self.btn_load_config.configure(state="disabled" if running else "normal")
        self.btn_fetch.configure(state="disabled" if running else "normal")
        self.btn_browse_ws.configure(state="disabled" if running else "normal")
        self.btn_browse_skills.configure(state="disabled" if running else "normal")
        self.entry_api_url.configure(state="disabled" if running else "normal")
        self.entry_api_key.configure(state="disabled" if running else "normal")
        self.entry_workspace.configure(state="disabled" if running else "normal")
        self.entry_skills.configure(state="disabled" if running else "normal")
        self.combo_models.configure(state="disabled" if running else "readonly")
        # Keep Settings (live hot-reload) & Backups/Rollback (read-only inspector) open mid-run
        self.btn_settings.configure(state="normal")
        self.btn_rollback.configure(state="normal")
        btn_edit_phases = getattr(self.phase_editor, "btn_edit_phases", None)
        if btn_edit_phases is not None:
            btn_edit_phases.configure(state="disabled" if running else "normal")
        self.btn_pause.configure(state="normal" if running else "disabled")
        self.btn_resume_run.configure(state="disabled")
        self.btn_stop.configure(state="normal" if running else "disabled")
        if not running:
            self.phase_editor.highlight_active_phase(None)
            self.lock_panel.refresh_from_disk()
    def _on_close(self) -> None:
        if self._closing:
            if messagebox.askyesno(
                "Shutdown in Progress",
                "LAPO is currently stopping and saving state.\n\n"
                "Force close immediately? (Not recommended while saving state.)",
                icon=messagebox.WARNING,
                default=messagebox.NO,
                parent=self.root,
            ):
                self.root.destroy()
            return
        if self._is_execution_active():
            if not messagebox.askyesno(
                "Confirm Exit \u2014 Execution Running",
                "An execution session is currently active.\n\n"
                "Stop execution, save state for Resume, and close LAPO?",
                icon=messagebox.WARNING,
                default=messagebox.NO,
                parent=self.root,
            ):
                return
            self._closing = True
            self._persist_user_settings()
            self._set_status_text("Status: Stopping and saving state before exit...")
            if self._orchestrator:
                self._orchestrator.stop()
            self.btn_stop.configure(state="disabled")
            self.btn_pause.configure(state="disabled")
            self.btn_resume_run.configure(state="disabled")
            self._wait_for_worker_and_destroy(remaining_ms=8000)
            return
        if not messagebox.askyesno(
            "Confirm Exit",
            "Are you sure you want to close LAPO?",
            icon=messagebox.QUESTION,
            default=messagebox.NO,
            parent=self.root,
        ):
            return
        self._closing = True
        self._persist_user_settings()
        self.root.destroy()
    def _wait_for_worker_and_destroy(self, remaining_ms: int) -> None:
        if self._worker_thread and self._worker_thread.is_alive() and remaining_ms > 0:
            self.root.after(100, lambda: self._wait_for_worker_and_destroy(remaining_ms - 100))
            return
        if self.root.winfo_exists():
            self.root.destroy()
def launch_gui() -> int:
    root = tk.Tk()
    LapoMainWindow(root)
    root.mainloop()
    return 0
