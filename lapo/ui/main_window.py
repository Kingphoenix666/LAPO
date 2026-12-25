"""
Main Desktop GUI window for Local AI Project Orchestrator (LAPO).
Delegates settings/config/rollback flows to `window_config_helpers.py` and async
execution/model-discovery/event-polling flows to `session_controller.py`.
"""
from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Tuple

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
from lapo.mcp.manager import McpServerManager
from lapo.models import ModelInfo, PhaseDefinition, VerificationSuiteResult
from lapo.supervision.models import LayaConfig
from lapo.ui import session_controller as sc
from lapo.ui import window_config_helpers as wch
from lapo.ui.activity_monitor import ActivityMonitor
from lapo.ui.executor_requests_panel import ExecutorRequestsPanel
from lapo.ui.lock_panel import LockPanel
from lapo.ui.phase_editor import PhaseEditor
from lapo.ui.review_panel import ReviewPanel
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
        self.theme = ThemeManager(
            root,
            initial_theme=self.user_settings.theme,
            ui_font_size=self.user_settings.ui_font_size,
            dark_gold_borders=self.user_settings.dark_gold_borders,
        )
        self.theme.apply(
            self.user_settings.theme,
            ui_font_size=self.user_settings.ui_font_size,
            dark_gold_borders=self.user_settings.dark_gold_borders,
        )
        self._event_bus = EventBus()
        self._orchestrator: Optional[ProjectOrchestrator] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._discovered_models: Dict[str, ModelInfo] = {}
        self._closing: bool = False
        self._final_review_dialog = None
        self._final_review_done_event: Optional[threading.Event] = None
        self.mcp_manager = McpServerManager()
        self._team_helper: Any = None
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
        self.var_mcp_badge = tk.StringVar(value="MCP: Off")
        self.var_team_badge = tk.StringVar(value="Team: Off")
        ws_initial = self._get_workspace_path_safe()
        if ws_initial and ws_initial.is_dir():
            self._load_workspace_project_settings(ws_initial, silent=True)
        self._build_layout()
        self._refresh_policy_indicators()
        self._fit_window_responsively()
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
        ttk.Button(top_bar, text="\U0001f3a8 UI", command=self.open_ui_settings_dialog).pack(side="right", padx=(6, 0))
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
        self.lbl_laya_badge.pack(side="left", padx=(0, 6))
        self.lbl_mcp_badge = ttk.Label(footer, textvariable=self.var_mcp_badge, style="Badge.TLabel", cursor="hand2")
        self.lbl_mcp_badge.pack(side="left", padx=(0, 6))
        self.lbl_mcp_badge.bind("<Button-1>", lambda _e: self.open_settings_dialog(initial_tab=4))
        self.lbl_team_badge = ttk.Label(footer, textvariable=self.var_team_badge, style="Badge.TLabel", cursor="hand2")
        self.lbl_team_badge.pack(side="left", padx=(0, 10))
        self.lbl_team_badge.bind("<Button-1>", lambda _e: self.open_settings_dialog(initial_tab=6))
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
        self.review_panel = ReviewPanel(
            self.left_notebook,
            get_workspace_dir=self._get_workspace_path_safe,
            get_active_bridge=lambda: self._orchestrator.review_bridge if self._orchestrator else None,
            get_active_runner=lambda: self._orchestrator.observer_runner if self._orchestrator else None,
            get_active_phase_id=lambda: (
                self._orchestrator.phase_manager.get_active_phase().id
                if self._orchestrator and getattr(self._orchestrator.phase_manager, "plan", None) is not None
                else None
            ),
            get_active_executor_loop=self._has_active_executor_loop,
            get_is_closing=lambda: self._closing,
            get_orchestrator_dir=self._get_orchestrator_dir_safe,
            on_open_settings=lambda: self.open_settings_dialog(initial_tab=5),
            on_log=lambda msg, lvl: self.monitor.append_activity(msg, lvl),
            theme_manager=self.theme,
        )
        self.executor_requests_panel = ExecutorRequestsPanel(
            self.left_notebook,
            get_workspace_dir=self._get_workspace_path_safe,
            get_active_request_manager=lambda: (
                self._orchestrator.executor_request_manager if self._orchestrator else None
            ),
            get_active_lock_manager=lambda: self._orchestrator.lock_manager if self._orchestrator else None,
            get_active_live_request_manager=lambda: (
                self._orchestrator.live_request_manager if self._orchestrator else None
            ),
            get_policy=lambda: str(self._settings_state.get("executor_request_policy", "manual_approval")),
            on_policy_changed=self._on_executor_request_policy_changed,
            on_locks_changed=lambda: self.lock_panel.refresh_from_disk(),
            on_log=lambda msg, lvl: self.monitor.append_activity(msg, lvl),
            theme_manager=self.theme,
        )
        self.left_notebook.add(self.phase_editor, text=" Phase Builder ")
        self.left_notebook.add(self.lock_panel, text=" Final / Locked Files ")
        self.left_notebook.add(self.review_panel, text=" Multi-Agent Review ")
        self.left_notebook.add(self.executor_requests_panel, text=" Executor Requests ")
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

    def _has_active_executor_loop(self) -> bool:
        """Return true only while a live Executor loop can consume Arbiter requests."""
        orchestrator = self._orchestrator
        worker = self._worker_thread
        if self._closing or orchestrator is None or worker is None or not worker.is_alive():
            return False
        if not bool(getattr(orchestrator, "is_running", False)):
            return False
        return bool(getattr(orchestrator, "has_active_executor_loop", False))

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
        mcp_st = self.mcp_manager.status()
        if mcp_st.running:
            self.var_mcp_badge.set(f"MCP: :{mcp_st.port}")
            self.lbl_mcp_badge.configure(style="Badge.TLabel")
        else:
            self.var_mcp_badge.set("MCP: Off")
            self.lbl_mcp_badge.configure(style="WarnBadge.TLabel")
        mcp_cfg_obj = self._settings_state.get("mcp")
        team_on = bool(getattr(mcp_cfg_obj, "team_host_mode", False)) if mcp_cfg_obj is not None else False
        helper_obj = getattr(self, "_team_helper", None)
        helper_running = bool(helper_obj is not None and getattr(helper_obj, "is_running", False))
        if team_on and mcp_st.running:
            tls_tag = "TLS" if mcp_st.endpoint_url.startswith("https://") else "Proxy"
            self.var_team_badge.set(f"TeamHub: Host ({tls_tag})")
            self.lbl_team_badge.configure(style="Badge.TLabel")
        elif helper_running:
            self.var_team_badge.set("TeamHub: Assisting")
            self.lbl_team_badge.configure(style="Badge.TLabel")
        elif team_on:
            self.var_team_badge.set("TeamHub: Ready")
            self.lbl_team_badge.configure(style="WarnBadge.TLabel")
        else:
            self.var_team_badge.set("TeamHub: Off")
            self.lbl_team_badge.configure(style="Badge.TLabel")

    def _fit_window_responsively(self) -> None:
        """Fit initial main window cleanly to screen & widget requested size so no icons/controls are clipped."""
        try:
            self.root.update_idletasks()
            screen_w = max(800, int(self.root.winfo_screenwidth()))
            screen_h = max(600, int(self.root.winfo_screenheight()))
            req_w = int(self.root.winfo_reqwidth())
            req_h = int(self.root.winfo_reqheight())
            max_w = max(800, int(screen_w * 0.94))
            max_h = max(600, int(screen_h * 0.90))
            target_w = min(max_w, max(1260, req_w + 40))
            target_h = min(max_h, max(820, req_h + 24))
            pos_x = max(8, (screen_w - target_w) // 2)
            pos_y = max(8, (screen_h - target_h) // 2 - 12)
            self.root.geometry(f"{target_w}x{target_h}+{pos_x}+{pos_y}")
            self.root.minsize(min(960, screen_w - 40), min(640, screen_h - 60))
            # If requested width exceeds available screen space, maximize cleanly on Windows
            if req_w + 24 > max_w:
                try:
                    self.root.state("zoomed")
                except tk.TclError:
                    pass
        except Exception:
            pass

    def _apply_ui_appearance(
        self,
        *,
        theme_name: Optional[str] = None,
        ui_font_size: Optional[int] = None,
        log_font_size: Optional[int] = None,
        dark_gold_borders: Optional[bool] = None,
        persist: bool = True,
    ) -> None:
        eff_theme = theme_name or self.user_settings.theme
        eff_ui_pt = int(ui_font_size) if ui_font_size is not None else int(self.user_settings.ui_font_size)
        eff_gold = bool(dark_gold_borders) if dark_gold_borders is not None else bool(self.user_settings.dark_gold_borders)
        self.theme.apply(eff_theme, ui_font_size=eff_ui_pt, dark_gold_borders=eff_gold)
        self.phase_editor.apply_theme()
        self.review_panel.apply_theme()
        if hasattr(self, "executor_requests_panel"):
            self.executor_requests_panel.apply_theme()
        self.monitor.apply_theme()
        if log_font_size is not None:
            try:
                self.monitor.set_font_size(int(log_font_size))
            except Exception:
                pass
        self.theme.style_text_widget(self.live_prompt_text)
        try:
            self.live_prompt_text.configure(font=("Consolas", max(9, eff_ui_pt)))
        except Exception:
            pass
        self.user_settings.theme = eff_theme
        self.user_settings.ui_font_size = max(8, min(16, eff_ui_pt))
        self.user_settings.dark_gold_borders = eff_gold
        if log_font_size is not None:
            self.user_settings.font_size = max(8, min(24, int(log_font_size)))
        if persist:
            self._persist_user_settings()
        self._refresh_policy_indicators()

    def toggle_theme(self) -> None:
        next_name = "light" if self.theme.current["name"] == "dark" else "dark"
        self._apply_ui_appearance(theme_name=next_name, persist=True)

    def _on_executor_request_policy_changed(self, policy: str) -> None:
        self._settings_state["executor_request_policy"] = str(policy or "manual_approval")
        if self._orchestrator is not None:
            try:
                self._orchestrator.config.executor_request_policy = self._settings_state["executor_request_policy"]
            except Exception:
                pass
        if hasattr(self, "monitor"):
            self.monitor.append_activity(
                f"[EXECUTOR REQUESTS] Policy updated -> {self._settings_state['executor_request_policy']}",
                "info",
            )

    def open_ui_settings_dialog(self) -> None:
        """Compact live UI & Appearance dialog (Theme, UI Font Size, Log Font Size, Soft Gold Borders)."""
        dlg = tk.Toplevel(self.root)
        dlg.title("UI & Appearance Settings")
        self.theme.style_toplevel(dlg)
        dlg.resizable(False, False)
        dlg.grab_set()

        var_theme = tk.StringVar(value=self.user_settings.theme)
        var_ui_pt = tk.IntVar(value=self.user_settings.ui_font_size)
        var_log_pt = tk.IntVar(value=self.user_settings.font_size)
        var_gold = tk.BooleanVar(value=self.user_settings.dark_gold_borders)

        body = ttk.Frame(dlg, style="Panel.TFrame", padding=14)
        body.pack(fill="both", expand=True)

        ttk.Label(body, text="UI Theme & Readability", style="Section.TLabel").pack(anchor="w", pady=(0, 8))

        r_th = ttk.Frame(body, style="Panel.TFrame")
        r_th.pack(fill="x", pady=4)
        ttk.Label(r_th, text="Theme Mode:", width=18).pack(side="left")
        ttk.Radiobutton(r_th, text="Dark", value="dark", variable=var_theme).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(r_th, text="Light", value="light", variable=var_theme).pack(side="left")

        r_ui = ttk.Frame(body, style="Panel.TFrame")
        r_ui.pack(fill="x", pady=4)
        ttk.Label(r_ui, text="UI Font Size (pt):", width=18).pack(side="left")
        ttk.Spinbox(r_ui, from_=8, to=16, textvariable=var_ui_pt, width=6).pack(side="left")
        ttk.Label(r_ui, text="  (Default: 10 — increase to 11–12 for larger menus)", style="Muted.TLabel").pack(side="left")

        r_log = ttk.Frame(body, style="Panel.TFrame")
        r_log.pack(fill="x", pady=4)
        ttk.Label(r_log, text="Log Font Size (pt):", width=18).pack(side="left")
        ttk.Spinbox(r_log, from_=8, to=20, textvariable=var_log_pt, width=6).pack(side="left")

        ttk.Checkbutton(
            body,
            text="Soft Pale-Gold Panel & Menu Borders in Dark Theme",
            variable=var_gold,
        ).pack(anchor="w", pady=(6, 10))

        def _apply(close: bool) -> None:
            self._apply_ui_appearance(
                theme_name=var_theme.get(),
                ui_font_size=int(var_ui_pt.get()),
                log_font_size=int(var_log_pt.get()),
                dark_gold_borders=bool(var_gold.get()),
                persist=True,
            )
            self._fit_window_responsively()
            if close:
                dlg.destroy()

        btns = ttk.Frame(body, style="Panel.TFrame")
        btns.pack(fill="x", pady=(6, 0))
        ttk.Button(btns, text="Preview", command=lambda: _apply(False)).pack(side="left")
        ttk.Button(btns, text="Cancel", command=dlg.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Apply & Save", style="Accent.TButton", command=lambda: _apply(True)).pack(side="right")

        dlg.update_idletasks()
        px = self.root.winfo_rootx() + max(40, (self.root.winfo_width() - dlg.winfo_reqwidth()) // 2)
        py = self.root.winfo_rooty() + max(40, (self.root.winfo_height() - dlg.winfo_reqheight()) // 2)
        dlg.geometry(f"+{px}+{py}")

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
            self.review_panel.refresh_from_disk()

    def _browse_skills(self) -> None:
        path = filedialog.askdirectory(title="Select Read-Only Skills Directory", parent=self.root)
        if path:
            self.var_skills.set(path)
            self._persist_user_settings()

    def _get_workspace_path_safe(self) -> Optional[Path]:
        raw = self.var_workspace.get().strip()
        return Path(raw).expanduser().resolve() if raw else None

    def _get_orchestrator_dir_safe(self) -> Optional[Path]:
        ws = self._get_workspace_path_safe()
        if ws is None or not ws.is_dir():
            return None
        try:
            return self._build_runtime_config(require_model=False).orchestrator_dir
        except Exception:
            return RuntimeConfig(workspace_dir=ws).orchestrator_dir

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
            self._sync_pause_resume_buttons()

    def resume_execution(self) -> None:
        if self._orchestrator and self._orchestrator.is_running:
            self._orchestrator.resume()
            self._sync_pause_resume_buttons()

    def _sync_pause_resume_buttons(self) -> None:
        """Keep Pause/Resume toolbar buttons aligned with both manual pauses and core Auto-pause/Auto-resume."""
        if getattr(self, "_closing", False):
            return
        orch = getattr(self, "_orchestrator", None)
        if orch is None or not bool(getattr(orch, "is_running", False)):
            return
        is_paused = bool(getattr(orch, "is_paused", False))
        want_pause = "disabled" if is_paused else "normal"
        want_resume = "normal" if is_paused else "disabled"
        try:
            if str(self.btn_pause.cget("state")) != want_pause:
                self.btn_pause.configure(state=want_pause)
            if str(self.btn_resume_run.cget("state")) != want_resume:
                self.btn_resume_run.configure(state=want_resume)
        except Exception:
            pass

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
        if getattr(self, "_closing", False):
            return
        root = getattr(self, "root", None)
        if root is not None:
            try:
                if not root.winfo_exists():
                    return
            except (tk.TclError, RuntimeError):
                return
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
        review_panel = getattr(self, "review_panel", None)
        if review_panel is not None:
            try:
                # Refresh immediately on both start and completion so Approve state
                # does not wait for the next five-second observer poll.
                review_panel.refresh_from_disk(preserve_view=True)
            except Exception:
                pass
        if not running:
            self.phase_editor.highlight_active_phase(None)
            self.lock_panel.refresh_from_disk()

    def _dismiss_final_review_dialog(self) -> None:
        """Close the non-modal final report before the Executor worker is joined."""
        dlg = getattr(self, "_final_review_dialog", None)
        self._final_review_dialog = None
        if dlg is not None:
            try:
                if dlg.winfo_exists():
                    dlg.destroy()
            except tk.TclError:
                pass
        # Also release a worker whose dialog callback was scheduled but never opened.
        pending_done = getattr(self, "_final_review_done_event", None)
        if pending_done is not None:
            pending_done.set()
            self._final_review_done_event = None

    def get_active_local_llm_settings(self) -> Dict[str, str]:
        """Return currently selected local AI API URL, key, and model ID for TeamHub Helper."""
        selected_label = self.var_model_display.get().strip()
        selected_info = self._discovered_models.get(selected_label)
        model_id = selected_info.id if selected_info else selected_label
        return {
            "api_base_url": self.var_api_url.get().strip(),
            "api_key": self.var_api_key.get().strip(),
            "model_name": model_id,
        }

    def get_team_helper(self) -> Any:
        return getattr(self, "_team_helper", None)

    def start_team_helper(
        self,
        *,
        host_info: Any,
        local_api_base_url: str,
        local_model: str,
        local_api_key: str = "",
        workspace_alias: str = "",
        on_stats: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Any:
        from lapo.team.client_helper import TeamClientHelper

        self.stop_team_helper()

        def _log_bridge(msg: str, level: str) -> None:
            def _append() -> None:
                try:
                    if not getattr(self, "_closing", False) and hasattr(self, "monitor"):
                        self.monitor.append_activity(msg, level)
                except Exception:
                    pass

            try:
                self.root.after(0, _append)
            except Exception:
                pass

        def _stats_bridge(stats: Dict[str, Any]) -> None:
            try:
                self.root.after(0, self._refresh_policy_indicators)
            except Exception:
                pass
            if on_stats is not None:
                try:
                    on_stats(stats)
                except Exception:
                    pass

        helper = TeamClientHelper(
            host_info=host_info,
            local_api_base_url=local_api_base_url,
            local_model=local_model,
            local_api_key=local_api_key,
            workspace_alias=workspace_alias or None,
            on_log=_log_bridge,
            on_stats=_stats_bridge,
        )
        helper.start()
        self._team_helper = helper
        self._refresh_policy_indicators()
        return helper

    def stop_team_helper(self) -> None:
        helper = getattr(self, "_team_helper", None)
        self._team_helper = None
        if helper is not None:
            try:
                helper.stop()
            except Exception:
                pass
        try:
            if not getattr(self, "_closing", False):
                self._refresh_policy_indicators()
        except Exception:
            pass

    def _shutdown_mcp_safely(self) -> None:
        try:
            self.stop_team_helper()
        except Exception:
            pass
        try:
            self.mcp_manager.stop()
        except Exception:
            pass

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
                self._dismiss_final_review_dialog()
                self._shutdown_mcp_safely()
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
            self._dismiss_final_review_dialog()
            self._persist_user_settings()
            self._shutdown_mcp_safely()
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
        self._dismiss_final_review_dialog()
        self._persist_user_settings()
        self._shutdown_mcp_safely()
        self.root.destroy()

    def _wait_for_worker_and_destroy(self, remaining_ms: int) -> None:
        if self._worker_thread and self._worker_thread.is_alive() and remaining_ms > 0:
            try:
                self.root.after(100, lambda: self._wait_for_worker_and_destroy(remaining_ms - 100))
            except (tk.TclError, RuntimeError):
                self._dismiss_final_review_dialog()
            return
        self._dismiss_final_review_dialog()
        try:
            if self.root.winfo_exists():
                self.root.destroy()
        except (tk.TclError, RuntimeError):
            pass


def launch_gui() -> int:
    root = tk.Tk()
    LapoMainWindow(root)
    root.mainloop()
    return 0