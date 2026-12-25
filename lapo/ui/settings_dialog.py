"""
Tabbed Settings Dialog (`ttk.Notebook`) for LAPO.
Supports both idle full configuration and Live Mid-Run Mode (hot-reloading proxies,
timeouts, terminal profile, and backup schedule without stopping execution).
"""
from __future__ import annotations

import re
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional

from lapo.config import (
    DEFAULT_BACKUP_EXCLUDES,
    LAPO_EXECUTION_PROFILES,
    LAPO_PROFILE_HELP_TEXT,
    STRATA_HOTROD_PROFILES,
    SUPPORTED_BACKUP_STORAGE_MODES,
    SUPPORTED_BACKUP_UNITS,
    SUPPORTED_EXECUTOR_REQUEST_POLICIES,
    SUPPORTED_LOCKED_FILE_POLICIES,
    SUPPORTED_REASONING_EFFORTS,
    SUPPORTED_TERMINAL_PROFILES,
    SUPPORTED_TERMINAL_SHELLS,
    SUPPORTED_TOOL_PROTOCOLS,
    BackupConfig,
    McpConfig,
    RuntimeConfig,
    StateStorageConfig,
    TerminalConfig,
    normalize_proxy_url,
    probe_proxy_tcp,
)
from lapo.mcp.manager import McpServerManager
from lapo.supervision.models import (
    DEFAULT_EFFORT_MAP,
    DEFAULT_LAYA_BASE_URL,
    SUPPORTED_LAYA_MODES,
    LayaConfig,
)
from lapo.ui.mcp_settings_tab import McpSettingsTab
from lapo.ui.review_settings_tab import ReviewSettingsTab
from lapo.ui.team_hub_tab import TeamHubTab
from lapo.ui.theme_manager import ThemeManager
from lapo.ui.treeview_helpers import bind_smart_canvas_scroll

CONTEXT_PRESETS = ("auto", "32K", "64K", "128K", "256K", "512K", "1M")
REASONING_EFFORT_CHOICES = ("inherit",) + SUPPORTED_REASONING_EFFORTS


def _parse_optional_budget_input(raw: str) -> Optional[int]:
    """Parse reasoning budget entry text: blank -> None, '0' -> 0, positive int -> int; rejects floats/negatives."""
    text = (raw or "").strip()
    if not text:
        return None
    if not re.fullmatch(r"\d+", text):
        raise ValueError(
            f"Invalid Reasoning Budget '{raw}'. Leave blank to inherit, enter 0, or enter a positive integer."
        )
    return int(text)


class SettingsDialog(tk.Toplevel):
    """
    Modal tabbed settings window:
    - Tab 1: General & Engine (Context, HotRod, Watchdog, Budgets, Proxy Routing)
    - Tab 2: Terminal & Security (Profiles, Shell, Timeout, Locked-File Policy, Allowlist)
    - Tab 3: Backup & Rollback (Phase Milestones, Periodic Interval, Storage Path, Retention)
    - Tab 4: Laya Supervision (Sidecar Mode, Paths, Guardrails & Effort Map)
    - Tab 5: MCP & State (Decoupled State Root, Built-in MCP Server, Port, Token & OS Firewall)
    """

    def __init__(
        self,
        parent: tk.Misc,
        theme_manager: ThemeManager,
        initial_state: Dict[str, Any],
        workspace_dir: Optional[Path] = None,
        initial_tab: int = 0,
        on_open_rollback: Optional[Callable[[], None]] = None,
        running_mode: bool = False,
        mcp_manager: Optional[McpServerManager] = None,
        orchestrator_dir: Optional[Path] = None,
        default_review_policy: Optional[Dict[str, Any]] = None,
        team_helper_host: Any = None,
    ) -> None:
        super().__init__(parent)
        self.theme = theme_manager
        self.workspace_dir = workspace_dir
        self.orchestrator_dir = orchestrator_dir
        self._default_review_policy = dict(default_review_policy) if isinstance(default_review_policy, dict) else None
        self._on_open_rollback = on_open_rollback
        self.running_mode = bool(running_mode)
        self.mcp_manager = mcp_manager
        self._team_helper_host = team_helper_host
        self.result: Optional[Dict[str, Any]] = None
        self.title("LAPO Settings (Live Mid-Run Mode)" if self.running_mode else "LAPO Settings")
        self.theme.style_toplevel(self)
        # Do NOT call transient(parent) so native Windows Maximize button stays enabled
        self.grab_set()
        self._init_variables(initial_state)
        self._build_ui(initial_tab=initial_tab)
        self._refresh_terminal_state()
        self._refresh_backup_state()
        self._refresh_laya_state()
        self._fit_dialog_responsively(parent)
        self.bind("<Escape>", lambda _e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

    def _center_on_parent(self, parent: tk.Misc, width: int, height: int) -> None:
        try:
            parent.update_idletasks()
            px = parent.winfo_rootx()
            py = parent.winfo_rooty()
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            x = max(20, px + (pw - width) // 2)
            y = max(20, py + (ph - height) // 2)
        except Exception:
            x, y = 80, 60
        self.geometry(f"{width}x{height}+{x}+{y}")

    def _fit_dialog_responsively(self, parent: tk.Misc) -> None:
        """Size and center SettingsDialog based on active UI font size, all Notebook tab widths, and screen bounds."""
        from tkinter import font as tkfont

        try:
            self.update_idletasks()
            parent.update_idletasks()

            pt = int(getattr(self.theme, "ui_font_size", 10) or 10)
            scale = max(1.0, pt / 10.0)

            tab_font = tkfont.Font(family="Segoe UI", size=pt)
            tabs_w = 0
            for tab_id in self.notebook.tabs():
                label = str(self.notebook.tab(tab_id, "text") or "")
                tabs_w += int(tab_font.measure(label)) + 30
            tabs_needed_w = tabs_w + 64

            screen_w = max(800, int(self.winfo_screenwidth()))
            screen_h = max(600, int(self.winfo_screenheight()))
            max_w = max(800, int(screen_w * 0.94))
            max_h = max(600, int(screen_h * 0.90))

            req_w = int(self.winfo_reqwidth())
            req_h = int(self.winfo_reqheight())

            base_w = int(round(1020 * scale))
            base_h = int(round(700 * scale))

            desired_w = max(base_w, tabs_needed_w, req_w + 28)
            desired_h = max(base_h, min(req_h + 24, max_h))

            target_w = min(max_w, desired_w)
            target_h = min(max_h, desired_h)

            px = int(parent.winfo_rootx())
            py = int(parent.winfo_rooty())
            pw = int(parent.winfo_width())
            ph = int(parent.winfo_height())

            pos_x = max(8, min(screen_w - target_w - 8, px + (pw - target_w) // 2))
            pos_y = max(8, min(screen_h - target_h - 48, py + (ph - target_h) // 2))

            self.geometry(f"{target_w}x{target_h}+{pos_x}+{pos_y}")
            self.minsize(min(target_w, max(820, min(tabs_needed_w, max_w))), min(target_h, 580))

            if desired_w > max_w:
                try:
                    self.state("zoomed")
                except tk.TclError:
                    pass
        except Exception:
            self._center_on_parent(parent, 1020, 700)

    def _init_variables(self, state: Dict[str, Any]) -> None:
        # --- Tab 1: General & Engine ---
        self.var_profile = tk.StringVar(value=str(state.get("profile", "custom")))
        self.var_context = tk.StringVar(value=str(state.get("context_setting", "auto")))
        raw_pct = float(state.get("compaction_threshold_pct", 0.75))
        pct_display = int(round(raw_pct * 100)) if raw_pct <= 1.0 else int(round(raw_pct))
        self.var_compaction_pct = tk.StringVar(value=str(pct_display))
        self.var_max_gen = tk.StringVar(value=str(state.get("max_gen_tokens", 32768)))
        self.var_temperature = tk.StringVar(value=str(state.get("temperature", 0.15)))
        raw_seed = state.get("seed")
        self.var_seed = tk.StringVar(value="" if raw_seed is None else str(raw_seed))
        raw_eff = state.get("reasoning_effort")
        self.var_reasoning_effort = tk.StringVar(value=str(raw_eff) if raw_eff else "inherit")
        raw_bud = state.get("reasoning_budget_tokens")
        self.var_reasoning_budget = tk.StringVar(value="" if raw_bud is None else str(raw_bud))
        self.var_qwen4_sampling_profile = tk.BooleanVar(value=bool(state.get("qwen4_sampling_profile", False)))
        raw_samp = state.get("sampling_overrides")
        self._sampling_overrides = dict(raw_samp) if isinstance(raw_samp, dict) else None
        self._strata_qwen4_effort_opt_in = bool(state.get("strata_qwen4_effort_opt_in", False))
        self.var_read_timeout = tk.StringVar(value=str(state.get("read_timeout_s", 5400)))
        self.var_tool_protocol = tk.StringVar(value=str(state.get("tool_protocol", "auto")))
        self.var_thought_watchdog = tk.BooleanVar(value=bool(state.get("thought_watchdog_enabled", True)))
        self.var_watchdog_chars = tk.StringVar(value=str(state.get("thought_watchdog_max_chars", 32000)))
        self.var_max_compaction_chars = tk.StringVar(value=str(state.get("max_compaction_summary_chars", 4000)))
        self.var_strip_reasoning = tk.BooleanVar(value=bool(state.get("strip_history_reasoning", True)))
        self.var_compact_writes = tk.BooleanVar(value=bool(state.get("compact_history_file_writes", True)))
        self.var_write_compaction_chars = tk.StringVar(value=str(state.get("write_compaction_min_chars", 4000)))
        self.var_inject_ast_map = tk.BooleanVar(value=bool(state.get("inject_ast_map_on_compaction", True)))
        self.var_strata_telemetry = tk.BooleanVar(value=bool(state.get("strata_telemetry_enabled", True)))
        self.var_unattended_auto_verify = tk.BooleanVar(value=bool(state.get("unattended_auto_verify", True)))
        self.var_auto_install_deps = tk.BooleanVar(value=bool(state.get("auto_install_deps", True)))
        self.var_max_turns = tk.StringVar(value=str(state.get("max_turns", 5000)))
        self.var_max_elapsed = tk.StringVar(
            value="" if state.get("max_elapsed_seconds") is None else str(state["max_elapsed_seconds"])
        )
        self.var_max_errors = tk.StringVar(
            value="" if state.get("max_errors") is None else str(state["max_errors"])
        )
        self.var_max_same_file_edits = tk.StringVar(
            value="0" if state.get("max_same_file_edits") is None else str(state.get("max_same_file_edits", 4))
        )
        self.var_max_read_probe_streak = tk.StringVar(
            value="0" if state.get("max_read_probe_streak") is None else str(state.get("max_read_probe_streak", 6))
        )
        self.var_vision_max_dim = tk.StringVar(value=str(state.get("vision_max_image_dim", 1280)))
        self.var_vision_jpeg_quality = tk.StringVar(value=str(state.get("vision_jpeg_quality", 85)))
        self.var_executor_req_policy = tk.StringVar(
            value=str(state.get("executor_request_policy", "manual_approval"))
        )
        self.var_primary_proxy = tk.StringVar(value=str(state.get("primary_proxy") or ""))
        self.var_fallback_proxy = tk.StringVar(value=str(state.get("fallback_proxy") or ""))
        self.var_route_api_via_proxy = tk.BooleanVar(value=bool(state.get("route_api_via_proxy", False)))
        self.var_proxy_status = tk.StringVar(value="Direct or configured proxy")

        # --- Tab 2: Terminal & Security ---
        term_raw = state.get("terminal")
        term = (
            term_raw
            if isinstance(term_raw, TerminalConfig)
            else TerminalConfig.from_dict(term_raw if isinstance(term_raw, dict) else None)
        )
        self.var_term_profile = tk.StringVar(value=term.profile)
        self.var_term_trusted_ack = tk.BooleanVar(value=term.trusted_full_access_acknowledged)
        self.var_term_shell = tk.StringVar(value=term.shell)
        self.var_term_timeout = tk.StringVar(value=str(term.command_timeout_s))
        self.var_term_redact = tk.BooleanVar(value=term.redact_secrets)
        self.var_term_locked_policy = tk.StringVar(value=term.locked_file_policy)
        self._initial_allowed_commands: List[str] = list(state.get("allowed_commands") or [])

        # --- Tab 3: Backup & Rollback ---
        bkp_raw = state.get("backup")
        bkp = (
            bkp_raw
            if isinstance(bkp_raw, BackupConfig)
            else BackupConfig.from_dict(bkp_raw if isinstance(bkp_raw, dict) else None)
        )
        self.var_bkp_enabled = tk.BooleanVar(value=bkp.enabled)
        self.var_bkp_milestone = tk.BooleanVar(value=bkp.milestone_on_phase_end)
        self.var_bkp_periodic = tk.BooleanVar(value=bkp.periodic_enabled)
        self.var_bkp_interval_val = tk.StringVar(value=str(bkp.periodic_interval_value))
        self.var_bkp_interval_unit = tk.StringVar(value=bkp.periodic_interval_unit)
        self.var_bkp_storage = tk.StringVar(value=bkp.storage_mode)
        self.var_bkp_custom_dir = tk.StringVar(value=str(bkp.custom_backup_dir) if bkp.custom_backup_dir else "")
        self.var_bkp_max_periodic = tk.StringVar(value=str(bkp.max_periodic_per_phase))
        self.var_bkp_disk_warn = tk.StringVar(value=str(bkp.disk_warning_mb))
        self.var_bkp_max_total = tk.StringVar(value="" if bkp.max_total_mb is None else str(bkp.max_total_mb))
        self.var_bkp_excludes = tk.StringVar(value=", ".join(bkp.exclude_patterns))
        self.var_bkp_path_preview = tk.StringVar(value="")

        # --- Tab 4: Laya Supervision ---
        laya_raw = state.get("laya")
        laya = (
            laya_raw
            if isinstance(laya_raw, LayaConfig)
            else LayaConfig.from_dict(laya_raw if isinstance(laya_raw, dict) else None)
        )
        self.var_laya_mode = tk.StringVar(value=laya.mode)
        self.var_laya_url = tk.StringVar(value=laya.base_url)
        self.var_laya_timeout = tk.StringVar(value=str(laya.timeout_s))
        self.var_laya_threads = tk.StringVar(value=str(laya.cpu_threads))
        self.var_laya_token = tk.StringVar(value=laya.token)
        self.var_laya_auto_start = tk.BooleanVar(value=laya.auto_start)
        self.var_laya_python = tk.StringVar(value=str(laya.sidecar_python or ""))
        self.var_laya_script = tk.StringVar(value=str(laya.sidecar_script or ""))
        self.var_laya_calibration = tk.StringVar(value=str(laya.calibration_path or ""))
        self.var_laya_apply_reasoning = tk.BooleanVar(value=laya.apply_reasoning_control)
        self.var_laya_allow_certain_review = tk.BooleanVar(value=laya.allow_certain_review_effort)
        self.var_laya_apply_ps_guard = tk.BooleanVar(value=laya.apply_powershell_guard)
        self.var_laya_block_destructive = tk.BooleanVar(value=laya.block_destructive)
        self.var_laya_skip_clean_ps_post = tk.BooleanVar(value=laya.skip_clean_ps_post)
        emap = dict(DEFAULT_EFFORT_MAP)
        emap.update(laya.effort_map or {})
        self.var_laya_eff_simple = tk.StringVar(value=emap["SIMPLE"])
        self.var_laya_eff_normal = tk.StringVar(value=emap["NORMAL"])
        self.var_laya_eff_complex = tk.StringVar(value=emap["COMPLEX"])
        self.var_laya_eff_critical = tk.StringVar(value=emap["CRITICAL"])

        # --- Tab 5: MCP & State ---
        self.mcp_tab = McpSettingsTab(
            self,
            state,
            workspace_dir=self.workspace_dir,
            mcp_manager=self.mcp_manager,
            running_mode=self.running_mode,
            theme_manager=self.theme,
        )

        # --- Tab 6: Multi-Agent Review ---
        self.review_tab = ReviewSettingsTab(
            self,
            workspace_dir=self.workspace_dir,
            orchestrator_dir=self.orchestrator_dir,
            running_mode=self.running_mode,
            theme_manager=self.theme,
            get_proxy_config=self._get_live_proxy_config,
            default_policy=self._default_review_policy,
        )

        # --- Tab 7: Team Hub (Phase C1) ---
        self.team_tab = TeamHubTab(
            self,
            state,
            workspace_dir=self.workspace_dir,
            mcp_manager=self.mcp_manager,
            get_current_mcp_config=lambda: self.mcp_tab.collect_configs()[1],
            running_mode=self.running_mode,
            theme_manager=self.theme,
            team_helper_host=self._team_helper_host,
        )

        self.var_save_project_file = tk.BooleanVar(value=bool(self.workspace_dir))
        self.var_save_user_defaults = tk.BooleanVar(value=False)

    def _get_live_proxy_config(self) -> Any:
        """Return a lightweight namespace with current Tab 1 proxy routing settings for live API model fetch."""
        from types import SimpleNamespace

        return SimpleNamespace(
            route_api_via_proxy=bool(self.var_route_api_via_proxy.get()),
            primary_proxy=self.var_primary_proxy.get().strip() or None,
            fallback_proxy=self.var_fallback_proxy.get().strip() or None,
        )

    def _build_ui(self, initial_tab: int = 0) -> None:
        footer = ttk.Frame(self, padding=(12, 8, 12, 10))
        footer.pack(side="bottom", fill="x")
        ttk.Separator(self, orient="horizontal").pack(side="bottom", fill="x")
        footer_opts = ttk.Frame(footer)
        footer_opts.pack(side="left", fill="x", expand=True)
        chk_proj = ttk.Checkbutton(
            footer_opts,
            text="Save to project (project_settings.json in active State Root)",
            variable=self.var_save_project_file,
            style="Bg.TCheckbutton",
        )
        chk_proj.pack(anchor="w")
        if not self.workspace_dir:
            chk_proj.configure(state="disabled")
        ttk.Checkbutton(
            footer_opts,
            text="Also save Terminal, Backup, Laya, State, MCP & Multi-Agent Review policies as global User Defaults",
            variable=self.var_save_user_defaults,
            style="Bg.TCheckbutton",
        ).pack(anchor="w")
        footer_btns = ttk.Frame(footer)
        footer_btns.pack(side="right")
        self.btn_reset_tab = ttk.Button(
            footer_btns,
            text="Reset Tab Defaults",
            command=self._reset_current_tab,
            state="disabled" if self.running_mode else "normal",
        )
        self.btn_reset_tab.pack(side="left", padx=(0, 6))
        ttk.Button(footer_btns, text="Cancel", command=self._on_cancel).pack(side="left", padx=(0, 6))
        save_lbl = "Apply Live & Save" if self.running_mode else "Apply & Save"
        ttk.Button(footer_btns, text=save_lbl, style="Accent.TButton", command=self._on_save).pack(side="left")

        header = ttk.Frame(self, padding=(12, 10, 12, 4))
        header.pack(side="top", fill="x")
        title_txt = "LAPO Configuration (Live Mid-Run Hot-Reload)" if self.running_mode else "LAPO Configuration"
        ttk.Label(header, text=title_txt, style="Title.TLabel").pack(side="left")
        ws_text = f"Workspace: {self.workspace_dir}" if self.workspace_dir else "Workspace: (not selected yet)"
        ttk.Label(header, text=ws_text, style="BgMuted.TLabel").pack(side="right")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(4, 6))
        tab_general = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_terminal = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_backup = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_laya = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_mcp = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_review = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        tab_team = ttk.Frame(self.notebook, style="Panel.TFrame", padding=10)
        self.notebook.add(tab_general, text=" General & Engine ")
        self.notebook.add(tab_terminal, text=" Terminal & Security ")
        self.notebook.add(tab_backup, text=" Backup & Rollback ")
        self.notebook.add(tab_laya, text=" Laya Supervision ")
        self.notebook.add(tab_mcp, text=" MCP & State ")
        self.notebook.add(tab_review, text=" Multi-Agent Review ")
        self.notebook.add(tab_team, text=" Team Hub ")

        self._build_general_tab(self._make_scrollable_tab(tab_general))
        self._build_terminal_tab(self._make_scrollable_tab(tab_terminal))
        self._build_backup_tab(self._make_scrollable_tab(tab_backup))
        self._build_laya_tab(self._make_scrollable_tab(tab_laya))
        self.mcp_tab.build(tab_mcp)
        self.review_tab.build(self._make_scrollable_tab(tab_review))
        self.team_tab.build(tab_team)

        if self.running_mode:
            self._apply_running_mode_locks()
        safe_idx = max(0, min(6, int(initial_tab)))
        self.notebook.select(safe_idx)

    def _make_scrollable_tab(self, parent: ttk.Frame) -> ttk.Frame:
        """Wrap a Settings tab in a responsive Canvas with smart nested scroll chaining."""
        bg_color = None
        try:
            bg_color = self.theme.current.get("panel_bg") or ttk.Style(parent).lookup("Panel.TFrame", "background")
        except Exception:
            bg_color = None

        canvas_kwargs: Dict[str, Any] = {"highlightthickness": 0, "bd": 0}
        if bg_color:
            canvas_kwargs["bg"] = bg_color
        canvas = tk.Canvas(parent, **canvas_kwargs)
        vbar = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vbar.set)
        vbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        content = ttk.Frame(canvas, style="Panel.TFrame", padding=(0, 0, 6, 4))
        win_id = canvas.create_window((0, 0), window=content, anchor="nw")

        def _sync_layout(_event: object = None) -> None:
            try:
                cw = max(200, int(canvas.winfo_width()) - 2)
                ch = max(100, int(canvas.winfo_height()))
                req_h = max(ch, int(content.winfo_reqheight()))
                canvas.itemconfigure(win_id, width=cw, height=req_h)
                canvas.configure(scrollregion=(0, 0, cw, req_h))
            except Exception:
                pass

        content.bind("<Configure>", _sync_layout)
        canvas.bind("<Configure>", _sync_layout)
        bind_smart_canvas_scroll(canvas, content, extra_roots=(vbar,))
        return content

    # ------------------------------------------------------------------
    # Tab 1: General & Engine
    # ------------------------------------------------------------------
    def _build_general_tab(self, parent: ttk.Frame) -> None:
        f_ctx = ttk.LabelFrame(parent, text=" Context, Generation & LAPO Execution Profile ", padding=8)
        f_ctx.pack(fill="x", pady=(0, 8))
        r0 = ttk.Frame(f_ctx, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 4))
        ttk.Label(r0, text="LAPO Execution Profile:").pack(side="left")
        self.combo_prof = ttk.Combobox(
            r0,
            textvariable=self.var_profile,
            values=["custom"] + sorted(LAPO_EXECUTION_PROFILES.keys()),
            state="readonly",
            width=26,
        )
        self.combo_prof.pack(side="left", padx=(6, 12))
        self.combo_prof.bind("<<ComboboxSelected>>", self._on_profile_selected)
        ttk.Label(r0, text="Tool Protocol:").pack(side="left")
        self.combo_tool_protocol = ttk.Combobox(
            r0,
            textvariable=self.var_tool_protocol,
            values=SUPPORTED_TOOL_PROTOCOLS,
            state="readonly",
            width=10,
        )
        self.combo_tool_protocol.pack(side="left", padx=(6, 12))
        ttk.Label(r0, text="Temp:").pack(side="left")
        self.entry_temp = ttk.Entry(r0, textvariable=self.var_temperature, width=6)
        self.entry_temp.pack(side="left", padx=(4, 0))

        r1 = ttk.Frame(f_ctx, style="Panel.TFrame")
        r1.pack(fill="x")
        ttk.Label(r1, text="Context:").pack(side="left")
        self.combo_context = ttk.Combobox(r1, textvariable=self.var_context, values=CONTEXT_PRESETS, width=8)
        self.combo_context.pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="Compact %:").pack(side="left")
        self.entry_compaction_pct = ttk.Entry(r1, textvariable=self.var_compaction_pct, width=5)
        self.entry_compaction_pct.pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="MaxGen:").pack(side="left")
        self.entry_max_gen = ttk.Entry(r1, textvariable=self.var_max_gen, width=7)
        self.entry_max_gen.pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="Read Timeout (s):").pack(side="left")
        ttk.Entry(r1, textvariable=self.var_read_timeout, width=7).pack(side="left", padx=(4, 0))

        r2 = ttk.Frame(f_ctx, style="Panel.TFrame")
        r2.pack(fill="x", pady=(6, 4))
        ttk.Label(r2, text="Reasoning Effort:").pack(side="left")
        self.combo_reasoning_effort = ttk.Combobox(
            r2,
            textvariable=self.var_reasoning_effort,
            values=REASONING_EFFORT_CHOICES,
            state="readonly",
            width=10,
        )
        self.combo_reasoning_effort.pack(side="left", padx=(4, 12))
        ttk.Label(r2, text="Reasoning Budget:").pack(side="left")
        self.entry_reasoning_budget = ttk.Entry(r2, textvariable=self.var_reasoning_budget, width=9)
        self.entry_reasoning_budget.pack(side="left", padx=(4, 6))
        ttk.Label(r2, text="(blank=inherit, 0=zero)", style="Muted.TLabel").pack(side="left", padx=(0, 10))
        ttk.Label(r2, text="Seed:").pack(side="left")
        self.entry_seed = ttk.Entry(r2, textvariable=self.var_seed, width=8)
        self.entry_seed.pack(side="left", padx=(4, 10))
        self.btn_scan_model = ttk.Button(
            r2,
            text="Inspect Model Files...",
            command=self._inspect_model_files_async,
        )
        self.btn_scan_model.pack(side="right")

        self.lbl_profile_help = ttk.Label(
            f_ctx,
            text=LAPO_PROFILE_HELP_TEXT,
            style="Muted.TLabel",
            wraplength=760,
            justify="left",
        )
        self.lbl_profile_help.pack(anchor="w", pady=(2, 0))

        f_hyg = ttk.LabelFrame(parent, text=" Cache Hygiene, Watchdog & Execution Budgets ", padding=8)
        f_hyg.pack(fill="x", pady=(0, 8))
        h0 = ttk.Frame(f_hyg, style="Panel.TFrame")
        h0.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(h0, text="Strip History Reasoning", variable=self.var_strip_reasoning).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(h0, text="Compact File Writes", variable=self.var_compact_writes).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(h0, text="Inject AST Map on Compaction", variable=self.var_inject_ast_map).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(h0, text="Strata Telemetry", variable=self.var_strata_telemetry).pack(side="left")

        h1 = ttk.Frame(f_hyg, style="Panel.TFrame")
        h1.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(h1, text="Thought Watchdog", variable=self.var_thought_watchdog).pack(side="left", padx=(0, 6))
        ttk.Label(h1, text="Max Chars:").pack(side="left")
        ttk.Entry(h1, textvariable=self.var_watchdog_chars, width=8).pack(side="left", padx=(4, 14))
        ttk.Label(h1, text="Compaction Summary Cap:").pack(side="left")
        ttk.Entry(h1, textvariable=self.var_max_compaction_chars, width=7).pack(side="left", padx=(4, 14))
        ttk.Label(h1, text="Write Compact Min:").pack(side="left")
        ttk.Entry(h1, textvariable=self.var_write_compaction_chars, width=7).pack(side="left", padx=(4, 0))

        h2 = ttk.Frame(f_hyg, style="Panel.TFrame")
        h2.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(h2, text="Auto-Verify (Unattended)", variable=self.var_unattended_auto_verify).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(h2, text="Auto-Install Node Deps (npm pre-flight)", variable=self.var_auto_install_deps).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(h2, text="Qwen4 Thinking Sampling", variable=self.var_qwen4_sampling_profile).pack(side="left")
        ttk.Label(
            f_hyg,
            text="Qwen4 Thinking Sampling applies only to verified Strata Qwen4 runtimes, preserves default temperature (0.15), and is skipped when reasoning_effort=none.",
            style="Muted.TLabel",
            wraplength=760,
            justify="left",
        ).pack(anchor="w", pady=(0, 6))

        h3 = ttk.Frame(f_hyg, style="Panel.TFrame")
        h3.pack(fill="x")
        ttk.Label(h3, text="Max Turns:").pack(side="left")
        ttk.Entry(h3, textvariable=self.var_max_turns, width=6).pack(side="left", padx=(4, 10))
        ttk.Label(h3, text="Max Secs:").pack(side="left")
        ttk.Entry(h3, textvariable=self.var_max_elapsed, width=7).pack(side="left", padx=(4, 10))
        ttk.Label(h3, text="Max Errors:").pack(side="left")
        ttk.Entry(h3, textvariable=self.var_max_errors, width=5).pack(side="left", padx=(4, 10))
        ttk.Label(h3, text="Same-File Edits:").pack(side="left")
        ttk.Entry(h3, textvariable=self.var_max_same_file_edits, width=4).pack(side="left", padx=(4, 10))
        ttk.Label(h3, text="Read-Probe Streak:").pack(side="left")
        ttk.Entry(h3, textvariable=self.var_max_read_probe_streak, width=4).pack(side="left", padx=(4, 0))

        h4 = ttk.Frame(f_hyg, style="Panel.TFrame")
        h4.pack(fill="x", pady=(6, 0))
        ttk.Label(h4, text="Vision Max Dim (px):").pack(side="left")
        ttk.Entry(h4, textvariable=self.var_vision_max_dim, width=6).pack(side="left", padx=(4, 6))
        ttk.Label(h4, text="(0=orig, 256-2048)", style="Muted.TLabel").pack(side="left", padx=(0, 10))
        ttk.Label(h4, text="Vision JPEG Q:").pack(side="left")
        ttk.Entry(h4, textvariable=self.var_vision_jpeg_quality, width=4).pack(side="left", padx=(4, 12))
        ttk.Label(h4, text="Executor Requests:").pack(side="left")
        ttk.Combobox(
            h4,
            textvariable=self.var_executor_req_policy,
            values=list(SUPPORTED_EXECUTOR_REQUEST_POLICIES),
            state="readonly",
            width=22,
        ).pack(side="left", padx=(4, 0))

        f_net = ttk.LabelFrame(parent, text=" Network & Proxy Routing ", padding=8)
        f_net.pack(fill="x")
        n0 = ttk.Frame(f_net, style="Panel.TFrame")
        n0.pack(fill="x", pady=(0, 6))
        ttk.Label(n0, text="Primary Proxy:").pack(side="left")
        ttk.Entry(n0, textvariable=self.var_primary_proxy, width=22).pack(side="left", fill="x", expand=True, padx=(4, 10))
        ttk.Label(n0, text="Fallback Proxy:").pack(side="left")
        ttk.Entry(n0, textvariable=self.var_fallback_proxy, width=22).pack(side="left", fill="x", expand=True, padx=(4, 8))
        self.btn_test_proxy = ttk.Button(n0, text="Test Proxies", command=self._test_proxies_async)
        self.btn_test_proxy.pack(side="left")
        n1 = ttk.Frame(f_net, style="Panel.TFrame")
        n1.pack(fill="x")
        ttk.Checkbutton(
            n1,
            text="Route LLM API calls via Proxy (for remote/tunneled servers)",
            variable=self.var_route_api_via_proxy,
        ).pack(side="left", padx=(0, 12))
        ttk.Label(n1, textvariable=self.var_proxy_status, style="Muted.TLabel").pack(side="left", fill="x", expand=True)

    # ------------------------------------------------------------------
    # Tab 2: Terminal & Security
    # ------------------------------------------------------------------
    def _build_terminal_tab(self, parent: ttk.Frame) -> None:
        f_prof = ttk.LabelFrame(parent, text=" Execution Profile ", padding=8)
        f_prof.pack(fill="x", pady=(0, 8))
        profiles = [
            (
                "restricted",
                "Restricted (Default) \u2014 Safe built-in verification prefixes + explicit allowlist below.",
            ),
            (
                "approved_full_access",
                "Approved Full Access \u2014 Real PowerShell/CMD/Bash commands; each command requires user approval.",
            ),
            (
                "trusted_full_access",
                "Trusted Full Access \u2014 Arbitrary commands without per-command prompts (explicit opt-in required).",
            ),
        ]
        for val, label in profiles:
            ttk.Radiobutton(
                f_prof,
                text=label,
                value=val,
                variable=self.var_term_profile,
                command=self._refresh_terminal_state,
            ).pack(anchor="w", pady=2)
        self.lbl_term_warning = ttk.Label(
            f_prof,
            text=(
                "Notice: Full Access is NOT an OS sandbox. Commands run with the privileges of the LAPO "
                "process/user account and can install packages or modify files outside the workspace."
            ),
            style="Warning.TLabel",
            wraplength=730,
            justify="left",
        )
        self.lbl_term_warning.pack(anchor="w", pady=(6, 4))
        self.chk_trusted_ack = ttk.Checkbutton(
            f_prof,
            text=(
                "I explicitly accept Trusted Full Access risks for this trusted workspace "
                "(recommended only after Prompt-Injection verification tests pass)."
            ),
            variable=self.var_term_trusted_ack,
        )
        self.chk_trusted_ack.pack(anchor="w", pady=(0, 2))

        f_exec = ttk.LabelFrame(parent, text=" Shell, Timeouts & File Integrity ", padding=8)
        f_exec.pack(fill="x", pady=(0, 8))
        e0 = ttk.Frame(f_exec, style="Panel.TFrame")
        e0.pack(fill="x", pady=(0, 6))
        ttk.Label(e0, text="Shell:").pack(side="left")
        ttk.Combobox(
            e0,
            textvariable=self.var_term_shell,
            values=SUPPORTED_TERMINAL_SHELLS,
            state="readonly",
            width=12,
        ).pack(side="left", padx=(6, 14))
        ttk.Label(e0, text="Command Timeout (s):").pack(side="left")
        ttk.Spinbox(
            e0,
            from_=5,
            to=7200,
            increment=30,
            textvariable=self.var_term_timeout,
            width=8,
        ).pack(side="left", padx=(6, 14))
        ttk.Label(e0, text="Locked-File Policy:").pack(side="left")
        ttk.Combobox(
            e0,
            textvariable=self.var_term_locked_policy,
            values=SUPPORTED_LOCKED_FILE_POLICIES,
            state="readonly",
            width=14,
        ).pack(side="left", padx=(6, 0))
        e1 = ttk.Frame(f_exec, style="Panel.TFrame")
        e1.pack(fill="x")
        ttk.Checkbutton(
            e1,
            text="Redact API keys, tokens, and secret env values from terminal logs & audit records",
            variable=self.var_term_redact,
        ).pack(side="left")

        f_allow = ttk.LabelFrame(parent, text=" Allowed Commands (Used in Restricted Mode, one per line) ", padding=8)
        f_allow.pack(fill="both", expand=True)
        txt_wrap = ttk.Frame(f_allow, style="Panel.TFrame")
        txt_wrap.pack(fill="both", expand=True)
        txt_pt = max(9, int(getattr(self.theme, "ui_font_size", 10) or 10))
        self.txt_allowed_commands = tk.Text(txt_wrap, height=5, wrap="none", font=("Consolas", txt_pt))
        allow_vsb = ttk.Scrollbar(txt_wrap, orient="vertical", command=self.txt_allowed_commands.yview)
        allow_hsb = ttk.Scrollbar(txt_wrap, orient="horizontal", command=self.txt_allowed_commands.xview)
        self.txt_allowed_commands.configure(yscrollcommand=allow_vsb.set, xscrollcommand=allow_hsb.set)
        self.theme.style_text_widget(self.txt_allowed_commands)
        if self._initial_allowed_commands:
            self.txt_allowed_commands.insert("1.0", "\n".join(self._initial_allowed_commands))
        allow_hsb.pack(side="bottom", fill="x")
        allow_vsb.pack(side="right", fill="y")
        self.txt_allowed_commands.pack(side="left", fill="both", expand=True)

    # ------------------------------------------------------------------
    # Tab 3: Backup & Rollback
    # ------------------------------------------------------------------
    def _build_backup_tab(self, parent: ttk.Frame) -> None:
        f_sched = ttk.LabelFrame(parent, text=" Snapshot Schedule & Triggers ", padding=8)
        f_sched.pack(fill="x", pady=(0, 8))
        ttk.Checkbutton(
            f_sched,
            text="Enable Project Snapshots & Phase Rollback",
            variable=self.var_bkp_enabled,
            command=self._refresh_backup_state,
        ).pack(anchor="w", pady=(0, 4))
        self.chk_bkp_milestone = ttk.Checkbutton(
            f_sched,
            text="Phase Milestone Snapshot at end of every phase (after Verify & Lock; never auto-deleted)",
            variable=self.var_bkp_milestone,
        )
        self.chk_bkp_milestone.pack(anchor="w", pady=(0, 6))
        p_row = ttk.Frame(f_sched, style="Panel.TFrame")
        p_row.pack(fill="x")
        self.chk_bkp_periodic = ttk.Checkbutton(
            p_row,
            text="Periodic Snapshot Interval (only when files changed; queued safely until tool/terminal ends):",
            variable=self.var_bkp_periodic,
            command=self._refresh_backup_state,
        )
        self.chk_bkp_periodic.pack(side="left", padx=(0, 8))
        self.spin_bkp_interval = ttk.Spinbox(
            p_row,
            from_=1,
            to=1440,
            textvariable=self.var_bkp_interval_val,
            width=6,
        )
        self.spin_bkp_interval.pack(side="left", padx=(0, 6))
        self.combo_bkp_unit = ttk.Combobox(
            p_row,
            textvariable=self.var_bkp_interval_unit,
            values=SUPPORTED_BACKUP_UNITS,
            state="readonly",
            width=9,
        )
        self.combo_bkp_unit.pack(side="left")

        f_loc = ttk.LabelFrame(parent, text=" Snapshot Storage Location ", padding=8)
        f_loc.pack(fill="x", pady=(0, 8))
        self.rb_storage_lapo = ttk.Radiobutton(
            f_loc,
            text="LAPO Data Folder (outside workspace \u2014 recommended to keep build & Full Access isolated)",
            value="lapo_data",
            variable=self.var_bkp_storage,
            command=self._refresh_backup_state,
        )
        self.rb_storage_lapo.pack(anchor="w", pady=1)
        self.rb_storage_workspace = ttk.Radiobutton(
            f_loc,
            text="Inside Workspace (<workspace>/backup/ \u2014 hidden from WorkspaceTools, visible to raw shells)",
            value="workspace",
            variable=self.var_bkp_storage,
            command=self._refresh_backup_state,
        )
        self.rb_storage_workspace.pack(anchor="w", pady=1)
        c_row = ttk.Frame(f_loc, style="Panel.TFrame")
        c_row.pack(fill="x", pady=(2, 4))
        self.rb_storage_custom = ttk.Radiobutton(
            c_row,
            text="Custom Folder:",
            value="custom",
            variable=self.var_bkp_storage,
            command=self._refresh_backup_state,
        )
        self.rb_storage_custom.pack(side="left", padx=(0, 6))
        self.entry_bkp_custom = ttk.Entry(c_row, textvariable=self.var_bkp_custom_dir)
        self.entry_bkp_custom.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.btn_bkp_browse = ttk.Button(c_row, text="Browse", command=self._browse_backup_dir)
        self.btn_bkp_browse.pack(side="left")
        ttk.Label(f_loc, textvariable=self.var_bkp_path_preview, style="Muted.TLabel").pack(anchor="w", pady=(2, 0))

        f_ret = ttk.LabelFrame(parent, text=" Retention, Disk Safety & Exclusions ", padding=8)
        f_ret.pack(fill="x", pady=(0, 8))
        r0 = ttk.Frame(f_ret, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 6))
        ttk.Label(r0, text="Max Periodic / Phase (0=\u221e):").pack(side="left")
        self.spin_bkp_max_periodic = ttk.Spinbox(
            r0, from_=0, to=500, textvariable=self.var_bkp_max_periodic, width=6
        )
        self.spin_bkp_max_periodic.pack(side="left", padx=(4, 14))
        ttk.Label(r0, text="Disk Warning (MB):").pack(side="left")
        self.entry_bkp_warn = ttk.Entry(r0, textvariable=self.var_bkp_disk_warn, width=7)
        self.entry_bkp_warn.pack(side="left", padx=(4, 14))
        ttk.Label(r0, text="Hard Size Cap (MB, opt):").pack(side="left")
        self.entry_bkp_cap = ttk.Entry(r0, textvariable=self.var_bkp_max_total, width=7)
        self.entry_bkp_cap.pack(side="left", padx=(4, 0))
        r1 = ttk.Frame(f_ret, style="Panel.TFrame")
        r1.pack(fill="x")
        ttk.Label(r1, text="Exclude Patterns:").pack(side="left")
        self.entry_bkp_excludes = ttk.Entry(r1, textvariable=self.var_bkp_excludes)
        self.entry_bkp_excludes.pack(side="left", fill="x", expand=True, padx=(6, 0))
        ttk.Label(
            f_ret,
            text="Note: `.orchestrator` and `backup` are always excluded automatically to prevent recursive snapshots.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(4, 0))
        if self.running_mode:
            ttk.Label(
                parent,
                text="Live Mode: Schedule & retention apply immediately. Backup storage location stays locked until stopped.",
                style="Warning.TLabel",
            ).pack(anchor="w", pady=(2, 0))
        self.var_bkp_custom_dir.trace_add("write", lambda *_: self._update_backup_preview())

    # ------------------------------------------------------------------
    # Tab 4: Laya Supervision (v1.5.0)
    # ------------------------------------------------------------------
    def _build_laya_tab(self, parent: ttk.Frame) -> None:
        self._laya_dynamic_widgets: List[tk.Widget] = []
        self._laya_active_only_widgets: List[tk.Widget] = []
        f_conn = ttk.LabelFrame(parent, text=" Supervision Mode & Local Sidecar ", padding=8)
        f_conn.pack(fill="x", pady=(0, 8))
        r1 = ttk.Frame(f_conn, style="Panel.TFrame")
        r1.pack(fill="x", pady=2)
        ttk.Label(r1, text="Mode:").pack(side="left")
        self.combo_laya_mode = ttk.Combobox(
            r1, textvariable=self.var_laya_mode, values=SUPPORTED_LAYA_MODES, state="readonly", width=11
        )
        self.combo_laya_mode.pack(side="left", padx=(4, 12))
        self.combo_laya_mode.bind("<<ComboboxSelected>>", lambda _e: self._refresh_laya_state())
        ttk.Label(r1, text="Sidecar URL (loopback):").pack(side="left")
        self.entry_laya_url = ttk.Entry(r1, textvariable=self.var_laya_url, width=26)
        self.entry_laya_url.pack(side="left", padx=(4, 12))
        ttk.Label(r1, text="Timeout (s):").pack(side="left")
        self.entry_laya_timeout = ttk.Entry(r1, textvariable=self.var_laya_timeout, width=6)
        self.entry_laya_timeout.pack(side="left", padx=(4, 10))
        ttk.Label(r1, text="CPU Threads:").pack(side="left")
        self.entry_laya_threads = ttk.Entry(r1, textvariable=self.var_laya_threads, width=4)
        self.entry_laya_threads.pack(side="left", padx=(4, 0))

        r2 = ttk.Frame(f_conn, style="Panel.TFrame")
        r2.pack(fill="x", pady=(4, 0))
        self.chk_laya_auto_start = ttk.Checkbutton(
            r2, text="Auto-start isolated CPU sidecar subprocess", variable=self.var_laya_auto_start
        )
        self.chk_laya_auto_start.pack(side="left", padx=(0, 14))
        ttk.Label(r2, text="Optional X-Laya-Token:").pack(side="left")
        self.entry_laya_token = ttk.Entry(r2, textvariable=self.var_laya_token, width=22, show="*")
        self.entry_laya_token.pack(side="left", padx=(4, 0))

        f_paths = ttk.LabelFrame(parent, text=" Sidecar Runtime & Calibration Artifacts ", padding=8)
        f_paths.pack(fill="x", pady=(0, 8))
        path_rows = (
            ("Sidecar Python:", self.var_laya_python, "Select Laya Python Executable"),
            ("Sidecar Script:", self.var_laya_script, "Select tools/laya_sidecar/server.py"),
            ("Calibration Path:", self.var_laya_calibration, "Select Laya Calibration Artifact Folder"),
        )
        for lbl, var, title in path_rows:
            row = ttk.Frame(f_paths, style="Panel.TFrame")
            row.pack(fill="x", pady=2)
            ttk.Label(row, text=lbl, width=16).pack(side="left")
            ent = ttk.Entry(row, textvariable=var)
            ent.pack(side="left", fill="x", expand=True, padx=(4, 6))
            btn = ttk.Button(
                row, text="Browse...", command=lambda v=var, t=title: self._browse_laya_file(v, t)
            )
            btn.pack(side="left")
            self._laya_dynamic_widgets.extend([ent, btn])
        r_auto = ttk.Frame(f_paths, style="Panel.TFrame")
        r_auto.pack(fill="x", pady=(4, 0))
        self.btn_laya_autodetect = ttk.Button(
            r_auto, text="Auto-Detect Local LAPO Sidecar Paths", command=self._autodetect_laya_paths
        )
        self.btn_laya_autodetect.pack(side="left")
        ttk.Label(
            r_auto,
            text="  (Fills .venv_laya, tools/laya_sidecar/server.py & cal_combined.json if found)",
            style="Muted.TLabel",
        ).pack(side="left")

        f_pol = ttk.LabelFrame(parent, text=" Active Supervision Policies & Effort Map ", padding=8)
        f_pol.pack(fill="x", pady=(0, 4))
        self.chk_laya_reasoning = ttk.Checkbutton(
            f_pol,
            text="Apply dynamic Qwen4 reasoning_effort control (Active mode)",
            variable=self.var_laya_apply_reasoning,
        )
        self.chk_laya_reasoning.pack(anchor="w", pady=1)
        self.chk_laya_certain = ttk.Checkbutton(
            f_pol,
            text="Allow effort mapping on calibrated certain 'review' predictions (recommended for Experiment C savings)",
            variable=self.var_laya_allow_certain_review,
        )
        self.chk_laya_certain.pack(anchor="w", pady=1)
        self.chk_laya_ps_guard = ttk.Checkbutton(
            f_pol,
            text="Supervise PowerShell commands (pre/post guardrails with command caching)",
            variable=self.var_laya_apply_ps_guard,
        )
        self.chk_laya_ps_guard.pack(anchor="w", pady=1)
        self.chk_laya_block_dest = ttk.Checkbutton(
            f_pol,
            text="Hard-block reliable DESTRUCTIVE / PRIVILEGED PowerShell commands",
            variable=self.var_laya_block_destructive,
        )
        self.chk_laya_block_dest.pack(anchor="w", pady=1)
        self.chk_laya_skip_clean = ttk.Checkbutton(
            f_pol,
            text="Fast-skip post-check on clean exit_code=0 PowerShell commands (reduces CPU overhead)",
            variable=self.var_laya_skip_clean_ps_post,
        )
        self.chk_laya_skip_clean.pack(anchor="w", pady=(1, 6))

        r_map = ttk.Frame(f_pol, style="Panel.TFrame")
        r_map.pack(fill="x", pady=2)
        ttk.Label(r_map, text="Effort Map:").pack(side="left", padx=(0, 8))
        effort_opts = ("none", "low", "medium", "high", "xhigh")
        self._laya_effort_combos: List[ttk.Combobox] = []
        for label, var in (
            ("SIMPLE:", self.var_laya_eff_simple),
            ("NORMAL:", self.var_laya_eff_normal),
            ("COMPLEX:", self.var_laya_eff_complex),
            ("CRITICAL:", self.var_laya_eff_critical),
        ):
            ttk.Label(r_map, text=label).pack(side="left", padx=(4, 2))
            cb = ttk.Combobox(r_map, textvariable=var, values=effort_opts, state="readonly", width=8)
            cb.pack(side="left", padx=(0, 8))
            self._laya_effort_combos.append(cb)

        self._laya_dynamic_widgets.extend(
            [
                self.entry_laya_url,
                self.entry_laya_timeout,
                self.entry_laya_threads,
                self.chk_laya_auto_start,
                self.entry_laya_token,
                self.btn_laya_autodetect,
                self.chk_laya_ps_guard,
                self.chk_laya_skip_clean,
            ]
        )
        self._laya_active_only_widgets.extend(
            [
                self.chk_laya_reasoning,
                self.chk_laya_certain,
                self.chk_laya_block_dest,
                *self._laya_effort_combos,
            ]
        )

    def _browse_laya_file(self, target_var: tk.StringVar, title: str) -> None:
        if "Folder" in title or "Calibration" in title:
            chosen = filedialog.askdirectory(title=title, parent=self)
        else:
            chosen = filedialog.askopenfilename(title=title, parent=self)
        if chosen:
            target_var.set(chosen)

    def _autodetect_laya_paths(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        cand_py = repo_root / ".venv_laya" / "Scripts" / "python.exe"
        cand_script = repo_root / "tools" / "laya_sidecar" / "server.py"
        cand_cal = repo_root / "tools" / "laya_sidecar" / "artifacts" / "cal_combined.json"
        if cand_py.is_file():
            self.var_laya_python.set(str(cand_py))
        if cand_script.is_file():
            self.var_laya_script.set(str(cand_script))
        if cand_cal.exists():
            self.var_laya_calibration.set(str(cand_cal))

    def _refresh_laya_state(self) -> None:
        mode = (self.var_laya_mode.get() or "disabled").strip().lower()
        enabled = mode != "disabled" and not self.running_mode
        active = mode == "active" and not self.running_mode
        if self.running_mode:
            try:
                self.combo_laya_mode.configure(state="disabled")
            except Exception:
                pass
        for w in getattr(self, "_laya_dynamic_widgets", []):
            try:
                w.configure(state="normal" if enabled else "disabled")
            except Exception:
                pass
        for w in getattr(self, "_laya_active_only_widgets", []):
            try:
                if isinstance(w, ttk.Combobox):
                    w.configure(state="readonly" if active else "disabled")
                else:
                    w.configure(state="normal" if active else "disabled")
            except Exception:
                pass

    def _apply_running_mode_locks(self) -> None:
        """Locks structural/context settings mid-run while keeping proxies, terminal, timeouts & backup live."""
        for w in (
            self.combo_prof,
            self.combo_tool_protocol,
            self.entry_temp,
            self.combo_reasoning_effort,
            self.entry_reasoning_budget,
            self.combo_context,
            self.entry_compaction_pct,
            self.entry_max_gen,
            self.rb_storage_lapo,
            self.rb_storage_workspace,
            self.rb_storage_custom,
            self.entry_bkp_custom,
            self.btn_bkp_browse,
        ):
            try:
                w.configure(state="disabled")
            except Exception:
                pass
        self.mcp_tab.apply_running_mode_locks()

    def _on_profile_selected(self, _event: object = None) -> None:
        key = self.var_profile.get().strip()
        prof = LAPO_EXECUTION_PROFILES.get(key)
        if not prof:
            return
        ctx_val = int(prof["context_setting"])
        ctx_label = f"{ctx_val // 1024}K" if (ctx_val % 1024 == 0 and ctx_val >= 1024) else str(ctx_val)
        self.var_context.set(ctx_label)
        self.var_max_gen.set(str(prof["max_gen_tokens"]))
        self.var_thought_watchdog.set(True)
        self.var_watchdog_chars.set(str(prof["thought_watchdog_max_chars"]))
        self.var_strip_reasoning.set(True)
        self.var_compact_writes.set(True)
        self.var_inject_ast_map.set(True)

    def _refresh_terminal_state(self) -> None:
        profile = self.var_term_profile.get().strip()
        is_trusted = profile == "trusted_full_access"
        self.chk_trusted_ack.configure(state="normal" if is_trusted else "disabled")
        if not is_trusted:
            self.var_term_trusted_ack.set(False)
        if profile == "restricted":
            self.lbl_term_warning.configure(
                style="Muted.TLabel",
                text="Restricted mode allows only built-in safe verification prefixes and commands listed below.",
            )
        elif profile == "approved_full_access":
            self.lbl_term_warning.configure(
                style="Warning.TLabel",
                text=(
                    "Approved Full Access: Full PowerShell/CMD/Bash execution with per-command user approval. "
                    "Not an OS sandbox \u2014 commands run with your user account privileges."
                ),
            )
        else:
            self.lbl_term_warning.configure(
                style="Danger.TLabel",
                text=(
                    "Trusted Full Access: Runs arbitrary shell commands WITHOUT per-command prompts! "
                    "Not an OS sandbox. Enable only for trusted workspaces."
                ),
            )

    def _refresh_backup_state(self) -> None:
        enabled = bool(self.var_bkp_enabled.get())
        periodic = enabled and bool(self.var_bkp_periodic.get())
        storage = self.var_bkp_storage.get().strip()
        custom_active = enabled and storage == "custom" and not self.running_mode
        state_main = "normal" if enabled else "disabled"
        state_periodic = "normal" if periodic else "disabled"
        state_custom = "normal" if custom_active else "disabled"
        stor_state = "disabled" if self.running_mode else state_main
        self.chk_bkp_milestone.configure(state=state_main)
        self.chk_bkp_periodic.configure(state=state_main)
        self.spin_bkp_interval.configure(state=state_periodic)
        self.combo_bkp_unit.configure(state="readonly" if periodic else "disabled")
        self.rb_storage_lapo.configure(state=stor_state)
        self.rb_storage_workspace.configure(state=stor_state)
        self.rb_storage_custom.configure(state=stor_state)
        self.entry_bkp_custom.configure(state=state_custom)
        self.btn_bkp_browse.configure(state=state_custom)
        self.spin_bkp_max_periodic.configure(state=state_main)
        self.entry_bkp_warn.configure(state=state_main)
        self.entry_bkp_cap.configure(state=state_main)
        self.entry_bkp_excludes.configure(state=state_main)
        self._update_backup_preview()

    def _update_backup_preview(self) -> None:
        if not self.var_bkp_enabled.get():
            self.var_bkp_path_preview.set("Snapshots disabled.")
            return
        ws = self.workspace_dir or Path("<workspace>")
        mode = self.var_bkp_storage.get().strip() or "lapo_data"
        custom_raw = self.var_bkp_custom_dir.get().strip()
        try:
            if mode == "custom":
                root_preview = Path(custom_raw).expanduser() if custom_raw else Path("<select custom folder>")
            else:
                tmp_bkp = BackupConfig(storage_mode=mode)
                root_preview = tmp_bkp.resolve_backup_root(ws)
            self.var_bkp_path_preview.set(
                f"Layout preview: {root_preview / 'phase1' / 'backup_YYYYMMDD_HHMMSS'}"
            )
        except Exception as err:
            self.var_bkp_path_preview.set(f"Path preview error: {err}")

    def _browse_backup_dir(self) -> None:
        if self.running_mode:
            return
        path = filedialog.askdirectory(title="Select Custom Backup Directory", parent=self)
        if path:
            self.var_bkp_custom_dir.set(path)
            self._update_backup_preview()

    def _inspect_model_files_async(self) -> None:
        """Explicit user-invoked read-only `strata scan` diagnostic (never downloads/modifies files)."""
        target = filedialog.askdirectory(
            title="Select Local Model Folder to Inspect (Read-Only)",
            parent=self,
        )
        if not target:
            return
        self.btn_scan_model.configure(state="disabled")

        def _worker() -> None:
            from lapo.adapters.strata_adapter import StrataAdapter

            cfg = RuntimeConfig(workspace_dir=self.workspace_dir or Path.cwd())
            res = StrataAdapter(cfg).scan_model_files(target)

            def _show() -> None:
                if not self.winfo_exists():
                    return
                self.btn_scan_model.configure(state="normal")
                lines = [
                    f"Status: {res.get('status')} (exit={res.get('exit_code')})",
                    str(res.get("summary") or ""),
                ]
                if res.get("found"):
                    lines.append("Found: " + ", ".join(res["found"][:12]))
                if res.get("missing"):
                    lines.append("Missing: " + ", ".join(res["missing"][:12]))
                if res.get("optional"):
                    lines.append("Optional: " + ", ".join(res["optional"][:12]))
                messagebox.showinfo("Strata Model File Scan (Read-Only)", "\n".join(lines), parent=self)

            self.after(0, _show)

        threading.Thread(target=_worker, daemon=True).start()

    def _test_proxies_async(self) -> None:
        p1 = normalize_proxy_url(self.var_primary_proxy.get())
        p2 = normalize_proxy_url(self.var_fallback_proxy.get())
        if not p1 and not p2:
            self.var_proxy_status.set("No proxy configured (direct connection)")
            return
        self.btn_test_proxy.configure(state="disabled")
        self.var_proxy_status.set("Testing proxies...")

        def _worker() -> None:
            parts: List[str] = []
            if p1:
                parts.append(f"P1 {'OK' if probe_proxy_tcp(p1, timeout=1.5) else 'FAIL'}")
            if p2:
                parts.append(f"P2 {'OK' if probe_proxy_tcp(p2, timeout=1.5) else 'FAIL'}")
            summary = " | ".join(parts)

            def _apply() -> None:
                if not self.winfo_exists():
                    return
                self.btn_test_proxy.configure(state="normal")
                self.var_proxy_status.set(summary)

            self.after(0, _apply)

        threading.Thread(target=_worker, name="LAPO-SettingsProxyTest", daemon=True).start()

    def _reset_current_tab(self) -> None:
        if self.running_mode:
            return
        idx = self.notebook.index(self.notebook.select())
        if idx == 0:
            self.var_profile.set("custom")
            self.var_context.set("auto")
            self.var_compaction_pct.set("75")
            self.var_max_gen.set("32768")
            self.var_temperature.set("0.15")
            self.var_reasoning_effort.set("inherit")
            self.var_reasoning_budget.set("")
            self.var_read_timeout.set("5400")
            self.var_tool_protocol.set("auto")
            self.var_thought_watchdog.set(True)
            self.var_watchdog_chars.set("32000")
            self.var_max_compaction_chars.set("4000")
            self.var_strip_reasoning.set(True)
            self.var_compact_writes.set(True)
            self.var_write_compaction_chars.set("4000")
            self.var_inject_ast_map.set(True)
            self.var_strata_telemetry.set(True)
            self.var_unattended_auto_verify.set(True)
            self.var_auto_install_deps.set(True)
            self.var_qwen4_sampling_profile.set(False)
            self.var_max_turns.set("5000")
            self.var_max_elapsed.set("")
            self.var_max_errors.set("")
            self.var_max_same_file_edits.set("4")
            self.var_max_read_probe_streak.set("6")
            self.var_vision_max_dim.set("1280")
            self.var_vision_jpeg_quality.set("85")
            self.var_executor_req_policy.set("manual_approval")
        elif idx == 1:
            default_term = TerminalConfig()
            self.var_term_profile.set(default_term.profile)
            self.var_term_trusted_ack.set(default_term.trusted_full_access_acknowledged)
            self.var_term_shell.set(default_term.shell)
            self.var_term_timeout.set(str(default_term.command_timeout_s))
            self.var_term_redact.set(default_term.redact_secrets)
            self.var_term_locked_policy.set(default_term.locked_file_policy)
            self.txt_allowed_commands.delete("1.0", "end")
            self._refresh_terminal_state()
        elif idx == 2:
            default_bkp = BackupConfig()
            self.var_bkp_enabled.set(default_bkp.enabled)
            self.var_bkp_milestone.set(default_bkp.milestone_on_phase_end)
            self.var_bkp_periodic.set(default_bkp.periodic_enabled)
            self.var_bkp_interval_val.set(str(default_bkp.periodic_interval_value))
            self.var_bkp_interval_unit.set(default_bkp.periodic_interval_unit)
            self.var_bkp_storage.set(default_bkp.storage_mode)
            self.var_bkp_custom_dir.set("")
            self.var_bkp_max_periodic.set(str(default_bkp.max_periodic_per_phase))
            self.var_bkp_disk_warn.set(str(default_bkp.disk_warning_mb))
            self.var_bkp_max_total.set("")
            self.var_bkp_excludes.set(", ".join(DEFAULT_BACKUP_EXCLUDES))
            self._refresh_backup_state()
        elif idx == 3:
            default_laya = LayaConfig()
            self.var_laya_mode.set(default_laya.mode)
            self.var_laya_url.set(default_laya.base_url)
            self.var_laya_timeout.set(str(default_laya.timeout_s))
            self.var_laya_threads.set(str(default_laya.cpu_threads))
            self.var_laya_token.set("")
            self.var_laya_auto_start.set(default_laya.auto_start)
            self.var_laya_python.set("")
            self.var_laya_script.set("")
            self.var_laya_calibration.set("")
            self.var_laya_apply_reasoning.set(default_laya.apply_reasoning_control)
            self.var_laya_allow_certain_review.set(default_laya.allow_certain_review_effort)
            self.var_laya_apply_ps_guard.set(default_laya.apply_powershell_guard)
            self.var_laya_block_destructive.set(default_laya.block_destructive)
            self.var_laya_skip_clean_ps_post.set(default_laya.skip_clean_ps_post)
            self.var_laya_eff_simple.set(DEFAULT_EFFORT_MAP["SIMPLE"])
            self.var_laya_eff_normal.set(DEFAULT_EFFORT_MAP["NORMAL"])
            self.var_laya_eff_complex.set(DEFAULT_EFFORT_MAP["COMPLEX"])
            self.var_laya_eff_critical.set(DEFAULT_EFFORT_MAP["CRITICAL"])
            self._refresh_laya_state()
        elif idx == 4:
            self.mcp_tab.reset_defaults()
        elif idx == 5:
            self.review_tab.reset_defaults()
        elif idx == 6:
            self.team_tab.reset_defaults()

    def _collect_and_validate(self) -> Dict[str, Any]:
        pct_raw = float(self.var_compaction_pct.get().strip())
        pct_ratio = pct_raw / 100.0 if pct_raw > 1.0 else pct_raw
        max_elapsed_raw = self.var_max_elapsed.get().strip()
        max_elapsed = float(max_elapsed_raw) if max_elapsed_raw else None
        max_errors_raw = self.var_max_errors.get().strip()
        max_errors = int(max_errors_raw) if max_errors_raw else None
        same_edits_raw = self.var_max_same_file_edits.get().strip()
        same_edits = int(same_edits_raw) if same_edits_raw else 0
        probe_streak_raw = self.var_max_read_probe_streak.get().strip()
        probe_streak = int(probe_streak_raw) if probe_streak_raw else 0

        terminal_cfg = TerminalConfig(
            profile=self.var_term_profile.get().strip(),
            trusted_full_access_acknowledged=bool(self.var_term_trusted_ack.get()),
            shell=self.var_term_shell.get().strip(),
            command_timeout_s=int(self.var_term_timeout.get().strip() or "300"),
            redact_secrets=bool(self.var_term_redact.get()),
            locked_file_policy=self.var_term_locked_policy.get().strip(),
        )
        excludes_raw = self.var_bkp_excludes.get()
        excludes = [item.strip() for item in excludes_raw.replace("\n", ",").split(",") if item.strip()]
        max_total_raw = self.var_bkp_max_total.get().strip()
        max_total_mb = int(max_total_raw) if max_total_raw else None
        custom_dir_raw = self.var_bkp_custom_dir.get().strip()
        backup_cfg = BackupConfig(
            enabled=bool(self.var_bkp_enabled.get()),
            milestone_on_phase_end=bool(self.var_bkp_milestone.get()),
            periodic_enabled=bool(self.var_bkp_periodic.get()),
            periodic_interval_value=int(self.var_bkp_interval_val.get().strip() or "30"),
            periodic_interval_unit=self.var_bkp_interval_unit.get().strip(),
            storage_mode=self.var_bkp_storage.get().strip(),
            custom_backup_dir=Path(custom_dir_raw) if custom_dir_raw else None,
            max_periodic_per_phase=int(self.var_bkp_max_periodic.get().strip() or "0"),
            disk_warning_mb=int(self.var_bkp_disk_warn.get().strip() or "0"),
            max_total_mb=max_total_mb,
            exclude_patterns=excludes,
        )
        allowed_cmds = [
            line.strip()
            for line in self.txt_allowed_commands.get("1.0", "end-1c").splitlines()
            if line.strip()
        ]
        laya_cfg = LayaConfig(
            mode=self.var_laya_mode.get().strip(),
            base_url=self.var_laya_url.get().strip() or DEFAULT_LAYA_BASE_URL,
            timeout_s=float(self.var_laya_timeout.get().strip() or "8.0"),
            cpu_threads=int(self.var_laya_threads.get().strip() or "4"),
            token=self.var_laya_token.get().strip(),
            auto_start=bool(self.var_laya_auto_start.get()),
            sidecar_python=self.var_laya_python.get().strip() or None,
            sidecar_script=self.var_laya_script.get().strip() or None,
            calibration_path=self.var_laya_calibration.get().strip() or None,
            apply_reasoning_control=bool(self.var_laya_apply_reasoning.get()),
            allow_certain_review_effort=bool(self.var_laya_allow_certain_review.get()),
            apply_powershell_guard=bool(self.var_laya_apply_ps_guard.get()),
            block_destructive=bool(self.var_laya_block_destructive.get()),
            skip_clean_ps_post=bool(self.var_laya_skip_clean_ps_post.get()),
            effort_map={
                "SIMPLE": self.var_laya_eff_simple.get().strip(),
                "NORMAL": self.var_laya_eff_normal.get().strip(),
                "COMPLEX": self.var_laya_eff_complex.get().strip(),
                "CRITICAL": self.var_laya_eff_critical.get().strip(),
            },
        )
        state_cfg, mcp_cfg = self.mcp_tab.collect_configs()
        mcp_cfg = self.team_tab.apply_to_mcp_config(mcp_cfg)

        validated = RuntimeConfig(
            workspace_dir=self.workspace_dir or Path.cwd(),
            context_setting=self.var_context.get().strip() or "auto",
            compaction_threshold_pct=pct_ratio,
            max_gen_tokens=int(self.var_max_gen.get().strip() or "32768"),
            temperature=float(self.var_temperature.get().strip() or "0.15"),
            seed=(int(self.var_seed.get().strip()) if self.var_seed.get().strip() else None),
            reasoning_effort=self.var_reasoning_effort.get().strip() or None,
            reasoning_budget_tokens=_parse_optional_budget_input(self.var_reasoning_budget.get()),
            qwen4_sampling_profile=bool(self.var_qwen4_sampling_profile.get()),
            sampling_overrides=self._sampling_overrides,
            strata_qwen4_effort_opt_in=self._strata_qwen4_effort_opt_in,
            read_timeout_s=int(self.var_read_timeout.get().strip() or "5400"),
            tool_protocol=self.var_tool_protocol.get().strip() or "auto",
            thought_watchdog_enabled=bool(self.var_thought_watchdog.get()),
            thought_watchdog_max_chars=int(self.var_watchdog_chars.get().strip() or "32000"),
            max_compaction_summary_chars=int(self.var_max_compaction_chars.get().strip() or "4000"),
            strip_history_reasoning=bool(self.var_strip_reasoning.get()),
            compact_history_file_writes=bool(self.var_compact_writes.get()),
            write_compaction_min_chars=int(self.var_write_compaction_chars.get().strip() or "4000"),
            inject_ast_map_on_compaction=bool(self.var_inject_ast_map.get()),
            strata_telemetry_enabled=bool(self.var_strata_telemetry.get()),
            unattended_auto_verify=bool(self.var_unattended_auto_verify.get()),
            auto_install_deps=bool(self.var_auto_install_deps.get()),
            max_turns=int(self.var_max_turns.get().strip() or "5000"),
            max_elapsed_seconds=max_elapsed,
            max_errors=max_errors,
            max_same_file_edits=same_edits,
            max_read_probe_streak=probe_streak,
            auto_restore_locked_on_terminal=(terminal_cfg.locked_file_policy == "auto_restore"),
            vision_max_image_dim=int(self.var_vision_max_dim.get().strip() or "1280"),
            vision_jpeg_quality=int(self.var_vision_jpeg_quality.get().strip() or "85"),
            executor_request_policy=self.var_executor_req_policy.get().strip() or "manual_approval",
            primary_proxy=self.var_primary_proxy.get().strip() or None,
            fallback_proxy=self.var_fallback_proxy.get().strip() or None,
            route_api_via_proxy=bool(self.var_route_api_via_proxy.get()),
            allowed_commands=allowed_cmds,
            terminal=terminal_cfg,
            backup=backup_cfg,
            laya=laya_cfg,
            state_storage=state_cfg,
            mcp=mcp_cfg,
        )
        return {
            "profile": self.var_profile.get().strip() or "custom",
            "context_setting": validated.context_setting,
            "compaction_threshold_pct": validated.compaction_threshold_pct,
            "max_gen_tokens": validated.max_gen_tokens,
            "temperature": validated.temperature,
            "seed": validated.seed,
            "reasoning_effort": validated.reasoning_effort,
            "reasoning_budget_tokens": validated.reasoning_budget_tokens,
            "qwen4_sampling_profile": validated.qwen4_sampling_profile,
            "sampling_overrides": dict(validated.sampling_overrides) if validated.sampling_overrides else None,
            "strata_qwen4_effort_opt_in": validated.strata_qwen4_effort_opt_in,
            "read_timeout_s": validated.read_timeout_s,
            "tool_protocol": validated.tool_protocol,
            "thought_watchdog_enabled": validated.thought_watchdog_enabled,
            "thought_watchdog_max_chars": validated.thought_watchdog_max_chars,
            "max_compaction_summary_chars": validated.max_compaction_summary_chars,
            "strip_history_reasoning": validated.strip_history_reasoning,
            "compact_history_file_writes": validated.compact_history_file_writes,
            "write_compaction_min_chars": validated.write_compaction_min_chars,
            "inject_ast_map_on_compaction": validated.inject_ast_map_on_compaction,
            "strata_telemetry_enabled": validated.strata_telemetry_enabled,
            "unattended_auto_verify": validated.unattended_auto_verify,
            "auto_install_deps": validated.auto_install_deps,
            "max_turns": validated.max_turns,
            "max_elapsed_seconds": validated.max_elapsed_seconds,
            "max_errors": validated.max_errors,
            "max_same_file_edits": validated.max_same_file_edits,
            "max_read_probe_streak": validated.max_read_probe_streak,
            "auto_restore_locked_on_terminal": validated.auto_restore_locked_on_terminal,
            "vision_max_image_dim": validated.vision_max_image_dim,
            "vision_jpeg_quality": validated.vision_jpeg_quality,
            "executor_request_policy": validated.executor_request_policy,
            "primary_proxy": validated.primary_proxy,
            "fallback_proxy": validated.fallback_proxy,
            "route_api_via_proxy": validated.route_api_via_proxy,
            "allowed_commands": list(validated.allowed_commands),
            "terminal": validated.terminal,
            "backup": validated.backup,
            "laya": validated.laya,
            "state_storage": validated.state_storage,
            "mcp": validated.mcp,
            "save_project_file": bool(self.var_save_project_file.get()),
            "save_user_defaults": bool(self.var_save_user_defaults.get()),
        }

    def _on_save(self) -> None:
        try:
            collected = self._collect_and_validate()
            # Keep review_policy.json aligned if user changed State Storage in Tab 5
            if self.workspace_dir is not None and self.workspace_dir.is_dir():
                try:
                    resolved_orch = RuntimeConfig(
                        workspace_dir=self.workspace_dir,
                        state_storage=collected["state_storage"],
                    ).orchestrator_dir
                    self.review_tab.orchestrator_dir = resolved_orch
                    self.review_tab.policy_path = resolved_orch / "review_policy.json"
                except Exception:
                    pass
            if not self.review_tab.validate_and_save():
                return
            if isinstance(self.review_tab.last_saved_policy, dict):
                collected["multi_agent_review"] = dict(self.review_tab.last_saved_policy)
            self.result = collected
        except Exception as err:
            messagebox.showerror("Invalid Settings", str(err), parent=self)
            return
        self.destroy()

    def _on_cancel(self) -> None:
        self.result = None
        self.destroy()