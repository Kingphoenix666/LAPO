"""
Tab 5 of LAPO SettingsDialog: Orchestrator State Storage & Built-in MCP Server controls.
Supports decoupled State Root configuration, default MCP Access Rule selection, custom TCP port
validation, live MCP Start/Stop, custom or generated in-memory Bearer tokens, Multi-Identity
encrypted Credential Vault token management (GPT/Gemini/Admin/Custom), one-shot OS firewall
rules, and Nginx snippet export.
"""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

from lapo.config import (
    SUPPORTED_MCP_BIND_MODES,
    McpConfig,
    StateStorageConfig,
)
from lapo.mcp.credentials import CredentialStore, get_default_credential_vault_path
from lapo.mcp.firewall_helper import (
    apply_firewall_rule,
    check_port_available,
    detect_local_lan_ip,
    generate_nginx_snippet,
    plan_firewall_rule,
    validate_tcp_port,
)
from lapo.mcp.http_auth import generate_bearer_token
from lapo.mcp.identities import (
    BUILTIN_IDENTITY_TEMPLATES,
    SUPPORTED_MCP_ROLES,
    normalize_actor_id,
)
from lapo.mcp.manager import (
    McpServerManager,
    resolve_effective_bind_host,
    resolve_effective_default_rule,
)
from lapo.mcp.policies import (
    DEFAULT_MCP_RULE_NAME,
    McpRuleProfile,
    McpWorkspaceEntry,
    list_all_rule_profiles,
    normalize_identifier,
)
from lapo.mcp.registry import RegistryConflictError, read_mcp_registry_snapshot
from lapo.ui.treeview_helpers import (
    TreeviewEnhancer,
    attach_tree_scrollbars,
    bind_smart_canvas_scroll,
)


class _VaultTokenDialog(tk.Toplevel):
    """Modal dialog to create or update a Multi-Identity MCP Bearer token in CredentialStore."""

    _PRESET_ACTORS = (
        "observer:gpt",
        "observer:gemini",
        "admin",
        "executor:local",
        "external_mcp_client",
    )

    def __init__(
        self,
        parent: tk.Misc,
        *,
        current_workspace_alias: Optional[str] = None,
        initial: Optional[Dict[str, Any]] = None,
        theme_manager: Any = None,
    ) -> None:
        super().__init__(parent)
        self.title("Create / Update Multi-Identity Vault Token")
        self.resizable(False, False)
        if theme_manager is not None:
            theme_manager.style_toplevel(self)
        self.grab_set()
        self.result: Optional[Dict[str, Any]] = None
        self._current_ws_alias = current_workspace_alias
        self._show_secret = True

        src = dict(initial or {})
        init_actor = str(src.get("actor_id") or "observer:gemini")
        tpl = BUILTIN_IDENTITY_TEMPLATES.get(init_actor.lower()) or {}

        self.var_actor = tk.StringVar(value=init_actor)
        self.var_role = tk.StringVar(value=str(src.get("role") or tpl.get("role") or "observer"))
        self.var_display = tk.StringVar(value=str(src.get("display_name") or tpl.get("display_name") or ""))
        self.var_provider = tk.StringVar(value=str(src.get("provider_hint") or tpl.get("provider_hint") or ""))
        self.var_token = tk.StringVar(value=str(src.get("token") or generate_bearer_token()))
        self.var_copy_on_save = tk.BooleanVar(value=True)

        scope_choices = ["All Workspaces (Global)"]
        if current_workspace_alias:
            scope_choices.append(f"Current Workspace Only ({current_workspace_alias})")
        init_ws = src.get("allowed_workspaces") or []
        if current_workspace_alias and len(init_ws) == 1 and str(init_ws[0]).lower() == current_workspace_alias.lower():
            default_scope = scope_choices[1]
        else:
            default_scope = scope_choices[0]
        self.var_scope = tk.StringVar(value=default_scope)

        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)

        r0 = ttk.Frame(body)
        r0.pack(fill="x", pady=(0, 6))
        ttk.Label(r0, text="Actor ID / Preset:", width=20).pack(side="left")
        self.combo_actor = ttk.Combobox(
            r0,
            textvariable=self.var_actor,
            values=self._PRESET_ACTORS,
            width=30,
        )
        self.combo_actor.pack(side="left", fill="x", expand=True)
        self.combo_actor.bind("<<ComboboxSelected>>", self._on_actor_preset_selected)

        r1 = ttk.Frame(body)
        r1.pack(fill="x", pady=(0, 6))
        ttk.Label(r1, text="Role:", width=20).pack(side="left")
        self.combo_role = ttk.Combobox(
            r1,
            textvariable=self.var_role,
            values=SUPPORTED_MCP_ROLES,
            state="readonly",
            width=22,
        )
        self.combo_role.pack(side="left", padx=(0, 10))
        ttk.Label(r1, text="Provider:").pack(side="left", padx=(0, 4))
        ttk.Entry(r1, textvariable=self.var_provider, width=14).pack(side="left", fill="x", expand=True)

        r2 = ttk.Frame(body)
        r2.pack(fill="x", pady=(0, 6))
        ttk.Label(r2, text="Display Name:", width=20).pack(side="left")
        ttk.Entry(r2, textvariable=self.var_display, width=36).pack(side="left", fill="x", expand=True)

        r3 = ttk.Frame(body)
        r3.pack(fill="x", pady=(0, 6))
        ttk.Label(r3, text="Workspace Scope:", width=20).pack(side="left")
        ttk.Combobox(
            r3,
            textvariable=self.var_scope,
            values=scope_choices,
            state="readonly",
            width=36,
        ).pack(side="left", fill="x", expand=True)

        r4 = ttk.Frame(body)
        r4.pack(fill="x", pady=(0, 6))
        ttk.Label(r4, text="Bearer Token:", width=20).pack(side="left")
        self.entry_tok = ttk.Entry(r4, textvariable=self.var_token, width=34)
        self.entry_tok.pack(side="left", fill="x", expand=True, padx=(0, 4))
        ttk.Button(r4, text="Hide/Show", command=self._toggle_secret).pack(side="left", padx=(0, 4))
        ttk.Button(r4, text="Generate", command=self._regen_token).pack(side="left")

        r5 = ttk.Frame(body)
        r5.pack(fill="x", pady=(2, 8))
        ttk.Checkbutton(
            r5,
            text="Copy Endpoint + Authorization header to clipboard on save",
            variable=self.var_copy_on_save,
        ).pack(side="left")

        ttk.Label(
            body,
            text=(
                "Note: 'observer' identities can read code/activity and participate in Multi-Agent Review, "
                "but are hard-blocked from file writes or terminal execution regardless of workspace rule."
            ),
            style="Muted.TLabel",
            wraplength=500,
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

        btns = ttk.Frame(body)
        btns.pack(fill="x")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Save to Vault", style="Accent.TButton", command=self._on_ok).pack(side="right")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.update_idletasks()
        try:
            px = parent.winfo_rootx() + max(20, (parent.winfo_width() - self.winfo_width()) // 2)
            py = parent.winfo_rooty() + max(20, (parent.winfo_height() - self.winfo_height()) // 2)
            self.geometry(f"+{px}+{py}")
        except Exception:
            pass

    def _on_actor_preset_selected(self, _event: object = None) -> None:
        key = self.var_actor.get().strip().lower()
        tpl = BUILTIN_IDENTITY_TEMPLATES.get(key)
        if tpl:
            self.var_role.set(str(tpl.get("role") or "observer"))
            self.var_display.set(str(tpl.get("display_name") or ""))
            self.var_provider.set(str(tpl.get("provider_hint") or ""))

    def _toggle_secret(self) -> None:
        self._show_secret = not self._show_secret
        self.entry_tok.configure(show="" if self._show_secret else "\u2022")

    def _regen_token(self) -> None:
        self.var_token.set(generate_bearer_token())

    def _on_ok(self) -> None:
        raw_actor = self.var_actor.get().strip()
        if not raw_actor:
            messagebox.showerror("Invalid Actor ID", "Enter an Actor ID (e.g. observer:gpt, observer:gemini, admin).", parent=self)
            return
        try:
            actor_id = normalize_actor_id(raw_actor)
        except Exception as err:
            messagebox.showerror("Invalid Actor ID", str(err), parent=self)
            return

        token = self.var_token.get().strip()
        if not token or any(ch.isspace() for ch in token):
            messagebox.showerror("Invalid Token", "Bearer token must be non-empty and contain no spaces.", parent=self)
            return

        scope_val = self.var_scope.get().strip()
        allowed_ws: List[str] = []
        if self._current_ws_alias and scope_val.startswith("Current Workspace Only"):
            allowed_ws = [self._current_ws_alias]

        self.result = {
            "actor_id": actor_id,
            "role": (self.var_role.get() or "observer").strip().lower(),
            "display_name": self.var_display.get().strip() or actor_id,
            "provider_hint": self.var_provider.get().strip().lower(),
            "allowed_workspaces": allowed_ws,
            "token": token,
            "copy_on_save": bool(self.var_copy_on_save.get()),
        }
        self.destroy()


class McpSettingsTab:
    """Encapsulates variables, layout, validation, and live actions for the MCP & State tab."""

    def __init__(
        self,
        dialog: tk.Toplevel,
        initial_state: Dict[str, Any],
        *,
        workspace_dir: Optional[Path] = None,
        mcp_manager: Optional[McpServerManager] = None,
        running_mode: bool = False,
        theme_manager: Any = None,
        credential_vault_path: Optional[Path] = None,
    ) -> None:
        self.dialog = dialog
        self.workspace_dir = workspace_dir
        self.mcp_manager = mcp_manager
        self.running_mode = bool(running_mode)
        self.theme_manager = theme_manager
        self._credential_vault_path = credential_vault_path
        self._show_token = False

        # --- State Storage Variables ---
        st_raw = initial_state.get("state_storage")
        st_cfg = (
            st_raw
            if isinstance(st_raw, StateStorageConfig)
            else StateStorageConfig.from_dict(st_raw if isinstance(st_raw, dict) else None)
        )
        self.var_state_mode = tk.StringVar(value=st_cfg.storage_mode)
        self.var_state_custom_dir = tk.StringVar(
            value=str(st_cfg.custom_state_dir) if st_cfg.custom_state_dir else ""
        )
        self.var_state_preview = tk.StringVar(value="")

        # --- MCP Server Variables ---
        mcp_raw = initial_state.get("mcp")
        mcp_cfg = (
            mcp_raw
            if isinstance(mcp_raw, McpConfig)
            else McpConfig.from_dict(mcp_raw if isinstance(mcp_raw, dict) else None)
        )
        self._existing_workspaces: List[McpWorkspaceEntry] = list(mcp_cfg.workspaces or [])
        self._existing_custom_rules: Dict[str, McpRuleProfile] = dict(mcp_cfg.custom_rules or {})

        eff_rule = resolve_effective_default_rule(mcp_cfg)
        self.var_mcp_enabled = tk.BooleanVar(value=mcp_cfg.enabled)
        self.var_mcp_bind_mode = tk.StringVar(value=mcp_cfg.bind_mode)
        self.var_mcp_host = tk.StringVar(value=mcp_cfg.host)
        self.var_mcp_port = tk.StringVar(value=str(mcp_cfg.port))
        self.var_mcp_path = tk.StringVar(value=mcp_cfg.path)
        self.var_mcp_default_rule = tk.StringVar(value=eff_rule)
        self.var_mcp_rule_desc = tk.StringVar(value="")
        self.var_mcp_allow_checks = tk.BooleanVar(value=mcp_cfg.allow_checks or eff_rule != "read_only")
        self.var_mcp_stateless = tk.BooleanVar(value=mcp_cfg.stateless_http)
        self.var_mcp_local_auto_admin = tk.BooleanVar(value=bool(getattr(mcp_cfg, "local_owner_auto_admin", True)))
        self.var_mcp_allowed_hosts = tk.StringVar(value=", ".join(mcp_cfg.allowed_hosts))
        self.var_mcp_allowed_ips = tk.StringVar(value=", ".join(mcp_cfg.allowed_client_ips))
        self.var_mcp_status = tk.StringVar(value="Server: Stopped")
        self.var_mcp_token = tk.StringVar(
            value=self.mcp_manager.auth_token if self.mcp_manager is not None else ""
        )
        self.var_vault_info = tk.StringVar(value="")

        self._vault_records: Dict[str, Dict[str, Any]] = {}
        self.tree_vault: Optional[ttk.Treeview] = None
        self.tree_workspaces: Optional[ttk.Treeview] = None
        self.var_ws_info = tk.StringVar(value="")
        self._registry_revision: Optional[str] = None
        self._registry_watch_after_id: Optional[str] = None
        self._registry_last_mtime_ns: Optional[int] = None
        self._canvas: Optional[tk.Canvas] = None
        self._merge_registry_workspaces()

    def _get_credential_store(self) -> CredentialStore:
        vault_path = self._credential_vault_path or get_default_credential_vault_path()
        forbidden = [self.workspace_dir] if self.workspace_dir is not None else []
        return CredentialStore(vault_path, forbidden_workspace_dirs=forbidden)

    def _current_workspace_alias(self) -> Optional[str]:
        if self.workspace_dir is None:
            return None
        return normalize_identifier(self.workspace_dir.name or "default", fallback="default").lower()

    def build(self, parent: ttk.Frame) -> None:
        # Scrollable container so all 4 sections fit cleanly on any window height
        bg_color = None
        try:
            bg_color = ttk.Style(parent).lookup("Panel.TFrame", "background")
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
        self._canvas = canvas

        content = ttk.Frame(canvas, style="Panel.TFrame")
        win_id = canvas.create_window((0, 0), window=content, anchor="nw")

        def _sync_scrollregion(_event: object = None) -> None:
            try:
                canvas.configure(scrollregion=canvas.bbox("all"))
            except Exception:
                pass

        def _sync_width(event: tk.Event) -> None:  # type: ignore[type-arg]
            try:
                canvas.itemconfigure(win_id, width=max(200, int(event.width) - 2))
            except Exception:
                pass

        content.bind("<Configure>", _sync_scrollregion)
        canvas.bind("<Configure>", _sync_width)
        self._refresh_scroll = bind_smart_canvas_scroll(canvas, content, extra_roots=(vbar,))

        # 1. Orchestrator State Storage Section
        f_state = ttk.LabelFrame(
            content,
            text=" Orchestrator State Storage (Clean Workspace Decoupling) ",
            padding=8,
        )
        f_state.pack(fill="x", pady=(0, 8))

        self.rb_state_lapo = ttk.Radiobutton(
            f_state,
            text="LAPO Data Folder (outside workspace — keeps Git & project root clean; auto-detects legacy .orchestrator)",
            value="lapo_data",
            variable=self.var_state_mode,
            command=self.refresh_state,
        )
        self.rb_state_lapo.pack(anchor="w", pady=1)

        self.rb_state_ws = ttk.Radiobutton(
            f_state,
            text="Inside Workspace (<workspace>/.orchestrator/ — legacy portable mode)",
            value="workspace",
            variable=self.var_state_mode,
            command=self.refresh_state,
        )
        self.rb_state_ws.pack(anchor="w", pady=1)

        s_row = ttk.Frame(f_state, style="Panel.TFrame")
        s_row.pack(fill="x", pady=(2, 4))
        self.rb_state_custom = ttk.Radiobutton(
            s_row,
            text="Custom State Folder:",
            value="custom",
            variable=self.var_state_mode,
            command=self.refresh_state,
        )
        self.rb_state_custom.pack(side="left", padx=(0, 6))
        self.entry_state_custom = ttk.Entry(s_row, textvariable=self.var_state_custom_dir)
        self.entry_state_custom.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.btn_state_browse = ttk.Button(s_row, text="Browse", command=self._browse_state_dir)
        self.btn_state_browse.pack(side="left")

        ttk.Label(f_state, textvariable=self.var_state_preview, style="Muted.TLabel").pack(
            anchor="w", pady=(2, 0)
        )
        self.var_state_custom_dir.trace_add("write", lambda *_: self._update_state_preview())

        # 2. Built-in MCP Server Configuration
        f_mcp = ttk.LabelFrame(
            content,
            text=" Built-in MCP Server (Streamable HTTP — Isolated .venv_mcp) ",
            padding=8,
        )
        f_mcp.pack(fill="x", pady=(0, 8))

        r0 = ttk.Frame(f_mcp, style="Panel.TFrame")
        r0.pack(fill="x", pady=(0, 6))
        ttk.Label(r0, text="Bind Mode:").pack(side="left")
        self.combo_bind = ttk.Combobox(
            r0,
            textvariable=self.var_mcp_bind_mode,
            values=SUPPORTED_MCP_BIND_MODES,
            state="readonly",
            width=11,
        )
        self.combo_bind.pack(side="left", padx=(4, 10))
        self.combo_bind.bind("<<ComboboxSelected>>", self._on_bind_mode_changed)

        ttk.Label(r0, text="Host:").pack(side="left")
        self.entry_mcp_host = ttk.Entry(r0, textvariable=self.var_mcp_host, width=16)
        self.entry_mcp_host.pack(side="left", padx=(4, 10))

        ttk.Label(r0, text="Port:").pack(side="left")
        self.entry_mcp_port = ttk.Entry(r0, textvariable=self.var_mcp_port, width=7)
        self.entry_mcp_port.pack(side="left", padx=(4, 6))

        ttk.Button(r0, text="Check Port", command=self._check_port_click).pack(side="left", padx=(0, 10))

        ttk.Label(r0, text="Path:").pack(side="left")
        ttk.Entry(r0, textvariable=self.var_mcp_path, width=10).pack(side="left", padx=(4, 0))

        r_rule = ttk.Frame(f_mcp, style="Panel.TFrame")
        r_rule.pack(fill="x", pady=(0, 6))
        ttk.Label(r_rule, text="Workspace Access Rule:").pack(side="left")
        rule_names = list(list_all_rule_profiles(self._existing_custom_rules).keys())
        self.combo_default_rule = ttk.Combobox(
            r_rule,
            textvariable=self.var_mcp_default_rule,
            values=rule_names,
            state="readonly",
            width=24,
        )
        self.combo_default_rule.pack(side="left", padx=(6, 10))
        self.combo_default_rule.bind("<<ComboboxSelected>>", self._on_default_rule_changed)
        ttk.Label(r_rule, textvariable=self.var_mcp_rule_desc, style="Muted.TLabel").pack(
            side="left", fill="x", expand=True
        )

        r1 = ttk.Frame(f_mcp, style="Panel.TFrame")
        r1.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(
            r1,
            text="Allow phase-configured verification checks (lapo_run_checks)",
            variable=self.var_mcp_allow_checks,
            command=self._on_allow_checks_toggled,
        ).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(
            r1,
            text="Stateless HTTP (for proxies/load balancers)",
            variable=self.var_mcp_stateless,
        ).pack(side="left")

        r1b = ttk.Frame(f_mcp, style="Panel.TFrame")
        r1b.pack(fill="x", pady=(0, 6))
        ttk.Checkbutton(
            r1b,
            text="Local Owner Auto-Admin (this PC: 127.0.0.1 / ::1 / local LAN IP — no manual token needed; remote & observer tokens remain strict)",
            variable=self.var_mcp_local_auto_admin,
        ).pack(side="left")

        r2 = ttk.Frame(f_mcp, style="Panel.TFrame")
        r2.pack(fill="x", pady=(0, 4))
        ttk.Label(r2, text="Allowed External Hosts (DDNS):", width=30).pack(side="left")
        ttk.Entry(r2, textvariable=self.var_mcp_allowed_hosts).pack(side="left", fill="x", expand=True)

        r3 = ttk.Frame(f_mcp, style="Panel.TFrame")
        r3.pack(fill="x", pady=(0, 4))
        ttk.Label(r3, text="Allowed Peer IPs (comma-sep):", width=30).pack(side="left")
        ttk.Entry(r3, textvariable=self.var_mcp_allowed_ips).pack(side="left", fill="x", expand=True)

        # 3. Live Controls, Legacy Token & OS Firewall
        f_live = ttk.LabelFrame(content, text=" Live Server Control, Legacy Auth Token & OS Firewall ", padding=8)
        f_live.pack(fill="x", pady=(0, 8))

        c0 = ttk.Frame(f_live, style="Panel.TFrame")
        c0.pack(fill="x", pady=(0, 6))
        ttk.Label(c0, textvariable=self.var_mcp_status, font=("Segoe UI", 9, "bold")).pack(
            side="left", fill="x", expand=True
        )
        self.btn_mcp_start = ttk.Button(
            c0, text="Start Server", style="Success.TButton", command=self._start_server
        )
        self.btn_mcp_start.pack(side="left", padx=(4, 4))
        self.btn_mcp_stop = ttk.Button(
            c0, text="Stop Server", style="Danger.TButton", command=self._stop_server
        )
        self.btn_mcp_stop.pack(side="left", padx=(0, 4))
        self.btn_mcp_health = ttk.Button(c0, text="Test /healthz", command=self._test_health_async)
        self.btn_mcp_health.pack(side="left")

        c1 = ttk.Frame(f_live, style="Panel.TFrame")
        c1.pack(fill="x", pady=(0, 6))
        ttk.Label(c1, text="Server Token (Persisted Encrypted):").pack(side="left", padx=(0, 6))
        self.entry_mcp_token = ttk.Entry(c1, textvariable=self.var_mcp_token, show="\u2022")
        self.entry_mcp_token.pack(side="left", fill="x", expand=True, padx=(0, 6))
        ttk.Button(c1, text="Show/Hide", command=self._toggle_token_visibility).pack(side="left", padx=(0, 4))
        ttk.Button(c1, text="Copy Endpoint + Token", command=self._copy_connection_info).pack(
            side="left", padx=(0, 4)
        )
        ttk.Button(c1, text="Rotate Token", command=self._rotate_token).pack(side="left")

        c2 = ttk.Frame(f_live, style="Panel.TFrame")
        c2.pack(fill="x")
        ttk.Button(
            c2, text="Open OS Firewall Port (One-Shot)", command=lambda: self._apply_firewall("allow")
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            c2, text="Remove Firewall Rule", command=lambda: self._apply_firewall("remove")
        ).pack(side="left", padx=(0, 6))
        ttk.Button(c2, text="Copy Nginx Snippet", command=self._copy_nginx_snippet).pack(side="left")

        ttk.Label(
            f_live,
            text=(
                "Security: Server token is encrypted via OS DPAPI/0600 outside workspaces and persists across restarts "
                "(only changes if you click Rotate Token). Local VS Code on 127.0.0.1 auto-authenticates as Admin when "
                "'Local Owner Auto-Admin' is checked; external models/clients still require their Vault tokens."
            ),
            style="Muted.TLabel",
            wraplength=740,
            justify="left",
        ).pack(anchor="w", pady=(6, 0))

        # 4. Multi-Identity Encrypted Credential Vault Tokens
        f_vault = ttk.LabelFrame(
            content,
            text=" Multi-Identity Vault Tokens (Observer / Admin / Multi-Model Auth) ",
            padding=8,
        )
        f_vault.pack(fill="x", pady=(0, 4))

        tree_wrap = ttk.Frame(f_vault, style="Panel.TFrame")
        tree_wrap.pack(fill="x", pady=(0, 6))
        cols = ("actor_id", "role", "scope", "status", "fingerprint")
        self.tree_vault = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=4, selectmode="browse")
        self.tree_vault.heading("actor_id", text="Actor ID")
        self.tree_vault.heading("role", text="Role")
        self.tree_vault.heading("scope", text="Workspace Scope")
        self.tree_vault.heading("status", text="Status")
        self.tree_vault.heading("fingerprint", text="Fingerprint")
        self.tree_vault.column("actor_id", width=165, anchor="w")
        self.tree_vault.column("role", width=110, anchor="w")
        self.tree_vault.column("scope", width=155, anchor="w")
        self.tree_vault.column("status", width=80, anchor="center")
        self.tree_vault.column("fingerprint", width=155, anchor="w")
        attach_tree_scrollbars(tree_wrap, self.tree_vault)
        self._vault_tree_enhancer = TreeviewEnhancer(self.tree_vault, theme_manager=self.theme_manager)

        v_btns = ttk.Frame(f_vault, style="Panel.TFrame")
        v_btns.pack(fill="x", pady=(0, 4))
        ttk.Button(
            v_btns,
            text="Create / Update Token",
            style="Accent.TButton",
            command=self._vault_create_or_update,
        ).pack(side="left", padx=(0, 6))
        ttk.Button(
            v_btns, text="Copy Endpoint + Token", command=self._vault_copy_selected
        ).pack(side="left", padx=(0, 6))
        ttk.Button(v_btns, text="Rotate", command=self._vault_rotate_selected).pack(side="left", padx=(0, 6))
        ttk.Button(v_btns, text="Revoke", command=self._vault_revoke_selected).pack(side="left", padx=(0, 6))
        ttk.Button(v_btns, text="Delete", command=self._vault_delete_selected).pack(side="left", padx=(0, 6))
        ttk.Button(v_btns, text="Refresh", command=self._refresh_vault_list).pack(side="right")

        ttk.Label(
            f_vault,
            textvariable=self.var_vault_info,
            style="Muted.TLabel",
            wraplength=740,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        # 5. Multi-Workspace Live Registry (Simultaneous Folders + Hot-Reload)
        f_ws = ttk.LabelFrame(
            content,
            text=" Registered MCP Workspaces (Multi-Folder Simultaneous Access — Hot-Reload) ",
            padding=8,
        )
        f_ws.pack(fill="x", pady=(8, 4))

        ws_tree_wrap = ttk.Frame(f_ws, style="Panel.TFrame")
        ws_tree_wrap.pack(fill="x", pady=(0, 6))
        ws_cols = ("alias", "rule", "status", "default", "path")
        self.tree_workspaces = ttk.Treeview(
            ws_tree_wrap, columns=ws_cols, show="headings", height=4, selectmode="browse"
        )
        self.tree_workspaces.heading("alias", text="Alias")
        self.tree_workspaces.heading("rule", text="Access Rule")
        self.tree_workspaces.heading("status", text="Status")
        self.tree_workspaces.heading("default", text="Default")
        self.tree_workspaces.heading("path", text="Folder Path")
        self.tree_workspaces.column("alias", width=130, anchor="w")
        self.tree_workspaces.column("rule", width=145, anchor="w")
        self.tree_workspaces.column("status", width=70, anchor="center")
        self.tree_workspaces.column("default", width=65, anchor="center")
        self.tree_workspaces.column("path", width=280, anchor="w")
        attach_tree_scrollbars(ws_tree_wrap, self.tree_workspaces)
        self._ws_tree_enhancer = TreeviewEnhancer(self.tree_workspaces, theme_manager=self.theme_manager)

        ws_btns = ttk.Frame(f_ws, style="Panel.TFrame")
        ws_btns.pack(fill="x", pady=(0, 4))
        ttk.Button(
            ws_btns, text="Add Folder...", style="Accent.TButton", command=self._ws_add_folder
        ).pack(side="left", padx=(0, 6))
        ttk.Button(ws_btns, text="Change Rule", command=self._ws_change_rule).pack(side="left", padx=(0, 6))
        ttk.Button(ws_btns, text="Toggle Enabled", command=self._ws_toggle_enabled).pack(side="left", padx=(0, 6))
        ttk.Button(ws_btns, text="Set Default", command=self._ws_set_default).pack(side="left", padx=(0, 6))
        ttk.Button(ws_btns, text="Remove", command=self._ws_remove_selected).pack(side="left", padx=(0, 6))
        ttk.Button(ws_btns, text="Refresh", command=self._ws_reload_from_disk).pack(side="right")

        ttk.Label(
            f_ws,
            textvariable=self.var_ws_info,
            style="Muted.TLabel",
            wraplength=740,
            justify="left",
        ).pack(anchor="w", pady=(2, 0))

        self._update_rule_description()
        self._refresh_vault_list()
        self._refresh_workspace_list()
        self.refresh_state()
        self._refresh_scroll()
        self._start_registry_watcher()

    def apply_running_mode_locks(self) -> None:
        for w in (
            self.rb_state_lapo,
            self.rb_state_ws,
            self.rb_state_custom,
            self.entry_state_custom,
            self.btn_state_browse,
        ):
            try:
                w.configure(state="disabled")
            except Exception:
                pass

    def refresh_state(self) -> None:
        st_mode = (self.var_state_mode.get() or "lapo_data").strip()
        custom_ok = st_mode == "custom" and not self.running_mode
        self.entry_state_custom.configure(state="normal" if custom_ok else "disabled")
        self.btn_state_browse.configure(state="normal" if custom_ok else "disabled")
        self._update_state_preview()

        bind_mode = (self.var_mcp_bind_mode.get() or "loopback").strip()
        self.entry_mcp_host.configure(state="disabled" if bind_mode == "loopback" else "normal")
        self._update_rule_description()
        self._refresh_live_status()

    def _update_rule_description(self) -> None:
        rule_key = (self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower()
        all_rules = list_all_rule_profiles(self._existing_custom_rules)
        prof = all_rules.get(rule_key)
        if prof is not None:
            self.var_mcp_rule_desc.set(f"{prof.label} — {prof.summary_badge()}")
        else:
            self.var_mcp_rule_desc.set(rule_key)

    def _on_default_rule_changed(self, _event: object = None) -> None:
        rule_key = (self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower()
        if rule_key == "read_only":
            self.var_mcp_allow_checks.set(False)
        else:
            self.var_mcp_allow_checks.set(True)
        self._update_rule_description()

    def _on_allow_checks_toggled(self) -> None:
        allow = bool(self.var_mcp_allow_checks.get())
        cur = (self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower()
        if allow and cur == "read_only":
            self.var_mcp_default_rule.set("read_only_plus_checks")
        elif not allow and cur == "read_only_plus_checks":
            self.var_mcp_default_rule.set("read_only")
        self._update_rule_description()

    def _on_bind_mode_changed(self, _event: object = None) -> None:
        mode = (self.var_mcp_bind_mode.get() or "loopback").strip()
        if mode == "loopback":
            self.var_mcp_host.set("127.0.0.1")
        elif mode == "lan":
            cur = self.var_mcp_host.get().strip()
            if not cur or cur in ("127.0.0.1", "localhost", "::1"):
                self.var_mcp_host.set(detect_local_lan_ip())
        self.refresh_state()

    def _update_state_preview(self) -> None:
        ws = self.workspace_dir or Path("<workspace>")
        mode = (self.var_state_mode.get() or "lapo_data").strip()
        raw_custom = self.var_state_custom_dir.get().strip()
        try:
            if mode == "custom":
                preview = Path(raw_custom).expanduser() if raw_custom else Path("<select custom folder>")
            else:
                tmp = StateStorageConfig(storage_mode=mode)
                preview = tmp.resolve_state_root(ws)
            self.var_state_preview.set(f"Resolved State Root: {preview}")
        except Exception as err:
            self.var_state_preview.set(f"State path error: {err}")

    def _browse_state_dir(self) -> None:
        if self.running_mode:
            return
        chosen = filedialog.askdirectory(title="Select Custom LAPO State Directory", parent=self.dialog)
        if chosen:
            self.var_state_custom_dir.set(chosen)
            self._update_state_preview()

    def _refresh_live_status(self) -> None:
        if self.mcp_manager is None:
            self.var_mcp_status.set("Server: Manager unavailable")
            self.btn_mcp_start.configure(state="disabled")
            self.btn_mcp_stop.configure(state="disabled")
            return
        st = self.mcp_manager.status()
        if st.running:
            self.var_mcp_status.set(f"Running (PID {st.pid}) — {st.endpoint_url}")
            self.btn_mcp_start.configure(text="Restart Server", state="normal")
            self.btn_mcp_stop.configure(state="normal")
        else:
            py_hint = "ready" if st.python_path else ".venv_mcp not found"
            self.var_mcp_status.set(f"Stopped ({py_hint})")
            self.btn_mcp_start.configure(text="Start Server", state="normal")
            self.btn_mcp_stop.configure(state="disabled")

    def _toggle_token_visibility(self) -> None:
        self._show_token = not self._show_token
        self.entry_mcp_token.configure(show="" if self._show_token else "\u2022")

    def _sync_token_to_manager(self) -> str:
        if self.mcp_manager is None:
            raise RuntimeError("MCP Server manager is not available.")
        raw_tok = self.var_mcp_token.get().strip()
        return self.mcp_manager.set_auth_token(raw_tok, restart_if_running=False)

    def _parse_csv(self, raw: str) -> List[str]:
        return [item.strip() for item in (raw or "").replace("\n", ",").split(",") if item.strip()]

    def collect_configs(self) -> tuple[StateStorageConfig, McpConfig]:
        custom_st = self.var_state_custom_dir.get().strip()
        state_cfg = StateStorageConfig(
            storage_mode=(self.var_state_mode.get() or "lapo_data").strip(),
            custom_state_dir=Path(custom_st) if custom_st else None,
        )
        port = validate_tcp_port(int(self.var_mcp_port.get().strip() or "8765"))
        default_rule = (self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower()
        mcp_cfg = McpConfig(
            enabled=bool(self.var_mcp_enabled.get()),
            transport="streamable-http",
            bind_mode=(self.var_mcp_bind_mode.get() or "loopback").strip(),
            host=(self.var_mcp_host.get() or "127.0.0.1").strip(),
            port=port,
            path=(self.var_mcp_path.get() or "/mcp").strip(),
            allow_checks=bool(self.var_mcp_allow_checks.get()),
            stateless_http=bool(self.var_mcp_stateless.get()),
            local_owner_auto_admin=bool(self.var_mcp_local_auto_admin.get()),
            allowed_hosts=self._parse_csv(self.var_mcp_allowed_hosts.get()),
            allowed_client_ips=self._parse_csv(self.var_mcp_allowed_ips.get()),
            default_rule=default_rule,
            workspaces=list(self._existing_workspaces),
            custom_rules=dict(self._existing_custom_rules),
        )
        return state_cfg, mcp_cfg

    def reset_defaults(self) -> None:
        st_def = StateStorageConfig()
        mcp_def = McpConfig()
        self.var_state_mode.set(st_def.storage_mode)
        self.var_state_custom_dir.set("")
        self.var_mcp_enabled.set(mcp_def.enabled)
        self.var_mcp_bind_mode.set(mcp_def.bind_mode)
        self.var_mcp_host.set(mcp_def.host)
        self.var_mcp_port.set(str(mcp_def.port))
        self.var_mcp_path.set(mcp_def.path)
        self.var_mcp_default_rule.set(mcp_def.default_rule)
        self.var_mcp_allow_checks.set(mcp_def.allow_checks)
        self.var_mcp_stateless.set(mcp_def.stateless_http)
        self.var_mcp_local_auto_admin.set(mcp_def.local_owner_auto_admin)
        self.var_mcp_allowed_hosts.set("")
        self.var_mcp_allowed_ips.set("")
        self.refresh_state()

    def _format_endpoint_payload(self, token: str, *, actor_id: Optional[str] = None) -> str:
        local_endpoint = ""
        ext_endpoint = ""
        try:
            _, mcp_cfg = self.collect_configs()
            host = resolve_effective_bind_host(mcp_cfg)
            local_endpoint = f"http://{host}:{mcp_cfg.port}{mcp_cfg.path}"
            ext_hosts = mcp_cfg.allowed_hosts
            if ext_hosts:
                ext_endpoint = f"https://{ext_hosts[0]}{mcp_cfg.path}"
        except Exception:
            if self.mcp_manager is not None:
                local_endpoint = self.mcp_manager.status().endpoint_url

        lines: List[str] = []
        if actor_id:
            lines.append(f"Actor ID: {actor_id}")
        if ext_endpoint:
            lines.append(f"External: {ext_endpoint}")
        if local_endpoint:
            lines.append(f"Endpoint: {local_endpoint}")
        lines.append(f"Header:   Authorization: Bearer {token}")
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------
    # Multi-Identity Vault Token Actions
    # ------------------------------------------------------------------
    def _refresh_vault_list(self) -> None:
        if self.tree_vault is None:
            return
        for iid in self.tree_vault.get_children():
            self.tree_vault.delete(iid)
        self._vault_records.clear()

        try:
            store = self._get_credential_store()
            records = store.list_records("mcp_tokens", include_revoked=True)
            active_count = 0
            for rec in records:
                kid = str(rec.get("key_id") or "")
                meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
                actor_id = str(meta.get("actor_id") or kid)
                role = str(meta.get("role") or "observer")
                ws_list = meta.get("allowed_workspaces") or []
                scope = ", ".join(str(w) for w in ws_list) if ws_list else "All Workspaces"
                revoked = bool(rec.get("revoked", False))
                enabled = bool(meta.get("enabled", True))
                if revoked:
                    status = "Revoked"
                elif not enabled:
                    status = "Disabled"
                else:
                    status = "Active"
                    active_count += 1
                fp = str(rec.get("fingerprint") or "")
                self._vault_records[kid] = rec
                self.tree_vault.insert("", "end", iid=kid, values=(actor_id, role, scope, status, fp))

            if hasattr(self, "_vault_tree_enhancer") and self._vault_tree_enhancer is not None:
                self._vault_tree_enhancer.reapply_zebra_tags()
            self.var_vault_info.set(
                f"Vault: {store.store_path} ({store.backend}, {active_count} active token(s)) — "
                "Hot-reloads automatically; click Restart Server once after creating your first Observer token to activate Review Room tools."
            )
        except Exception as err:
            self.var_vault_info.set(f"Vault unavailable: {err}")

    def _selected_vault_key(self) -> Optional[str]:
        if self.tree_vault is None:
            return None
        sel = self.tree_vault.selection()
        return str(sel[0]) if sel else None

    def _vault_create_or_update(self) -> None:
        initial: Optional[Dict[str, Any]] = None
        sel_key = self._selected_vault_key()
        if sel_key and sel_key in self._vault_records:
            rec = self._vault_records[sel_key]
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
            initial = {
                "actor_id": meta.get("actor_id") or sel_key,
                "role": meta.get("role") or "observer",
                "display_name": meta.get("display_name") or "",
                "provider_hint": meta.get("provider_hint") or "",
                "allowed_workspaces": list(meta.get("allowed_workspaces") or []),
            }

        dlg = _VaultTokenDialog(
            self.dialog,
            current_workspace_alias=self._current_workspace_alias(),
            initial=initial,
            theme_manager=self.theme_manager,
        )
        self.dialog.wait_window(dlg)
        if not dlg.result:
            return

        res = dlg.result
        try:
            store = self._get_credential_store()
            was_empty = len(store.list_records("mcp_tokens", include_revoked=False)) == 0
            store.set_secret(
                "mcp_tokens",
                res["actor_id"],
                res["token"],
                metadata={
                    "actor_id": res["actor_id"],
                    "role": res["role"],
                    "display_name": res["display_name"],
                    "provider_hint": res["provider_hint"],
                    "allowed_workspaces": list(res["allowed_workspaces"]),
                    "enabled": True,
                },
                actor="gui_admin",
            )
            self._refresh_vault_list()
            if res.get("copy_on_save"):
                payload = self._format_endpoint_payload(res["token"], actor_id=res["actor_id"])
                self.dialog.clipboard_clear()
                self.dialog.clipboard_append(payload)
            extra_hint = (
                "\n\nThis is your first Vault token: click 'Restart Server' once so the running MCP server activates Review Room tools."
                if was_empty and self.mcp_manager is not None and self.mcp_manager.is_running()
                else ""
            )
            copied_hint = " Endpoint + Bearer header copied to clipboard." if res.get("copy_on_save") else ""
            messagebox.showinfo(
                "Vault Token Saved",
                f"Saved encrypted token for '{res['actor_id']}' (role={res['role']}).{copied_hint}{extra_hint}",
                parent=self.dialog,
            )
        except Exception as err:
            messagebox.showerror("Vault Save Error", str(err), parent=self.dialog)

    def _vault_copy_selected(self) -> None:
        kid = self._selected_vault_key()
        if not kid:
            messagebox.showwarning("Select Token", "Select an identity row in the Vault table first.", parent=self.dialog)
            return
        try:
            store = self._get_credential_store()
            tok = store.get_secret("mcp_tokens", kid)
            if not tok:
                messagebox.showwarning(
                    "Token Unavailable",
                    f"Token '{kid}' is revoked or has no active secret. Use 'Create / Update Token' or 'Rotate' to issue a new one.",
                    parent=self.dialog,
                )
                return
            payload = self._format_endpoint_payload(tok, actor_id=kid)
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(payload)
            messagebox.showinfo("Copied", f"Endpoint and Bearer header for '{kid}' copied to clipboard.", parent=self.dialog)
        except Exception as err:
            messagebox.showerror("Copy Token Error", str(err), parent=self.dialog)

    def _vault_rotate_selected(self) -> None:
        kid = self._selected_vault_key()
        if not kid:
            messagebox.showwarning("Select Token", "Select an identity row in the Vault table first.", parent=self.dialog)
            return
        if not messagebox.askyesno(
            "Rotate Vault Token",
            f"Generate a new 256-bit Bearer token for '{kid}'?\n\nClients using the previous token will need to update.",
            parent=self.dialog,
        ):
            return
        try:
            store = self._get_credential_store()
            new_tok, _ = store.rotate_secret("mcp_tokens", kid, actor="gui_admin")
            self._refresh_vault_list()
            payload = self._format_endpoint_payload(new_tok, actor_id=kid)
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(payload)
            messagebox.showinfo(
                "Token Rotated",
                f"Rotated token for '{kid}'. New Endpoint + Bearer header copied to clipboard.",
                parent=self.dialog,
            )
        except Exception as err:
            messagebox.showerror("Rotate Token Error", str(err), parent=self.dialog)

    def _vault_revoke_selected(self) -> None:
        kid = self._selected_vault_key()
        if not kid:
            messagebox.showwarning("Select Token", "Select an identity row in the Vault table first.", parent=self.dialog)
            return
        if not messagebox.askyesno(
            "Revoke Vault Token",
            f"Permanently revoke '{kid}'? Its ciphertext will be scrubbed while keeping the audit entry.",
            parent=self.dialog,
        ):
            return
        try:
            store = self._get_credential_store()
            store.revoke_secret("mcp_tokens", kid, reason="Revoked from LAPO GUI", actor="gui_admin")
            self._refresh_vault_list()
        except Exception as err:
            messagebox.showerror("Revoke Token Error", str(err), parent=self.dialog)

    def _vault_delete_selected(self) -> None:
        kid = self._selected_vault_key()
        if not kid:
            messagebox.showwarning("Select Token", "Select an identity row in the Vault table first.", parent=self.dialog)
            return
        if not messagebox.askyesno(
            "Delete Vault Token",
            f"Delete '{kid}' completely from the Credential Vault?",
            parent=self.dialog,
        ):
            return
        try:
            store = self._get_credential_store()
            store.delete_secret("mcp_tokens", kid, actor="gui_admin")
            self._refresh_vault_list()
        except Exception as err:
            messagebox.showerror("Delete Token Error", str(err), parent=self.dialog)

    # ------------------------------------------------------------------
    # Multi-Workspace Live Registry Actions (Hot-Reload + CAS Reconcile)
    # ------------------------------------------------------------------
    def _merge_registry_workspaces(self) -> None:
        """
        Reconcile in-memory workspace list with the canonical live `mcp_registry.json`.
        Updates existing entries' rule_name/enabled/is_default/description/alias and reflects
        additions/removals made by other clients (e.g., VS Code) without clobbering live state.
        """
        if self.mcp_manager is None:
            return
        try:
            reg_path = self.mcp_manager.get_registry_path()
            snap = read_mcp_registry_snapshot(reg_path)
            if not snap.get("exists"):
                self._registry_revision = None
                self._registry_last_mtime_ns = None
                return
            try:
                self._registry_last_mtime_ns = reg_path.stat().st_mtime_ns
            except OSError:
                pass
            disk_ws: List[McpWorkspaceEntry] = list(snap.get("workspaces") or [])
            disk_def = snap.get("default_workspace")
            for w in disk_ws:
                if disk_def:
                    w.is_default = w.alias == disk_def
            self._existing_workspaces = disk_ws
            if snap.get("custom_rules"):
                self._existing_custom_rules = dict(snap["custom_rules"])
            self._registry_revision = str(snap.get("registry_revision") or "") or None
        except Exception:
            pass

    def _start_registry_watcher(self) -> None:
        """Start lightweight 1s watcher so VS Code / external registry edits appear live in Desktop GUI."""
        if self.mcp_manager is None or self.tree_workspaces is None:
            return
        try:
            self.tree_workspaces.bind("<Destroy>", lambda _e: self._stop_registry_watcher(), add="+")
        except Exception:
            pass
        self._schedule_registry_poll()

    def _stop_registry_watcher(self) -> None:
        after_id = getattr(self, "_registry_watch_after_id", None)
        self._registry_watch_after_id = None
        if after_id and self.dialog is not None:
            try:
                self.dialog.after_cancel(after_id)
            except Exception:
                pass

    def _schedule_registry_poll(self) -> None:
        if self.dialog is None or self.tree_workspaces is None:
            return
        try:
            if not self.dialog.winfo_exists():
                return
            self._registry_watch_after_id = self.dialog.after(1000, self._poll_registry_watcher)
        except Exception:
            self._registry_watch_after_id = None

    def _poll_registry_watcher(self) -> None:
        self._registry_watch_after_id = None
        if self.dialog is None or self.tree_workspaces is None or self.mcp_manager is None:
            return
        try:
            if not self.dialog.winfo_exists() or not self.tree_workspaces.winfo_exists():
                return
            reg_path = self.mcp_manager.get_registry_path()
            if reg_path.is_file():
                mtime_ns = reg_path.stat().st_mtime_ns
                if mtime_ns != self._registry_last_mtime_ns:
                    prev_rev = self._registry_revision
                    selected_alias = self._selected_ws_alias()
                    self._merge_registry_workspaces()
                    if self._registry_revision != prev_rev:
                        self._refresh_workspace_list()
                        if selected_alias and self.tree_workspaces.exists(selected_alias):
                            self.tree_workspaces.selection_set(selected_alias)
        except Exception:
            pass
        finally:
            self._schedule_registry_poll()

    def _ws_reload_from_disk(self) -> None:
        self._merge_registry_workspaces()
        self._refresh_workspace_list()

    def _sync_workspaces_to_live_registry(self) -> bool:
        if self.mcp_manager is None or self.workspace_dir is None:
            return False
        try:
            state_cfg, mcp_cfg = self.collect_configs()
            reg_path = self.mcp_manager.sync_registry(
                self.workspace_dir,
                mcp_cfg,
                state_storage=state_cfg,
                expected_revision=self._registry_revision,
                replace_existing=True,
            )
            snap = read_mcp_registry_snapshot(reg_path)
            if snap.get("exists"):
                self._registry_revision = str(snap.get("registry_revision") or "") or None
            return True
        except RegistryConflictError as conflict:
            self._merge_registry_workspaces()
            self._refresh_workspace_list()
            messagebox.showwarning(
                "Registry Updated Externally",
                f"{conflict}\n\nThe workspace table has been reloaded from disk. Review the latest state and repeat your action if still needed.",
                parent=self.dialog,
            )
            return False
        except Exception as err:
            messagebox.showerror("Registry Sync Error", str(err), parent=self.dialog)
            return False

    def _refresh_workspace_list(self) -> None:
        if self.tree_workspaces is None:
            return
        for iid in self.tree_workspaces.get_children():
            self.tree_workspaces.delete(iid)
        # Ensure active workspace is shown if list is empty
        if not self._existing_workspaces and self.workspace_dir is not None:
            alias = self._current_workspace_alias() or "default"
            self._existing_workspaces.append(
                McpWorkspaceEntry(
                    alias=alias,
                    workspace_dir=self.workspace_dir,
                    rule_name=(self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower(),
                    enabled=True,
                    is_default=True,
                    description="Active LAPO workspace",
                )
            )
        for entry in self._existing_workspaces:
            status = "Enabled" if entry.enabled else "Disabled"
            is_def = "Yes" if entry.is_default else ""
            self.tree_workspaces.insert(
                "",
                "end",
                iid=entry.alias,
                values=(entry.alias, entry.rule_name, status, is_def, str(entry.workspace_dir)),
            )
        if hasattr(self, "_ws_tree_enhancer") and self._ws_tree_enhancer is not None:
            self._ws_tree_enhancer.reapply_zebra_tags()
        self.var_ws_info.set(
            f"{len(self._existing_workspaces)} registered workspace(s) — changes hot-reload into the running MCP server without restarting."
        )

    def _selected_ws_alias(self) -> Optional[str]:
        if self.tree_workspaces is None:
            return None
        sel = self.tree_workspaces.selection()
        return str(sel[0]) if sel else None

    def _ws_add_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Select Additional Project Folder for MCP Access", parent=self.dialog)
        if not chosen:
            return
        ws_path = Path(chosen).expanduser().resolve()
        ws_key = str(ws_path).lower()
        for existing in self._existing_workspaces:
            if str(existing.workspace_dir).lower() == ws_key:
                messagebox.showinfo(
                    "Already Registered",
                    f"Folder '{ws_path}' is already registered under alias '{existing.alias}'.",
                    parent=self.dialog,
                )
                return

        base_alias = normalize_identifier(ws_path.name or "workspace", fallback="workspace").lower()
        used = {w.alias for w in self._existing_workspaces}
        alias = base_alias
        suffix = 2
        while alias in used:
            alias = f"{base_alias}_{suffix}"
            suffix += 1

        rule_name = (self.var_mcp_default_rule.get() or DEFAULT_MCP_RULE_NAME).strip().lower()
        self._existing_workspaces.append(
            McpWorkspaceEntry(
                alias=alias,
                workspace_dir=ws_path,
                rule_name=rule_name,
                enabled=True,
                is_default=len(self._existing_workspaces) == 0,
                description="Added from LAPO MCP settings",
            )
        )
        self._refresh_workspace_list()
        if self._sync_workspaces_to_live_registry():
            messagebox.showinfo(
                "Workspace Added",
                f"Registered '{alias}' ({ws_path}) with rule '{rule_name}'.\n"
                "Available immediately to MCP clients and VS Code.",
                parent=self.dialog,
            )

    def _ws_change_rule(self) -> None:
        alias = self._selected_ws_alias()
        if not alias:
            messagebox.showwarning("Select Workspace", "Select a workspace row first.", parent=self.dialog)
            return
        entry = next((w for w in self._existing_workspaces if w.alias == alias), None)
        if entry is None:
            return
        rule_names = list(list_all_rule_profiles(self._existing_custom_rules).keys())
        cur_idx = rule_names.index(entry.rule_name) if entry.rule_name in rule_names else 0
        next_rule = rule_names[(cur_idx + 1) % len(rule_names)]
        entry.rule_name = next_rule
        self._refresh_workspace_list()
        self._sync_workspaces_to_live_registry()

    def _ws_toggle_enabled(self) -> None:
        alias = self._selected_ws_alias()
        if not alias:
            messagebox.showwarning("Select Workspace", "Select a workspace row first.", parent=self.dialog)
            return
        entry = next((w for w in self._existing_workspaces if w.alias == alias), None)
        if entry is None:
            return
        if entry.enabled and len([w for w in self._existing_workspaces if w.enabled]) <= 1:
            messagebox.showwarning("Cannot Disable", "At least one workspace must remain enabled.", parent=self.dialog)
            return
        entry.enabled = not entry.enabled
        self._refresh_workspace_list()
        self._sync_workspaces_to_live_registry()

    def _ws_set_default(self) -> None:
        alias = self._selected_ws_alias()
        if not alias:
            messagebox.showwarning("Select Workspace", "Select a workspace row first.", parent=self.dialog)
            return
        target = next((w for w in self._existing_workspaces if w.alias == alias), None)
        if target is None or not target.enabled:
            messagebox.showwarning("Cannot Set Default", "Enable the workspace before setting it as default.", parent=self.dialog)
            return
        for w in self._existing_workspaces:
            w.is_default = w.alias == alias
        self._refresh_workspace_list()
        self._sync_workspaces_to_live_registry()

    def _ws_remove_selected(self) -> None:
        alias = self._selected_ws_alias()
        if not alias:
            messagebox.showwarning("Select Workspace", "Select a workspace row first.", parent=self.dialog)
            return
        if len(self._existing_workspaces) <= 1:
            messagebox.showwarning("Cannot Remove", "Cannot remove the last registered workspace.", parent=self.dialog)
            return
        if not messagebox.askyesno(
            "Remove Workspace",
            f"Remove workspace '{alias}' from the MCP registry?\n(Local files on disk are NOT deleted.)",
            parent=self.dialog,
        ):
            return
        self._existing_workspaces = [w for w in self._existing_workspaces if w.alias != alias]
        if not any(w.is_default for w in self._existing_workspaces) and self._existing_workspaces:
            self._existing_workspaces[0].is_default = True
        self._refresh_workspace_list()
        self._sync_workspaces_to_live_registry()

    # ------------------------------------------------------------------
    # Live Server & Firewall Actions
    # ------------------------------------------------------------------
    def _check_port_click(self) -> None:
        try:
            _, mcp_cfg = self.collect_configs()
            host = resolve_effective_bind_host(mcp_cfg)
            ok, msg = check_port_available(host, mcp_cfg.port)
            if ok:
                messagebox.showinfo(
                    "Port Check",
                    f"TCP port {mcp_cfg.port} on {host} is available.",
                    parent=self.dialog,
                )
            else:
                messagebox.showwarning("Port Unavailable", msg, parent=self.dialog)
        except Exception as err:
            messagebox.showerror("Invalid Port", str(err), parent=self.dialog)

    def _start_server(self) -> None:
        if self.mcp_manager is None:
            return
        if self.workspace_dir is None or not self.workspace_dir.is_dir():
            messagebox.showerror(
                "Workspace Required",
                "Select a valid Workspace directory in the main window before starting the MCP server.",
                parent=self.dialog,
            )
            return
        try:
            self._sync_token_to_manager()
            state_cfg, mcp_cfg = self.collect_configs()
            team_tab = getattr(self.dialog, "team_tab", None)
            if team_tab is not None and hasattr(team_tab, "apply_to_mcp_config"):
                mcp_cfg = team_tab.apply_to_mcp_config(mcp_cfg)
            st = self.mcp_manager.start(
                self.workspace_dir,
                mcp_cfg,
                state_storage=state_cfg,
            )
            self.var_mcp_enabled.set(True)
            self._refresh_live_status()
            messagebox.showinfo(
                "MCP Server Started",
                f"Listening on:\n{st.endpoint_url}\n\nHealth check:\n{st.health_url}\n\nRule: {mcp_cfg.default_rule}\nPID: {st.pid}",
                parent=self.dialog,
            )
        except Exception as err:
            self._refresh_live_status()
            messagebox.showerror("Failed to Start MCP Server", str(err), parent=self.dialog)

    def _stop_server(self) -> None:
        if self.mcp_manager is None:
            return
        self.mcp_manager.stop()
        self.var_mcp_enabled.set(False)
        self._refresh_live_status()

    def _test_health_async(self) -> None:
        if self.mcp_manager is None:
            return
        self.btn_mcp_health.configure(state="disabled")

        def _worker() -> None:
            ok, data = self.mcp_manager.probe_health(timeout=2.0)

            def _show() -> None:
                if not self.dialog.winfo_exists():
                    return
                self.btn_mcp_health.configure(state="normal")
                if ok:
                    messagebox.showinfo("MCP Health OK", f"/healthz responded 200 OK:\n{data}", parent=self.dialog)
                else:
                    messagebox.showwarning("MCP Health Failed", f"Could not reach /healthz:\n{data}", parent=self.dialog)

            self.dialog.after(0, _show)

        threading.Thread(target=_worker, daemon=True, name="LAPO-McpHealthProbe").start()

    def _rotate_token(self) -> None:
        if self.mcp_manager is None:
            return
        running = self.mcp_manager.is_running()
        if running:
            if not messagebox.askyesno(
                "Rotate Bearer Token",
                "Rotating the Bearer token will restart the running MCP server and invalidate existing clients.\n\nProceed?",
                parent=self.dialog,
            ):
                return
        try:
            new_tok = self.mcp_manager.rotate_token(restart_if_running=running)
            self.var_mcp_token.set(new_tok)
            self._refresh_live_status()
            messagebox.showinfo(
                "Token Rotated",
                "A new 256-bit Bearer token has been generated in memory.",
                parent=self.dialog,
            )
        except Exception as err:
            self._refresh_live_status()
            messagebox.showerror("Rotate Token Error", str(err), parent=self.dialog)

    def _copy_connection_info(self) -> None:
        if self.mcp_manager is None:
            return
        try:
            tok = self._sync_token_to_manager()
        except Exception as err:
            messagebox.showerror("Invalid Token", str(err), parent=self.dialog)
            return
        payload = self._format_endpoint_payload(tok)
        self.dialog.clipboard_clear()
        self.dialog.clipboard_append(payload)
        messagebox.showinfo("Copied", "MCP endpoint and Bearer header copied to clipboard.", parent=self.dialog)

    def _apply_firewall(self, action: str) -> None:
        try:
            _, mcp_cfg = self.collect_configs()
            plan = plan_firewall_rule(mcp_cfg.port, action=action)
        except Exception as err:
            messagebox.showerror("Invalid Port", str(err), parent=self.dialog)
            return

        verb = "Open" if action == "allow" else "Remove"
        prompt = (
            f"{verb} OS firewall rule '{plan.rule_name}' for TCP port {plan.port}?\n\n"
            f"Platform/Tool: {plan.platform} / {plan.tool}\n"
            f"Command:\n{plan.manual_command}\n\n"
            f"{plan.note}"
        )
        if not messagebox.askyesno(f"Confirm Firewall {verb}", prompt, parent=self.dialog):
            return

        res = apply_firewall_rule(mcp_cfg.port, action=action)
        if res.ok:
            messagebox.showinfo("Firewall Rule Updated", res.message, parent=self.dialog)
        else:
            messagebox.showwarning("Firewall Notice", res.message, parent=self.dialog)

    def _copy_nginx_snippet(self) -> None:
        try:
            _, mcp_cfg = self.collect_configs()
            host = resolve_effective_bind_host(mcp_cfg)
            srv = mcp_cfg.allowed_hosts[0] if mcp_cfg.allowed_hosts else "mcp.example.com"
            snippet = generate_nginx_snippet(
                upstream_host=host,
                port=mcp_cfg.port,
                path=mcp_cfg.path,
                server_name=srv,
            )
            self.dialog.clipboard_clear()
            self.dialog.clipboard_append(snippet)
            messagebox.showinfo("Nginx Snippet Copied", "Reverse-proxy location block copied to clipboard.", parent=self.dialog)
        except Exception as err:
            messagebox.showerror("Nginx Snippet Error", str(err), parent=self.dialog)
